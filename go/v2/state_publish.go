// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math"
	"slices"
)

// StateGrant is the independently authenticated actor and audience with the
// bit mask of permitted writes in the admitted logical image.
type StateGrant struct {
	Actor, Audience Digest
	Mask            []byte
}

// StateChange replaces one element. A nil value clears an optional element.
type StateChange struct {
	ID, Index uint64
	Value     []byte
}

// StateUpdate is a P12 changes request. Use the original request with
// RecoveryOnly set after any uncertain outcome.
type StateUpdate struct {
	Release                     Digest
	Definition                  FrozenPin
	Expected                    uint64
	Invocation, Actor, Audience Digest
	Changes                     []StateChange
	RecoveryOnly                bool
}

// PublishState commits a direct change under an exclusive storage lock.
// RecoveryOnly checks durable evidence without writing. An indeterminate
// result permits only a recovery-only retry with the original request.
func PublishState(ctx context.Context, storage StateStorage, a StateAdmission, change StateUpdate) (StateReport, error) {
	return runState(ctx, storage, a, &change, rand.Reader)
}

func (change StateUpdate) encoding() []byte {
	changes := make([][]byte, 0, len(change.Changes))
	for _, c := range change.Changes {
		value := encArray(encUint(1))
		if c.Value != nil {
			value = encArray(encUint(2), encBytes(c.Value))
		}
		changes = append(changes, encArray(encUint(c.ID), encUint(c.Index), value))
	}
	return encArray(encBytes(change.Release[:]), change.Definition.encoding(), encUint(change.Expected), encBytes(change.Invocation[:]), encBytes(change.Actor[:]), encBytes(change.Audience[:]), encArray(encText("changes"), encArray(changes...)))
}

func (op *stateOperation) admit(change *StateUpdate) error {
	a := op.admission
	if a.Release != change.Release || a.Definition != change.Definition {
		return stateFailure("mismatch", nil)
	}
	if a.Grant == nil || a.Grant.Actor != change.Actor || a.Grant.Audience != change.Audience || uint64(len(a.Grant.Mask)) != op.initial.Length {
		return stateFailure("denied", nil)
	}
	if change.Invocation == (Digest{}) || len(change.Changes) == 0 {
		return stateFailure("invalid", nil)
	}
	if !op.view.count("changes", uint64(len(change.Changes)), 1024) {
		return op.view.stop
	}
	for i, c := range change.Changes {
		if i > 0 {
			prev := change.Changes[i-1]
			if prev.ID > c.ID || prev.ID == c.ID && prev.Index >= c.Index {
				return stateFailure("invalid", nil)
			}
		}
		if len(c.Value) > 65536 {
			return stateFailure("capacity", nil)
		}
	}
	return nil
}

func (op *stateOperation) apply(image []byte, changes []StateChange) error {
	mask := op.admission.Grant.Mask
	put := func(bit uint64, on bool) bool {
		b := byte(1 << (bit % 8))
		if mask[bit/8]&b == 0 {
			return false
		}
		if image == nil {
			return true
		}
		if on {
			image[bit/8] |= b
		} else {
			image[bit/8] &= ^b
		}
		return true
	}
	for _, c := range changes {
		at, ok := slices.BinarySearchFunc(op.fields, c.ID, func(f frozenColumn, id uint64) int {
			if f.id < id {
				return -1
			}
			if f.id > id {
				return 1
			}
			return 0
		})
		if !ok {
			return stateFailure("invalid", nil)
		}
		f := op.fields[at]
		if c.Index >= f.count || c.Value == nil && !f.optional || c.Value != nil && uint64(len(c.Value)) != (f.width+7)/8 {
			return stateFailure("invalid", nil)
		}
		if c.Value != nil && f.width%8 != 0 {
			last := c.Value[len(c.Value)-1]
			mask := byte(0xff << (f.width % 8))
			var sign byte
			if f.kind == "int" && last&(1<<(f.width%8-1)) != 0 {
				sign = mask
			}
			if last&mask != sign {
				return stateFailure("invalid", nil)
			}
		}
		if f.optional && !put(f.presence+c.Index, c.Value != nil) {
			return stateFailure("denied", nil)
		}
		start := f.first + f.stride*c.Index
		for i := range f.width {
			if !put(start+i, c.Value != nil && c.Value[i/8]&(1<<(i%8)) != 0) {
				return stateFailure("denied", nil)
			}
		}
	}
	if image == nil {
		return nil
	}
	if !op.view.validImage(image, op.fields, op.ends) {
		if op.view.stop != nil {
			return op.view.stop
		}
		return stateFailure("invalid", nil)
	}
	return nil
}

type stateWrite struct {
	slot       stateSlot
	payload    []byte
	digest, id Digest
}

func (op *stateOperation) prepare(slot stateSlot, plain []byte) (stateWrite, error) {
	data, err := op.protect(slot, plain)
	if err != nil {
		return stateWrite{}, err
	}
	digest, id, err := op.identity(slot, data)
	if err != nil {
		clear(data)
		return stateWrite{}, err
	}
	return stateWrite{slot, data, digest, id}, nil
}

func (op *stateOperation) writeSlots(writes []stateWrite) error {
	for _, w := range writes {
		for _, part := range []struct {
			at   int
			data []byte
		}{{w.slot.payload, w.payload}, {w.slot.digest, w.digest[:]}, {w.slot.id, w.id[:]}} {
			n, err := op.file.WriteAt(part.data, int64(part.at))
			op.report.Written += uint64(n)
			if err != nil {
				return err
			}
			if n != len(part.data) {
				return io.ErrShortWrite
			}
		}
	}
	return op.file.Sync()
}

func (op *stateOperation) confirm(change *StateUpdate, digest Digest, selected StateSelection) error {
	switch {
	case selected.Invocation != change.Invocation:
		return stateFailure("indeterminate", nil)
	case selected.Request != digest:
		return stateFailure("conflict", nil)
	case change.Expected == math.MaxUint64 || selected.Generation != change.Expected+1:
		return stateFailure("indeterminate", nil)
	}
	op.report.Status = "committed"
	op.report.Generation = selected.Generation
	return nil
}

func (op *stateOperation) publish(change *StateUpdate) error {
	if err := op.admit(change); err != nil {
		return err
	}
	if op.revision != 2 {
		return stateFailure("unsupported", nil)
	}
	request := change.encoding()
	defer clear(request)
	digest, err := op.name(request)
	if err != nil {
		return err
	}
	if !change.RecoveryOnly {
		if err := op.file.Sync(); err != nil {
			return stateFailure("indeterminate", err)
		}
		if err := op.reload(); err != nil {
			return stateFailure("indeterminate", err)
		}
	}
	current, err := op.recover()
	if err != nil {
		if change.RecoveryOnly {
			return stateFailure("indeterminate", err)
		}
		return err
	}
	defer clear(current.Image)
	if current.Invocation == change.Invocation || change.RecoveryOnly {
		if err := op.apply(nil, change.Changes); err != nil {
			return err
		}
		return op.confirm(change, digest, current)
	}
	if current.Generation != change.Expected {
		return stateFailure("stale", nil)
	}
	if current.Generation == math.MaxUint64 {
		return stateFailure("overflow", nil)
	}
	image := bytes.Clone(current.Image)
	defer clear(image)
	if err := op.apply(image, change.Changes); err != nil {
		return err
	}
	return op.update(current, image, change, digest)
}

func (op *stateOperation) update(current StateSelection, image []byte, change *StateUpdate, request Digest) error {
	next := current.Generation + 1
	selection := bytes.Clone(current.Selection)
	var dirty []int
	total := uint64(0)
	start := uint64(0)
	for i, end := range op.ends {
		if !bytes.Equal(image[start:end/8], current.Image[start:end/8]) {
			dirty = append(dirty, i)
			selection[i/8] ^= 1 << (i % 8)
			total += uint64(op.slots[0][i].length + 64)
		}
		start = end / 8
	}
	decision := op.slots[1-current.DecisionBank][len(op.ends)]
	total += uint64(decision.length + 64)
	if !op.view.count("written_bytes", total, op.admission.WrittenBytes) {
		return op.view.stop
	}
	if op.key != nil && !op.key.Counters.ReserveWrites(uint64(len(dirty)+1)) {
		return stateFailure("capacity", nil)
	}
	writes := make([]stateWrite, 0, len(dirty))
	defer func() {
		for _, w := range writes {
			clear(w.payload)
		}
	}()
	directory := bytes.Clone(selection)
	for i, end := range op.ends {
		bank := current.bank(i)
		slot := op.slots[bank][i]
		if selection[i/8]>>(i%8)&1 != byte(bank) {
			slot = op.slots[1-bank][i]
			start := uint64(0)
			if i > 0 {
				start = op.ends[i-1] / 8
			}
			page := append(binary.LittleEndian.AppendUint64(nil, next), image[start:end/8]...)
			w, err := op.prepare(slot, page)
			clear(page)
			if err != nil {
				return err
			}
			writes = append(writes, w)
			directory = append(directory, w.id[:]...)
		} else {
			directory = append(directory, op.snapshot[slot.id:slot.id+32]...)
		}
	}
	dir, err := op.name(directory)
	if err != nil {
		return err
	}
	imageDigest, err := op.name(image)
	if err != nil {
		return err
	}
	plain := binary.LittleEndian.AppendUint64(nil, next)
	for _, d := range []Digest{imageDigest, change.Invocation, request, dir} {
		plain = append(plain, d[:]...)
	}
	plain = append(plain, selection...)
	decisionWrite, err := op.prepare(decision, plain)
	clear(plain)
	if err != nil {
		return err
	}
	defer clear(decisionWrite.payload)
	if err := op.authorizeReadback(writes, selection); err != nil {
		return err
	}
	if len(writes) > 0 {
		if err := op.writeSlots(writes); err != nil {
			return stateFailure("indeterminate", err)
		}
		for _, w := range writes {
			stored := op.snapshot[w.slot.start : w.slot.id+33]
			expected := bytes.Clone(stored)
			copy(expected[w.slot.digest-w.slot.start:], w.digest[:])
			copy(expected[w.slot.payload-w.slot.start:], w.payload)
			copy(expected[w.slot.id-w.slot.start:], w.id[:])
			err := op.readAt(stored, w.slot.start)
			equal := bytes.Equal(stored, expected)
			clear(expected)
			if err != nil || !equal {
				return stateFailure("indeterminate", err)
			}
		}
	}
	if err := op.writeSlots([]stateWrite{decisionWrite}); err != nil {
		return stateFailure("indeterminate", err)
	}
	if err := op.reload(); err != nil {
		return stateFailure("indeterminate", err)
	}
	result, err := op.recover()
	if err != nil {
		return stateFailure("indeterminate", err)
	}
	defer clear(result.Image)
	if result.Generation != next || result.Invocation != change.Invocation || result.Request != request || !bytes.Equal(result.Image, image) {
		return stateFailure("indeterminate", nil)
	}
	result.Image = nil
	op.report.StateSelection = result
	op.report.Status = "committed"
	return nil
}

// authorizeReadback reserves enough local budget for the exact post-write
// extent walk, both decisions and the selected pages, before mutation.
func (op *stateOperation) authorizeReadback(writes []stateWrite, selection []byte) error {
	a, v := op.admission, op.view
	n := len(op.ends)
	read := uint64(len(op.snapshot)) - a.PrefixLength
	for _, w := range writes {
		read += uint64(w.slot.id + 33 - w.slot.start)
	}
	if !v.count("recovery_bytes", op.report.ReadBytes+read, a.RecoveryBytes) {
		return v.stop
	}
	var elements, objects uint64
	for _, f := range op.fields {
		elements += f.count
		if f.kind == "object" {
			objects += f.count
		}
	}
	if !v.count("elements", v.report.Spent.Elements+elements, a.Limits.Elements) || !v.count("references", v.report.Spent.References+objects, a.Limits.References) {
		return v.stop
	}
	hashes := uint64(len(selection)+n*32) + op.initial.Length
	derivations := uint64(2)
	for i := 0; i < n+2; i++ {
		slot := op.slots[0][min(i, n)]
		hashes += uint64(slot.length + 35 + slot.digest - slot.start - 2 + 32)
		derivations += 2
		if op.key != nil {
			for _, size := range protectionLengths(len(op.associatedData(slot)), slot.length) {
				hashes += uint64(size)
				derivations++
			}
		}
	}
	if op.key != nil && !v.count("protection_operations", op.report.ProtectionOperations+uint64(3*(n+2)), a.ProtectionOperations) {
		return v.stop
	}
	if !v.count("bytes_hashed", v.report.Spent.BytesHashed+hashes, a.Limits.BytesHashed) || !v.count("derivations", v.report.Spent.Derivations+derivations, a.Limits.Derivations) {
		return v.stop
	}
	return nil
}
