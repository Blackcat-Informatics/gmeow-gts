// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

var errStateTorn = errors.New("slot integrity failure")

func (op *stateOperation) chargeHash(n int) error {
	v := op.view
	if !v.debit("bytes_hashed", &v.report.Spent.BytesHashed, v.req.Limits.BytesHashed, uint64(n)) ||
		!v.debit("derivations", &v.report.Spent.Derivations, v.req.Limits.Derivations, 1) {
		return v.stop
	}
	return nil
}

func (op *stateOperation) name(data []byte) (Digest, error) {
	if err := op.chargeHash(len(data)); err != nil {
		return Digest{}, err
	}
	return unitName(data), nil
}

func (op *stateOperation) identity(slot stateSlot, data []byte) (Digest, Digest, error) {
	if err := op.chargeHash(len(data)); err != nil {
		return Digest{}, Digest{}, err
	}
	digest := hash("gts2 payload", data)
	input := op.snapshot[slot.start+2 : slot.digest]
	if err := op.chargeHash(35 + len(input) + 32); err != nil {
		return Digest{}, Digest{}, err
	}
	return digest, hash("gts2 frame", []byte{0x87, 0x58, 32}, op.opener[:], input, digest[:]), nil
}

func (op *stateOperation) associatedData(slot stateSlot) []byte {
	return encArray(encText("gts2 private page"), encBytes(op.opener[:]), slot.content, encBytes(op.key.ID[:]))
}

// HKDF extract, three expand rounds, HMAC commitment and AEAD.
func protectionLengths(ad, length int) [6]int {
	return [6]int{32, ad + 1, ad + 33, ad + 33, ad + length - 32, ad + length - 80}
}

func (op *stateOperation) material(slot stateSlot, salt []byte) ([]byte, []byte, error) {
	ad := op.associatedData(slot)
	if !op.view.debit("protection_operations", &op.report.ProtectionOperations, op.admission.ProtectionOperations, 3) {
		return nil, nil, op.view.stop
	}
	for _, n := range protectionLengths(len(ad), slot.length) {
		if err := op.chargeHash(n); err != nil {
			return nil, nil, err
		}
	}
	keys, err := hkdf.Key(sha256.New, op.key.Secret[:], salt, string(ad), 76)
	return ad, keys, err
}

func stateMAC(key, ad, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(ad)
	mac.Write(data)
	return mac.Sum(nil)
}

func (op *stateOperation) protect(slot stateSlot, plain []byte) ([]byte, error) {
	if op.key == nil {
		return bytes.Clone(plain), nil
	}
	data := make([]byte, slot.length)
	if _, err := io.ReadFull(op.random, data[:32]); err != nil {
		return nil, stateFailure("unavailable", err)
	}
	ad, k, err := op.material(slot, data[:32])
	if err != nil {
		return nil, err
	}
	defer clear(k)
	auth, enc, err := gcmSIVKeys(k[:32], k[32:44])
	if err != nil {
		return nil, err
	}
	defer clear(auth)
	defer clear(enc)
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, slot.length-80)
	defer clear(padded)
	copy(padded, plain)
	tag := gcmSIVTag(block, auth, k[32:44], ad, padded)
	copy(data[32:], gcmSIVCounter(block, tag[:], padded))
	copy(data[len(data)-48:], tag[:])
	copy(data[len(data)-32:], stateMAC(k[44:], ad, data[:len(data)-32]))
	return data, nil
}

func (op *stateOperation) openSlot(slot stateSlot) ([]byte, error) {
	data := op.snapshot[slot.payload : slot.payload+slot.length]
	digest, id, err := op.identity(slot, data)
	if err != nil {
		return nil, err
	}
	if digest != Digest(op.snapshot[slot.digest:slot.digest+32]) || id != Digest(op.snapshot[slot.id:slot.id+32]) {
		return nil, errStateTorn
	}
	if op.key == nil {
		return bytes.Clone(data), nil
	}
	ad, k, err := op.material(slot, data[:32])
	if err != nil {
		return nil, err
	}
	defer clear(k)
	success, ok := op.key.Counters.ReserveOpen()
	if !ok || success == nil {
		return nil, stateFailure("capacity", nil)
	}
	end := len(data) - 32
	if !hmac.Equal(stateMAC(k[44:], ad, data[:end]), data[end:]) {
		return nil, errStateTorn
	}
	plain, err := gcmSIVOpen(k[:32], k[32:44], ad, data[32:end])
	if err != nil {
		return nil, errStateTorn
	}
	var padding byte
	for _, b := range plain[slot.plain:] {
		padding |= b
	}
	if padding != 0 {
		clear(plain)
		return nil, errStateTorn
	}
	success()
	return plain[:slot.plain], nil
}

func (op *stateOperation) decision(bank int) (StateSelection, error) {
	n := len(op.ends)
	data, err := op.openSlot(op.slots[bank][n])
	if err != nil {
		return StateSelection{}, err
	}
	defer clear(data)
	d := StateSelection{
		Revision: op.revision, DecisionBank: bank,
		Generation:  binary.LittleEndian.Uint64(data),
		ImageDigest: Digest(data[8:40]), Invocation: Digest(data[40:72]), Request: Digest(data[72:104]), Directory: Digest(data[104:136]),
		Selection: bytes.Clone(data[136:]),
	}
	if d.Revision == 2 && n%8 != 0 && d.Selection[n/8]>>uint(n%8) != 0 {
		return d, stateFailure("invalid", nil)
	}
	if d.Generation == 0 {
		if d.ImageDigest != op.initial.Digest || d.Invocation != (Digest{}) || d.Request != (Digest{}) || !bytes.Equal(d.Selection, make([]byte, len(d.Selection))) {
			return d, stateFailure("invalid", nil)
		}
	} else if d.Invocation == (Digest{}) {
		return d, stateFailure("invalid", nil)
	}
	return d, nil
}

func (d *StateSelection) bank(i int) int {
	if d.Revision == 1 {
		return d.DecisionBank
	}
	return int(d.Selection[i/8] >> (i % 8) & 1)
}

func (op *stateOperation) recover() (StateSelection, error) {
	var best StateSelection
	var decisions []StateDecision
	found := false
	for bank := range 2 {
		d, err := op.decision(bank)
		if errors.Is(err, errStateTorn) {
			continue
		}
		if err != nil {
			return StateSelection{}, err
		}
		decisions = append(decisions, StateDecision{d.Generation, d.Invocation, d.Request})
		if !found {
			best = d
			found = true
			continue
		}
		if best.Generation == d.Generation {
			if d.Generation != 0 || d.Revision == 2 && best.Directory != d.Directory {
				return StateSelection{}, stateFailure("invalid", nil)
			}
		} else {
			if max(best.Generation, d.Generation)-min(best.Generation, d.Generation) != 1 {
				return StateSelection{}, stateFailure("invalid", nil)
			}
			if d.Generation > best.Generation {
				best = d
			}
		}
	}
	if !found {
		return StateSelection{}, stateFailure("invalid", errStateTorn)
	}
	slices.SortStableFunc(decisions, func(a, b StateDecision) int { return cmp.Compare(a.Generation, b.Generation) })
	best.Decisions = decisions
	image := make([]byte, 0, op.initial.Length)
	defer func() {
		if best.Image == nil {
			clear(image)
		}
	}()
	directory := bytes.Clone(best.Selection)
	for i := range op.ends {
		slot := op.slots[best.bank(i)][i]
		page, err := op.openSlot(slot)
		if err != nil {
			return StateSelection{}, err
		}
		generation := binary.LittleEndian.Uint64(page)
		image = append(image, page[8:]...)
		clear(page)
		if generation > best.Generation || best.Revision == 1 && generation != best.Generation {
			return StateSelection{}, stateFailure("invalid", nil)
		}
		best.PageGenerations = append(best.PageGenerations, generation)
		directory = append(directory, op.snapshot[slot.id:slot.id+32]...)
	}
	dir, err := op.name(directory)
	if err != nil {
		return StateSelection{}, err
	}
	digest, err := op.name(image)
	if err != nil {
		return StateSelection{}, err
	}
	if dir != best.Directory || digest != best.ImageDigest {
		return StateSelection{}, stateFailure("invalid", nil)
	}
	if !op.view.validImage(image, op.fields, op.ends) {
		if op.view.stop != nil {
			return StateSelection{}, op.view.stop
		}
		return StateSelection{}, stateFailure("invalid", nil)
	}
	best.Image = image
	return best, nil
}

func (op *stateOperation) reload() error {
	size, err := op.file.Size()
	if err != nil {
		return stateFailure("unavailable", err)
	}
	if size != int64(len(op.snapshot)) {
		return stateFailure("invalid", nil)
	}
	at := int(op.admission.PrefixLength)
	if err := op.readAt(op.snapshot[at:], at); err != nil {
		return err
	}
	slots := op.slots
	op.slots = [2][]stateSlot{}
	op.report.Reserved = 0
	rev := op.revision
	if err := op.walk(); err != nil {
		return err
	}
	if rev != op.revision || len(slots[0]) != len(op.slots[0]) {
		return stateFailure("invalid", nil)
	}
	return nil
}
