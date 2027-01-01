// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
)

const statePageType = 23

// checkStatePage checks the content record of a state page of length decoded bytes in field
// order (P12-4): the algorithm of the definition pin comes before the slot fields.
func checkStatePage(content []byte, length uint64, newer bool) *contentFailure {
	c := newFoldCursor(content)
	c.record(6)
	c.revision(2, newer)
	c.bytesOf(32)
	c.record(2)
	c.record(2)
	c.contentCode(1, newer)
	c.bytesOf(32)
	c.uint()
	c.uintBetween(0, 1, OutOfRange)
	c.uintBetween(0, 4096, OutOfRange)
	n := c.uintBetween(9, 65872, OutOfRange)
	c.check(n == length, inconsistentCounts)
	return c.done()
}

// StateStorage supplies a stable locked file. LockState(false) takes a shared
// lock and LockState(true) takes an exclusive lock. Return an error if identity,
// isolation of interrupted writes or ordered durable barriers cannot be assured.
type StateStorage interface {
	LockState(exclusive bool) (StateFile, error)
}

// StateFile holds its lock until Close. Sync must cover pending writes even
// from earlier operations. ReadAt after Sync must reread durable storage.
type StateFile interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
	Size() (int64, error)
	Certified() bool
	Sync() error
}

// StateCounters are durable, atomic and shared by all holders of one secret.
// ReserveOpen reserves a failure against the 1024 limit. Its returned function
// releases the reservation on successful verification only. ReserveWrites
// irrevocably charges the 2^32 limit. Unknown allowances must refuse.
type StateCounters interface {
	ReserveOpen() (success func(), ok bool)
	ReserveWrites(count uint64) bool
}

// StateKey belongs to one instance epoch. Keep its secret outside the file.
type StateKey struct {
	ID, Secret Digest
	Counters   StateCounters
}

// StatePredecessor holds the independently admitted pins of the immediately
// preceding definition and its frozen manifest.
type StatePredecessor struct{ Definition, Manifest FrozenPin }

// StateAdmission independently identifies the immutable release, definition
// and end offset. Limits includes the P4 and logical validation budget.
// A definition after epoch zero needs Predecessor and takes its instance from
// the chain of definitions. At epoch zero, Instance must equal the definition's.
type StateAdmission struct {
	Release, Instance                                 Digest
	Definition                                        FrozenPin
	PrefixLength                                      uint64
	Key                                               *StateKey
	Grant                                             *StateGrant
	Predecessor                                       *StatePredecessor
	Capacity                                          ReadCapacity
	Limits                                            FrozenLimits
	RecoveryBytes, WrittenBytes, ProtectionOperations uint64
}

// StateDecision is the generation, invocation and request of one intact decision.
type StateDecision struct {
	Generation          uint64
	Invocation, Request Digest
}

// StateSelection identifies a locally recovered decision. Image is returned
// only by RecoverState. It is sensitive and the caller must clear it after use.
type StateSelection struct {
	Revision, Generation                        uint64
	DecisionBank                                int
	Selection                                   []byte
	PageGenerations                             []uint64
	Invocation, Request, ImageDigest, Directory Digest
	Image                                       []byte
	// Decisions lists every intact decision, oldest first.
	Decisions []StateDecision
}

// StateReport separates logical slot sizes from transfers to the locked file.
type StateReport struct {
	Status                                     string
	MeterRevision                              string
	Limits                                     FrozenLimits
	RecoveryLimit, WriteLimit, ProtectionLimit uint64
	StateSelection
	Reserved, Written, ReadBytes, ProtectionOperations uint64
	Spent                                              FrozenLimits
	WholeRead                                          WorkSpent
}

// StateError is a P12 outcome and its underlying storage or budget failure.
type StateError struct {
	Status string
	Cause  error
}

func (e *StateError) Error() string {
	if e.Cause == nil {
		return e.Status
	}
	return e.Status + ": " + e.Cause.Error()
}
func (e *StateError) Unwrap() error               { return e.Cause }
func stateFailure(status string, err error) error { return &StateError{status, err} }
func stateStatus(err error) string {
	var e *StateError
	if errors.As(err, &e) {
		return e.Status
	}
	var stop *ReadStopped
	if errors.As(err, &stop) && stop.Kind == StoppedBudget {
		return "capacity"
	}
	var capErr *FrozenCapacity
	if errors.As(err, &capErr) {
		return "capacity"
	}
	return "invalid"
}

type stateOperation struct {
	admission StateAdmission
	file      StateFile
	report    StateReport
	view      *frozenView
	fields    []frozenColumn
	ends      []uint64
	initial   FrozenPin
	// definition facts, read once by definition.
	initialData       []byte
	instance          Digest
	epoch             uint64
	schema, placement FrozenPin
	key               *StateKey
	opener            Digest
	slots             [2][]stateSlot
	snapshot          []byte
	revision          uint64
	random            io.Reader
}

var stateHeader = []byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}

// State segments all have the same header and terminal commitment. Build
// these comparison bytes once, without accessing a working file.
var stateOpener, stateTerminal, stateTerminalID, stateHeaderErr = func() (Digest, []byte, Digest, error) {
	header := segmentWriterFromHeader(bytes.Clone(stateHeader), 0)
	opener := header.Head()
	id, err := header.Commit()
	if err != nil {
		return Digest{}, nil, Digest{}, fmt.Errorf("construct state terminal: %w", err)
	}
	return opener, header.Bytes()[len(stateHeader):], id, nil
}()

// RecoverState selects the greatest intact decision under a shared lock and
// verifies its named pages without fallback. Selection proves neither currency
// nor durability. A failure returns diagnostics and no image.
func RecoverState(ctx context.Context, storage StateStorage, a StateAdmission) (StateReport, error) {
	return runState(ctx, storage, a, nil, nil)
}

func runState(ctx context.Context, storage StateStorage, a StateAdmission, change *StateUpdate, random io.Reader) (report StateReport, err error) {
	op := &stateOperation{admission: a, random: random, view: newFrozenView(FrozenRequest{Subject: FrozenSubject{Release: a.Release}, Limits: a.Limits})}
	defer func() {
		op.report.MeterRevision = "go-state-direct-1"
		op.report.Limits = a.Limits
		op.report.RecoveryLimit, op.report.WriteLimit, op.report.ProtectionLimit = a.RecoveryBytes, a.WrittenBytes, a.ProtectionOperations
		op.report.Spent = op.view.report.Spent
		if err != nil {
			op.report.Status = stateStatus(err)
			clear(op.report.Image)
			op.report.StateSelection = StateSelection{}
		}
		report = op.report
		clear(op.snapshot)
	}()
	if stateHeaderErr != nil {
		return report, stateFailure("unsupported", stateHeaderErr)
	}
	op.file, err = storage.LockState(change != nil)
	if err != nil {
		return report, stateFailure("unsupported", err)
	}
	defer func() {
		if closeErr := op.file.Close(); closeErr != nil && err == nil {
			err = stateFailure("unavailable", closeErr)
		}
	}()
	if change != nil && op.file.Certified() {
		return report, stateFailure("denied", nil)
	}
	if change != nil && change.RecoveryOnly {
		if err = op.file.Sync(); err != nil {
			return report, stateFailure("indeterminate", err)
		}
	}
	if err = op.load(ctx); err != nil {
		if change != nil && change.RecoveryOnly {
			return report, stateFailure("indeterminate", err)
		}
		return report, err
	}
	if change == nil {
		op.report.StateSelection, err = op.recover()
		op.report.Status = "verified"
	} else {
		err = op.publish(change)
	}
	return report, err
}

func (op *stateOperation) readAt(out []byte, at int) error {
	if !op.view.debit("recovery_bytes", &op.report.ReadBytes, op.admission.RecoveryBytes, uint64(len(out))) {
		return op.view.stop
	}
	n, err := op.file.ReadAt(out, int64(at))
	if err != nil || n != len(out) {
		if errors.Is(err, io.EOF) || err == nil {
			return stateFailure("incomplete", io.ErrUnexpectedEOF)
		}
		return stateFailure("unavailable", err)
	}
	return nil
}

func (op *stateOperation) load(ctx context.Context) error {
	size, err := op.file.Size()
	if err != nil {
		return stateFailure("unavailable", err)
	}
	a, v := op.admission, op.view
	if size > int64(^uint(0)>>1) {
		return stateFailure("capacity", nil)
	}
	if size < 0 || a.PrefixLength > uint64(size) {
		return stateFailure("incomplete", nil)
	}
	if !v.debit("input_bytes", &v.report.Spent.InputBytes, a.Limits.InputBytes, uint64(size)) {
		return v.stop
	}
	op.snapshot = make([]byte, int(size))
	if err := op.readAt(op.snapshot, 0); err != nil {
		return err
	}
	work := newWork(ctx, a.Capacity)
	result, b, err := readWhole(ctx, op.snapshot[:a.PrefixLength], a.Capacity, ReadInputs{}, &work, availableEncoder())
	op.report.WholeRead = work.spent
	if err != nil {
		return err
	}
	if len(result.File.Segments) != 1 {
		return stateFailure("unsupported", nil)
	}
	_, release, err := v.collect(result.File, b)
	if err != nil {
		return err
	}
	if !release {
		return stateFailure("mismatch", nil)
	}
	if v.complete != "verified" {
		return stateFailure(v.complete, nil)
	}
	if err := op.definition(); err != nil {
		return err
	}
	return op.walk()
}

func (op *stateOperation) definition() error {
	v, a := op.view, op.admission
	def, ok := v.asset(a.Definition, true)
	if !ok {
		if v.stop != nil {
			return v.stop
		}
		return stateFailure("mismatch", nil)
	}
	c := v.cursor(def.data)
	if v.stop != nil {
		return v.stop
	}
	c.record(10)
	c.check(c.text() == "gts2 state" && c.uint() == 1, WrongType)
	op.instance = c.digest()
	op.epoch = c.uint()
	if a.Predecessor == nil {
		if op.instance != a.Instance {
			return stateFailure("mismatch", nil)
		}
		if op.epoch != 0 {
			return stateFailure("unsupported", nil)
		}
	}
	op.schema, op.placement = c.pin(), c.pin()
	schema, sok := v.asset(op.schema, true)
	layout, lok := v.asset(op.placement, true)
	op.initial = c.pin()
	image, iok := v.asset(op.initial, true)
	if v.stop != nil {
		return v.stop
	}
	if c.reason != "" {
		return stateFailure("invalid", nil)
	}
	if !sok || !lok || !iok {
		return stateFailure(v.complete, nil)
	}
	n := c.bounded(4096)
	if !v.debit("pages", &v.report.Spent.Pages, a.Limits.Pages, n) {
		return v.stop
	}
	var extent uint64
	for range n {
		size := c.positive()
		if !v.count("page_bytes", size, 65536) {
			return v.stop
		}
		extent += size
		op.ends = append(op.ends, extent*8)
	}
	c.record(2)
	protection := c.label(255)
	var keyID Digest
	hasKey := c.option(func() { keyID = c.digest() })
	var migrationPin FrozenPin
	migration := c.option(func() { migrationPin = c.pin() })
	validProtection := protection == "clear" && !hasKey || protection == "private" && hasKey
	if c.end() != "" || n == 0 || extent != op.initial.Length || !validProtection {
		return stateFailure("invalid", nil)
	}
	if a.Predecessor == nil && migration {
		return stateFailure("invalid", nil)
	}
	if a.Predecessor != nil {
		if err := v.lineage(def.data, *a.Predecessor, op.bound); err != nil {
			return err
		}
		if !migration {
			return stateFailure("migration", nil)
		}
		if err := v.migration(migrationPin, op.initial, *a.Predecessor, op.bound); err != nil {
			return err
		}
	}
	if hasKey {
		if a.Key == nil || a.Key.ID != keyID {
			return stateFailure("opaque", nil)
		}
		if a.Key.Counters == nil {
			return stateFailure("capacity", nil)
		}
		op.key = a.Key
	}
	fields, status := v.decodeFields(schema.data, layout.data)
	if v.stop != nil {
		return v.stop
	}
	if status != "verified" {
		return stateFailure(status, nil)
	}
	op.fields = fields
	op.initialData = image.data
	if !v.validImage(image.data, fields, op.ends) {
		if v.stop != nil {
			return v.stop
		}
		return stateFailure("invalid", nil)
	}
	return nil
}

type stateSlot struct {
	content                                   []byte
	start, digest, payload, length, id, plain int
}

func (op *stateOperation) walk() error {
	a := op.admission
	at := int(a.PrefixLength)
	take := func(n int) ([]byte, error) {
		if n > len(op.snapshot)-at {
			return nil, stateFailure("incomplete", nil)
		}
		data := op.snapshot[at : at+n]
		at += n
		return data, nil
	}
	expect := func(want []byte) error {
		got, err := take(len(want))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return stateFailure("invalid", fmt.Errorf("immutable field at byte %d", at-len(want)))
		}
		return nil
	}
	if err := expect(stateHeader); err != nil {
		return err
	}
	op.opener = stateOpener
	if len(op.snapshot)-at < 7 {
		return stateFailure("incomplete", nil)
	}
	op.revision = uint64(op.snapshot[at+6])
	if op.revision != 1 && op.revision != 2 {
		return stateFailure("unsupported", nil)
	}
	n := len(op.ends)
	for bank := range 2 {
		for coord := 0; coord <= n; coord++ {
			plain := 136
			if coord < n {
				plain = 8 + int(op.ends[coord]/8)
				if coord > 0 {
					plain -= int(op.ends[coord-1] / 8)
				}
			} else if op.revision == 2 {
				plain += (n + 7) / 8
			}
			length := plain
			if op.key != nil {
				length = (plain+255)/256*256 + 80
			}
			content := encArray(encUint(op.revision), encBytes(a.Release[:]), a.Definition.encoding(), encUint(uint64(bank)), encUint(uint64(coord)), encUint(uint64(length)))
			slot := stateSlot{start: at, content: content, plain: plain, length: length}
			if err := expect([]byte{0x8b, 2, 23, 0xf4, 0xf5}); err != nil {
				return err
			}
			if err := expect(content); err != nil {
				return err
			}
			if err := expect(encUint(uint64(length))); err != nil {
				return err
			}
			if err := expect([]byte{0x58, 32}); err != nil {
				return err
			}
			slot.digest = at
			if _, err := take(32); err != nil {
				return err
			}
			if err := expect(appendHead([]byte{0x81, 1}, 2, uint64(length))); err != nil {
				return err
			}
			slot.payload = at
			if _, err := take(length); err != nil {
				return err
			}
			if err := expect([]byte{0x58, 32}); err != nil {
				return err
			}
			slot.id = at
			if _, err := take(32); err != nil {
				return err
			}
			if err := expect([]byte{0x80}); err != nil {
				return err
			}
			op.slots[bank] = append(op.slots[bank], slot)
			op.report.Reserved += uint64(length + 64)
		}
	}
	if err := expect(stateTerminal); err != nil {
		return err
	}
	if at != len(op.snapshot) {
		return stateFailure("invalid", nil)
	}
	return nil
}

// bound returns a release asset by its pin, without charging a reference.
func (op *stateOperation) bound(pin FrozenPin) ([]byte, bool) {
	a, ok := op.view.assets[pin]
	return a.data, ok && a.release
}

// definitionHead reads the instance and epoch of a definition record.
func (v *frozenView) definitionHead(data []byte) (Digest, uint64, bool) {
	c := v.cursor(data)
	c.record(10)
	c.check(c.text() == "gts2 state" && c.uint() == 1, WrongType)
	instance := c.digest()
	epoch := c.uint()
	return instance, epoch, c.reason == "" && v.stop == nil
}

// lineage requires the definition to hold the instance of its admitted
// predecessor at exactly the next epoch (P12-22). It checks the immediate
// predecessor only. A malformed definition is invalid; any other mismatch,
// including epoch zero and an unbound predecessor, is a continuation failure.
func (v *frozenView) lineage(definition []byte, p StatePredecessor, bound func(FrozenPin) ([]byte, bool)) error {
	instance, epoch, ok := v.definitionHead(definition)
	if v.stop != nil {
		return v.stop
	}
	if !ok {
		return stateFailure("invalid", nil)
	}
	if epoch == 0 {
		return stateFailure("continuation", nil)
	}
	previous, found := bound(p.Definition)
	if !found {
		return stateFailure("continuation", nil)
	}
	before, prior, ok := v.definitionHead(previous)
	if v.stop != nil {
		return v.stop
	}
	if !ok || before != instance || prior+1 != epoch {
		return stateFailure("continuation", nil)
	}
	return nil
}

// migration requires the record at pin to bind the predecessor's definition
// and manifest and the new initial image, in that order.
func (v *frozenView) migration(pin, initial FrozenPin, p StatePredecessor, bound func(FrozenPin) ([]byte, bool)) error {
	record, found := bound(pin)
	if !found || !bytes.Equal(record, encArray(p.Definition.encoding(), p.Manifest.encoding(), initial.encoding())) {
		return stateFailure("migration", nil)
	}
	return nil
}
