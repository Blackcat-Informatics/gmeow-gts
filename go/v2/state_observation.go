// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// The corpus paths, relative to vectors/v2, of the P12 publication and state
// operation descriptions.
const (
	StatePublicationDescription = "P12/publication.json"
	StateOperationsDescription  = "P12/state-operations.json"
)

// ErrNotObserved marks a description case the Go engine has no function for.
// An observer reports such a case as not run, with the wrapped reason.
var ErrNotObserved = errors.New("not observed by the Go engine")

func notObserved(reason string) error { return fmt.Errorf("%w: %s", ErrNotObserved, reason) }

// ObserveStatePublication runs one case of P12/publication.json, named by its
// label, through PublishState and RecoverState and returns the compared fields:
// "result", and "output_sha256" for the two fixture publications.
//
// read returns a corpus file by its path relative to vectors/v2. manifest maps
// each listed corpus path to its SHA-256 in hex; it names the file a fixture
// publication reproduces.
//
// It returns an error wrapping ErrNotObserved for a case the engine cannot
// compute, and any other error when a corpus file is missing or malformed or
// when a publication the case expects to commit fails.
func ObserveStatePublication(ctx context.Context, read func(string) ([]byte, error), manifest map[string]string, label string) (map[string]any, error) {
	switch label {
	case "clear", "private":
		return publishFixture(ctx, read, manifest, label)
	case "selection-crosses", "same-page-twice", "unchanged", "two-pages":
		result, err := editPublication(ctx, read, label)
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": result}, nil
	case "before-decision":
		result, err := beforeDecision(ctx, read)
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": result}, nil
	}
	return nil, notObserved("no Go scenario for this publication case")
}

// ObserveStateOperation runs one case of P12/state-operations.json, named by
// its label, and returns the compared fields.
//
// read returns a corpus file by its path relative to vectors/v2. It returns an
// error wrapping ErrNotObserved for a case the engine cannot compute, and any
// other error when a corpus file is missing or malformed or when the scenario
// does not reach the state the case observes.
func ObserveStateOperation(ctx context.Context, read func(string) ([]byte, error), label string) (map[string]any, error) {
	var result any
	var err error
	switch label {
	case "initial":
		result, err = initialImage(ctx, read)
	case "present-zero":
		result, err = presentZero(ctx, read)
	case "packed", "enum":
		result, err = packedField(label)
	case "writers", "retry", "reused-id":
		result, err = concurrentWriters(ctx, read, label)
	case "interrupt-data", "durable", "damaged-winner":
		result, err = twoPageFault(ctx, read, label)
	default:
		return nil, notObserved("no Go scenario for this state operation case")
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"result": result}, nil
}

// stateMemory is an in-memory state file with a failure injected at a chosen
// write or durability barrier, and the key counters of the private fixture.
type stateMemory struct {
	data                               []byte
	held, exclusive, certified         bool
	flushes, failFlush, writes, failAt int
	opens, writesLeft                  uint64
}

// LockState holds the file, exclusively when write is set.
func (s *stateMemory) LockState(write bool) (StateFile, error) {
	if s.held {
		return nil, errors.New("lock held")
	}
	s.held = true
	s.exclusive = write
	return s, nil
}

// Close releases the hold.
func (s *stateMemory) Close() error { s.held = false; return nil }

// Size returns the file length.
func (s *stateMemory) Size() (int64, error) { return int64(len(s.data)), nil }

// Certified reports whether a host attests the prefix.
func (s *stateMemory) Certified() bool { return s.certified }

// Sync is the durability barrier; it fails at the chosen barrier.
func (s *stateMemory) Sync() error {
	s.flushes++
	if s.failFlush == s.flushes {
		return io.ErrClosedPipe
	}
	return nil
}

// ReadAt reads from the held file.
func (s *stateMemory) ReadAt(out []byte, at int64) (int, error) {
	if !s.held {
		return 0, io.ErrClosedPipe
	}
	return bytes.NewReader(s.data).ReadAt(out, at)
}

// WriteAt writes to the exclusively held file; it fails at the chosen write.
func (s *stateMemory) WriteAt(in []byte, at int64) (int, error) {
	if !s.held || !s.exclusive {
		return 0, io.ErrClosedPipe
	}
	s.writes++
	if s.failAt == s.writes {
		return 0, io.ErrClosedPipe
	}
	return copy(s.data[at:], in), nil
}

// ReserveOpen takes one failed-open allowance, returned when the open succeeds.
func (s *stateMemory) ReserveOpen() (func(), bool) {
	if s.opens == 0 {
		return nil, false
	}
	s.opens--
	return func() { s.opens++ }, true
}

// ReserveWrites takes count encryptions from the allowance.
func (s *stateMemory) ReserveWrites(count uint64) bool {
	if s.writesLeft < count {
		return false
	}
	s.writesLeft -= count
	return true
}

// publicationRequest is the request of a P12/publication.json case.
type publicationRequest struct {
	Label   string
	Request string `json:"request_hex"`
	Digest  string `json:"request_digest"`
}

// stateCase opens a publication fixture: the file at P12/name, the admission
// of the release, and the request of the publication case labelled kind
// ("clear" or "private").
func stateCase(read func(string) ([]byte, error), kind, name string) (*stateMemory, StateAdmission, StateUpdate, error) {
	data, err := read("P12/" + name)
	if err != nil {
		return nil, StateAdmission{}, StateUpdate{}, err
	}
	raw, err := read(StatePublicationDescription)
	if err != nil {
		return nil, StateAdmission{}, StateUpdate{}, err
	}
	var spec struct{ Cases []publicationRequest }
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("publication description: %w", err)
	}
	at := slices.IndexFunc(spec.Cases, func(c publicationRequest) bool { return c.Label == kind })
	if at < 0 {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("publication description: no case %q", kind)
	}
	tc := spec.Cases[at]
	encoded, err := hex.DecodeString(tc.Request)
	if err != nil {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("publication %s request: %w", kind, err)
	}
	c := &frozenCursor{foldCursor: newFoldCursor(encoded)}
	c.record(7)
	u := StateUpdate{Release: c.digest(), Definition: c.pin(), Expected: c.uint(), Invocation: c.digest(), Actor: c.digest(), Audience: c.digest(), Changes: []StateChange{{2, 7, []byte{46, 0}}}}
	if !bytes.Equal(encoded, u.encoding()) {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("publication %s: the request is not the single exposure change", kind)
	}
	if digest := unitName(encoded); hex.EncodeToString(digest[:]) != tc.Digest {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("publication %s: the request digest differs", kind)
	}
	s := &stateMemory{data: data, opens: 1024, writesLeft: 2}
	prefix := bytes.Index(data, stateHeader)
	if prefix < 0 {
		return nil, StateAdmission{}, StateUpdate{}, fmt.Errorf("P12/%s: no state segment", name)
	}
	a := StateAdmission{Release: u.Release, Definition: u.Definition, Instance: repeated(0x11), PrefixLength: uint64(prefix), Capacity: DefaultReadCapacity(), Limits: DefaultFrozenLimits(), RecoveryBytes: 1 << 20, WrittenBytes: 1 << 20, ProtectionOperations: 1024, Grant: &StateGrant{u.Actor, u.Audience, bytes.Repeat([]byte{0xff}, 132)}}
	if kind == "private" {
		a.Instance = repeated(0x12)
		a.Key = &StateKey{repeated(0x20), repeated(0x30), s}
	}
	return s, a, u, nil
}

func repeated(b byte) Digest { return Digest(bytes.Repeat([]byte{b}, 32)) }

// fixtureSalts are the two salts the fixture update takes after the six of the
// initial image.
func fixtureSalts() io.Reader {
	return bytes.NewReader(slices.Concat(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)))
}

// loadState admits the file and returns the operation with its layout, slots
// and initial image, without selecting a decision.
func loadState(ctx context.Context, s StateStorage, a StateAdmission) (*stateOperation, error) {
	op := &stateOperation{admission: a, view: newFrozenView(FrozenRequest{Subject: FrozenSubject{Release: a.Release}, Limits: a.Limits})}
	file, err := s.LockState(false)
	if err != nil {
		return nil, err
	}
	op.file = file
	err = op.load(ctx)
	// The initial image may alias the snapshot, which is cleared here.
	op.initialData = bytes.Clone(op.initialData)
	clear(op.snapshot)
	return op, errors.Join(err, file.Close())
}

// selectedBanks lists the bank each page selects in a recovered decision.
func selectedBanks(r StateReport) []uint64 {
	banks := make([]uint64, len(r.PageGenerations))
	for i := range banks {
		if i/8 < len(r.Selection) {
			banks[i] = uint64(r.Selection[i/8]>>(i%8)) & 1
		}
	}
	return banks
}

// element decodes element i of a field from an image: its little-endian bits
// and whether it is present.
func element(f frozenColumn, image []byte, i uint64) (uint64, bool) {
	if f.optional {
		bit := f.presence + i
		if image[bit/8]&(1<<(bit%8)) == 0 {
			return 0, false
		}
	}
	var value uint64
	start := f.first + i*f.stride
	for j := range f.width {
		bit := start + j
		if image[bit/8]&(1<<(bit%8)) != 0 {
			value |= 1 << j
		}
	}
	return value, true
}

func (op *stateOperation) column(id uint64) (frozenColumn, error) {
	for _, f := range op.fields {
		if f.id == id {
			return f, nil
		}
	}
	return frozenColumn{}, fmt.Errorf("the layout has no field %d", id)
}

func presence(present bool) string {
	if present {
		return "present"
	}
	return "absent"
}

func publishFixture(ctx context.Context, read func(string) ([]byte, error), manifest map[string]string, kind string) (map[string]any, error) {
	s, a, u, err := stateCase(read, kind, kind+"-0.gts")
	if err != nil {
		return nil, err
	}
	report, err := runState(ctx, s, a, &u, fixtureSalts())
	if err != nil {
		return nil, fmt.Errorf("publication %s: %w", kind, err)
	}
	state, err := RecoverState(ctx, s, a)
	if err != nil {
		return nil, fmt.Errorf("publication %s recovery: %w", kind, err)
	}
	sum := sha256.Sum256(s.data)
	digest := hex.EncodeToString(sum[:])
	var file any
	for _, name := range slices.Sorted(maps.Keys(manifest)) {
		if manifest[name] == digest && strings.HasPrefix(name, "P12/") {
			file = strings.TrimPrefix(name, "P12/")
			break
		}
	}
	return map[string]any{
		"result": map[string]any{
			"file":             file,
			"selected_banks":   selectedBanks(state),
			"page_generations": state.PageGenerations,
			"written":          report.Written,
			"reserved":         report.Reserved,
		},
		"output_sha256": digest,
	}, nil
}

func editPublication(ctx context.Context, read func(string) ([]byte, error), label string) (map[string]any, error) {
	name := "clear-1.gts"
	if label == "two-pages" {
		name = "clear-0.gts"
	}
	s, a, u, err := stateCase(read, "clear", name)
	if err != nil {
		return nil, err
	}
	fresh := func(index uint64, value byte) {
		u.Expected, u.Invocation = 1, repeated('N')
		u.Changes = []StateChange{{2, index, []byte{value, 0}}}
	}
	keep := []string{"generation", "selected_banks", "written"}
	switch label {
	case "selection-crosses":
		fresh(16, 17)
		keep = []string{"generation", "decision_bank", "selected_banks", "page_generations", "written"}
	case "same-page-twice":
		fresh(7, 48)
		keep = []string{"generation", "selected_banks", "page_generations", "written"}
	case "unchanged":
		fresh(7, 46)
	case "two-pages":
		u.Changes = append(u.Changes, StateChange{2, 16, []byte{17, 0}})
	}
	report, err := PublishState(ctx, s, a, u)
	if err != nil {
		return nil, fmt.Errorf("publication %s: %w", label, err)
	}
	state, err := RecoverState(ctx, s, a)
	if err != nil {
		return nil, fmt.Errorf("publication %s recovery: %w", label, err)
	}
	full := map[string]any{
		"generation":       report.Generation,
		"decision_bank":    state.DecisionBank,
		"selected_banks":   selectedBanks(state),
		"page_generations": state.PageGenerations,
		"written":          report.Written,
	}
	result := map[string]any{}
	for _, k := range keep {
		result[k] = full[k]
	}
	return result, nil
}

func beforeDecision(ctx context.Context, read func(string) ([]byte, error)) (map[string]any, error) {
	s, a, _, err := stateCase(read, "clear", "clear-0.gts")
	if err != nil {
		return nil, err
	}
	updated, err := read("P12/clear-1.gts")
	if err != nil {
		return nil, err
	}
	op, err := loadState(ctx, s, a)
	if err != nil {
		return nil, err
	}
	slot := op.slots[1][0]
	end := slot.id + 33
	if len(updated) != len(s.data) {
		return nil, errors.New("before-decision: the updated file differs in length")
	}
	copy(s.data[slot.start:end], updated[slot.start:end])
	state, err := RecoverState(ctx, s, a)
	if err != nil {
		return nil, fmt.Errorf("before-decision recovery: %w", err)
	}
	return map[string]any{"generation": state.Generation, "selected_banks": selectedBanks(state)}, nil
}

func initialImage(ctx context.Context, read func(string) ([]byte, error)) (any, error) {
	s, a, _, err := stateCase(read, "clear", "clear-0.gts")
	if err != nil {
		return nil, err
	}
	op, err := loadState(ctx, s, a)
	if err != nil {
		return nil, err
	}
	temperature, err := op.column(1)
	if err != nil {
		return nil, err
	}
	exposure, err := op.column(2)
	if err != nil {
		return nil, err
	}
	image := op.initialData
	nonzero := [][2]uint64{}
	for i, b := range image {
		if b != 0 {
			nonzero = append(nonzero, [2]uint64{uint64(i), uint64(b)})
		}
	}
	_, present := element(temperature, image, 7)
	value, _ := element(exposure, image, 7)
	return map[string]any{"length": len(image), "nonzero_bytes": nonzero, "temperature_7": presence(present), "exposure_7": value}, nil
}

func presentZero(ctx context.Context, read func(string) ([]byte, error)) (any, error) {
	s, a, u, err := stateCase(read, "clear", "clear-0.gts")
	if err != nil {
		return nil, err
	}
	u.Invocation = repeated('N')
	u.Changes = []StateChange{{1, 7, []byte{0, 0}}}
	if _, err := PublishState(ctx, s, a, u); err != nil {
		return nil, fmt.Errorf("present-zero: %w", err)
	}
	op, err := loadState(ctx, s, a)
	if err != nil {
		return nil, err
	}
	temperature, err := op.column(1)
	if err != nil {
		return nil, err
	}
	state, err := RecoverState(ctx, s, a)
	if err != nil {
		return nil, fmt.Errorf("present-zero recovery: %w", err)
	}
	image := state.Image
	if len(image) < 129 {
		return nil, errors.New("present-zero: the image is shorter than its fields")
	}
	_, present := element(temperature, image, 7)
	return map[string]any{"bytes_28_31": hex.EncodeToString(image[28:32]), "byte_128": image[128], "temperature_7": presence(present)}, nil
}

// packedField applies one change to a two-bit enumeration column packed four
// to a byte: codes 0, 1 and 3 are defined and 2 is not.
func packedField(label string) (any, error) {
	before := make([]byte, 256)
	before[64] = 0xf3
	column := frozenColumn{id: 1, count: 1024, width: 2, stride: 2, kind: "enum", max: 3, codes: map[uint64]bool{0: true, 1: true, 3: true}}
	op := stateOperation{admission: StateAdmission{Grant: &StateGrant{Mask: bytes.Repeat([]byte{0xff}, len(before))}},
		view: newFrozenView(FrozenRequest{Limits: DefaultFrozenLimits()}), ends: []uint64{uint64(len(before)) * 8}, fields: []frozenColumn{column}}
	value := byte(1)
	if label == "enum" {
		value = 2
	}
	after := bytes.Clone(before)
	if err := op.apply(after, []StateChange{{1, 257, []byte{value}}}); err != nil {
		if stateStatus(err) == "invalid" {
			return "invalid", nil
		}
		return nil, err
	}
	var changed []int
	for i := range before {
		if before[i] != after[i] {
			changed = append(changed, i)
		}
	}
	bit := column.first + 257*column.stride
	if len(changed) == 0 || uint64(changed[0]) != bit/8 {
		return nil, errors.New("packed: the changed byte is not the field's byte")
	}
	offset := changed[0]
	// The mask is the field's own bits within the byte, not only those that changed.
	mask := byte((1<<column.width)-1) << (bit % 8)
	other := "unchanged"
	if len(changed) != 1 {
		other = "changed"
	}
	return map[string]any{"offset": offset, "mask": fmt.Sprintf("%02x", mask), "before": fmt.Sprintf("%02x", before[offset]), "after": fmt.Sprintf("%02x", after[offset]), "other_bytes": other}, nil
}

func concurrentWriters(ctx context.Context, read func(string) ([]byte, error), label string) (any, error) {
	s, a, u, err := stateCase(read, "clear", "clear-0.gts")
	if err != nil {
		return nil, err
	}
	first, err := PublishState(ctx, s, a, u)
	if err != nil {
		return nil, fmt.Errorf("%s: the first request: %w", label, err)
	}
	// A refusal reports its status with an error; the status is the observation.
	switch label {
	case "retry":
		again, err := PublishState(ctx, s, a, u)
		if err != nil {
			return nil, fmt.Errorf("retry: %w", err)
		}
		return map[string]any{"generation": again.Generation}, nil
	case "reused-id":
		other := u
		other.Changes = []StateChange{{2, 7, []byte{47, 0}}}
		r, _ := PublishState(ctx, s, a, other)
		return r.Status, nil
	}
	second := u
	second.Invocation = repeated('N')
	second.Changes = []StateChange{{1, 7, []byte{0, 0}}}
	r, _ := PublishState(ctx, s, a, second)
	return []string{first.Status, r.Status}, nil
}

func twoPageFault(ctx context.Context, read func(string) ([]byte, error), label string) (any, error) {
	s, a, u, err := stateCase(read, "clear", "clear-0.gts")
	if err != nil {
		return nil, err
	}
	u.Changes = append(u.Changes, StateChange{2, 16, []byte{17, 0}})
	if label == "damaged-winner" {
		if _, err := PublishState(ctx, s, a, u); err != nil {
			return nil, fmt.Errorf("damaged-winner: %w", err)
		}
		op, err := loadState(ctx, s, a)
		if err != nil {
			return nil, err
		}
		s.data[op.slots[1][0].payload] ^= 1
		state, err := RecoverState(ctx, s, a)
		switch {
		case err == nil:
			return "valid", nil
		case state.Status == "invalid":
			return "invalid", nil
		}
		return nil, fmt.Errorf("damaged-winner recovery: %w", err)
	}
	s.failFlush = 2
	if label == "durable" {
		s.failFlush = 3
	}
	// The injected barrier failure interrupts the commit. Recovery below reads
	// the state the interrupted write left behind, which is what the case observes.
	if r, err := PublishState(ctx, s, a, u); err != nil && r.Status != "indeterminate" {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	op, err := loadState(ctx, s, a)
	if err != nil {
		return nil, err
	}
	exposure, err := op.column(2)
	if err != nil {
		return nil, err
	}
	state, err := RecoverState(ctx, s, a)
	if err != nil {
		return nil, fmt.Errorf("%s recovery: %w", label, err)
	}
	var exposures []uint64
	for _, i := range []uint64{7, 16} {
		value, _ := element(exposure, state.Image, i)
		exposures = append(exposures, value)
	}
	return map[string]any{"generation": state.Generation, "exposures": exposures}, nil
}
