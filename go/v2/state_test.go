// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"testing"
)

type stateMemory struct {
	data                               []byte
	held, exclusive, certified         bool
	flushes, failFlush, writes, failAt int
	opens, writesLeft                  uint64
}

func (s *stateMemory) LockState(write bool) (StateFile, error) {
	if s.held {
		return nil, errors.New("lock held")
	}
	s.held = true
	s.exclusive = write
	return s, nil
}
func (s *stateMemory) Close() error         { s.held = false; return nil }
func (s *stateMemory) Size() (int64, error) { return int64(len(s.data)), nil }
func (s *stateMemory) Certified() bool      { return s.certified }
func (s *stateMemory) Sync() error {
	s.flushes++
	if s.failFlush == s.flushes {
		return io.ErrClosedPipe
	}
	return nil
}
func (s *stateMemory) ReadAt(out []byte, at int64) (int, error) {
	if !s.held {
		return 0, io.ErrClosedPipe
	}
	return bytes.NewReader(s.data).ReadAt(out, at)
}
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
func (s *stateMemory) ReserveOpen() (func(), bool) {
	if s.opens == 0 {
		return nil, false
	}
	s.opens--
	return func() { s.opens++ }, true
}
func (s *stateMemory) ReserveWrites(count uint64) bool {
	if s.writesLeft < count {
		return false
	}
	s.writesLeft -= count
	return true
}

func stateFixture(t *testing.T, kind string) (*stateMemory, StateAdmission, StateUpdate, []byte) {
	t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile("../../vectors/v2/P12/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	s := &stateMemory{data: read(kind + "-0.gts"), opens: 1024, writesLeft: 2}
	type testRequest struct {
		Label   string
		Request string `json:"request_hex"`
		Digest  string `json:"request_digest"`
	}
	var spec struct{ Cases []testRequest }
	if err := json.Unmarshal(read("publication.json"), &spec); err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(spec.Cases, func(c testRequest) bool { return c.Label == kind })
	tc := spec.Cases[at]
	encoded, err := hex.DecodeString(tc.Request)
	if err != nil {
		t.Fatal(err)
	}
	c := &frozenCursor{foldCursor: newFoldCursor(encoded)}
	c.record(7)
	u := StateUpdate{Release: c.digest(), Definition: c.pin(), Expected: c.uint(), Invocation: c.digest(), Actor: c.digest(), Audience: c.digest(), Changes: []StateChange{{2, 7, []byte{46, 0}}}}
	if !bytes.Equal(encoded, u.encoding()) {
		t.Fatal("request differs")
	}
	digest := unitName(encoded)
	if hex.EncodeToString(digest[:]) != tc.Digest {
		t.Fatal("request digest differs")
	}
	repeat := func(b byte) Digest { return Digest(bytes.Repeat([]byte{b}, 32)) }
	a := StateAdmission{Release: u.Release, Definition: u.Definition, Instance: repeat(0x11), PrefixLength: uint64(bytes.Index(s.data, stateHeader)), Capacity: DefaultReadCapacity(), Limits: DefaultFrozenLimits(), RecoveryBytes: 1 << 20, WrittenBytes: 1 << 20, ProtectionOperations: 1024, Grant: &StateGrant{u.Actor, u.Audience, bytes.Repeat([]byte{0xff}, 132)}}
	if kind == "private" {
		a.Instance = repeat(0x12)
		a.Key = &StateKey{repeat(0x20), repeat(0x30), s}
	}
	return s, a, u, read(kind + "-1.gts")
}

func TestStatePublication(t *testing.T) {
	for _, kind := range []string{"clear", "private"} {
		t.Run(kind, func(t *testing.T) {
			s, a, u, expected := stateFixture(t, kind)
			result, err := RecoverState(t.Context(), s, a)
			if err != nil || result.Generation != 0 || result.Image[30] != 44 {
				t.Fatalf("before %+v %v", result, err)
			}
			salts := bytes.NewReader(slices.Concat(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)))
			report, err := runState(t.Context(), s, a, &u, salts)
			if err != nil || report.Generation != 1 || report.Status != "committed" || report.Selection[0] != 1 || !slices.Equal(report.PageGenerations, []uint64{1, 0}) {
				t.Fatalf("commit %+v %v", report, err)
			}
			if !bytes.Equal(s.data, expected) {
				t.Fatal("publication differs from corpus")
			}
			if kind == "clear" && (report.Written != 337 || report.Reserved != 954) || kind == "private" && (report.Written != 800 || report.Reserved != 2400) {
				t.Fatalf("accounting %+v", report)
			}
			result, err = RecoverState(t.Context(), s, a)
			if err != nil || result.Generation != 1 || result.Image[30] != 46 {
				t.Fatalf("after %+v %v", result, err)
			}
			writes := s.writes
			for _, retry := range []bool{false, true} {
				u.RecoveryOnly = retry
				report, err = PublishState(t.Context(), s, a, u)
				if err != nil || report.Generation != 1 || s.writes != writes || report.Written != 0 || report.Image != nil {
					t.Fatalf("retry %+v %v", report, err)
				}
			}
			u.Changes[0].Value[0]++
			if report, err = PublishState(t.Context(), s, a, u); err == nil || report.Status != "conflict" || s.writes != writes {
				t.Fatalf("conflict %+v %v", report, err)
			}
		})
	}
}

func TestStateWholeRead(t *testing.T) {
	s, a, _, _ := stateFixture(t, "clear")
	for _, reader := range []uint64{2, 3} {
		a.Capacity.RegistryVersion = reader
		res, _, err := ReadWhole(t.Context(), s.data, a.Capacity, ReadInputs{})
		if err != nil {
			t.Fatal(err)
		}
		seg := res.File.Segments[1]
		if seg.CommittedFrames != 1 || seg.AuthenticatedFrames != 0 || len(seg.TransparentFrames) != 6 {
			t.Fatalf("segment %+v", seg)
		}
		for _, r := range seg.Frames[:6] {
			if reader == 3 && r.Fold.Tag != FoldTagNotContent || reader == 2 && r.Fold.Reason != OpaqueUnknownFrameType {
				t.Fatalf("reader %d frame %+v", reader, r)
			}
		}
	}
}

func TestStateInterruptedPublication(t *testing.T) {
	for _, tc := range []struct {
		name              string
		failAt, failFlush int
		generation        uint64
	}{
		{"torn-data", 2, 0, 0}, {"before-decision", 4, 0, 0}, {"torn-decision", 5, 0, 0}, {"decision-flush", 0, 3, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, u, _ := stateFixture(t, "clear")
			s.failAt, s.failFlush = tc.failAt, tc.failFlush
			report, err := PublishState(t.Context(), s, a, u)
			if err == nil || report.Status != "indeterminate" || report.Image != nil {
				t.Fatalf("uncertain %+v %v", report, err)
			}
			found, err := RecoverState(t.Context(), s, a)
			if err != nil || found.Generation != tc.generation {
				t.Fatalf("recovery %+v %v", found, err)
			}
			u.RecoveryOnly = true
			writes := s.writes
			s.failFlush = s.flushes + 1
			if r, err := PublishState(t.Context(), s, a, u); err == nil || r.Status != "indeterminate" || s.writes != writes {
				t.Fatalf("failed barrier %+v %v", r, err)
			}
			r, err := PublishState(t.Context(), s, a, u)
			if s.writes != writes || r.Written != 0 || tc.generation == 0 && (err == nil || r.Status != "indeterminate") || tc.generation == 1 && (err != nil || r.Status != "committed") {
				t.Fatalf("confirmation %+v %v", r, err)
			}
		})
	}
}

func TestStateSelectedDamageAndCrossBankUpdate(t *testing.T) {
	s, a, u, updated := stateFixture(t, "clear")
	s.data = bytes.Clone(updated)
	// The second page in bank zero remains selected after the first update.
	frames := storedFrames(t, s.data[a.PrefixLength:])
	frames[1].payload[10] ^= 1
	if result, err := RecoverState(t.Context(), s, a); err == nil || result.Status != "invalid" || result.Image != nil {
		t.Fatalf("fallback %+v %v", result, err)
	}
	s.data = updated
	u.Expected = 1
	u.Invocation[0]++
	u.Changes = []StateChange{{2, 16, []byte{17, 0}}}
	result, err := PublishState(t.Context(), s, a, u)
	if err != nil || result.Generation != 2 || result.DecisionBank != 0 || result.Written != 341 || result.Selection[0] != 3 || !slices.Equal(result.PageGenerations, []uint64{1, 2}) {
		t.Fatalf("cross-bank %+v %v", result, err)
	}
	u.Invocation[0]++
	if r, err := PublishState(t.Context(), s, a, u); err == nil || r.Status != "stale" || r.Written != 0 {
		t.Fatalf("stale %+v %v", r, err)
	}
}

func TestStatePackedField(t *testing.T) {
	image := make([]byte, 256)
	image[64] = 0xf3
	mask := make([]byte, len(image))
	mask[64] = 0x0c
	op := stateOperation{admission: StateAdmission{Grant: &StateGrant{Mask: mask}},
		view: newFrozenView(FrozenRequest{Limits: DefaultFrozenLimits()}), ends: []uint64{2048},
		fields: []frozenColumn{{id: 1, count: 1024, width: 2, stride: 2, kind: "enum", max: 3, codes: map[uint64]bool{0: true, 1: true, 3: true}}}}
	if err := op.apply(image, []StateChange{{1, 257, []byte{1}}}); err != nil || image[64] != 0xf7 {
		t.Fatalf("packed field %x %v", image[64], err)
	}
	if err := op.apply(image, []StateChange{{1, 258, []byte{0}}}); err == nil || stateStatus(err) != "denied" {
		t.Fatalf("adjacent field %v", err)
	}
	if err := op.apply(image, []StateChange{{1, 257, []byte{2}}}); err == nil {
		t.Fatal("admitted invalid enum")
	}
}

func TestStateFailedOpensConsumeAllowance(t *testing.T) {
	s, a, _, _ := stateFixture(t, "private")
	a.Key.Secret[0] ^= 1
	r, err := RecoverState(t.Context(), s, a)
	if err == nil || r.Status != "invalid" || r.Image != nil || s.opens != 1022 {
		t.Fatalf("opens left %d, report %+v, error %v", s.opens, r, err)
	}
}

func TestStateRefusalsBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		edit         func(*stateMemory, *StateAdmission)
	}{
		{"counter", "capacity", func(s *stateMemory, _ *StateAdmission) { s.writesLeft = 1 }},
		{"opens", "capacity", func(s *stateMemory, _ *StateAdmission) { s.opens = 0 }},
		{"no-key", "opaque", func(_ *stateMemory, a *StateAdmission) { a.Key = nil }},
		{"certified", "denied", func(s *stateMemory, _ *StateAdmission) { s.certified = true }},
		{"mask", "denied", func(_ *stateMemory, a *StateAdmission) { a.Grant.Mask[31] = 0 }},
		{"write-limit", "capacity", func(_ *stateMemory, a *StateAdmission) { a.WrittenBytes = 799 }},
		{"post-check", "capacity", func(_ *stateMemory, a *StateAdmission) { a.ProtectionOperations = 20 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a, u, _ := stateFixture(t, "private")
			tc.edit(s, &a)
			r, err := PublishState(t.Context(), s, a, u)
			if err == nil || r.Status != tc.status || s.writes != 0 {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
}

func TestStateForward(t *testing.T) {
	s, a, _, _ := stateFixture(t, "clear")
	a.Capacity.Access = AccessForward
	a.Capacity.RegistryVersion = 3
	r, h, err := NewForwardReader(t.Context(), a.Capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range s.data {
		n, err := r.Feed(s.data[i:i+1], h)
		if n != 1 || err != nil {
			t.Fatalf("feed %d: %v", i, err)
		}
	}
	point, err := r.Point(true, h)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, item := range point.Listing {
		if item.Segment == 1 {
			if item.Kind != ArrivalFrame || item.Position != 7 {
				t.Fatalf("unexpected page arrival %+v", item)
			}
			count++
		}
	}
	if count != 1 {
		t.Fatalf("commit arrivals %d", count)
	}
	for _, frame := range point.Result.File.Segments[1].Frames {
		if frame.Fold.Tag != FoldTagNotContent {
			t.Fatalf("forward frame %+v", frame)
		}
	}
}
