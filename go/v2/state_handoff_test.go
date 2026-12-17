// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"reflect"
	"slices"
	"testing"
)

// handoffMemory is a locked working file whose certified prefix refuses writes.
type handoffMemory struct {
	data           []byte
	certified      int64
	failingBarrier bool
	held           bool
}

func (m *handoffMemory) LockState(bool) (StateFile, error) { m.held = true; return m, nil }
func (m *handoffMemory) Close() error                      { m.held = false; return nil }
func (m *handoffMemory) Size() (int64, error)              { return int64(len(m.data)), nil }
func (m *handoffMemory) Certified() bool                   { return false }
func (m *handoffMemory) ReadAt(out []byte, at int64) (int, error) {
	return bytes.NewReader(m.data).ReadAt(out, at)
}
func (m *handoffMemory) WriteAt(in []byte, at int64) (int, error) {
	if at < m.certified {
		return 0, fs.ErrPermission
	}
	return copy(m.data[at:], in), nil
}
func (m *handoffMemory) Sync() error {
	if m.failingBarrier {
		return io.ErrClosedPipe
	}
	return nil
}

// handoffLedger counts failed opens against the 1024 limit. An unknown ledger
// refuses every use before the key.
type handoffLedger struct {
	failures int
	unknown  bool
}

func (l *handoffLedger) ReserveOpen() (func(), bool) {
	if l.unknown || l.failures >= 1024 {
		return nil, false
	}
	l.failures++
	return func() { l.failures-- }, true
}
func (l *handoffLedger) ReserveWrites(uint64) bool { return !l.unknown }

type handoffVector struct {
	Instance      string
	PublisherID   string            `json:"publisher_key_id"`
	SourceWitness []json.RawMessage `json:"source_witness"`
	Record        json.RawMessage
	Cases         []map[string]json.RawMessage
	Result        map[string]any
	Controls      []struct {
		Label  string
		Result map[string]any
	}
}

func handoffRead(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../vectors/v2/P12/working-state-handoff/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func hexBytes(t *testing.T, text string) (out [32]byte) {
	t.Helper()
	if raw, err := hex.DecodeString(text); err != nil || len(raw) != 32 {
		t.Fatalf("hex %q: %v", text, err)
	} else {
		copy(out[:], raw)
	}
	return out
}

func handoffPin(t *testing.T, raw json.RawMessage) FrozenPin {
	t.Helper()
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil || len(parts) != 2 {
		t.Fatalf("pin %s: %v", raw, err)
	}
	var name []json.RawMessage
	if err := json.Unmarshal(parts[0], &name); err != nil || len(name) != 2 {
		t.Fatalf("pin name %s: %v", parts[0], err)
	}
	var digest string
	if err := json.Unmarshal(name[1], &digest); err != nil {
		t.Fatal(err)
	}
	var size uint64
	if err := json.Unmarshal(parts[1], &size); err != nil {
		t.Fatal(err)
	}
	return FrozenPin{hexBytes(t, digest), size}
}

type handoffRun struct {
	t        *testing.T
	vector   handoffVector
	doc      map[string]any
	files    [2][]byte
	adm      [2]HandoffFile
	ledgers  [2]*handoffLedger
	request  HandoffRequest
	source   *handoffMemory
	cand     *handoffMemory
	instance Digest
}

func decode[T any](t *testing.T, raw json.RawMessage) (v T) {
	t.Helper()
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func newHandoffRun(t *testing.T) *handoffRun {
	t.Helper()
	r := &handoffRun{t: t}
	if err := json.Unmarshal(handoffRead(t, "pair.json"), &r.vector); err != nil {
		t.Fatal(err)
	}
	r.instance = hexBytes(t, r.vector.Instance)
	for i, c := range r.vector.Cases {
		raw := handoffRead(t, decode[string](t, c["input_file"]))
		if uint64(len(raw)) != decode[uint64](t, c["length"]) {
			t.Fatalf("case %d length", i)
		}
		r.files[i] = raw
		keys := decode[[]string](t, c["external_page_key"])
		segment := decode[[]string](t, c["external_segment_key"])
		pair := decode[[]json.RawMessage](t, c["predecessor"])
		assets := map[string]FrozenPin{}
		for name, raw := range decode[map[string]json.RawMessage](t, c["assets"]) {
			assets[name] = handoffPin(t, raw)
		}
		var slots []HandoffSlot
		for _, s := range decode[[]struct {
			Offset, Length uint64
			Identifier     string
			Generation     uint64
		}](t, c["slots"]) {
			slots = append(slots, HandoffSlot{s.Offset, s.Length, hexBytes(t, s.Identifier), s.Generation})
		}
		r.ledgers[i] = &handoffLedger{}
		r.adm[i] = HandoffFile{
			Release: hexBytes(t, decode[string](t, c["release"])), Length: uint64(len(raw)), PrefixLength: decode[uint64](t, c["immutable_length"]),
			SegmentKey: SegmentKey{hexBytes(t, segment[0]), hexBytes(t, segment[1])},
			PageKey:    &StateKey{ID: hexBytes(t, keys[0]), Secret: hexBytes(t, keys[1]), Counters: r.ledgers[i]},
			Epoch:      decode[uint64](t, c["epoch"]), Generation: decode[uint64](t, c["generation"]),
			Predecessor: StatePredecessor{handoffPin(t, pair[0]), handoffPin(t, pair[1])},
			Assets:      assets, Slots: slots, TerminalCommit: hexBytes(t, decode[string](t, c["terminal_commit"])),
			SelectedImage: handoffPin(t, c["selected_image"]), Manifest: handoffPin(t, c["manifest"]), Namespace: handoffNamespace,
		}
	}
	key, err := os.ReadFile("../../vectors/v2/P12/validator.bin")
	if err != nil {
		t.Fatal(err)
	}
	held := HeldKey{KeyIdentifier(CompositeAlgorithm, key), CompositeAlgorithm, key}
	if hex.EncodeToString(held.KeyID[:]) != r.vector.PublisherID {
		t.Fatal("publisher key identifier")
	}
	witness := r.vector.SourceWitness
	head := FrozenHead{Instance: hexBytes(t, decode[string](t, witness[0])), Epoch: decode[uint64](t, witness[1]), Generation: decode[uint64](t, witness[2]), Manifest: handoffPin(t, witness[3])}
	actor, audience := Digest(bytes.Repeat([]byte{0x61}, 32)), Digest(bytes.Repeat([]byte{0x62}, 32))
	r.request = HandoffRequest{
		Trust: HandoffTrust{held, []Digest{held.KeyID}}, Head: &head, Capacity: DefaultReadCapacity(), Limits: DefaultHandoffLimits(),
		Mapping: []HandoffMap{{1, 1, "record"}, {2, 2, ""}},
		History: func(image HandoffImage, decisions []StateDecision) ([][]byte, error) {
			draft, ok := image.Element(2, 0)
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			var bodies [][]byte
			for _, d := range decisions {
				if d.Generation == 0 || d.Generation > 255 || d.Invocation != Digest(bytes.Repeat([]byte{byte(d.Generation)}, 32)) {
					return nil, io.ErrUnexpectedEOF
				}
				update := StateUpdate{Release: r.adm[0].Release, Definition: r.adm[0].Assets["definition"], Expected: d.Generation - 1, Invocation: d.Invocation, Actor: actor, Audience: audience,
					Changes: []StateChange{{2, 0, draft}}}
				bodies = append(bodies, update.encoding())
			}
			return bodies, nil
		},
	}
	r.source = &handoffMemory{data: bytes.Clone(r.files[0]), certified: int64(r.adm[0].PrefixLength)}
	r.cand = &handoffMemory{data: bytes.Clone(r.files[1]), certified: int64(r.adm[1].PrefixLength)}
	return r
}

// observe turns an outcome into the dimensions that the vector can name. A
// dimension that the engine never decided is absent.
func (r *handoffRun) observe(h Handoff, extra map[string]any) map[string]any {
	row := map[string]any{"working_bytes_written": h.WorkingBytesWritten, "guest_invocations": h.GuestInvocations, "source_admitted": h.SourceAdmitted,
		"successor_admitted": h.SuccessorAdmitted, "export": h.Export, "status": h.Status, "key_uses": h.KeyUses, "dependent_effects": h.DependentEffects}
	for name, value := range map[string]string{"source": h.Source, "continuation": h.Continuation, "mapping": h.Mapping, "record": h.Completeness,
		"key_rotation": h.KeyRotation, "initialization": h.Initialization, "successor_freshness": h.SuccessorFreshness} {
		if value != "" {
			row[name] = value
		}
	}
	if h.SelectedSource != nil {
		row["selected_bank"] = []any{float64(h.SelectedSource[0]), float64(h.SelectedCandidate[0])}
	}
	if h.Capacity != nil {
		row["requested"] = h.Capacity.Requested
	}
	switch {
	case h.FrozenImage != nil:
		row["image"] = hex.EncodeToString(h.FrozenImage)
	case h.Status == "capacity":
		row["image"] = nil
	}
	for k, v := range extra {
		row[k] = v
	}
	return row
}

func (r *handoffRun) scenario(label string) (Handoff, map[string]any) {
	t := r.t
	if slices.Contains(handoffRebuilds, label) {
		r.rebuild(label)
	}
	req := r.request
	old, next := r.adm[0], r.adm[1]
	witness := *req.Head
	switch label {
	case "stale":
		head := witness
		head.Generation = 15
		req.Head = &head
	case "behind":
		head := witness
		head.Generation = 13
		req.Head = &head
	case "unwitnessed":
		req.Head = nil
	case "hidden", "missing", "denied":
		record := handoffPin(t, r.vector.Record).Digest
		set := map[Digest]bool{record: true}
		req.View = map[string]HandoffView{"hidden": {Hidden: set}, "missing": {Omitted: set}, "denied": {Denied: set}}[label]
	case "missing-map":
		req.Mapping = nil
	case "bad-bank", "bad-decision":
		slot := next.Slots[map[string]int{"bad-bank": 2, "bad-decision": 3}[label]]
		r.cand.data[slot.Offset+slot.Length/2] ^= 1
	case "barrier":
		r.source.failingBarrier = true
	case "reuse":
		next.PageKey = &StateKey{ID: next.PageKey.ID, Secret: old.PageKey.Secret, Counters: r.ledgers[1]}
	case "lost-ledger":
		r.ledgers[0].unknown = true
	case "no-credit":
		req.Limits.CryptographicOperations = 0
	case "interrupted":
		req.Effects = 1
	}
	h, err := VerifyHandoff(t.Context(), r.source, r.cand, old, next, req)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	extra := map[string]any{}
	switch label {
	case "certified":
		if h.Source != "current" || !h.SuccessorAdmitted {
			t.Fatal("the pair was not admitted")
		}
		outcome, changed, err := AttemptStateWrite(r.source, old.Length, 0, []byte{0xff})
		if err != nil {
			t.Fatal(err)
		}
		extra["write"], extra["changed_bytes"] = outcome, float64(changed)
	case "clone":
		if h.Source != "current" || !h.SuccessorAdmitted {
			t.Fatal("the pair was not admitted")
		}
		extra["clone"], extra["continuation"] = r.clone(h)
	}
	return h, extra
}

// handoffDefinition encodes a P12-3 definition record.
func handoffDefinition(instance Digest, epoch uint64, schema, placement, initial FrozenPin, pages []uint64, key *Digest, migration *FrozenPin) []byte {
	protection := encArray(encText("clear"), encArray(encUint(1)))
	if key != nil {
		protection = encArray(encText("private"), encArray(encUint(2), encBytes(key[:])))
	}
	move := encArray(encUint(1))
	if migration != nil {
		move = encArray(encUint(2), migration.encoding())
	}
	sizes := make([][]byte, len(pages))
	for i, n := range pages {
		sizes[i] = encUint(n)
	}
	return encArray(encText("gts2 state"), encUint(1), encBytes(instance[:]), encUint(epoch), schema.encoding(), placement.encoding(), initial.encoding(), encArray(sizes...), protection, move)
}

// clone creates instance B from the admitted frozen image without a migration.
func (r *handoffRun) clone(h Handoff) (string, bool) {
	t := r.t
	old := r.adm[0]
	definitionPin := old.Assets["definition"]
	var source []byte
	for pin, body := range h.SourceAssets {
		if pin == definitionPin {
			source = body
		}
	}
	v := newFrozenView(FrozenRequest{Limits: DefaultHandoffLimits().frozen()})
	c := v.cursor(source)
	c.record(10)
	c.text()
	c.uint()
	c.digest()
	c.uint()
	schema, placement := c.pin(), c.pin()
	c.pin()
	var pages []uint64
	for range c.bounded(4096) {
		pages = append(pages, c.positive())
	}
	if c.reason != "" {
		t.Fatal("source definition")
	}
	frozen := FrozenPin{unitName(h.FrozenImage), uint64(len(h.FrozenImage))}
	fresh := &StateKey{ID: Digest(bytes.Repeat([]byte{0x77}, 32)), Secret: Digest(bytes.Repeat([]byte{0x78}, 32)), Counters: &handoffLedger{}}
	definition := handoffDefinition(Digest(bytes.Repeat([]byte{0x42}, 32)), 0, schema, placement, frozen, pages, &fresh.ID, nil)
	assets := map[FrozenPin][]byte{frozen: h.FrozenImage}
	for pin, body := range h.SourceAssets {
		assets[pin] = body
	}
	manifest := FrozenPin{unitName(h.FrozenManifest), uint64(len(h.FrozenManifest))}
	valid, continues, err := CheckHandoffClone(definition, r.instance, StatePredecessor{definitionPin, manifest}, old.PageKey, fresh, h.FrozenImage, assets, DefaultHandoffLimits())
	if err != nil {
		t.Fatal(err)
	}
	verdict := "invalid"
	if valid {
		verdict = "valid"
	}
	return verdict, continues
}

func (r *handoffRun) expect(label string, want map[string]any, h Handoff, extra map[string]any) {
	r.t.Helper()
	row := r.observe(h, extra)
	for name, value := range want {
		got, decided := row[name]
		if !decided {
			r.t.Errorf("%s: %s was not decided", label, name)
			continue
		}
		if g, ok := got.(uint64); ok {
			got = float64(g)
		}
		if !reflect.DeepEqual(got, value) {
			r.t.Errorf("%s: %s = %#v, want %#v", label, name, got, value)
		}
	}
}

// TestHandoffPairMatchesTheVector reproduces the result of FX-113: the source
// is current, the mapping and both candidate banks verify, and selecting the
// source's bank one is reported next to the candidate's bank zero.
func TestHandoffPairMatchesTheVector(t *testing.T) {
	r := newHandoffRun(t)
	h, extra := r.scenario("")
	r.expect("pair", r.vector.Result, h, extra)
	if h.Status != "complete" || !h.Export {
		t.Fatalf("pair: %+v", h)
	}
}

// TestHandoffControlsAreRefused runs each negative control of FX-113 on its own
// copy of the pair. A control that edits a signed release writes it again.
func TestHandoffControlsAreRefused(t *testing.T) {
	for _, control := range newHandoffRun(t).vector.Controls {
		t.Run(control.Label, func(t *testing.T) {
			r := newHandoffRun(t)
			h, extra := r.scenario(control.Label)
			r.expect(control.Label, control.Result, h, extra)
		})
	}
}
