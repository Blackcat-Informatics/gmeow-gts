// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
)

// HandoffPairDescription is the corpus path, relative to vectors/v2, of the P12
// working-state handoff pair (FX-113).
const HandoffPairDescription = "P12/working-state-handoff/pair.json"

// ObserveHandoffPair runs the P12 handoff pair, or one of its negative controls,
// through VerifyHandoff and returns the dimensions the description's result
// names, each with the value this engine decided.
//
// read returns a corpus file by its path relative to vectors/v2. label is ""
// for the pair itself and a control's label otherwise. A control that edits a
// signed release writes that release again with the public fixture key before
// the check runs.
//
// It returns an error when a corpus file is missing or malformed, when label
// names no control, and when a dimension the description names was not decided
// by the engine: no observation is reported without its check.
func ObserveHandoffPair(ctx context.Context, read func(string) ([]byte, error), label string) (map[string]any, error) {
	r, err := newHandoffRun(read)
	if err != nil {
		return nil, err
	}
	want := r.vector.Result
	if label != "" {
		i := slices.IndexFunc(r.vector.Controls, func(c handoffControl) bool { return c.Label == label })
		if i < 0 {
			return nil, fmt.Errorf("handoff pair: no control %q", label)
		}
		want = r.vector.Controls[i].Result
	}
	h, extra, err := r.scenario(ctx, label)
	if err != nil {
		return nil, err
	}
	row := r.observe(h, extra)
	out := make(map[string]any, len(want))
	for name := range want {
		value, decided := row[name]
		if !decided {
			return nil, fmt.Errorf("handoff %q: %s was not decided", label, name)
		}
		out[name] = value
	}
	return out, nil
}

// handoffMemory is a locked working file whose certified prefix refuses writes.
type handoffMemory struct {
	data           []byte
	certified      int64
	failingBarrier bool
	held           bool
}

// LockState holds the file and returns it.
func (m *handoffMemory) LockState(bool) (StateFile, error) { m.held = true; return m, nil }

// Close releases the hold.
func (m *handoffMemory) Close() error { m.held = false; return nil }

// Size returns the file length.
func (m *handoffMemory) Size() (int64, error) { return int64(len(m.data)), nil }

// Certified reports that no host attests the prefix: the checks run on the bytes.
func (m *handoffMemory) Certified() bool { return false }

// ReadAt reads from the file bytes.
func (m *handoffMemory) ReadAt(out []byte, at int64) (int, error) {
	return bytes.NewReader(m.data).ReadAt(out, at)
}

// WriteAt writes into the working segment and refuses the certified prefix.
func (m *handoffMemory) WriteAt(in []byte, at int64) (int, error) {
	if at < m.certified {
		return 0, fs.ErrPermission
	}
	return copy(m.data[at:], in), nil
}

// Sync is the durability barrier; a failing barrier reports an error.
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

// ReserveOpen counts one failed open, released when the open succeeds.
func (l *handoffLedger) ReserveOpen() (func(), bool) {
	if l.unknown || l.failures >= 1024 {
		return nil, false
	}
	l.failures++
	return func() { l.failures-- }, true
}

// ReserveWrites admits encryptions unless the ledger is lost.
func (l *handoffLedger) ReserveWrites(uint64) bool { return !l.unknown }

type handoffControl struct {
	Label  string
	Result map[string]any
}

type handoffVector struct {
	Instance      string
	PublisherID   string            `json:"publisher_key_id"`
	SourceWitness []json.RawMessage `json:"source_witness"`
	Record        json.RawMessage
	Cases         []map[string]json.RawMessage
	Result        map[string]any
	Controls      []handoffControl
}

// vectorDecoder decodes description fields and keeps the first failure, so a
// sequence of reads is checked once at its end.
type vectorDecoder struct{ err error }

func (d *vectorDecoder) fail(format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf("handoff pair: "+format, args...)
	}
}

func vectorField[T any](d *vectorDecoder, raw json.RawMessage) (v T) {
	if err := json.Unmarshal(raw, &v); err != nil {
		d.fail("decode %s: %v", raw, err)
	}
	return v
}

func (d *vectorDecoder) digest(text string) (out Digest) {
	if raw, err := hex.DecodeString(text); err != nil || len(raw) != 32 {
		d.fail("digest %q", text)
	} else {
		copy(out[:], raw)
	}
	return out
}

func (d *vectorDecoder) pin(raw json.RawMessage) FrozenPin {
	parts := vectorField[[]json.RawMessage](d, raw)
	if len(parts) != 2 {
		d.fail("pin %s", raw)
		return FrozenPin{}
	}
	name := vectorField[[]json.RawMessage](d, parts[0])
	if len(name) != 2 {
		d.fail("pin name %s", parts[0])
		return FrozenPin{}
	}
	return FrozenPin{d.digest(vectorField[string](d, name[1])), vectorField[uint64](d, parts[1])}
}

type handoffRun struct {
	vector   handoffVector
	files    [2][]byte
	adm      [2]HandoffFile
	ledgers  [2]*handoffLedger
	request  HandoffRequest
	source   *handoffMemory
	cand     *handoffMemory
	instance Digest
}

func newHandoffRun(read func(string) ([]byte, error)) (*handoffRun, error) {
	const dir = "P12/working-state-handoff/"
	description, err := read(HandoffPairDescription)
	if err != nil {
		return nil, err
	}
	r := &handoffRun{}
	if err := json.Unmarshal(description, &r.vector); err != nil {
		return nil, fmt.Errorf("handoff pair: %w", err)
	}
	if len(r.vector.Cases) != 2 {
		return nil, errors.New("handoff pair: the description does not name two files")
	}
	d := &vectorDecoder{}
	r.instance = d.digest(r.vector.Instance)
	for i, c := range r.vector.Cases {
		raw, err := read(dir + vectorField[string](d, c["input_file"]))
		if err != nil {
			return nil, err
		}
		if uint64(len(raw)) != vectorField[uint64](d, c["length"]) {
			d.fail("case %d length", i)
		}
		r.files[i] = raw
		keys := vectorField[[]string](d, c["external_page_key"])
		segment := vectorField[[]string](d, c["external_segment_key"])
		pair := vectorField[[]json.RawMessage](d, c["predecessor"])
		if len(keys) != 2 || len(segment) != 2 || len(pair) != 2 {
			d.fail("case %d keys or predecessor", i)
			break
		}
		assets := map[string]FrozenPin{}
		for name, raw := range vectorField[map[string]json.RawMessage](d, c["assets"]) {
			assets[name] = d.pin(raw)
		}
		var slots []HandoffSlot
		for _, s := range vectorField[[]struct {
			Offset, Length uint64
			Identifier     string
			Generation     uint64
		}](d, c["slots"]) {
			slots = append(slots, HandoffSlot{s.Offset, s.Length, d.digest(s.Identifier), s.Generation})
		}
		r.ledgers[i] = &handoffLedger{}
		r.adm[i] = HandoffFile{
			Release: d.digest(vectorField[string](d, c["release"])), Length: uint64(len(raw)), PrefixLength: vectorField[uint64](d, c["immutable_length"]),
			SegmentKey: SegmentKey{d.digest(segment[0]), d.digest(segment[1])},
			PageKey:    &StateKey{ID: d.digest(keys[0]), Secret: d.digest(keys[1]), Counters: r.ledgers[i]},
			Epoch:      vectorField[uint64](d, c["epoch"]), Generation: vectorField[uint64](d, c["generation"]),
			Predecessor: StatePredecessor{d.pin(pair[0]), d.pin(pair[1])},
			Assets:      assets, Slots: slots, TerminalCommit: d.digest(vectorField[string](d, c["terminal_commit"])),
			SelectedImage: d.pin(c["selected_image"]), Manifest: d.pin(c["manifest"]), Namespace: handoffNamespace,
		}
	}
	if d.err != nil {
		return nil, d.err
	}
	key, err := read("P12/validator.bin")
	if err != nil {
		return nil, err
	}
	held := HeldKey{KeyIdentifier(CompositeAlgorithm, key), CompositeAlgorithm, key}
	if hex.EncodeToString(held.KeyID[:]) != r.vector.PublisherID {
		return nil, errors.New("handoff pair: the validator key is not the publisher key")
	}
	witness := r.vector.SourceWitness
	if len(witness) != 4 {
		return nil, errors.New("handoff pair: the source witness does not have four fields")
	}
	head := FrozenHead{Instance: d.digest(vectorField[string](d, witness[0])), Epoch: vectorField[uint64](d, witness[1]), Generation: vectorField[uint64](d, witness[2]), Manifest: d.pin(witness[3])}
	if d.err != nil {
		return nil, d.err
	}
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
	return r, nil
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
		row["selected_bank"] = []any{h.SelectedSource[0], h.SelectedCandidate[0]}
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

func (r *handoffRun) scenario(ctx context.Context, label string) (Handoff, map[string]any, error) {
	if slices.Contains(handoffRebuilds, label) {
		if err := r.rebuild(ctx, label); err != nil {
			return Handoff{}, nil, err
		}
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
		d := &vectorDecoder{}
		record := d.pin(r.vector.Record).Digest
		if d.err != nil {
			return Handoff{}, nil, d.err
		}
		set := map[Digest]bool{record: true}
		req.View = map[string]HandoffView{"hidden": {Hidden: set}, "missing": {Omitted: set}, "denied": {Denied: set}}[label]
	case "missing-map":
		req.Mapping = nil
	case "bad-bank", "bad-decision":
		at := map[string]int{"bad-bank": 2, "bad-decision": 3}[label]
		if at >= len(next.Slots) {
			return Handoff{}, nil, errors.New("handoff pair: the candidate lists too few slots")
		}
		slot := next.Slots[at]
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
	h, err := VerifyHandoff(ctx, r.source, r.cand, old, next, req)
	if err != nil {
		return Handoff{}, nil, fmt.Errorf("handoff %q: %w", label, err)
	}
	extra := map[string]any{}
	switch label {
	case "certified":
		if h.Source != "current" || !h.SuccessorAdmitted {
			return Handoff{}, nil, errors.New("handoff certified: the pair was not admitted")
		}
		outcome, changed, err := AttemptStateWrite(r.source, old.Length, 0, []byte{0xff})
		if err != nil {
			return Handoff{}, nil, err
		}
		extra["write"], extra["changed_bytes"] = outcome, changed
	case "clone":
		if h.Source != "current" || !h.SuccessorAdmitted {
			return Handoff{}, nil, errors.New("handoff clone: the pair was not admitted")
		}
		verdict, continues, err := r.clone(h)
		if err != nil {
			return Handoff{}, nil, err
		}
		extra["clone"], extra["continuation"] = verdict, continues
	}
	return h, extra, nil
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
func (r *handoffRun) clone(h Handoff) (string, bool, error) {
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
		return "", false, errors.New("handoff clone: the source definition does not parse")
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
		return "", false, err
	}
	verdict := "invalid"
	if valid {
		verdict = "valid"
	}
	return verdict, continues, nil
}

// The inner types of a sealed frame (P8 section 3.2).
const (
	sealedTerms    = 1
	sealedBindings = 6
	sealedPack     = 9
	sealedMembers  = 10
)

// releaseWriter writes one sealed, signed segment that binds each asset under
// the handoff namespace: a keys frame, one sealed pack, one sealed member index,
// one sealed terms frame, one sealed bindings frame and a signed commit.
type releaseWriter struct {
	w       *SegmentWriter
	key     SegmentKey
	context []byte
	ordinal uint64
}

func (r *releaseWriter) put(kind uint64, content, payload []byte) {
	w := r.w
	critical := kind < commitType || kind == 18
	identity := appendHead(nil, 0, kind)
	identity = append(identity, boolByte(critical), boolByte(false))
	identity = append(identity, content...)
	identity = appendHead(identity, 0, uint64(len(payload)))
	payloadID := hash("gts2 payload", payload)
	identity = appendByteString(identity, payloadID[:])
	id := frameID(w.head, identity)
	frame := append([]byte{0x8b, 2}, identity...)
	frame = append(frame, 0x81, 1)
	frame = appendByteString(frame, payload)
	frame = appendByteString(frame, id[:])
	frame = append(frame, 0x80)
	w.data = append(w.data, frame...)
	w.itemEnds = append(w.itemEnds, len(w.data))
	w.rangePrefix.push(id)
	w.head = id
	r.ordinal++
}

func gcmSIVSeal(key, nonce, associated, plaintext []byte) ([]byte, error) {
	auth, encryption, err := gcmSIVKeys(key, nonce)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encryption)
	if err != nil {
		return nil, err
	}
	tag := gcmSIVTag(block, auth, nonce, associated, plaintext)
	return append(gcmSIVCounter(block, tag[:], plaintext), tag[:]...), nil
}

func (r *releaseWriter) seal(inner uint64, content, payload []byte) error {
	digest := hash("gts2 payload", payload)
	record := encArray(encUint(inner), content, encUint(uint64(len(payload))), encBytes(digest[:]), encArray(encUint(1)), encBytes(payload))
	return r.sealRecord(record)
}

// sealRecord writes a sealed frame whose plaintext is record and its padding.
func (r *releaseWriter) sealRecord(record []byte) error {
	padded := append([]byte(nil), record...)
	padded = append(padded, make([]byte, padme(uint64(len(record)))-uint64(len(record)))...)
	associated := encArray(encBytes(r.w.opener[:]), encBytes(r.key.KeyID[:]), encBytes(r.context), encUint(0), encUint(r.ordinal))
	aead, commit := keySchedule(r.key.Key)
	mac := hmac.New(sha256.New, commit)
	mac.Write(associated)
	mac.Write(padded)
	sv := mac.Sum(nil)
	sealed, err := gcmSIVSeal(aead, sv[:12], associated, padded)
	if err != nil {
		return err
	}
	r.put(18, encArray(encUint(0), encUint(r.ordinal), encBytes(sv)), sealed)
	return nil
}

type releaseAsset struct {
	name string
	body []byte
}

// writeRelease returns the signed prefix, its release identifier and the pin of
// each asset. Equal bodies share one pack member.
func writeRelease(header []byte, key SegmentKey, context []byte, signer SigningKey, assets []releaseAsset) ([]byte, Digest, map[string]FrozenPin, error) {
	r := &releaseWriter{w: segmentWriterFromHeader(bytes.Clone(header), 0), key: key, context: context}
	r.put(17, encArray(encUint(1), encUint(0)), encArray(encArray(encArray(encBytes(key.KeyID[:]), encUint(1), encBytes(context))), encArray()))
	var members []FrozenPin
	var joined []byte
	var directory [][]byte
	pins := map[string]FrozenPin{}
	for _, a := range assets {
		pin := FrozenPin{unitName(a.body), uint64(len(a.body))}
		pins[a.name] = pin
		if !slices.Contains(members, pin) {
			members = append(members, pin)
			joined = append(joined, a.body...)
			directory = append(directory, encArray(encUint(2), encArray(encBytes(pin.Digest[:]), encArray(encUint(1))), encUint(pin.Length)))
		}
	}
	pack := r.ordinal
	if err := r.seal(sealedPack, encArray(encUint(uint64(len(members))), encUint(uint64(len(joined)))), encArray(encArray(directory...), encBytes(joined))); err != nil {
		return nil, Digest{}, nil, err
	}
	type entry struct {
		digest Digest
		index  uint64
	}
	var entries []entry
	for i, m := range members {
		entries = append(entries, entry{m.Digest, uint64(i)})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return bytes.Compare(append(a.digest[:], byte(a.index)), append(b.digest[:], byte(b.index)))
	})
	var listing [][]byte
	for _, e := range entries {
		listing = append(listing, encArray(encBytes(e.digest[:]), encUint(pack), encUint(e.index)))
	}
	if err := r.seal(sealedMembers, encArray(encUint(0), encUint(uint64(len(listing)))), encArray(listing...)); err != nil {
		return nil, Digest{}, nil, err
	}
	var names, zeros, sizes [][]byte
	for _, a := range assets {
		name := []byte(handoffNamespace + a.name)
		names = append(names, name)
		zeros = append(zeros, encUint(0))
		sizes = append(sizes, encUint(uint64(len(name))))
	}
	block := encArray(encUint(1), encArray(zeros...), encArray(sizes...), encBytes(bytes.Join(names, nil)))
	if err := r.seal(sealedTerms, encArray(encUint(0), encArray(encArray(encUint(1), encUint(uint64(len(names))))), encUint(2), encUint(1)), encArray(encArray(block), encArray())); err != nil {
		return nil, Digest{}, nil, err
	}
	var bindings [][]byte
	for i, a := range assets {
		digest := pins[a.name].Digest
		bindings = append(bindings, encArray(encArray(encUint(1), encUint(uint64(i))), encArray(encUint(1), encArray(encUint(1), encBytes(digest[:])))))
	}
	if err := r.seal(sealedBindings, encArray(encUint(uint64(len(bindings)))), encArray(bindings...)); err != nil {
		return nil, Digest{}, nil, err
	}
	release, err := r.w.CommitSignedWith(signer)
	if err != nil {
		return nil, Digest{}, nil, err
	}
	return r.w.Bytes(), release, pins, nil
}

const handoffNamespace = "urn:handoff:"

// handoffRebuilds are the controls that edit a signed release. Each is written
// again with the release writer and signed with the public fixture key.
var handoffRebuilds = []string{"substituted-manifest", "skipped-epoch", "wrong-instance", "changed-value"}

// candidateAssets resolves the candidate's assets by their admitted pins.
func (r *handoffRun) candidateAssets(ctx context.Context) (map[string][]byte, error) {
	p := &handoffPass{req: r.request}
	p.view = newFrozenView(FrozenRequest{Limits: r.request.Limits.frozen()})
	f := p.newFile(r.cand, r.adm[1])
	f.op.snapshot = r.files[1]
	if verdict, err := p.admit(ctx, f, HandoffView{}); err != nil || verdict != "verified" {
		return nil, fmt.Errorf("handoff candidate assets: %s %v", verdict, err)
	}
	bodies := map[string][]byte{}
	for name, pin := range r.adm[1].Assets {
		bodies[name] = f.assets[pin]
	}
	return bodies, nil
}

type handoffDefinitionParts struct {
	instance                   Digest
	epoch                      uint64
	schema, placement, initial FrozenPin
	pages                      []uint64
	key                        Digest
	migration                  FrozenPin
}

func parseHandoffDefinition(body []byte) (handoffDefinitionParts, error) {
	v := newFrozenView(FrozenRequest{Limits: DefaultHandoffLimits().frozen()})
	c := v.cursor(body)
	c.record(10)
	c.text()
	c.uint()
	var d handoffDefinitionParts
	d.instance, d.epoch = c.digest(), c.uint()
	d.schema, d.placement, d.initial = c.pin(), c.pin(), c.pin()
	for range c.bounded(4096) {
		d.pages = append(d.pages, c.positive())
	}
	c.record(2)
	c.label(255)
	c.option(func() { d.key = c.digest() })
	c.option(func() { d.migration = c.pin() })
	if c.end() != "" {
		return d, errors.New("handoff: the candidate definition does not parse")
	}
	return d, nil
}

func (d handoffDefinitionParts) encode() []byte {
	return handoffDefinition(d.instance, d.epoch, d.schema, d.placement, d.initial, d.pages, &d.key, &d.migration)
}

// rebuild writes the candidate's release again with one named edit. The edit
// reaches the working segment nowhere: the controls fail before the check that
// reads it, so the original segment follows the new prefix.
func (r *handoffRun) rebuild(ctx context.Context, label string) error {
	next := r.adm[1]
	bodies, err := r.candidateAssets(ctx)
	if err != nil {
		return err
	}
	d, err := parseHandoffDefinition(bodies["definition"])
	if err != nil {
		return err
	}
	if !bytes.Equal(d.encode(), bodies["definition"]) {
		return errors.New("handoff: the definition record does not re-encode")
	}
	v := newFrozenView(FrozenRequest{Limits: DefaultHandoffLimits().frozen()})
	c := v.cursor(bodies["migration"])
	c.record(3)
	oldDefinition, oldManifest, _ := c.pin(), c.pin(), c.pin()
	if c.reason != "" {
		return errors.New("handoff: the candidate migration does not parse")
	}
	pin := func(body []byte) FrozenPin { return FrozenPin{unitName(body), uint64(len(body))} }
	migrate := func(manifest, initial FrozenPin) []byte {
		return encArray(oldDefinition.encoding(), manifest.encoding(), initial.encoding())
	}
	switch label {
	case "substituted-manifest":
		manifest := bytes.Clone(bodies["manifest"])
		if len(manifest) < 54 || !bytes.Equal(manifest[:2], []byte{0x8c, 0x71}) || !bytes.Equal(manifest[19:22], []byte{1, 0x58, 0x20}) {
			return errors.New("handoff: unexpected manifest layout")
		}
		copy(manifest[22:54], next.Release[:])
		bodies["manifest"] = manifest
		oldManifest = pin(manifest)
		bodies["migration"] = migrate(oldManifest, d.initial)
	case "skipped-epoch":
		d.epoch = 9
	case "wrong-instance":
		d.instance = Digest(bytes.Repeat([]byte{0x42}, 32))
	case "changed-value":
		initial := bodies["initial"]
		bodies["initial"] = append(bytes.Clone(initial[:len(initial)-5]), "other"...)
		d.initial = pin(bodies["initial"])
		bodies["migration"] = migrate(oldManifest, d.initial)
	default:
		return fmt.Errorf("handoff: no signed rebuild for %s", label)
	}
	d.migration = pin(bodies["migration"])
	bodies["definition"] = d.encode()
	signer, err := NewDeterministicCompositeKey(append(bytes.Repeat([]byte{0x53}, 32), bytes.Repeat([]byte{0x54}, 32)...))
	if err != nil {
		return err
	}
	if !bytes.Equal(signer.PublicKey(), r.request.Trust.Key.PublicKey) {
		return errors.New("handoff: the fixture seed does not match the publisher key")
	}
	old := r.files[1][:next.PrefixLength]
	at := bytes.Index(old, next.SegmentKey.KeyID[:])
	if at < 0 || at+67 > len(old) || !bytes.Equal(old[at+32:at+35], []byte{1, 0x58, 0x20}) {
		return errors.New("handoff: keys frame not found")
	}
	context := old[at+35 : at+67]
	assets := make([]releaseAsset, 0, len(next.Assets))
	for _, name := range slices.Sorted(maps.Keys(next.Assets)) {
		assets = append(assets, releaseAsset{name, bodies[name]})
	}
	prefix, release, pins, err := writeRelease(old[:11], next.SegmentKey, context, signer, assets)
	if err != nil {
		return err
	}
	tail := r.files[1][next.PrefixLength:]
	r.files[1] = append(prefix, tail...)
	r.cand.data = bytes.Clone(r.files[1])
	r.cand.certified = int64(len(prefix))
	r.adm[1].Release, r.adm[1].PrefixLength, r.adm[1].Length, r.adm[1].Assets = release, uint64(len(prefix)), uint64(len(r.files[1])), pins
	return nil
}
