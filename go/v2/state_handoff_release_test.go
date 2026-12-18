// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"slices"
	"testing"
)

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

func gcmSIVSeal(key, nonce, associated, plaintext []byte) []byte {
	auth, encryption, err := gcmSIVKeys(key, nonce)
	if err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(encryption)
	if err != nil {
		panic(err)
	}
	tag := gcmSIVTag(block, auth, nonce, associated, plaintext)
	return append(gcmSIVCounter(block, tag[:], plaintext), tag[:]...)
}

func (r *releaseWriter) seal(inner uint64, content, payload []byte) {
	digest := hash("gts2 payload", payload)
	record := encArray(encUint(inner), content, encUint(uint64(len(payload))), encBytes(digest[:]), encArray(encUint(1)), encBytes(payload))
	padded := append([]byte(nil), record...)
	padded = append(padded, make([]byte, padme(uint64(len(record)))-uint64(len(record)))...)
	associated := encArray(encBytes(r.w.opener[:]), encBytes(r.key.KeyID[:]), encBytes(r.context), encUint(0), encUint(r.ordinal))
	aead, commit := keySchedule(r.key.Key)
	mac := hmac.New(sha256.New, commit)
	mac.Write(associated)
	mac.Write(padded)
	sv := mac.Sum(nil)
	r.put(18, encArray(encUint(0), encUint(r.ordinal), encBytes(sv)), gcmSIVSeal(aead, sv[:12], associated, padded))
}

type releaseAsset struct {
	name string
	body []byte
}

// writeRelease returns the signed prefix, its release identifier and the pin of
// each asset. Equal bodies share one pack member.
func writeRelease(t *testing.T, header []byte, key SegmentKey, context []byte, signer SigningKey, assets []releaseAsset) ([]byte, Digest, map[string]FrozenPin) {
	t.Helper()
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
	r.seal(sealedPack, encArray(encUint(uint64(len(members))), encUint(uint64(len(joined)))), encArray(encArray(directory...), encBytes(joined)))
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
	r.seal(sealedMembers, encArray(encUint(0), encUint(uint64(len(listing)))), encArray(listing...))
	var names, zeros, sizes [][]byte
	for _, a := range assets {
		name := []byte(handoffNamespace + a.name)
		names = append(names, name)
		zeros = append(zeros, encUint(0))
		sizes = append(sizes, encUint(uint64(len(name))))
	}
	block := encArray(encUint(1), encArray(zeros...), encArray(sizes...), encBytes(bytes.Join(names, nil)))
	r.seal(sealedTerms, encArray(encUint(0), encArray(encArray(encUint(1), encUint(uint64(len(names))))), encUint(2), encUint(1)), encArray(encArray(block), encArray()))
	var bindings [][]byte
	for i, a := range assets {
		digest := pins[a.name].Digest
		bindings = append(bindings, encArray(encArray(encUint(1), encUint(uint64(i))), encArray(encUint(1), encArray(encUint(1), encBytes(digest[:])))))
	}
	r.seal(sealedBindings, encArray(encUint(uint64(len(bindings)))), encArray(bindings...))
	release, err := r.w.CommitSignedWith(signer)
	if err != nil {
		t.Fatal(err)
	}
	return r.w.Bytes(), release, pins
}

const handoffNamespace = "urn:handoff:"

// handoffRebuilds are the controls that edit a signed release. Each is written
// again with the release writer and signed with the public fixture key.
var handoffRebuilds = []string{"substituted-manifest", "skipped-epoch", "wrong-instance", "changed-value"}

// candidateAssets resolves the candidate's assets by their admitted pins.
func (r *handoffRun) candidateAssets() map[string][]byte {
	t := r.t
	p := &handoffPass{req: r.request}
	p.view = newFrozenView(FrozenRequest{Limits: r.request.Limits.frozen()})
	f := p.newFile(r.cand, r.adm[1])
	f.op.snapshot = r.files[1]
	if verdict, err := p.admit(t.Context(), f, HandoffView{}); err != nil || verdict != "verified" {
		t.Fatalf("candidate assets: %s %v", verdict, err)
	}
	bodies := map[string][]byte{}
	for name, pin := range r.adm[1].Assets {
		bodies[name] = f.assets[pin]
	}
	return bodies
}

type handoffDefinitionParts struct {
	instance                   Digest
	epoch                      uint64
	schema, placement, initial FrozenPin
	pages                      []uint64
	key                        Digest
	migration                  FrozenPin
}

func (r *handoffRun) parseDefinition(body []byte) handoffDefinitionParts {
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
		r.t.Fatal("candidate definition does not parse")
	}
	return d
}

func (d handoffDefinitionParts) encode() []byte {
	return handoffDefinition(d.instance, d.epoch, d.schema, d.placement, d.initial, d.pages, &d.key, &d.migration)
}

// rebuild writes the candidate's release again with one named edit. The edit
// reaches the working segment nowhere: the controls fail before the check that
// reads it, so the original segment follows the new prefix.
func (r *handoffRun) rebuild(label string) {
	t := r.t
	next := r.adm[1]
	bodies := r.candidateAssets()
	d := r.parseDefinition(bodies["definition"])
	if !bytes.Equal(d.encode(), bodies["definition"]) {
		t.Fatal("the definition record does not re-encode")
	}
	v := newFrozenView(FrozenRequest{Limits: DefaultHandoffLimits().frozen()})
	c := v.cursor(bodies["migration"])
	c.record(3)
	oldDefinition, oldManifest, _ := c.pin(), c.pin(), c.pin()
	pin := func(body []byte) FrozenPin { return FrozenPin{unitName(body), uint64(len(body))} }
	migrate := func(manifest, initial FrozenPin) []byte {
		return encArray(oldDefinition.encoding(), manifest.encoding(), initial.encoding())
	}
	switch label {
	case "substituted-manifest":
		manifest := bytes.Clone(bodies["manifest"])
		if !bytes.Equal(manifest[:2], []byte{0x8c, 0x71}) || !bytes.Equal(manifest[19:22], []byte{1, 0x58, 0x20}) {
			t.Fatal("unexpected manifest layout")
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
		t.Fatalf("no signed rebuild for %s", label)
	}
	d.migration = pin(bodies["migration"])
	bodies["definition"] = d.encode()
	signer, err := NewDeterministicCompositeKey(append(bytes.Repeat([]byte{0x53}, 32), bytes.Repeat([]byte{0x54}, 32)...))
	if err != nil {
		t.Fatal(err)
	}
	publisher := r.request.Trust.Key
	if !bytes.Equal(signer.PublicKey(), publisher.PublicKey) {
		t.Fatal("the fixture seed does not match the publisher key")
	}
	old := r.files[1][:next.PrefixLength]
	at := bytes.Index(old, next.SegmentKey.KeyID[:])
	if at < 0 || !bytes.Equal(old[at+32:at+35], []byte{1, 0x58, 0x20}) {
		t.Fatal("keys frame not found")
	}
	context := old[at+35 : at+67]
	assets := make([]releaseAsset, 0, len(next.Assets))
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for name := range next.Assets {
			if !yield(name) {
				return
			}
		}
	}) {
		assets = append(assets, releaseAsset{name, bodies[name]})
	}
	prefix, release, pins := writeRelease(t, old[:11], next.SegmentKey, context, signer, assets)
	tail := r.files[1][next.PrefixLength:]
	r.files[1] = append(prefix, tail...)
	r.cand.data = bytes.Clone(r.files[1])
	r.cand.certified = int64(len(prefix))
	r.adm[1].Release, r.adm[1].PrefixLength, r.adm[1].Length, r.adm[1].Assets = release, uint64(len(prefix)), uint64(len(r.files[1])), pins
}
