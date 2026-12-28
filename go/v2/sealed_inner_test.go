// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestSealedInnerVectors reads the vectors of the sealed inner record (P8 sections 6.6 to 6.8 and
// 7.2) with the keys they supply and compares the complete read_result.
func TestSealedInnerVectors(t *testing.T) {
	names, err := filepath.Glob(filepath.Join("..", "..", "vectors", "v2", "P8", "*inner-*.json"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	names = append(names, filepath.Join("..", "..", "vectors", "v2", "P7", "read__sealed-snapshot.json"))
	for _, name := range names {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Cases []struct {
				Read struct {
					Profiles [][2]uint64 `json:"profiles"`
				} `json:"read"`
			} `json:"cases"`
		}
		var keyed struct {
			Cases []budgetVectorCase `json:"cases"`
		}
		if err := json.Unmarshal(text, &file); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(text, &keyed); err != nil {
			t.Fatal(err)
		}
		for index, c := range keyed.Cases {
			t.Run(filepath.Base(name)+"/"+c.Label, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(filepath.Dir(name), c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				capacity, ok := c.Capacity.capacity()
				want, err := hex.DecodeString(c.ReadResult)
				if !ok || err != nil || len(want) < 3 {
					t.Fatalf("case without a result: %v", err)
				}
				inputs := c.inputs(t)
				if ReadersClaim(want[1]) == ReadersFirstAndSecond {
					inputs.ReadFirstGeneration = ReadFirstGeneration
				}
				capacity.RegistryVersion = uint64(want[2])
				for _, pair := range file.Cases[index].Read.Profiles {
					inputs.Profiles = append(inputs.Profiles, ProfileChecks{Profile: pair[0], Checks: pair[1]})
				}
				result, _, err := ReadWhole(t.Context(), data, capacity, inputs)
				if err != nil {
					t.Fatal(err)
				}
				if got := hex.EncodeToString(result.Encode()); got != c.ReadResult {
					t.Errorf("read_result\n%s, want\n%s", got, c.ReadResult)
				}
			})
		}
	}
}

// innerRecord is a sealed inner record by its encoded fields.
type innerRecord struct {
	kind, content, length, digest, storage, payload []byte
}

func (r innerRecord) plaintext(padding ...byte) []byte {
	item := slices.Concat([]byte{0x86}, r.kind, r.content, r.length, r.digest, r.storage, r.payload)
	if padding == nil {
		padding = make([]byte, int(padme(uint64(len(item))))-len(item))
	}
	return append(item, padding...)
}

// TestSealedInnerFirstViolation protects the order of steps 8 to 10 of P8 section 7.2: the first
// violation in the order of the bytes of the record, the padding, the rules between its fields,
// the check of its payload, and only then a value that the reader does not hold.
func TestSealedInnerFirstViolation(t *testing.T) {
	payload := payloadOf(entryTerm)
	digest := hash("gts2 payload", payload)
	sound := innerRecord{
		kind: []byte{7}, content: contentOf(1), length: appendUint(nil, uint64(len(payload))),
		digest: appendBytes(nil, digest[:]), storage: []byte{0x81, 1}, payload: appendBytes(nil, payload),
	}
	empty := hash("gts2 payload")
	emptied := func(r *innerRecord) {
		r.length, r.digest, r.payload = []byte{0}, appendBytes(nil, empty[:]), []byte{0x40}
	}
	long := []byte{0x18, 1} // The uint 1 with a head that is not the shortest.
	external := []byte{0x83, 0x82, 1, 0x58, 0x20}
	external = append(append(external, make([]byte, 32)...), 0, 0x81, 1)
	deep := append(slices.Repeat([]byte{0x81}, nestingLimit), 0)
	malformed := func(reason FindingReason) Finding { return Finding{Code: FindingMalformedValue, Reason: reason} }
	unsupported := Finding{Code: FindingUnsupportedCritical, Subject: &Subject{Kind: SubjectFrameType, Value: sealedType}}
	codec := func(value uint64) Finding {
		return Finding{Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownCodec, Subject: &Subject{Kind: SubjectCodec, Value: value}}
	}
	for _, test := range []struct {
		name             string
		reader, registry uint64
		change           func(*innerRecord)
		padding          []byte
		want             Finding
	}{
		{"sound", 2, 2, func(*innerRecord) {}, nil, Finding{}},
		{"type before content", 2, 2, func(r *innerRecord) { r.kind, r.content = []byte{0}, long }, nil, malformed(ReasonUnregisteredValue)},
		{"type 11 below version 3", 3, 2, func(r *innerRecord) { r.kind, r.content = []byte{11}, []byte{0xf6} }, nil, malformed(ReasonForbiddenCombination)},
		{"type 11 unregistered", 2, 2, func(r *innerRecord) { r.kind = []byte{11} }, nil, malformed(ReasonUnregisteredValue)},
		{"type 12 unregistered", 3, 3, func(r *innerRecord) { r.kind = []byte{12} }, nil, malformed(ReasonUnregisteredValue)},
		{"content before length", 2, 2, func(r *innerRecord) { r.content, r.length = []byte{0x80}, long }, nil, malformed(ReasonWrongLength)},
		{"length before digest", 2, 2, func(r *innerRecord) { r.length, r.digest = long, []byte{0x40} }, nil, malformed(ReasonNotDeterministic)},
		{"digest before storage", 2, 2, func(r *innerRecord) { r.digest, r.storage = []byte{0x40}, []byte{0x80} }, nil, malformed(ReasonWrongLength)},
		{"storage of no field", 2, 3, func(r *innerRecord) { r.storage = []byte{0x80} }, nil, malformed(ReasonWrongLength)},
		{"storage tag before its length", 2, 2, func(r *innerRecord) { r.storage = []byte{0x82, 0, 0} }, nil, malformed(ReasonUnregisteredValue)},
		{"storage tag 3 forbidden", 3, 4, func(r *innerRecord) { r.storage = []byte{0x82, 3, 0xf6} }, nil, malformed(ReasonForbiddenCombination)},
		{"storage tag 3 unregistered", 2, 2, func(r *innerRecord) { r.storage = []byte{0x82, 3, 0} }, nil, malformed(ReasonUnregisteredValue)},
		{"storage tag 3 unknown", 2, 3, func(r *innerRecord) { r.storage = []byte{0x82, 3, 0} }, nil, codec(3)},
		{"codec unknown", 2, 3, func(r *innerRecord) { r.storage = []byte{0x82, 2, 9} }, nil, codec(9)},
		{"payload of another type", 2, 2, func(r *innerRecord) { r.payload = []byte{0} }, []byte{1}, malformed(ReasonWrongType)},
		{"compressed empty payload before padding", 2, 2, func(r *innerRecord) { emptied(r); r.storage = []byte{0x82, 2, 1} }, []byte{1}, malformed(ReasonPadding)},
		{"compressed empty payload", 2, 2, func(r *innerRecord) { emptied(r); r.storage = []byte{0x82, 2, 1} }, nil, malformed(ReasonForbiddenCombination)},
		{"external with a length", 2, 2, func(r *innerRecord) { r.kind, r.content = []byte{8}, external }, nil, malformed(ReasonOutOfRange)},
		{"compressed snapshot", 3, 3, func(r *innerRecord) { r.kind, r.content, r.storage = []byte{11}, []byte{0x80}, []byte{0x82, 2, 1} }, nil, malformed(ReasonForbiddenCombination)},
		{"header of the codec", 2, 2, func(r *innerRecord) { r.storage = []byte{0x82, 2, 1} }, nil, malformed(ReasonCodecConstraint)},
		{"unknown type after a damaged payload", 2, 3, func(r *innerRecord) { r.kind, r.payload = []byte{11}, appendBytes(nil, make([]byte, len(payload))) }, nil, Finding{Code: FindingDamagedFrame, Reason: ReasonPayloadDigest}},
		{"unknown type", 2, 3, func(r *innerRecord) { r.kind, r.content = []byte{11}, []byte{0xf4} }, nil, unsupported},
		{"unknown type with content outside the grammar", 2, 3, func(r *innerRecord) { r.kind, r.content = []byte{11}, []byte{0xf6} }, nil, malformed(ReasonWrongType)},
		{"deep content of an unknown type", 3, 4, func(r *innerRecord) { r.kind, r.content = []byte{12}, deep }, nil, Finding{Code: FindingExceedsCapacity, Reason: ReasonNestingDepth, Count: uintPointer(nestingLimit + 1)}},
		{"violation before the deep item", 3, 4, func(r *innerRecord) { r.kind, r.content = []byte{7}, deep }, nil, malformed(ReasonWrongType)},
		{"member index first before its order", 2, 2, func(r *innerRecord) {
			entry := append(appendBytes([]byte{0x83}, digest[:]), 1, 1)
			list := slices.Concat([]byte{0x82}, entry, entry)
			sum := hash("gts2 payload", list)
			r.kind, r.content = []byte{10}, []byte{0x82, 1, 2}
			r.length, r.digest, r.payload = appendUint(nil, uint64(len(list))), appendBytes(nil, sum[:]), appendBytes(nil, list)
		}, nil, malformed(ReasonOutOfRange)},
	} {
		t.Run(test.name, func(t *testing.T) {
			record := sound
			test.change(&record)
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion = test.reader
			got := Opener{Registry: test.registry}.openInner(record.plaintext(test.padding...), 1, &payloadBudget{capacity: capacity})
			if string(got.finding.Encode()) != string(test.want.Encode()) {
				t.Errorf("finding %+v, want %+v", got.finding, test.want)
			}
			if (got.reason == 0) != (test.want.Code == 0) {
				t.Errorf("opaque reason %d", got.reason)
			}
		})
	}
}

// TestMalformedSealedTermsReservesItsIDs protects P3 section 2.1 for a sealed terms frame that
// opens: a violation in its payload leaves the ids of its well-formed runs reserved, also when an
// item deeper than the limit follows the violation.
func TestMalformedSealedTermsReservesItsIDs(t *testing.T) {
	for _, depth := range []int{nestingLimit, nestingLimit + 1} {
		payload := append(slices.Repeat([]byte{0x81}, depth-1), 0x80)
		digest := hash("gts2 payload", payload)
		record := innerRecord{
			kind: []byte{1}, content: []byte{0x84, 0, 0x81, 0x82, 1, 1, 2, 1}, length: appendUint(nil, uint64(len(payload))),
			digest: appendBytes(nil, digest[:]), storage: []byte{0x81, 1}, payload: appendBytes(nil, payload),
		}
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = 3
		opened := Opener{Registry: 3}.openInner(record.plaintext(), 1, &payloadBudget{capacity: capacity})
		if opened.frame == nil {
			t.Fatalf("depth %d: no inner frame, %+v", depth, opened.finding)
		}
		graph := newGraphContent(&formedBudget{limit: 1 << 20}, false)
		read := graph.read(1, opened.frame.Content, opened.frame.Payload.Decoded, true)
		if read.failure == nil || read.failure.reason != WrongLength || !graph.next.equals(1) {
			t.Errorf("depth %d: failure %+v, next id %+v", depth, read.failure, graph.next)
		}
	}
}

// TestDeepSealedTermsReservesItsIDs protects P3 section 2.1 for a sealed terms frame whose verified
// payload is refused for its depth alone (P8 section 7.2): it folds nothing, the ids of its runs stay
// reserved, those of a kind above the version of the reader included, and the next terms frame is
// judged against the base after them.
func TestDeepSealedTermsReservesItsIDs(t *testing.T) {
	const count = 3
	content := func(base, kind, count byte) []byte { return []byte{0x84, base, 0x81, 0x82, kind, count, 2, 1} }
	// One term of kind 9, its value nested to one level below the limit.
	deep := slices.Concat([]byte{0x82, 0x81, 0x82, 9}, slices.Repeat([]byte{0x81}, nestingLimit-3), []byte{0x80, 0x80})
	key := SegmentKey{KeyID: [32]byte{7}, Key: [32]byte{1}}
	for _, access := range []string{"whole", "forward"} {
		for _, next := range []struct {
			base byte
			fold uint64
		}{{0, FoldTagOpaque}, {count, FoldTagFolded}} {
			t.Run(fmt.Sprintf("%s/base %d", access, next.base), func(t *testing.T) {
				w := &releaseWriter{w: segmentWriterFromHeader(versionedHeader(4, 1, 0x81, 1), 0), key: key}
				w.put(17, encArray(encUint(1), encUint(0)), encArray(encArray(encArray(encBytes(key.KeyID[:]), encUint(1), encBytes(nil))), encArray()))
				if err := w.seal(1, content(0, 9, count), deep); err != nil {
					t.Fatal(err)
				}
				w.put(1, content(next.base, 1, 1), []byte{0x82, 0x81, 0x84, 1, 0x81, 0, 0x81, 3, 0x43, 'a', ':', 'b', 0x80})
				limits := corpusCapacity{
					StoredBytesPerFrame: 1 << 20, DecodedBytesPerFrame: 1 << 20, LabellingUnits: 1 << 20, CryptographicUnits: 1 << 20,
					LabelledLines: 1 << 20, DecodedBytesPerRead: 1 << 20, ItemsPerRead: 1 << 10, RebuiltBytesPerRead: 1 << 20,
					FormedBytesPerRead: 1 << 20, LabelledBytesPerRead: 1 << 20, Access: access,
				}
				result := readAt(t, w.w.data, limits, 3, ReadInputs{Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}})
				frames := result.File.Segments[0].Frames
				if len(frames) != 3 {
					t.Fatalf("%d frames", len(frames))
				}
				refused := slices.ContainsFunc(frames[1].Findings, func(f Finding) bool {
					return f.Code == FindingExceedsCapacity && f.Reason == ReasonNestingDepth
				})
				if !refused || frames[1].Fold.Tag == FoldTagFolded {
					t.Errorf("sealed terms: fold %+v, findings %+v", frames[1].Fold, frames[1].Findings)
				}
				malformed := slices.ContainsFunc(frames[2].Findings, func(f Finding) bool {
					return f.Code == FindingMalformedValue && f.Reason == ReasonInconsistentCounts
				})
				if frames[2].Fold.Tag != next.fold || malformed != (next.base == 0) {
					t.Errorf("next terms: fold %+v, findings %+v", frames[2].Fold, frames[2].Findings)
				}
			})
		}
	}
}

// memberProposal is the folder of the traces and of the segments of P8-62.
var memberProposal = filepath.Join("..", "..", "vectors", "v2", "proposals", "sealed-member-partial-reads")

// TestMemberLayoutTraces takes each trace of P8-62 through the layout state of its key indexes and
// compares the refused and the admitted indexes. Among them an unresolved frame alone opens the
// window and restarts the counters, and is a neighbour that an index can follow.
func TestMemberLayoutTraces(t *testing.T) {
	text, err := os.ReadFile(filepath.Join(memberProposal, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	type trace struct {
		Name   string
		Frames []struct {
			Opener, Transparent, Counted bool
			CountOK                      bool `json:"count_ok"`
			OrderOK                      bool `json:"order_ok"`
			O, First, Members            uint64
			Outer, Inner, Key            string
		}
		Expect struct {
			Admitted []uint64
			Findings []struct {
				Ordinal uint64
				Reason  string
			}
		}
	}
	var file struct{ Cases []trace }
	if err := json.Unmarshal(text, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("no traces: %v", err)
	}
	keyIndexes, innerTypes := map[string]uint64{"K": 0, "K2": 1}, map[string]uint64{"pack": sealedPack, "sealed_members": sealedMembersInner, "other": 1}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			table := newSegmentKeyTable(false)
			var admitted, refused, want []uint64
			for _, f := range c.Frames {
				if f.Opener {
					table = newSegmentKeyTable(false)
				}
				if f.Opener || f.Transparent {
					continue
				}
				frame := layoutFrame{ordinal: f.O, identified: true, sealed: f.Outer == "sealed", innerType: innerTypes[f.Inner]}
				if keyIndex, attributed := keyIndexes[f.Key]; attributed {
					frame.keyIndex = &keyIndex
				}
				if f.Counted {
					frame.units = &f.Members
				}
				if f.CountOK && f.OrderOK {
					frame.first = &f.First
				}
				switch broken := table.passLayout(frame); {
				case broken:
					refused = append(refused, f.O)
				case frame.first != nil:
					admitted = append(admitted, f.O)
				}
			}
			for _, finding := range c.Expect.Findings {
				if finding.Reason == "unordered_or_repeated" {
					want = append(want, finding.Ordinal)
				}
			}
			if !slices.Equal(admitted, c.Expect.Admitted) || !slices.Equal(refused, want) {
				t.Errorf("admitted %v, refused %v, want %v and %v", admitted, refused, c.Expect.Admitted, want)
			}
		})
	}
}

// TestMemberLayoutReads reads the stored segments of P8-62 under both accesses. Both give the
// findings of the opening and of the layout; only a whole read makes the claims of P8-44 and P8-45.
func TestMemberLayoutReads(t *testing.T) {
	text, err := os.ReadFile(filepath.Join(memberProposal, "physical", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	type note struct {
		Code, Reason string
		Position     uint64
	}
	type expectation struct{ Opening, Index, Claims []note }
	var file struct {
		Capacity corpusCapacity
		Cases    []struct {
			Name   string
			Input  struct{ File string }
			Expect struct {
				expectation
				Segments []expectation
			}
		}
	}
	if err := json.Unmarshal(text, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("no segments: %v", err)
	}
	key := SegmentKey{KeyID: [32]byte(slices.Repeat([]byte{0x11}, 32))}
	for i := range key.Key {
		key.Key[i] = byte(i)
	}
	codes := map[FindingCode]string{FindingMalformedValue: "malformed_value", FindingSealFailed: "seal_failed", FindingIndexClaimFailed: "index_claim_failed"}
	limits := file.Capacity
	limits.LabellingUnits, limits.CryptographicUnits, limits.LabelledLines = 1<<40, 1<<40, 1<<26
	limits.RebuiltBytesPerRead, limits.FormedBytesPerRead, limits.LabelledBytesPerRead = 1<<37, 1<<37, 1<<37
	for _, c := range file.Cases {
		if c.Input.File == "" {
			continue // The segment is stated by its generator alone.
		}
		data, err := os.ReadFile(filepath.Join(memberProposal, "physical", c.Input.File))
		if err != nil {
			t.Fatal(err)
		}
		segments := c.Expect.Segments
		if segments == nil {
			segments = []expectation{c.Expect.expectation}
		}
		for _, access := range []string{"whole", "forward"} {
			t.Run(c.Name+"/"+access, func(t *testing.T) {
				limits.Access = access
				result := readAt(t, data, limits, 2, ReadInputs{Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}})
				for i, expect := range segments {
					var got []note
					for _, frame := range result.File.Segments[i].Frames {
						if frame.FrameType == nil || *frame.FrameType != sealedType && *frame.FrameType != keysType {
							continue // The segments state no finding of the wire phase for another type.
						}
						for _, f := range frame.Findings {
							if code, listed := codes[f.Code]; listed {
								got = append(got, note{code, f.Reason.String(), frame.Position})
							}
						}
					}
					want := slices.Concat(expect.Opening, expect.Index)
					if access == "whole" {
						want = append(want, expect.Claims...)
					}
					order := func(a, b note) int { return cmp.Or(cmp.Compare(a.Position, b.Position), cmp.Compare(a.Code, b.Code)) }
					slices.SortFunc(got, order)
					slices.SortFunc(want, order)
					if !slices.Equal(got, want) {
						t.Errorf("segment %d: findings %v, want %v", i, got, want)
					}
				}
			})
		}
	}
}

// TestMemberLayoutPassesAFrameWithoutIdentifier protects P8-62 for a sealed frame under the key index
// that has no effective identifier: an index directly after it breaks the layout, and before a pack it
// leaves the state as it was, so that it opens no window. Both accesses judge it alike.
func TestMemberLayoutPassesAFrameWithoutIdentifier(t *testing.T) {
	const pack, index, nameless = sealedPack, sealedMembers, 0
	key := SegmentKey{KeyID: [32]byte{7}, Key: [32]byte{1}}
	unit := unitName([]byte("a"))
	for _, test := range []struct {
		name   string
		frames []uint64
		first  uint64
		broken bool
	}{
		{"neighbour", []uint64{pack, nameless, index}, 0, true},
		{"before the pack", []uint64{nameless, pack, index}, 0, false},
		{"no window", []uint64{pack, nameless, pack, index}, 1, true},
	} {
		for _, access := range []string{"whole", "forward"} {
			t.Run(test.name+"/"+access, func(t *testing.T) {
				w := &releaseWriter{w: segmentWriterFromHeader(versionedHeader(2, 1, 0x81, 1), 0), key: key}
				w.put(17, encArray(encUint(1), encUint(0)), encArray(encArray(encArray(encBytes(key.KeyID[:]), encUint(1), encBytes(nil))), encArray()))
				for _, kind := range test.frames {
					var err error
					switch kind {
					case pack:
						entry := encArray(encUint(2), encArray(encBytes(unit[:]), encArray(encUint(1))), encUint(1))
						err = w.seal(pack, encArray(encUint(1), encUint(1)), encArray(encArray(entry), encBytes([]byte("a"))))
					case index:
						err = w.seal(index, encArray(encUint(test.first), encUint(0)), encArray())
					default:
						// The identifier is null and the decoded length a text, so that the frame has neither a
						// stored nor a computed identifier (P1 section 3.4).
						zero := encBytes(make([]byte, 32))
						w.w.data = append(w.w.data, slices.Concat([]byte{0x8b, 2, 18, 0xf5, 0xf4}, encArray(encUint(0), encUint(w.ordinal), zero), []byte{0x61, 'x'}, zero, []byte{0x81, 1}, encBytes(make([]byte, 17)), []byte{0xf6, 0x80})...)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				result := readAt(t, w.w.data, corpusCapacity{
					StoredBytesPerFrame: 1 << 20, DecodedBytesPerFrame: 1 << 20, LabellingUnits: 1 << 20, CryptographicUnits: 1 << 20,
					LabelledLines: 1 << 20, DecodedBytesPerRead: 1 << 20, ItemsPerRead: 1 << 10, RebuiltBytesPerRead: 1 << 20,
					FormedBytesPerRead: 1 << 20, LabelledBytesPerRead: 1 << 20, Access: access,
				}, 2, ReadInputs{Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}})
				frames := result.File.Segments[0].Frames
				if len(frames) != len(test.frames)+1 {
					t.Fatalf("%d frames", len(frames))
				}
				last := frames[len(frames)-1]
				broken := slices.ContainsFunc(last.Findings, func(f Finding) bool {
					return f.Code == FindingMalformedValue && f.Reason == ReasonUnorderedOrRepeated
				})
				if broken != test.broken || (last.Fold.Tag == FoldTagOpaque) != test.broken {
					t.Errorf("index: fold %+v, findings %+v", last.Fold, last.Findings)
				}
			})
		}
	}
}
