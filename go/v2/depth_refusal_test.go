// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const (
	quadsKind       = "02"
	quadsFlags      = "f5f4"
	quadsContent    = "820101"
	noncritical     = "f4f4"
	plainStorage    = "8101"
	zeroDigestHex   = "58200000000000000000000000000000000000000000000000000000000000000000"
	graphTagUnknown = "09"
)

// chainOf is levels arrays around a scalar: its scalar stands levels below its first item.
func chainOf(levels int) string { return strings.Repeat("81", levels) + "00" }

// deepRows is a payload of a quads frame whose graph tag only a newer registry version
// can hold, before an item at depth 1025.
func deepRows() string { return "84818281" + graphTagUnknown + chainOf(1023) + "8080" }

// shallowRows holds a graph run that is an empty array before an item at depth 1025.
func shallowRows() string { return "848180" + chainOf(1023) + "8080" }

// deepBindings is one binding of a triple nested through its objects. Its deepest item
// stands at depth 1024, or at depth 1025 when the leaf inner is a blank node.
func deepBindings(outer, inner string) string {
	const id = "820100"
	return "8182" + "820383" + outer + id + strings.Repeat("820383"+id+id, 509) + inner + "8202" + zeroDigestHex
}

// Each corpus case of the bound in a payload has its stored outcome in both accesses, at
// the reader version that the case declares: a typed failure that is decided before the
// refusal point stands, and otherwise a reader of version 3 refuses the frame (P1 6.3a).
func TestDepthRefusalYieldsToATypedFailureThatStandsBeforeIt(t *testing.T) {
	outcome := func(t *testing.T, encoded []byte) []any {
		t.Helper()
		var result []any
		if err := cbor.Unmarshal(encoded, &result); err != nil {
			t.Fatal(err)
		}
		segment := result[6].([]any)[1].([]any)[0].([]any)
		return []any{segment[8], segment[16]}
	}
	vectors := filepath.Join("..", "..", "vectors", "v2", "P1")
	files, err := filepath.Glob(filepath.Join(vectors, "nesting-precedence-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no precedence case: %v", err)
	}
	for _, file := range append(files, filepath.Join(vectors, "nesting-payload.json")) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			Cases []evidenceVectorCase `json:"cases"`
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		for _, c := range document.Cases {
			t.Run(strings.TrimSuffix(filepath.Base(file), ".json")+"/"+c.Label, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(vectors, c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				stored, err := hex.DecodeString(c.ReadResult)
				if err != nil {
					t.Fatal(err)
				}
				want := outcome(t, stored)
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion = c.Read.RegistryVersion
				for _, access := range []Access{AccessWhole, AccessForward} {
					capacity.Access = access
					if got := outcome(t, readAs(t, data, capacity, ReadInputs{}).Encode()); !reflect.DeepEqual(got, want) {
						t.Fatalf("access %v: segment outcome = %v, want %v", access, got, want)
					}
				}
			})
		}
	}
}

// The version that the reader declares, and not that of the segment, decides whether the
// bound applies in the wire framing and in a payload (P1 6.3a, P2-101).
func TestNestingBoundFollowsTheReaderVersionAndNotTheSegment(t *testing.T) {
	blank := "820282" + zeroDigestHex + "4162"
	for segment := byte(1); segment <= 3; segment++ {
		header := versionedHeader(segment, 1, 0x81, 1)
		// The item is an array of two whose second element is not reached.
		wire := slices.Concat(header, []byte{0x82}, unhex(t, chainOf(1023)), []byte{0})
		payload := versionedFrame{"06", quadsFlags, "8101", plainStorage, deepBindings(blank, blank)}.file(t, segment)
		for reader := uint64(1); reader <= 3; reader++ {
			for _, access := range []Access{AccessWhole, AccessForward} {
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion, capacity.Access = reader, access
				var terminal []Finding
				for _, found := range readAs(t, wire, capacity, ReadInputs{}).File.Findings {
					if found.Code == FindingExceedsCapacity {
						terminal = append(terminal, found)
					}
				}
				frame := readAs(t, payload, capacity, ReadInputs{}).File.Segments[0].Frames[0]
				refused := slices.ContainsFunc(frame.Findings, func(f Finding) bool { return f.Reason == ReasonNestingDepth })
				if reader < 3 {
					if len(terminal) != 0 || refused || frame.Payload.Tag != PayloadTagVerified {
						t.Fatalf("segment %d, reader %d, access %v: refused %+v, %+v", segment, reader, access, terminal, frame)
					}
					continue
				}
				if len(terminal) != 1 || terminal[0].Reason != ReasonNestingDepth || terminal[0].Position != nil || terminal[0].Subject != nil ||
					*terminal[0].Offset != uint64(len(header)+1024) || *terminal[0].Length != 1 || *terminal[0].Count != 1025 {
					t.Fatalf("segment %d, access %v: terminal findings %+v, want one refusal at byte %d", segment, access, terminal, len(header)+1024)
				}
				if !refused || frame.Payload.Tag != PayloadTagUnchecked || frame.Fold.Reason != OpaqueExceedsCapacity {
					t.Fatalf("segment %d, access %v: frame %+v, want a refusal", segment, access, frame)
				}
			}
		}
	}
}

// depthCase is a file of clear frames and the outcome of its frame at index at.
type depthCase struct {
	name    string
	version byte
	frames  []versionedFrame
	at      int
	opaque  OpaqueReason // Zero for a folded frame.
	state   uint64
	want    []codeReason
	edit    func(items [][]byte, id Digest) // Changes the items; id is that of the last frame.
}

func (c depthCase) run(t *testing.T) {
	data := versionedHeader(c.version, 1, 0x81, 1)
	head := hash("gts2 header", data)
	var items [][]byte
	for _, f := range c.frames {
		item, id := f.after(t, head)
		head = id
		if f.storage != plainStorage {
			// A stored_reference stores no bytes of its own.
			item = bytes.Replace(item, appendByteString(nil, unhex(t, f.payload)), []byte{0x40}, 1)
		}
		items = append(items, item)
	}
	if c.edit != nil {
		c.edit(items, head)
	}
	data = append(data, slices.Concat(items...)...)
	for _, access := range []Access{AccessWhole, AccessForward} {
		frame := readVersioned(t, data, access).File.Segments[0].Frames[c.at]
		var found []codeReason
		for _, finding := range frame.Findings {
			if finding.Code == FindingUncommittedTail {
				continue
			}
			found = append(found, codeReason{finding.Code, finding.Reason})
			if finding.Reason == ReasonNestingDepth && (*finding.Position != frame.Position || *finding.Offset != frame.Offset ||
				*finding.Length != frame.Length || *finding.Count != 1025) {
				t.Fatalf("access %v: refusal %+v, want that of the frame at byte %d", access, finding, frame.Offset)
			}
		}
		if frame.Payload.Tag != c.state || !slices.Equal(found, c.want) || frame.Fold.Reason != c.opaque {
			t.Fatalf("access %v: payload %+v, fold %+v, findings %+v; want payload %d, opaque %v, findings %+v",
				access, frame.Payload, frame.Fold, found, c.state, c.opaque, c.want)
		}
	}
}

func malformedFor(reason Reason) codeReason {
	return codeReason{FindingMalformedValue, reasonCode(reason)}
}

// A typed failure that is decided before the refusal point stands and leaves no refusal
// (P1 6.3a, "Shallow findings"), under the order of checks of P1 3.1 and P3 1.4.
func TestTypedFailureBeforeTheRefusalPointStands(t *testing.T) {
	one := func(name string, version byte, kind, flags, content, payload string, reason Reason) depthCase {
		return depthCase{name: name, version: version, frames: []versionedFrame{{kind, flags, content, plainStorage, payload}},
			opaque: OpaqueMalformed, state: PayloadTagVerified, want: []codeReason{malformedFor(reason)}}
	}
	chain := chainOf(1023)
	idBase := "8407818201010101"
	scheme := "860081018201" + zeroDigestHex + "010901"
	keys := func(entry string) string { return "82" + entry }
	for _, c := range []depthCase{
		one("identifier base", 3, "01", quadsFlags, idBase, "828180"+chain, inconsistentCounts),
		one("identifier base in a newer segment", 4, "01", quadsFlags, idBase, "828180"+chain, inconsistentCounts),
		one("reifier rows", 3, "03", quadsFlags, quadsContent, "838180"+chain+"80", WrongLength),
		one("annotation rows", 3, "04", quadsFlags, quadsContent, "858180"+chain+"808080", WrongLength),
		one("empty graphs", 3, "05", quadsFlags, "8101", "818260"+chain, WrongType),
		one("recipe content before its payload", 3, "0a", quadsFlags, "84"+zeroDigestHex+"0582030001", "81"+chain, UnregisteredValue),
		one("recipe entries", 3, "0a", quadsFlags, "84"+zeroDigestHex+"02810102", "8280"+chain, WrongLength),
		one("value entries", 3, "0b", quadsFlags, "83"+zeroDigestHex+"0101", "8280"+chain, WrongLength),
		one("pack directory", 3, "0d", quadsFlags, "820100", "828180"+chain, WrongLength),
		one("snapshot body", 3, "13", noncritical, "80", "820182a0"+chain, WrongType),
		one("executable revision", 3, "1818", noncritical, "8102", "81"+chain, OutOfRange),
		one("executable descriptor length", 3, "1818", noncritical, "8101", "81"+chain, WrongLength),
		one("executable descriptor field", 3, "1818", noncritical, "8101", "8f"+chain, WrongType),
		one("string index scheme", 3, "1819", noncritical, scheme, "81"+chain, UnregisteredValue),
		// P8-59 continues the judging past a cipher and a suite that the reader does not hold.
		one("key entry past an unknown cipher", 4, "11", "f4f4", "820100", keys("8183"+zeroDigestHex+"09"+chain+"80"), WrongType),
		one("recipient entry past an unknown suite", 4, "11", "f4f4", "820001", keys("80"+"818509"+chain+"404040"), WrongType),
		// The byte after the one item of the payload stands before the refusal point.
		one("bytes after the item", 3, quadsKind, quadsFlags, quadsContent, "8481828101018182020181018101"+chainOf(1024), WrongLength),
	} {
		t.Run(c.name, c.run)
	}
}

// A refusal stands where no typed finding of the part is made: the content of the frame is
// not judged, or a value of a newer registry version is no failure (P1 2.7, 3.1 and 6.3a,
// P7 R11). It stands beside a finding of a field rule, the link or P8-28.
func TestDepthRefusalStandsWhereNoTypedFindingIsMade(t *testing.T) {
	refusal := codeReason{FindingExceedsCapacity, ReasonNestingDepth}
	blank := "820282" + zeroDigestHex + "4162"
	quads := func(content, payload string) versionedFrame {
		return versionedFrame{quadsKind, quadsFlags, content, plainStorage, payload}
	}
	refused := func(name string, version byte, opaque OpaqueReason, frame versionedFrame, before ...codeReason) depthCase {
		return depthCase{name: name, version: version, frames: []versionedFrame{frame}, opaque: opaque, state: PayloadTagUnchecked, want: append(before, refusal)}
	}
	forbidden, wrongLength := malformedFor(ForbiddenCombination), malformedFor(WrongLength)
	broken := codeReason{code: FindingChainBreak}
	breakLink := func(items [][]byte, id Digest) {
		other := id
		other[0] ^= 1
		last := len(items) - 1
		items[last] = bytes.Replace(items[last], id[:], other[:], 1)
	}
	with := func(c depthCase, edit func([][]byte, Digest)) depthCase { c.edit = edit; return c }
	target := versionedFrame{"06", quadsFlags, "8101", plainStorage, deepBindings(blank, blank)}
	reference := target
	reference.storage = "820300"
	keys := versionedFrame{"11", "f4f4", "820100", plainStorage, "828183" + "5820" + strings.Repeat("11", 32) + "014080"}
	index := func(count string) versionedFrame {
		return versionedFrame{"0f", noncritical, "82" + count + zeroDigestHex, plainStorage, "8681821863" + chainOf(1023) + "80808080"}
	}
	stop := quads("820901", "8481828101018182020181018101")
	for _, c := range []depthCase{
		refused("snapshot body", 3, OpaqueExceedsCapacity, versionedFrame{"13", noncritical, "80", plainStorage, "8201" + chainOf(1023)}),
		refused("field after a newer payload value", 4, OpaqueExceedsCapacity, quads(quadsContent, "84818281"+graphTagUnknown+"8280"+chainOf(1022)+"8080")),
		with(refused("broken link before a content value", 4, OpaqueChainBreak, quads("820100", deepRows()), broken), breakLink),
		with(refused("broken link before a payload failure", 3, OpaqueChainBreak, quads(quadsContent, shallowRows()), broken), breakLink),
		refused("flags of the frame", 3, OpaqueMalformed, versionedFrame{quadsKind, noncritical, quadsContent, plainStorage, shallowRows()}, forbidden),
		refused("flags of a keys frame", 3, OpaqueMalformed, versionedFrame{"11", "f5f5", "820100", plainStorage, "81" + chainOf(1024)}, forbidden),
		refused("later type in an older segment", 2, OpaqueMalformed, versionedFrame{"16", noncritical, "820000", plainStorage, chainOf(1024)}, forbidden),
		refused("shape of a snapshot record", 3, OpaqueMalformed, versionedFrame{"13", noncritical, "8100", plainStorage, "8201" + chainOf(1023)}, wrongLength),
		refused("shape of an executable record", 3, OpaqueMalformed, versionedFrame{"1818", noncritical, "80", plainStorage, "81" + chainOf(1024)}, wrongLength),
		{name: "frame after the fold stopped", version: 4, frames: []versionedFrame{stop, quads(quadsContent, shallowRows())}, at: 1,
			opaque: OpaqueStopped, state: PayloadTagUnchecked, want: []codeReason{refusal}},
		{name: "index after the fold stopped", version: 4, at: 1,
			frames: []versionedFrame{stop, {"0f", noncritical, "8201" + zeroDigestHex, plainStorage, "868081828209" + chainOf(1023) + "80808080"}},
			opaque: OpaqueStopped, state: PayloadTagUnchecked, want: []codeReason{refusal}},
		{name: "reference to a refused frame", version: 3, frames: []versionedFrame{target, reference}, at: 1,
			opaque: OpaqueExceedsCapacity, state: PayloadTagUnchecked},
		{name: "index after the keys frame", version: 4, frames: []versionedFrame{keys, index("01")}, at: 1,
			opaque: OpaqueMalformed, state: PayloadTagUnchecked, want: []codeReason{refusal, forbidden}},
		{name: "index before the keys frame", version: 4, frames: []versionedFrame{index("00"), keys},
			opaque: OpaqueMalformed, state: PayloadTagUnchecked, want: []codeReason{refusal, forbidden}},
	} {
		t.Run(c.name, c.run)
	}
}

// A payload with its deepest item at depth 1024 is judged as any other, and one that fails
// the payload check has the finding of that check (P1 5.4 and 6.3a).
func TestPayloadWithoutARefusalKeepsItsOutcome(t *testing.T) {
	blank := "820282" + zeroDigestHex + "4162"
	// An entry that hides one binding holds its term at depth 4, so the blank node of the
	// innermost triple ends at depth 1024.
	const id = "820100"
	entry := "818208" + "82" + strings.Repeat("820383"+id+id, 508) + "820383" + blank + id + id + "8202" + zeroDigestHex
	depthCase{name: "deepest item at 1024", version: 3, state: PayloadTagVerified,
		// No terms frame defines the id of the entry.
		want:   []codeReason{{code: FindingForwardReference}},
		frames: []versionedFrame{{"07", quadsFlags, "8101", plainStorage, entry}}}.run(t)
	deep := deepBindings(blank, blank)
	depthCase{name: "damaged payload", version: 3, opaque: OpaqueDamaged, state: PayloadTagDamaged,
		frames: []versionedFrame{{"06", quadsFlags, "8101", plainStorage, deep}},
		want:   []codeReason{{FindingDamagedFrame, reasonCode(PayloadDigest)}},
		edit: func(items [][]byte, _ Digest) {
			// The last byte of the stored payload is that of the referent digest.
			at := bytes.LastIndex(items[0], unhex(t, zeroDigestHex))
			items[0][at+33] = 1
		}}.run(t)
}

// A link that a later frame heals makes the payload of the frame judged, so its
// typed failure stands before the refusal in both accesses (P7 3.8).
func TestHealedFrameIsJudgedBeforeItsDepthRefusal(t *testing.T) {
	head := hash("gts2 header", versionedHeader(3, 1, 0x81, 1))
	first := versionedFrame{quadsKind, quadsFlags, quadsContent, plainStorage, shallowRows()}
	_, id := first.after(t, head)
	broken := id
	broken[0] ^= 1
	depthCase{name: "healed", version: 3, opaque: OpaqueMalformed, state: PayloadTagVerified,
		frames: []versionedFrame{first, {quadsKind, quadsFlags, quadsContent, plainStorage, "8481828101018182020181018101"}},
		want:   []codeReason{{FindingHealedLink, 0}, malformedFor(WrongLength)},
		edit:   func(items [][]byte, _ Digest) { items[0] = bytes.Replace(items[0], id[:], broken[:], 1) }}.run(t)
}

// The inner record and the decoded inner payload of a sealed frame are roots of their own.
// The outcome is reported at the sealed frame, and the read continues (P8 7.2, DEPTH).
func TestDepthInTheTwoRootsOfASealedFrame(t *testing.T) {
	const bindings, terms, quads, external, members, later = 6, 1, 2, 8, 10, 12
	blank := "820282" + zeroDigestHex + "4162"
	inside, deep := deepBindings("820100", "820100"), deepBindings("820100", blank)
	refusal := codeReason{FindingExceedsCapacity, ReasonNestingDepth}
	for _, c := range []struct {
		name             string
		segment          byte
		reader, inner    uint64
		content, payload string
		opaque           OpaqueReason
		want             codeReason
	}{
		{"record at 1024", 4, 3, later, chainOf(1022), "80", OpaqueUnsupportedCritical, codeReason{code: FindingUnsupportedCritical}},
		{"record at 1025", 4, 3, later, chainOf(1023), "80", OpaqueExceedsCapacity, refusal},
		{"record failure before the refusal point", 3, 3, bindings, chainOf(1100), "80", OpaqueMalformed, malformedFor(WrongType)},
		{"content value after a deep record", 3, 3, external, "83820240008203" + chainOf(1100), "", OpaqueExceedsCapacity, refusal},
		{"payload at 1024", 3, 3, bindings, "8101", inside, OpaqueMalformed, malformedFor(ForbiddenCombination)},
		{"payload at 1025", 3, 3, bindings, "8101", deep, OpaqueExceedsCapacity, refusal},
		{"payload at 1025 in a segment of version 2", 2, 3, bindings, "8101", deep, OpaqueExceedsCapacity, refusal},
		{"payload at 1025 for a reader of version 2", 2, 2, bindings, "8101", deep, 0, codeReason{}},
		{"payload failure before the refusal point", 3, 3, bindings, "8102", "8280" + chainOf(1100), OpaqueMalformed, malformedFor(WrongLength)},
		{"content value before the payload", 4, 3, quads, "820100", deepRows(), OpaqueMalformed, malformedFor(OutOfRange)},
		{"identifier base before the payload", 4, 3, terms, "8407818201010101", "828180" + chainOf(1100), OpaqueMalformed, malformedFor(inconsistentCounts)},
		{"member entry before the refusal point", 3, 3, members, "820001", "81" + chainOf(1100), OpaqueMalformed, malformedFor(WrongLength)},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := SegmentKey{KeyID: [32]byte{1}, Key: [32]byte{2}}
			w := &releaseWriter{w: segmentWriterFromHeader(versionedHeader(c.segment, 1, 0x81, 1), 0), key: key}
			w.put(keysType, encArray(encUint(1), encUint(0)), encArray(encArray(encArray(encBytes(key.KeyID[:]), encUint(1), encBytes(nil))), encArray()))
			start := len(w.w.data)
			if err := w.seal(c.inner, unhex(t, c.content), unhex(t, c.payload)); err != nil {
				t.Fatal(err)
			}
			end := len(w.w.data)
			unit := hash("gts2 unit", []byte("a"))
			next, _ := versionedFrame{"08", quadsFlags, "81" + "5820" + hex.EncodeToString(unit[:]), plainStorage, "61"}.after(t, w.w.head)
			data := slices.Concat(w.w.data, next)
			for _, access := range []Access{AccessWhole, AccessForward} {
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion, capacity.Access = c.reader, access
				result := readAs(t, data, capacity, ReadInputs{Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}})
				frames := result.File.Segments[0].Frames
				sealed := frames[1]
				var found []Finding
				for _, f := range sealed.Findings {
					if f.Code != FindingUncommittedTail && f.Code != FindingForwardReference {
						found = append(found, f)
					}
				}
				state := PayloadTagVerified
				if c.want == refusal {
					state = PayloadTagUnchecked
				}
				if sealed.Payload.Tag != state || sealed.Fold.Reason != c.opaque {
					t.Fatalf("access %v: payload %+v, fold %+v, findings %+v", access, sealed.Payload, sealed.Fold, found)
				}
				if c.opaque == 0 {
					if len(found) != 0 {
						t.Fatalf("access %v: findings %+v, want none", access, found)
					}
					continue
				}
				if len(found) != 1 || (codeReason{found[0].Code, found[0].Reason}) != c.want || *found[0].Position != 2 || result.File.Visible.UnopenedSealed != 1 {
					t.Fatalf("access %v: findings %+v with %d unopened, want %+v", access, found, result.File.Visible.UnopenedSealed, c.want)
				}
				if c.want == refusal && (*found[0].Offset != uint64(start) || *found[0].Length != uint64(end-start) || *found[0].Count != 1025) {
					t.Fatalf("access %v: refusal %+v, want that of the sealed frame at %d", access, found[0], start)
				}
				after := OpaqueReason(0)
				if c.opaque == OpaqueUnsupportedCritical {
					after = OpaqueStopped
				}
				if frames[2].Fold.Reason != after {
					t.Fatalf("access %v: later frame %+v, want opaque %v", access, frames[2].Fold, after)
				}
			}
		})
	}
}

// The inner record is judged in byte order up to its first item too deep. A storage
// tag that the reader does not hold ends no judgement (P8-32).
func TestInnerRecordIsJudgedInByteOrder(t *testing.T) {
	capacity := ReaderCapacity()
	for _, test := range []struct {
		record  string
		segment uint64
		want    Reason
	}{
		{"8606821801818181" + chainOf(1100), 3, WrongLength},
		{"8606810101" + zeroDigestHex + "8209" + "00" + chainOf(1100), 4, WrongType},
	} {
		if _, failure := (Opener{Registry: test.segment}).parseInner(unhex(t, test.record), capacity); failure == nil || failure.short || failure.reason != test.want {
			t.Fatalf("failure = %+v, want %q", failure, test.want)
		}
	}
}
