// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// framesFile is a header and linked frames. edit changes the items; it receives the
// identifier of the last frame.
func framesFile(t *testing.T, version byte, edit func([][]byte, Digest), frames ...versionedFrame) []byte {
	t.Helper()
	data := versionedHeader(version, 1, 0x81, 1)
	head := hash("gts2 header", data)
	var items [][]byte
	for _, f := range frames {
		item, id := f.after(t, head)
		head = id
		if f.storage != plainStorage {
			item = bytes.Replace(item, appendByteString(nil, unhex(t, f.payload)), []byte{0x40}, 1)
		}
		items = append(items, item)
	}
	if edit != nil {
		edit(items, head)
	}
	return append(data, slices.Concat(items...)...)
}

// ordinaryBlob is a frame that a summary after it can cover.
func ordinaryBlob() versionedFrame {
	unit := hash("gts2 unit", []byte("a"))
	return versionedFrame{"08", quadsFlags, "815820" + hex.EncodeToString(unit[:]), plainStorage, "61"}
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
			if finding.Code == FindingMalformedValue && (finding.Offset == nil || *finding.Offset != frame.Offset || finding.Length == nil || *finding.Length != frame.Length) {
				t.Errorf("access %v: %+v does not locate the frame at byte %d", access, finding, frame.Offset)
			}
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
		{name: "summary entry", version: 3, at: 1, opaque: OpaqueMalformed, state: PayloadTagVerified, want: []codeReason{malformedFor(WrongType)},
			frames: []versionedFrame{ordinaryBlob(), {"16", noncritical, "820001", plainStorage, "81" + chainOf(1100)}}},
		// The place of a certification is judged before its payload (P11 1.1, step 1).
		{name: "source index group", version: 3, at: 1, opaque: OpaqueMalformed, state: PayloadTagVerified, want: []codeReason{malformedFor(WrongLength)},
			frames: []versionedFrame{ordinaryBlob(), {"181a", noncritical, "850101010001", plainStorage, "81" + chainOf(1100)}}},
		one("certification after the first header", 3, "14", noncritical, "80", strings.Repeat("81", 1100)+"a0", ForbiddenCombination),
		// P8-59 continues the judging past a cipher and a suite that the reader does not hold.
		one("key entry past an unknown cipher", 4, "11", "f4f4", "820100", keys("8183"+zeroDigestHex+"09"+chain+"80"), WrongType),
		one("recipient entry past an unknown suite", 4, "11", "f4f4", "820001", keys("80"+"818509"+chain+"404040"), WrongType),
		// The byte after the one item of the payload stands before the refusal point.
		one("bytes after the item", 3, quadsKind, quadsFlags, quadsContent, "8481828101018182020181018101"+chainOf(1024), WrongLength),
	} {
		t.Run(c.name, c.run)
	}
}

// A certification at its place has the first failure of its payload, and no byte at or after
// the first item too deep changes it (P11 1.1, step 2, and P1-119).
func TestDeepCertificationAtItsPlaceHasItsFirstFailure(t *testing.T) {
	header := versionedHeader(3, 1, 0x81, 1)
	for _, tail := range []string{"00", "a0"} {
		payload := strings.Repeat("81", 1100) + tail
		certification, _ := versionedFrame{"14", noncritical, "80", plainStorage, payload}.after(t, hash("gts2 header", header))
		data := slices.Concat(header, header, certification)
		for _, access := range []Access{AccessWhole, AccessForward} {
			frame := readVersioned(t, data, access).File.Segments[1].Frames[0]
			malformed := slices.ContainsFunc(frame.Findings, func(f Finding) bool {
				return codeReason{f.Code, f.Reason} == malformedFor(WrongLength)
			})
			if !malformed || frame.Payload.Tag != PayloadTagVerified || frame.Fold.Reason != OpaqueMalformed {
				t.Errorf("tail %s, access %v: %+v, want wrong_length", tail, access, frame)
			}
		}
		if got := InspectWire(data, ReaderCapacity()).Segments[1].Items[1].Frame.Malformed; got != WrongLength {
			t.Errorf("tail %s: inspected as malformed by %q, want wrong_length", tail, got)
		}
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
		// The reader holds the type of a summary (P2-58), and its payload is not judged.
		{name: "summary entry of a newer version", version: 4, at: 1, opaque: OpaqueExceedsCapacity, state: PayloadTagUnchecked, want: []codeReason{refusal},
			frames: []versionedFrame{ordinaryBlob(), {"16", noncritical, "820001", plainStorage, "81830901" + chainOf(1022)}}},
		{name: "source index of a newer family", version: 4, at: 1, opaque: OpaqueExceedsCapacity, state: PayloadTagUnchecked, want: []codeReason{refusal},
			frames: []versionedFrame{ordinaryBlob(), {"181a", noncritical, "850701010001", plainStorage, "81" + chainOf(1100)}}},
		with(refused("broken link before a content value", 4, OpaqueChainBreak, quads("820100", deepRows()), broken), breakLink),
		with(refused("broken link before a payload failure", 3, OpaqueChainBreak, quads(quadsContent, shallowRows()), broken), breakLink),
		refused("flags of the frame", 3, OpaqueMalformed, versionedFrame{quadsKind, noncritical, quadsContent, plainStorage, shallowRows()}, forbidden),
		refused("flags of a keys frame", 3, OpaqueMalformed, versionedFrame{"11", "f5f5", "820100", plainStorage, "81" + chainOf(1024)}, forbidden),
		refused("later type in an older segment", 2, OpaqueMalformed, versionedFrame{"16", noncritical, "820000", plainStorage, chainOf(1024)}, forbidden),
		refused("shape of a snapshot record", 3, OpaqueMalformed, versionedFrame{"13", noncritical, "8100", plainStorage, "8201" + chainOf(1023)}, wrongLength),
		refused("shape of a suppress record", 3, OpaqueMalformed, versionedFrame{"07", quadsFlags, "80", plainStorage, "81" + chainOf(1024)}, wrongLength),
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

// The read that keeps no payload settles a refusal as the content phase does: each corpus
// case has the first failure of its frame, or keeps the refusal (P1 6.3a).
func TestInspectionSettlesTheRefusalOfAPayload(t *testing.T) {
	vectors := filepath.Join("..", "..", "vectors", "v2", "P1")
	files, err := filepath.Glob(filepath.Join(vectors, "nesting-precedence-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no precedence case: %v", err)
	}
	for _, file := range files {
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
			data, err := os.ReadFile(filepath.Join(vectors, c.InputFile))
			if err != nil {
				t.Fatal(err)
			}
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion = c.Read.RegistryVersion
			inspectsAsRead(t, filepath.Base(file)+" "+c.Label, data, capacity)
		}
	}
}

// inspectsAsRead requires that the inspection of data gives each frame the refusal for
// depth or the first typed failure that the whole read gives it.
func inspectsAsRead(t *testing.T, name string, data []byte, capacity ReadCapacity) {
	t.Helper()
	result := readAs(t, data, capacity, ReadInputs{})
	for ordinal, segment := range InspectWire(data, capacity).Segments {
		frames := result.File.Segments[ordinal].Frames
		for _, item := range segment.Items {
			if item.Frame == nil {
				continue
			}
			var refused bool
			var malformed FindingReason
			for _, found := range frames[0].Findings {
				refused = refused || found.Reason == ReasonNestingDepth
				if found.Code == FindingMalformedValue && malformed == 0 {
					malformed = found.Reason
				}
			}
			frames = frames[1:]
			got := item.Frame
			if (got.Payload.Reason == NestingDepth) != refused || got.Payload.Decoded != nil {
				t.Fatalf("%s: frame at byte %d has payload %+v, want refused %v", name, item.Offset, got.Payload, refused)
			}
			if capacity.depthLimit() == 0 {
				continue // Without a bound there is no refusal, and an inspection judges no other payload.
			}
			if (got.Malformed == "") != (malformed == 0) || malformed != 0 && reasonCode(got.Malformed) != malformed {
				t.Fatalf("%s: frame at byte %d is malformed by %q, want reason %d", name, item.Offset, got.Malformed, malformed)
			}
		}
	}
}

// An inspection settles a refusal from the state that the frames before it leave: the count
// of the terms defined, the end of the fold, a link healed or lost later, and the target
// of a reference (P1 6.3a, P1-40c, P2-59).
func TestInspectionSettlesARefusalInItsSegment(t *testing.T) {
	quads := func(payload string) versionedFrame {
		return versionedFrame{quadsKind, quadsFlags, quadsContent, plainStorage, payload}
	}
	terms := func(base string) versionedFrame {
		return versionedFrame{"01", quadsFlags, "84" + base + "818201010101", plainStorage, "828180" + chainOf(1023)}
	}
	reference := quads(shallowRows())
	reference.storage = "820300"
	// compressed is a file of version 1 whose frame stores its payload in one raw zstd block.
	compressed := func(payload string) []byte {
		header, decoded := versionedHeader(1, 1, 0x81, 1), unhex(t, payload)
		size := len(decoded)<<3 | 1
		stored := slices.Concat(zstdHeader(uint64(len(decoded))), []byte{byte(size), byte(size >> 8), byte(size >> 16)}, decoded)
		digest, check := hash("gts2 payload", decoded), hash("gts2 stored", append([]byte{0x81, 1}, stored...))
		identity := appendHead(unhex(t, quadsKind+quadsFlags+quadsContent), 0, uint64(len(decoded)))
		identity = appendByteString(identity, digest[:])
		id := frameID(hash("gts2 header", header), identity)
		frame := appendByteString(slices.Concat(header, []byte{0x8b, 2}, identity, []byte{0x83, 2, 1}), check[:16])
		return append(appendByteString(appendByteString(frame, stored), id[:]), 0x80)
	}
	file := func(version byte, edit func([][]byte, Digest), frames ...versionedFrame) []byte {
		return framesFile(t, version, edit, frames...)
	}
	stop := quads("8481828101018182020181018101")
	stop.content = "820901"
	last := func(items [][]byte, _ Digest) { item := items[len(items)-1]; item[len(item)-2] ^= 1 }
	first := func(items [][]byte, _ Digest) { item := items[0]; item[len(item)-2] ^= 1 }
	for name, data := range map[string][]byte{
		"term count of the frames before":       file(1, nil, terms("00"), terms("01")),
		"term count that the frames contradict": file(1, nil, terms("00"), terms("05")),
		"frame after the fold stopped":          file(4, nil, stop, quads(shallowRows())),
		"unknown critical type before":          file(4, nil, versionedFrame{"1840", "f5f4", "80", plainStorage, "80"}, quads(shallowRows())),
		"unknown noncritical type before":       file(4, nil, versionedFrame{"1840", "f4f4", "80", plainStorage, "80"}, quads(shallowRows())),
		"broken link":                           file(3, last, quads(shallowRows())),
		"healed link":                           file(3, first, quads(shallowRows()), quads("8481828101018182020181018101")),
		"reference":                             file(3, nil, quads(shallowRows()), reference),
		"keys frame":                            file(3, nil, versionedFrame{"11", "f4f4", "820100", plainStorage, "8281" + chainOf(1100)}),
		"certification frame":                   file(3, nil, versionedFrame{"14", "f4f4", "80", plainStorage, chainOf(1100)}),
		"compressed payload":                    compressed(shallowRows()),
	} {
		inspectsAsRead(t, name, data, ReaderCapacity())
	}
}

// A summary that breaks the grammar of P5 4.5 is malformed, and one that keeps it is admitted
// unless it holds a value of a newer registry version.
func TestSummaryPayloadGrammar(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "v2", "P5")
	raw, err := os.ReadFile(filepath.Join(path, "segment-summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Cases []struct {
			Label     string `json:"label"`
			InputFile string `json:"input_file"`
			Result    struct {
				Finding []any `json:"finding"`
			} `json:"result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	judged := 0
	for _, c := range document.Cases {
		if len(c.Result.Finding) == 0 || c.Result.Finding[0] != "malformed_value" {
			continue
		}
		judged++
		data, err := os.ReadFile(filepath.Join(path, c.InputFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, access := range []Access{AccessWhole, AccessForward} {
			frames := readVersioned(t, data, access).File.Segments[0].Frames
			at := slices.IndexFunc(frames, func(f FrameResult) bool { return f.FrameType != nil && *f.FrameType == summaryType })
			want := malformedFor(Reason(c.Result.Finding[1].(string)))
			if !slices.ContainsFunc(frames[at].Findings, func(f Finding) bool { return codeReason{f.Code, f.Reason} == want }) || frames[at].Fold.Reason != OpaqueMalformed {
				t.Errorf("%s, access %v: %+v, want %+v", c.Label, access, frames[at], want)
			}
		}
	}
	if judged == 0 {
		t.Fatal("no malformed summary in the corpus")
	}

	const seed = "480000000000000000"
	const unknownValue Reason = "a value of a newer version"
	datatype := func(name string) string {
		text := xsdNamespace + name
		return hex.EncodeToString(append(appendHead(nil, 3, uint64(len(text))), text...))
	}
	date, number := datatype("dateTime"), datatype("nonNegativeInteger")
	entry := func(datatype, low, high string) string { return "830101" + "8400" + datatype + low + high }
	member := "830201" + "840801" + seed + "4100"
	for _, c := range []struct {
		name, payload string
		version       byte
		want          Reason // Empty for a summary that is admitted.
	}{
		{"range and membership", "82" + entry(number, "820201", "820202") + member, 3, ""},
		{"times in order of nanoseconds", "81" + entry(date, "83040000", "83040001"), 3, ""},
		{"kind of a newer version", "8183090180", 4, unknownValue},
		{"no entry", "80", 3, WrongLength},
		{"three entries", "83" + member + member + member, 3, WrongLength},
		{"repeated kind", "82" + member + member, 3, UnorderedOrRepeated},
		{"unregistered kind", "8183090180", 3, UnregisteredValue},
		{"unregistered law", "8183020380", 3, UnregisteredValue},
		// The kind is the tag of the entry: it is judged before the length of the entry.
		{"newer kind of another length", "81820900", 4, unknownValue},
		{"unregistered kind of another length", "81820900", 3, UnregisteredValue},
		{"known kind of another length", "81820100", 3, WrongLength},
		{"empty entry", "8180", 3, WrongLength},
		{"datatype of another kind", "81" + entry(date, "820201", "820202"), 3, ForbiddenCombination},
		{"kind without a range", "81" + entry(datatype("hexBinary"), "82054101", "82054102"), 3, ForbiddenCombination},
		{"kinds that differ", "81" + entry(number, "820201", "820302"), 3, ForbiddenCombination},
		{"decreasing range", "81" + entry(number, "820202", "820201"), 3, OutOfRange},
		{"filter shorter than its bits", "81830201" + "841001" + seed + "4100", 3, WrongLength},
		{"bytes after the item", "81" + member + "00", 3, WrongLength},
	} {
		var want []codeReason
		fold := FoldRecord{Tag: FoldTagNotContent}
		switch c.want {
		case "":
		case unknownValue:
			want, fold = []codeReason{{FindingUnknownEnumerationValue, ReasonUnknownFrameType}}, FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueUnknownFrameType}
		default:
			want, fold = []codeReason{malformedFor(c.want)}, FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
		}
		data := framesFile(t, c.version, nil, ordinaryBlob(), versionedFrame{"16", noncritical, "820001", plainStorage, c.payload})
		for _, access := range []Access{AccessWhole, AccessForward} {
			result := readVersioned(t, data, access)
			if got := versionFindings(t, result); !slices.Equal(got, want) || result.File.Segments[0].Frames[1].Fold != fold {
				t.Errorf("%s, access %v: found %v, fold %+v, want %v, %+v", c.name, access, got, result.File.Segments[0].Frames[1].Fold, want, fold)
			}
		}
	}
}

// No byte at or after the first item too deep changes the outcome of a frame, in any
// frame type with a CBOR payload (P1-119).
func TestBytesFromTheRefusalPointDecideNothing(t *testing.T) {
	scheme := "860081018201" + zeroDigestHex + "010101"
	contents := map[string]versionedFrame{
		"01":   {flags: quadsFlags, content: "8400818201010101"},
		"02":   {flags: quadsFlags, content: quadsContent},
		"03":   {flags: quadsFlags, content: quadsContent},
		"04":   {flags: quadsFlags, content: quadsContent},
		"05":   {flags: quadsFlags, content: "8101"},
		"06":   {flags: quadsFlags, content: "8101"},
		"07":   {flags: quadsFlags, content: "8101"},
		"0a":   {flags: quadsFlags, content: "84" + zeroDigestHex + "01810101"},
		"0b":   {flags: quadsFlags, content: "83" + zeroDigestHex + "0101"},
		"0d":   {flags: quadsFlags, content: "820100"},
		"0f":   {flags: noncritical, content: "8200" + zeroDigestHex},
		"11":   {flags: noncritical, content: "820100"},
		"13":   {flags: noncritical, content: "80"},
		"14":   {flags: noncritical, content: "80"},
		"15":   {flags: noncritical, content: "8200" + zeroDigestHex},
		"16":   {flags: noncritical, content: "820001"},
		"1818": {flags: noncritical, content: "8101"},
		"1819": {flags: noncritical, content: scheme},
		"181a": {flags: noncritical, content: "850000000101"},
	}
	prefixes := []string{"", "81", "8181", "82", "8201", "8280", "8281", "828180", "8182", "818201", "8183", "81830901",
		"8183" + zeroDigestHex + "01", "8184", "818400", "84", "848180", "84818281", "8481828101", "84818281" + graphTagUnknown,
		"8441004100", "8440814081014000", "85", "8501", "86", "868182", "8680818201", "868081828209", "8681821863", "8f"}
	for kind, frame := range contents {
		frame.kind, frame.storage = kind, plainStorage
		for _, version := range []byte{3, 4} {
			for _, prefix := range prefixes {
				var want string
				for _, tail := range []string{"00", "a0", "1801"} {
					frame.payload = prefix + strings.Repeat("81", 1100) + tail
					data := framesFile(t, version, nil, ordinaryBlob(), frame)
					for _, access := range []Access{AccessWhole, AccessForward} {
						got := readVersioned(t, data, access)
						outcome := fmt.Sprint(versionFindings(t, got), got.File.Segments[0].Frames[1].Payload.Tag, got.File.Segments[0].Frames[1].Fold)
						if want == "" {
							want = outcome
						}
						if outcome != want {
							t.Errorf("type %s, version %d, prefix %q, tail %q, access %v: %s, want %s", kind, version, prefix, tail, access, outcome, want)
						}
					}
				}
			}
		}
	}
}

// A plaintext that holds no complete item is malformed by its length, however its bytes
// fail to delimit one (P8 7.2, step 8).
func TestSealedPlaintextWithoutACompleteItem(t *testing.T) {
	for _, plaintext := range []string{"1c", "ff", "861c", "86ff", "bf00ff", "5f00", "8618021c", "86"} {
		for reader := uint64(2); reader <= 3; reader++ {
			key := SegmentKey{KeyID: [32]byte{1}, Key: [32]byte{2}}
			w := &releaseWriter{w: segmentWriterFromHeader(versionedHeader(2, 1, 0x81, 1), 0), key: key}
			w.put(keysType, encArray(encUint(1), encUint(0)), encArray(encArray(encArray(encBytes(key.KeyID[:]), encUint(1), encBytes(nil))), encArray()))
			if err := w.sealRecord(unhex(t, plaintext)); err != nil {
				t.Fatal(err)
			}
			for _, access := range []Access{AccessWhole, AccessForward} {
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion, capacity.Access = reader, access
				result := readAs(t, w.w.data, capacity, ReadInputs{Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}})
				if got := versionFindings(t, result); !slices.Equal(got, []codeReason{malformedFor(WrongLength)}) || result.File.Segments[0].Frames[1].Fold.Reason != OpaqueMalformed {
					t.Errorf("plaintext %s, reader %d, access %v: found %v, want wrong_length", plaintext, reader, access, got)
				}
			}
		}
	}
}

// The interval of a summary is a value of its content record, so it is judged before the
// payload: it is not empty, ends no later than the summary and starts no earlier than the
// end of the last admitted interval (P1 3.1, P5-23a).
func TestSummaryIntervalIsJudgedBeforeItsPayload(t *testing.T) {
	const sound, unsound = "81830201" + "840801" + "480000000000000000" + "4100", "80"
	deep := "81" + chainOf(1100)
	blob := ordinaryBlob()
	summary := func(content, payload string) versionedFrame {
		return versionedFrame{"16", noncritical, content, plainStorage, payload}
	}
	outside, overlap := malformedFor(OutOfRange), malformedFor(UnorderedOrRepeated)
	admitted := codeReason{} // No finding, and the fold state of a frame without content.
	for name, c := range map[string]struct {
		frames []versionedFrame
		want   []codeReason // One for each summary, in order.
	}{
		"empty interval":                       {[]versionedFrame{blob, summary("820000", sound)}, []codeReason{outside}},
		"empty interval, deep":                 {[]versionedFrame{blob, summary("820000", deep)}, []codeReason{outside}},
		"end after the summary":                {[]versionedFrame{summary("820001", sound)}, []codeReason{outside}},
		"end after the summary, deep":          {[]versionedFrame{summary("820001", deep)}, []codeReason{outside}},
		"end at the summary":                   {[]versionedFrame{blob, summary("820001", sound)}, []codeReason{admitted}},
		"end at the summary, deep":             {[]versionedFrame{blob, summary("820001", deep)}, []codeReason{malformedFor(WrongType)}},
		"end past every position":              {[]versionedFrame{blob, summary("82011bffffffffffffffff", sound)}, []codeReason{outside}},
		"start past every position":            {[]versionedFrame{blob, summary("821bffffffffffffffff01", sound)}, []codeReason{outside}},
		"interval before a payload over 64KiB": {[]versionedFrame{blob, summary("820000", "80"+strings.Repeat("00", 65536))}, []codeReason{outside}},
		"overlap":                              {[]versionedFrame{blob, summary("820001", sound), summary("820002", sound)}, []codeReason{admitted, overlap}},
		"overlap, deep":                        {[]versionedFrame{blob, summary("820001", sound), summary("820002", deep)}, []codeReason{admitted, overlap}},
		"touching intervals":                   {[]versionedFrame{blob, summary("820001", sound), summary("820101", sound)}, []codeReason{admitted, admitted}},
		"interval that was not admitted": {[]versionedFrame{blob, summary("820001", unsound), summary("820001", sound)},
			[]codeReason{malformedFor(WrongLength), admitted}},
		"interval of a deep payload": {[]versionedFrame{blob, summary("820001", deep), summary("820001", deep)},
			[]codeReason{malformedFor(WrongType), malformedFor(WrongType)}},
	} {
		for _, version := range []byte{3, 4} {
			data := framesFile(t, version, nil, c.frames...)
			for _, access := range []Access{AccessWhole, AccessForward} {
				result := readVersioned(t, data, access)
				var want, got []codeReason
				var states []uint64
				for _, one := range c.want {
					state := FoldTagOpaque
					if one == admitted {
						state = FoldTagNotContent
					} else {
						want = append(want, one)
					}
					states = append(states, state)
				}
				got = versionFindings(t, result)
				frames := result.File.Segments[0].Frames
				for at, frame := range frames[len(frames)-len(states):] {
					if frame.Fold.Tag != states[at] {
						t.Errorf("%s, version %d, access %v: summary %d has fold %+v, want tag %d", name, version, access, at, frame.Fold, states[at])
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s, version %d, access %v: found %v, want %v", name, version, access, got, want)
				}
			}
			if strings.HasSuffix(name, "deep") || strings.HasSuffix(name, "deep payload") {
				inspectsAsRead(t, name, data, ReaderCapacity())
			}
		}
	}
}

// A projection to RDF names the first failure of a deep summary, whose interval counts the
// frames before it.
func TestProjectionNamesTheFailureOfADeepSummary(t *testing.T) {
	for content, want := range map[string]Reason{"820001": WrongType, "820002": OutOfRange} {
		data := framesFile(t, 3, nil, ordinaryBlob(), versionedFrame{"16", noncritical, content, plainStorage, "81" + chainOf(1100)})
		if _, err := ReadWire(data, ReaderCapacity()).WholeRDFProjection(); err == nil || !strings.HasSuffix(err.Error(), ": "+string(want)) {
			t.Errorf("content %s: %v, want %s", content, err, want)
		}
	}
}

// A keys frame makes the claim of the header and each index before it malformed (P8-28).
// A forward read has the findings of a whole read, each with the bytes of its item, in
// the order of P7 1.4.
func TestForwardFindingsOfAnEarlierIndexAndClaim(t *testing.T) {
	forbidden, chainBreak := malformedFor(ForbiddenCombination), codeReason{FindingChainBreak, 0}
	refusal := codeReason{FindingExceedsCapacity, ReasonNestingDepth}
	sound := "8680808400000080" + zeroDigestHex + "810180"
	unreadable := []byte{0x81, 0}
	none, claimed, unknownClaim := []byte{0x81, 1}, []byte{0x82, 2, 1}, []byte{0x82, 2, 7}
	for _, c := range []struct {
		name           string
		version        byte
		canonical      []byte
		flags, payload string
		broken         bool
		want           []codeReason // The findings of the index.
	}{
		{"sound index", 3, claimed, noncritical, sound, false, []codeReason{forbidden}},
		{"no claim", 3, none, noncritical, sound, false, []codeReason{forbidden}},
		{"claim of a newer form", 4, unknownClaim, noncritical, sound, false, []codeReason{forbidden}},
		{"payload outside the grammar", 3, none, noncritical, "80", false, []codeReason{forbidden}},
		{"unknown value in the payload", 4, none, noncritical, "868182186301" + sound[4:], false, []codeReason{forbidden}},
		{"broken link", 3, none, noncritical, "80", true, []codeReason{chainBreak, forbidden}},
		{"depth refusal", 4, none, noncritical, "8681821863" + chainOf(1023) + "80808080", false, []codeReason{refusal, forbidden}},
		// The text leaves open whether the finding of the envelope stands too. Both accesses agree.
		{"envelope outside its rules", 3, none, quadsFlags, sound, false, []codeReason{forbidden}},
	} {
		t.Run(c.name, func(t *testing.T) {
			header := versionedHeader(c.version, 1, c.canonical...)
			index, head := versionedFrame{"0f", c.flags, "8200" + zeroDigestHex, plainStorage, c.payload}.after(t, hash("gts2 header", header))
			if c.broken {
				index[len(index)-2] ^= 1
				head[len(head)-1] ^= 1
			}
			keys, _ := versionedFrame{"11", "f4f4", "820100", plainStorage, "828183" + "5820" + strings.Repeat("11", 32) + "014080"}.after(t, head)
			data := slices.Concat(header, unreadable, index, keys, unreadable)
			wholeFile, forwardFile := readVersioned(t, data, AccessWhole).File, readVersioned(t, data, AccessForward).File
			whole, forward := wholeFile.Segments[0], forwardFile.Segments[0]
			// Only a whole read decides the canonical form.
			whole.Findings = slices.DeleteFunc(whole.Findings, func(f Finding) bool { return f.Code == FindingCanonicalViolated })
			if !reflect.DeepEqual(whole.Findings, forward.Findings) {
				t.Errorf("segment findings %x, want %x", encodedFindings(forward.Findings), encodedFindings(whole.Findings))
			}
			if !reflect.DeepEqual(whole.Frames[0], forward.Frames[0]) || whole.Integrity != forward.Integrity || wholeFile.LeftOut != forwardFile.LeftOut {
				t.Errorf("forward index %+v, integrity %v, left out %d; want %+v, %v, %d",
					forward.Frames[0], forward.Integrity, forwardFile.LeftOut, whole.Frames[0], whole.Integrity, wholeFile.LeftOut)
			}
			for _, frame := range []FrameResult{whole.Frames[0], forward.Frames[0]} {
				var got []codeReason
				for _, f := range frame.Findings {
					got = append(got, codeReason{f.Code, f.Reason})
				}
				if !slices.Equal(got, c.want) || frame.Fold.Reason != OpaqueMalformed {
					t.Errorf("index findings %v, fold %+v, want %v", got, frame.Fold, c.want)
				}
			}
			at := slices.IndexFunc(whole.Findings, func(f Finding) bool { return f.Reason == ReasonForbiddenCombination })
			if (at >= 0) != (c.canonical[0] == 0x82) {
				t.Fatalf("segment findings %+v", whole.Findings)
			}
			if at >= 0 && (at != len(whole.Findings)-1 || *whole.Findings[at].Position != 0 || *whole.Findings[at].Offset != 0 || *whole.Findings[at].Length != uint64(len(header))) {
				t.Errorf("claim finding %+v, want that of the header", whole.Findings[at])
			}
		})
	}
}

func encodedFindings(findings []Finding) (encoded [][]byte) {
	for _, f := range findings {
		encoded = append(encoded, f.Encode())
	}
	return encoded
}

// An unknown value inside a record is judged at CONTENT, after the link, and the unknown
// type of an envelope at ITEMS, before it (P7 1.4, 3.2 and 3.3).
func TestUnknownValueStandsAfterAHealedLink(t *testing.T) {
	unknown, healed := codeReason{FindingUnknownEnumerationValue, ReasonUnknownFrameType}, codeReason{FindingHealedLink, 0}
	for name, c := range map[string]struct {
		frame versionedFrame
		want  []codeReason
	}{
		"value of a string index": {versionedFrame{"1819", noncritical, "860081038201" + zeroDigestHex + "010101", plainStorage, "80"}, []codeReason{healed, unknown}},
		"type of the envelope":    {versionedFrame{"1840", noncritical, "80", plainStorage, "80"}, []codeReason{unknown, healed}},
	} {
		data := framesFile(t, 4, func(items [][]byte, _ Digest) { item := items[0]; item[len(item)-2] ^= 1 }, c.frame, ordinaryBlob())
		for _, access := range []Access{AccessWhole, AccessForward} {
			if got := versionFindings(t, readVersioned(t, data, access)); !slices.Equal(got, c.want) {
				t.Errorf("%s, access %v: found %v, want %v", name, access, got, c.want)
			}
		}
	}
}
