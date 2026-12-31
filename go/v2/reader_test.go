// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"go.blackcatinformatics.ca/gts/v2"
)

// statedRegistry is the registry version that the first case of a P1 record states for its
// reader: element 1 of its read_result (P7 1.1), or the registry_version of its result when
// the record is a first-generation read that carries no read_result.
func statedRegistry(t *testing.T, name string) uint64 {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P1", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			ReadResult string `json:"read_result"`
			Result     *struct {
				RegistryVersion uint64 `json:"registry_version"`
			} `json:"result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Cases) == 0 {
		t.Fatalf("P1 record %s: %v", name, err)
	}
	first := fixture.Cases[0]
	if first.ReadResult == "" {
		if first.Result == nil {
			t.Fatalf("P1 record %s states no registry version", name)
		}
		return first.Result.RegistryVersion
	}
	encoded, err := hex.DecodeString(first.ReadResult)
	if err != nil {
		t.Fatal(err)
	}
	var result []cbor.RawMessage
	if err := cbor.Unmarshal(encoded, &result); err != nil || len(result) < 2 {
		t.Fatalf("P1 record %s read_result: %v", name, err)
	}
	var registry uint64
	if err := cbor.Unmarshal(result[1], &registry); err != nil {
		t.Fatal(err)
	}
	return registry
}

func vector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P1", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestResyncScanKeepsOriginalBoundaries(t *testing.T) {
	capacity := v2.DefaultReadCapacity()
	for _, tc := range []struct {
		name                        string
		previousEnd, opener, length int
		gap                         v2.Reason
	}{
		{"resync-after-undelimitable.whole", 210, 210, 1, v2.UndelimitableInput},
		{"resync-after-torn-swallowed-failing.whole", 114, 206, 92, v2.TornTail},
		{"resync-after-torn-swallowed-passing.whole", 306, 306, 0, ""},
		{"resync-first-item-torn.whole", 0, 10, 10, v2.TornTail},
		{"resync-first-byte-foreign.whole", 0, 2, 2, v2.UndelimitableInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := vector(t, tc.name)
			result := v2.ReadWire(data, capacity)
			if result.Stop != "" || result.Dispatch != v2.SecondGeneration || len(result.Segments) == 0 {
				t.Fatalf("dispatch %s, stopped %s, segments %d", result.Dispatch, result.Stop, len(result.Segments))
			}
			segments := result.Segments
			resumed := segments[len(segments)-1]
			if !resumed.Scanned || resumed.Items[0].Offset != tc.opener || resumed.End != len(data) {
				t.Fatalf("resumed at %d, scanned %t, end %d", resumed.Items[0].Offset, resumed.Scanned, resumed.End)
			}
			gotGap := result.PrefixGap
			if tc.previousEnd != 0 {
				if len(segments) != 2 || segments[0].End != tc.previousEnd {
					t.Fatalf("previous segment extent: %+v", segments[0])
				}
				gotGap = segments[0].FramingGap
				last := segments[0].Items[len(segments[0].Items)-1]
				if (last.Kind == v2.DamagedRegion) != (tc.gap == v2.UndelimitableInput) {
					t.Fatalf("last item before recovery: %+v", last)
				}
			}
			if tc.gap == "" {
				if gotGap != nil {
					t.Fatalf("unexpected gap: %+v", gotGap)
				}
			} else if gotGap == nil || *gotGap != (v2.FramingGap{Offset: tc.opener - tc.length, Length: tc.length, Reason: tc.gap}) {
				t.Fatalf("gap: %+v", gotGap)
			}
			for _, item := range resumed.Items[1:] {
				if item.Frame != nil && item.Frame.Link != v2.Linked {
					t.Fatalf("resumed frame link: %s", item.Frame.Link)
				}
			}
		})
	}
}

func TestResyncScanChargesBeforeReadingCandidateTail(t *testing.T) {
	for _, tc := range []struct {
		name          string
		budget, count uint64
		offset        int
	}{
		{"resync-charge-before-read.whole", 4000, 4127, 210},
		{"resync-charge-refused-in-region.whole", 4000, 4127, 210},
		{"resync-flood-true-offsets", 20511, 24607, 539},
	} {
		capacity := v2.DefaultReadCapacity()
		capacity.DecodedBytesPerRead = tc.budget
		result := v2.ReadWire(vector(t, tc.name), capacity)
		want := v2.ResyncRefusal{Position: 3, Offset: tc.offset, Length: 4096, Count: tc.count}
		if got := result.Segments[0].ResyncRefusal; got == nil || *got != want {
			t.Fatalf("%s: refusal = %+v, want %+v", tc.name, got, want)
		}
		if len(result.Segments) != 1 || result.Stop != v2.UndelimitableInput {
			t.Fatalf("%s: recovered despite refusal", tc.name)
		}
	}
}

func TestResyncScanKeepsWitnessOnlyWhenRecoveryKeepsItsItem(t *testing.T) {
	capacity := v2.DefaultReadCapacity()
	accepted := v2.ReadWire(vector(t, "resync-heal-witness-removed.ample-whole"), capacity)
	capacity.DecodedBytesPerRead = 4114
	refused := v2.ReadWire(vector(t, "resync-heal-witness-removed.low-whole"), capacity)
	if got := accepted.Segments[0].Items[2].Frame.Link; got != v2.Broken {
		t.Fatalf("link with removed witness: %s", got)
	}
	if got := refused.Segments[0].Items[2].Frame.Link; got != v2.Healed {
		t.Fatalf("link with retained witness: %s", got)
	}
}

func TestResyncScanCountsHeldItemsBeforeAdmittingCandidate(t *testing.T) {
	capacity := v2.DefaultReadCapacity()
	capacity.ItemsPerRead = 5
	result := v2.ReadWire(vector(t, "item-limit-region-candidate-untested"), capacity)
	if result.Stop != v2.UndelimitableInput || result.StopOffset != 271 || len(result.Segments) != 2 {
		t.Fatalf("stop %s at %d, segments %d", result.Stop, result.StopOffset, len(result.Segments))
	}
	for _, segment := range result.Segments {
		if segment.Scanned || segment.ResyncRefusal != nil {
			t.Fatalf("candidate was tested at the item limit: %+v", segment)
		}
	}
}

func TestInspectWireChecksCompressedPayloadWithoutRetainingIt(t *testing.T) {
	data := vector(t, "zstd-ok")
	capacity := v2.DefaultReadCapacity()
	inspected := v2.InspectWire(data, capacity).Segments[0].Items[1].Frame.Payload
	read := v2.ReadWire(data, capacity).Segments[0].Items[1].Frame.Payload
	if inspected.State != v2.Verified || inspected.Decoded != nil {
		t.Fatalf("inspection payload = %+v", inspected)
	}
	if read.State != v2.Verified || len(read.Decoded) == 0 {
		t.Fatalf("reader payload = %+v", read)
	}
}

func TestCommitClaimsRequireContentWithinStoredCapacity(t *testing.T) {
	path := filepath.Join("..", "..", "vectors", "v2", "P5", "commit-root-mismatch.bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	capacity := v2.DefaultReadCapacity()
	segment := v2.InspectWire(data, capacity).Segments[0]
	check := segment.CheckCommits()
	if len(check.Mismatches) != 1 || !check.Mismatches[0].RootMismatch {
		t.Fatalf("readable commit: %+v", check)
	}
	for _, item := range segment.Items {
		if item.Offset == check.Mismatches[0].Offset {
			capacity.StoredBytesPerFrame = uint64(len(item.Frame.Content)) - 1
			break
		}
	}
	check = v2.InspectWire(data, capacity).Segments[0].CheckCommits()
	if len(check.Mismatches) != 0 || check.CommittedFrames != 0 {
		t.Fatalf("commit with content beyond capacity: %+v", check)
	}
}

func TestDispatchUsesFirstTypedGeneration(t *testing.T) {
	for _, tc := range []struct {
		name       string
		dispatch   v2.Dispatch
		generation uint64
	}{
		{"gen-first-generation", v2.FirstGeneration, 1},
		{"gen-first-generation-tagged", v2.FirstGeneration, 1},
		{"gen-first-generation-v-twice", v2.NotThisFormat, 0},
		{"gen-first-generation-two", v2.UnsupportedGeneration, 2},
		{"gen-record-one", v2.NotThisFormat, 1},
		{"gen-record-two", v2.SecondGeneration, 2},
		{"gen-record-three", v2.UnsupportedGeneration, 3},
		{"header-long-form-first-item", v2.SecondGeneration, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capacity := v2.DefaultReadCapacity()
			capacity.RegistryVersion = statedRegistry(t, tc.name)
			got := v2.ReadWire(vector(t, tc.name), capacity)
			if got.Dispatch != tc.dispatch || got.Generation != tc.generation {
				t.Fatalf("dispatch %q, generation %d", got.Dispatch, got.Generation)
			}
			if tc.dispatch != v2.SecondGeneration && len(got.Segments) != 0 {
				t.Fatal("dispatch continued past the first item")
			}
		})
	}

	capacity := v2.DefaultReadCapacity()
	capacity.RegistryVersion = statedRegistry(t, "header-long-form-first-item")
	got := v2.ReadWire(vector(t, "header-long-form-first-item"), capacity)
	if segment := got.Segments[0]; segment.Items[0].Reason != v2.NotDeterministic || segment.Head != nil {
		t.Fatalf("long-form header was handled as %+v", segment)
	}
}

func TestOpenerHashesAndSegmentIsolation(t *testing.T) {
	header := v2.ReadWire(vector(t, "gen-record-two"), v2.DefaultReadCapacity())
	id := header.Segments[0].Opener.ID
	const want = "e9dc54662899695160ab279ede7b16ce9807b2d696e097645943288916e3fedc"
	if id == nil || hex.EncodeToString(id[:]) != want {
		t.Fatalf("header identifier = %x, want %s", id, want)
	}

	result := v2.ReadWire(vector(t, "resync-displaced-join"), v2.DefaultReadCapacity())
	if len(result.Segments) != 2 || result.Stop != "" {
		t.Fatalf("displaced join = %+v", result)
	}
	segment := result.Segments[1]
	if segment.Opener.Resync == nil || !segment.Opener.Resync.Displaced || segment.Opener.ID == nil {
		t.Fatalf("displaced resync opener = %+v", segment.Opener)
	}
	if got := links(segment); len(got) == 0 || slices.ContainsFunc(got, func(link v2.Link) bool {
		return link != v2.Linked
	}) {
		t.Fatalf("resync segment links = %v", got)
	}
	for _, tc := range []struct {
		name   string
		reason v2.Reason
	}{
		{"resync-too-long.walked", v2.OutOfRange},
		{"resync-too-long.exactly-4096", ""},
	} {
		framed := v2.ReadWire(vector(t, tc.name), v2.DefaultReadCapacity())
		if item := framed.Segments[len(framed.Segments)-1].Items[0]; item.Reason != tc.reason {
			t.Fatalf("%s: resync opener = %+v", tc.name, item)
		}
	}

	unavailable := v2.ReadWire(vector(t, "header-hash-newer"), v2.DefaultReadCapacity()).Segments[0]
	if unavailable.Head != nil || unavailable.Items[0].Reason != "" || unavailable.Opener.HashAlgorithm == 1 {
		t.Fatalf("opener with unavailable hash algorithm = %+v", unavailable)
	}
	for _, item := range unavailable.Items[1:] {
		if item.Kind != v2.UncheckedItem || item.Frame != nil {
			t.Fatalf("judged an item under an unavailable hash algorithm: %+v", item)
		}
	}
}

func TestResyncSizeChecksNestedOptionFieldStarts(t *testing.T) {
	prefix, err := hex.DecodeString("8b050250fcf3eb32a2f0267dd16a53f09bff879202098101820282")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size   int
		past   []byte
		reason v2.Reason
	}{
		{4061, []byte{0x82, 2, 0}, v2.WrongType},
		{4062, []byte{0x82, 2, 0}, v2.OutOfRange},
		{4062, []byte{0x81, 0}, v2.UnregisteredValue},
		{4063, []byte{0x81, 0}, v2.OutOfRange},
		{4061, []byte{0x82, 2, 0x18, 0}, v2.NotDeterministic},
	} {
		data := slices.Concat(
			prefix, []byte{0x59, byte(tc.size >> 8), byte(tc.size)},
			make([]byte, tc.size), []byte{1, 0}, tc.past, []byte{0x80, 0x40},
		)
		wire := v2.InspectWire(data, v2.DefaultReadCapacity())
		if wire.Stop != "" || len(wire.Segments) != 1 {
			t.Fatalf("size %d and past %x: unexpected framing: %+v", tc.size, tc.past, wire)
		}
		opener := wire.Segments[0].Items[0]
		if opener.Kind != v2.ResyncItem || opener.Reason != tc.reason {
			t.Fatalf("size %d and past %x: got %+v, want %s", tc.size, tc.past, opener, tc.reason)
		}
	}
}

func TestFramingKeepsCompleteItemsAndDistinguishesFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop v2.Reason
	}{
		{"file-first-incomplete", v2.TornTail},
		{"file-first-undelimitable", v2.UndelimitableInput},
	} {
		got := v2.ReadWire(vector(t, tc.name), v2.DefaultReadCapacity())
		if got.Stop != tc.stop || got.StopOffset != 0 || len(got.Segments) != 0 {
			t.Fatalf("%s: first-item framing = %+v", tc.name, got)
		}
	}

	base := vector(t, "link-ok")
	for _, tc := range []struct {
		tail []byte
		stop v2.Reason
	}{
		{[]byte{0x58}, v2.TornTail},
		{[]byte{0xbf, 0, 0xff}, v2.UndelimitableInput},
		{[]byte{0x5f, 0x78}, v2.UndelimitableInput},
		{[]byte{0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, ""},
	} {
		got := v2.ReadWire(append(slices.Clone(base), tc.tail...), v2.DefaultReadCapacity())
		if got.Stop != tc.stop || (tc.stop != "" && got.StopOffset != len(base)) {
			t.Fatalf("tail %x: stopped at %d with %q", tc.tail, got.StopOffset, got.Stop)
		}
		items := got.Segments[0].Items
		if tc.stop == "" {
			if last := items[len(items)-1]; last.Kind != v2.OpaqueItem || last.End != len(base)+len(tc.tail) {
				t.Fatalf("tail %x: delimited item = %+v", tc.tail, last)
			}
		} else if last := items[len(items)-1]; last.End != len(base) {
			t.Fatalf("tail %x: last complete item = %+v", tc.tail, last)
		}
	}
}

func TestNonminimalFrameArrayHeadIsOpaque(t *testing.T) {
	got := v2.ReadWire(vector(t, "frame-test-array-long-form"), v2.DefaultReadCapacity())
	segment := got.Segments[0]
	items := segment.Items
	if len(items) != 2 || items[1].Kind != v2.OpaqueItem ||
		items[1].Reason != v2.NotDeterministic || items[1].Frame != nil {
		t.Fatalf("long-form frame item was not opaque: %+v", items)
	}
	if segment.Head == nil || segment.Opener.ID == nil || *segment.Head != *segment.Opener.ID {
		t.Fatalf("opaque item changed the segment head: %+v", segment)
	}
}

func links(segment v2.Segment) []v2.Link {
	var states []v2.Link
	for _, item := range segment.Items {
		if item.Frame != nil {
			states = append(states, item.Frame.Link)
		}
	}
	return states
}

func TestLinkHealingRequiresTheImmediatelyFollowingEnvelope(t *testing.T) {
	capacity := v2.DefaultReadCapacity()
	input := vector(t, "link-healed-before-transparent")
	segment := v2.ReadWire(input, capacity).Segments[0]
	if got := links(segment); !slices.Equal(got, []v2.Link{v2.Healed, v2.Linked}) {
		t.Fatalf("links with transparent witness = %v", got)
	}
	first, transparent := segment.Items[1].Frame, segment.Items[2].Frame
	if first.ComputedID == nil || segment.Head == nil || *segment.Head != *first.ComputedID ||
		!transparent.Transparent || transparent.EffectiveID != nil {
		t.Fatalf("transparent witness changed predecessor: %#v, head %x", transparent, segment.Head)
	}

	// P1 uses the 32 stored octets even when their encoding fails the
	// witness's own envelope test.
	id := transparent.StoredID
	encoded := append([]byte{0x58, 0x20}, id[:]...)
	chunked := slices.Concat([]byte{0x5f, 0x50}, id[:16], []byte{0x50}, id[16:], []byte{0xff})
	withChunks := bytes.Replace(input, encoded, chunked, 1)
	observed := v2.ReadWire(withChunks, capacity).Segments[0].Items
	if observed[1].Frame.Link != v2.Healed || observed[2].Frame.Malformed != v2.NotDeterministic {
		t.Fatalf("chunked witness ID: predecessor %s, witness %s", observed[1].Frame.Link, observed[2].Frame.Malformed)
	}

	opaque := v2.ReadWire(vector(t, "link-heal-opaque-between"), capacity).Segments[0]
	if got := links(opaque); !slices.Equal(got, []v2.Link{v2.Linked, v2.Broken, v2.Broken, v2.Linked}) {
		t.Fatalf("links across opaque item = %v", got)
	}

	capacity.ItemsPerRead = 2
	bounded := v2.ReadWire(input, capacity)
	if got := links(bounded.Segments[0]); bounded.Stop != v2.ItemLimit || !slices.Equal(got, []v2.Link{v2.Broken}) {
		t.Fatalf("item limit = %q, links = %v", bounded.Stop, got)
	}
}

func TestStoredAndDecodedChecksAreIndependent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		matches bool
		state   v2.PayloadState
		reason  v2.Reason
	}{
		{"zstd-ok", true, v2.Verified, ""},
		{"stored-mismatch", false, v2.Damaged, v2.DecodeFailed},
		{"zstd-header-short", true, v2.Damaged, v2.CodecConstraint},
		{"zstd-trailing-byte", true, v2.Damaged, v2.DecodeFailed},
		{"zstd-two-frames", true, v2.Damaged, v2.DecodeFailed},
		{"payload-unknown-codec", true, v2.Unchecked, v2.UnknownCodec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := v2.ReadWire(vector(t, tc.name), v2.DefaultReadCapacity())
			frame := got.Segments[0].Items[1].Frame
			if frame.Link != v2.Linked || frame.StoredMatches == nil || *frame.StoredMatches != tc.matches ||
				frame.Payload.State != tc.state || frame.Payload.Reason != tc.reason {
				t.Fatalf("link %q, stored %v, payload %+v", frame.Link, frame.StoredMatches, frame.Payload)
			}
			if tc.state == v2.Verified && len(frame.Payload.Decoded) != 300 {
				t.Fatalf("got %d decoded bytes, want 300", len(frame.Payload.Decoded))
			}
		})
	}
}

func TestTotalDecodedRefusalLatchesAcrossLaterFrames(t *testing.T) {
	capacity := v2.DefaultReadCapacity()
	capacity.DecodedBytesPerRead = 8
	items := v2.ReadWire(vector(t, "payload-total-after-refusal"), capacity).Segments[0].Items
	for _, item := range items[1:3] {
		if item.Frame.Payload.State != v2.Verified {
			t.Fatalf("in-budget payload = %+v", item.Frame.Payload)
		}
	}
	for i, want := range []uint64{9, 8} {
		if payload := items[i+3].Frame.Payload; payload.State != v2.Unchecked || payload.Reason != v2.TotalDecoded || payload.Count != want {
			t.Fatalf("frame %d: payload = %+v, want total refusal at %d", i+3, payload, want)
		}
	}
}

type nestingCase struct {
	Label     string `json:"label"`
	InputFile string `json:"input_file"`
	Read      struct {
		RegistryVersion uint64 `json:"registry_version"`
	} `json:"read"`
	Result *struct {
		File  [][]json.RawMessage `json:"file"`
		Frame *struct {
			Position     int               `json:"position"`
			Opaque       string            `json:"opaque"`
			PayloadState string            `json:"payload_state"`
			NoDepth      bool              `json:"no_depth_finding"`
			Finding      []json.RawMessage `json:"finding"`
		} `json:"frame"`
		End string `json:"end"`
	} `json:"result"`
}

func nestingInput(t *testing.T, name string) []byte {
	t.Helper()
	dir := filepath.Join("..", "..", "vectors", "v2", "P1")
	data, err := os.ReadFile(filepath.Join(dir, name))
	if os.IsNotExist(err) {
		var compressed []byte
		if compressed, err = os.ReadFile(filepath.Join(dir, name+".zst")); err == nil {
			var decoder *zstd.Decoder
			if decoder, err = zstd.NewReader(nil); err == nil {
				defer decoder.Close()
				data, err = decoder.DecodeAll(compressed, nil)
			}
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The position of a finding in the corpus is the position of the frame; the
// payload byte that decides a typed failure is recorded here.
func failureOffset(entry string) int {
	switch {
	case strings.HasSuffix(entry, "rows-typed-failure"), strings.HasSuffix(entry, "terms-typed-failure"),
		strings.HasSuffix(entry, "index-typed-failure"):
		return 2
	case strings.HasSuffix(entry, "unregistered-typed-failure"), strings.HasSuffix(entry, "v2-graph-tag-typed-failure"),
		strings.HasSuffix(entry, "v3-graph-tag-typed-failure"):
		return 4
	case strings.HasSuffix(entry, "v2-later-frame-type-typed-failure"), strings.HasSuffix(entry, "v2-term-kind-typed-failure"),
		strings.HasSuffix(entry, "v2-frame-type-typed-failure"):
		return 3
	case strings.HasSuffix(entry, "v2-content-order-typed-failure"):
		// A failure of the content record is decided before any payload byte.
		return 0
	}
	return 1
}

// A reader that declares registry version 3 refuses the first item deeper than
// 1024 at its first byte, before any other check of it and without reading,
// scanning or counting what follows. A frame whose decoded CBOR payload nests
// deeper is unchecked with its own finding and the read continues. A reader
// that declares an earlier version applies no bound, at any depth.
func TestNestingBoundRefusesTheFirstItemDeeperThan1024(t *testing.T) {
	files := []string{
		"nesting-wire", "nesting-payload", "ser-deep-list", "torn-deep", "delimited-deep", "undelimitable-deep",
	}
	precedence, err := filepath.Glob(filepath.Join("..", "..", "vectors", "v2", "P1", "nesting-precedence-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range precedence {
		files = append(files, strings.TrimSuffix(filepath.Base(path), ".json"))
	}
	for _, file := range files {
		var entry struct {
			Cases []nestingCase `json:"cases"`
		}
		raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P1", file+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			t.Fatal(err)
		}
		for _, tc := range entry.Cases {
			if tc.Result == nil {
				continue
			}
			t.Run(file+"/"+tc.Label, func(t *testing.T) {
				capacity := v2.DefaultReadCapacity()
				if tc.Read.RegistryVersion != 0 {
					capacity.RegistryVersion = tc.Read.RegistryVersion
				}
				result := v2.ReadWire(nestingInput(t, tc.InputFile), capacity)
				if frame := tc.Result.Frame; frame != nil {
					decoded := result.Segments[0].Items[frame.Position].Frame
					got := decoded.Payload
					if got.State != v2.PayloadState(frame.PayloadState) {
						t.Fatalf("payload = %+v, want %s", got, frame.PayloadState)
					}
					if frame.Opaque == "exceeds_capacity" && (got.Reason != v2.NestingDepth || got.Count != 1025) {
						t.Fatalf("payload = %+v, want nesting_depth at 1025", got)
					}
					if frame.NoDepth && got.Reason == v2.NestingDepth {
						t.Fatalf("payload = %+v, want no depth finding", got)
					}
					if frame.Opaque == "malformed" {
						var class, reason string
						var position struct {
							Position int `json:"position"`
						}
						for i, target := range []any{&class, &reason, &position} {
							if err := json.Unmarshal(frame.Finding[i], target); err != nil {
								t.Fatal(err)
							}
						}
						if class != "malformed_value" || decoded.Malformed != v2.Reason(reason) ||
							decoded.PayloadFailure == nil || decoded.PayloadFailure.Reason != v2.Reason(reason) ||
							decoded.PayloadFailure.Offset != failureOffset(file) {
							t.Fatalf("frame = malformed %q failure %+v, want %s %s at payload byte %d",
								decoded.Malformed, decoded.PayloadFailure, class, reason, failureOffset(file))
						}
					}
					if result.Stop != "" {
						t.Fatalf("stopped %s at %d", result.Stop, result.StopOffset)
					}
					return
				}
				if len(tc.Result.File) == 0 {
					if result.Stop != "" {
						t.Fatalf("stopped %s at %d, want a read to the end", result.Stop, result.StopOffset)
					}
					return
				}
				var code string
				var position struct {
					Offset int    `json:"offset"`
					Length int    `json:"length"`
					Count  uint64 `json:"count"`
				}
				finding := tc.Result.File[0]
				if err := json.Unmarshal(finding[0], &code); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(finding[2], &position); err != nil {
					t.Fatal(err)
				}
				want := map[string]v2.Reason{
					"torn_tail": v2.TornTail, "undelimitable_input": v2.UndelimitableInput, "exceeds_capacity": v2.NestingDepth,
				}[code]
				if result.Stop != want || result.StopOffset != position.Offset {
					t.Fatalf("stopped %q at %d, want %q at %d", result.Stop, result.StopOffset, want, position.Offset)
				}
			})
		}
	}
}

// A writer refuses an item deeper than 1024 before it writes anything: the
// content record stands at depth 2 of the envelope and a CBOR payload is a root.
func TestWriterRefusesNestingDeeperThan1024(t *testing.T) {
	deep := func(depth int) []byte {
		return append(bytes.Repeat([]byte{0x81}, depth-1), 0x00)
	}
	for _, tc := range []struct {
		name             string
		content, payload []byte
		refused          bool
	}{
		{"content at 1025", deep(1024), nil, true},
		{"content at 1024", deep(1023), nil, false},
		{"payload at 1025", []byte{0x80}, deep(1025), true},
		{"payload at 1024", []byte{0x80}, deep(1024), false},
	} {
		writer, err := v2.NewSegmentWriter(v2.SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		before := writer.Bytes()
		_, err = writer.Append(1, tc.content, tc.payload)
		if got := err != nil && strings.Contains(err.Error(), "nests deeper"); got != tc.refused {
			t.Fatalf("%s: err = %v, want refused %t", tc.name, err, tc.refused)
		}
		if tc.refused && !bytes.Equal(writer.Bytes(), before) {
			t.Fatalf("%s: wrote bytes before refusing", tc.name)
		}
	}
}
