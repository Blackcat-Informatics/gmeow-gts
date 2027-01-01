// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStructuralIndexCorpus(t *testing.T) {
	for _, tc := range []struct {
		part, name string
		count      int
	}{
		{"P5", "structural-index-claims-hold", 1},
		{"P5", "structural-index-claims-false", 3},
		{"P5", "structural-index-statistics-malformed", 1},
		{"P5", "structural-index-unread-by-version-2", 1},
		{"P7", "idx-structural-index", 4},
	} {
		dir := filepath.Join("../..", "vectors", "v2", tc.part)
		spec, err := os.ReadFile(filepath.Join(dir, tc.name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var file struct{ Cases []budgetVectorCase }
		if err := json.Unmarshal(spec, &file); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, c := range file.Cases {
			capacity, ok := c.Capacity.capacity()
			if !ok {
				t.Fatalf("%s invalid access", c.Label)
			}
			if capacity.Access == AccessSparse {
				continue
			}
			count++
			t.Run(tc.name+"/"+c.Label, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(dir, c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				registry, inputs := readInputs(t, c.ReadResult)
				capacity.RegistryVersion = registry
				verify := func(result ReadResult) {
					t.Helper()
					if got := hex.EncodeToString(result.Encode()); got != c.ReadResult {
						t.Fatalf("read result differs\ngot  %s\nwant %s", got, c.ReadResult)
					}
				}
				if capacity.Access == AccessWhole {
					result, _, err := ReadWhole(t.Context(), data, capacity, inputs)
					if err != nil {
						t.Fatal(err)
					}
					verify(result)
					return
				}
				for _, step := range []int{1, len(data)} {
					r, h, err := NewForwardReader(t.Context(), capacity, inputs)
					if err != nil {
						t.Fatal(err)
					}
					for offset := 0; offset < len(data); {
						chunk := data[offset:min(len(data), offset+step)]
						n, err := r.Feed(chunk, h)
						if err != nil || n != len(chunk) {
							t.Fatalf("Feed consumed %d/%d bytes: %v", n, len(chunk), err)
						}
						offset += n
					}
					point, err := r.Point(true, h)
					if err != nil {
						t.Fatal(err)
					}
					verify(point.Result)
					var codes []uint64
					for _, item := range point.Listing {
						if item.Kind == ArrivalIndexClaim {
							if item.Status != ArrivalUnverified || item.Value.IndexClaim == nil {
								t.Fatalf("arrival %+v", item)
							}
							codes = append(codes, item.Index)
						}
					}
					expected := []uint64{2, 3, 4, 6, 7}
					if c.Label == "forward-structural" {
						expected = []uint64{2, 3, 7}
					}
					if !slices.Equal(codes, expected) {
						t.Fatalf("index claim codes %v, want %v", codes, expected)
					}
				}
			})
		}
		if count != tc.count {
			t.Errorf("%s checked %d cases, want %d", tc.name, count, tc.count)
		}
	}
}

func TestWriteStructuralIndex(t *testing.T) {
	data, err := os.ReadFile("../../vectors/v2/P5/structural-index-claims-hold.bin")
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewStructuralSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	frames, _ := storedFramesBeforeClosing(t, data)
	for _, f := range frames {
		switch f.frameType {
		case commitType:
			_, err = w.Commit()
		case structuralIndexType:
			_, err = w.AppendStructuralIndex()
		default:
			_, err = w.Append(f.frameType, f.content, f.payload)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.WriteOffsets(); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteLocator(); err != nil {
		t.Fatal(err)
	}
	finished, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(finished, data) {
		t.Fatal("structural index segment differs from the corpus")
	}
	if err := w.Resync(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.AppendStructuralIndex(); err == nil {
		t.Fatal("a segment started by Resync admitted a structural index")
	}
}

func TestStructuralIndexRequiredBeforeClosing(t *testing.T) {
	w, err := NewStructuralSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	before := w.Bytes()
	if _, err := w.Finish(); err == nil {
		t.Fatal("finished without registry 3 use")
	}
	for _, closeSegment := range []func() error{w.WriteOffsets, w.WriteLocator, w.Resync} {
		if err := closeSegment(); err == nil {
			t.Fatal("closed without registry 3 use")
		}
	}
	if !bytes.Equal(before, w.Bytes()) {
		t.Fatal("a refused close changed the segment")
	}
	if _, err := w.AppendStructuralIndex(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit(); err == nil {
		t.Fatal("appended after Finish")
	}
}

func TestStructuralIndexDirectoryAndMembers(t *testing.T) {
	w, err := NewStructuralSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"P5/structural-index-claims-hold.bin", "P4/pack-ok.bin"} {
		data, err := os.ReadFile(filepath.Join("../../vectors/v2", path))
		if err != nil {
			t.Fatal(err)
		}
		frames, _ := storedFramesBeforeClosing(t, data)
		for _, f := range frames {
			if f.frameType == commitType {
				break
			}
			if _, err := w.Append(f.frameType, f.content, f.payload); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := w.AppendStructuralIndex(); err != nil {
		t.Fatal(err)
	}
	frames := storedFrames(t, w.Bytes())
	index := frames[len(frames)-1]
	fields := indexFields(index.payload)
	runs, directory, root, members := fields.next(), fields.next(), fields.next(), fields.next()
	if bytes.Equal(directory, encArray()) || bytes.Equal(members, encArray()) {
		t.Fatal("missing graph or pack claim")
	}
	// Replace only the two claims. Recompute the envelope to keep the link valid.
	bad, err := NewStructuralSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames[:len(frames)-1] {
		if _, err := bad.Append(f.frameType, f.content, f.payload); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bad.append(structuralIndexType, index.content, encArray(runs, encArray(), root, encArray()), nil); err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 3
	for _, tc := range []struct {
		writer *SegmentWriter
		want   []FindingReason
	}{{w, nil}, {bad, []FindingReason{ReasonIndexMembers, ReasonIndexDirectory}}} {
		result, _, err := ReadWhole(t.Context(), tc.writer.Bytes(), capacity, ReadInputs{})
		if err != nil {
			t.Fatal(err)
		}
		observed := result.File.Segments[0].Frames
		var got []FindingReason
		for _, f := range observed[len(observed)-1].Findings {
			if f.Code == FindingIndexClaimFailed {
				got = append(got, f.Reason)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("claim failures %v, want %v", got, tc.want)
		}
	}
}

// TestIndexFrameTypeBound reads one type run at the last frame type of each registry version and at
// the code after it: a type of a later version is forbidden_combination where the reader implements
// that version (P2-57), and unknown where the segment is above the reader (P2-62).
func TestIndexFrameTypeBound(t *testing.T) {
	const held, unknown = Reason(""), Reason("unknown")
	for _, c := range []struct {
		segment, reader, code uint64
		want                  Reason
	}{
		{1, 3, 16, held}, {1, 3, 17, ForbiddenCombination},
		{2, 3, 18, held}, {2, 3, 19, ForbiddenCombination}, {2, 2, 19, UnregisteredValue},
		{3, 3, 26, held}, {3, 3, 27, UnregisteredValue}, {3, 2, 26, unknown},
		{4, 3, 26, held}, {4, 3, 27, unknown},
	} {
		payload := append([]byte{0x86, 0x81, 0x82, 0x18, byte(c.code), 0x01, 0x80, 0x84, 0, 0, 0, 0x80, 0x58, 0x20}, make([]byte, 32)...)
		if c.code < 24 {
			payload = append(payload[:3:3], append([]byte{byte(c.code)}, payload[5:]...)...)
		}
		payload = append(payload, 0x81, 0x01, 0x80)
		got := held
		if failure := checkIndexPayload(payload, c.segment, c.reader, false, false); failure != nil {
			got = failure.reason
			if failure.unknown {
				got = unknown
			}
		}
		if got != c.want {
			t.Errorf("type %d in a segment of version %d read at %d is %q, want %q", c.code, c.segment, c.reader, got, c.want)
		}
	}
}
