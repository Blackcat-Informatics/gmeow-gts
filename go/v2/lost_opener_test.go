// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"reflect"
	"slices"
	"testing"

	"go.blackcatinformatics.ca/gts/model"
)

// resyncItemAt is a resync item whose offset field holds at.
func resyncItemAt(t *testing.T, at int) []byte {
	t.Helper()
	w, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.data = make([]byte, at)
	if err := w.Resync(); err != nil {
		t.Fatal(err)
	}
	return w.data[at:]
}

// TestLostOpenerAndRefusedCandidate reads inputs that lose framing at or before a
// resync item, whole and forward: a first item without a readable generation begins
// no segment (P1 section 2.3), an unreadable resync item at its own offset is not
// displaced (P7 section 1.2), and the refused charge of a candidate stands once, at
// the item that holds it, in the segment or else in the file (P1-101). A frame whose
// link no complete item can heal is lost (P1 section 6.7). A depth refusal ends the
// walk and not the decision of the item lost before it.
func TestLostOpenerAndRefusedCandidate(t *testing.T) {
	header := []byte{0x87, 1, 2, 1, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	// holding is an item that ends in a byte string with a resync item in its place.
	holding := func(before, head []byte) []byte {
		at := len(before) + len(head) + 2
		return slices.Concat(before, head, []byte{0x58, byte(len(resyncItemAt(t, at)))}, resyncItemAt(t, at))
	}
	unreadable := append(resyncItemAt(t, 0), 0)
	unreadable[len(unreadable)-34]++ // The identifier has 33 bytes.

	// framed is a frame after before whose payload is a candidate in its place.
	framed := func(before []byte, predecessor Digest, frameType uint64, content []byte) []byte {
		payload := resyncItemAt(t, len(before))
		_, frame := plainFrame(predecessor, frameType, content, payload)
		payload = resyncItemAt(t, len(before)+bytes.Index(frame, payload))
		_, frame = plainFrame(predecessor, frameType, content, payload)
		return slices.Concat(before, frame, []byte{0x80})
	}
	// A frame with a damaged identifier waits for the link of the item after it,
	// which cannot be delimited here.
	newer := slices.Clone(header)
	newer[3] = 3
	waiting := append(framed(newer, hash("gts2 header", newer), snapshotType, []byte{0x80}), 0xff)
	waiting[len(waiting)-3] ^= 1
	// Here the frame after it heals the link and fails, since its signatures are no list.
	terms, payload, _, err := encodeRDFTerms(0, []rdfTerm{{kind: model.Iri, text: "urn:a"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, frame := plainFrame(hash("gts2 header", header), termsFrameType, terms, payload)
	healed := slices.Concat(header, frame, []byte{0x80})
	healed[len(healed)-2] ^= 1
	healed = framed(healed, first, termsFrameType, terms)
	healed[len(healed)-1] = 0

	before := append(framed(header, hash("gts2 header", header), termsFrameType, terms), 0x80)

	unread := slices.Clone(header)
	unread[3] = 0 // No registry version is zero, so the opener is unreadable.
	nested := append(bytes.Repeat([]byte{0x81}, 1025), 0x80)
	// The item before the waiting frame holds a candidate and does not lose framing.
	last := holding(newer, []byte{0x82, 6})
	_, plain := plainFrame(hash("gts2 header", newer), snapshotType, []byte{0x80}, nil)
	last = slices.Concat(last, plain, []byte{0x80})
	last[len(last)-2] ^= 1

	type place struct {
		inFile   bool
		position uint64
	}
	for _, c := range []struct {
		name      string
		data      []byte
		segments  int
		displaced bool
		refused   *place
	}{
		{"header without a generation", []byte{0x81, 1}, 0, false, nil},
		{"header with a text generation", []byte{0x82, 1, 0x61, 'a'}, 0, false, nil},
		{"indefinite header without a generation", []byte{0x9f, 1, 0xff}, 0, false, nil},
		{"header of generation one", []byte{0x82, 1, 1}, 0, false, nil},
		{"unreadable resync item in its place", unreadable, 1, false, nil},
		{"unreadable resync item elsewhere", slices.Concat(header, unreadable), 2, true, nil},
		{"candidate in a first item of no format", holding(nil, nil), 0, false, &place{true, 0}},
		{"candidate in an unreadable header", holding(nil, slices.Concat([]byte{0x88}, header[1:])), 1, false, &place{false, 0}},
		{"candidate in a later item", holding(header, nil), 1, false, &place{false, 1}},
		{"candidate in a waiting frame before a region", waiting, 1, false, &place{false, 1}},
		{"candidate in a frame that heals the one before it", healed, 1, false, &place{false, 2}},
		{"candidate in the item before the failed one", before, 1, false, &place{false, 1}},
		{"candidate in the third item", holding(slices.Concat(header, []byte{0x80}), nil), 1, false, &place{false, 2}},
		{"candidate accepted before a waiting frame at the end", last, 2, false, nil},
		{"candidate accepted before a waiting frame and a torn item", slices.Concat(last, []byte{0x82, 5}), 2, false, nil},
		{"candidate accepted before a waiting frame and a region", slices.Concat(last, []byte{0xff}), 2, false, nil},
		{"candidate accepted before a waiting frame and a depth refusal", slices.Concat(last, nested), 2, false, nil},
		{"candidate accepted in a lost item before a depth refusal", slices.Concat(holding(header, []byte{0x82, 7}), nested), 2, false, nil},
		{"unreadable header before a depth refusal", slices.Concat(unread, nested), 1, false, nil},
		{"candidate accepted under an unreadable header", holding(unread, []byte{0x82, 0}), 2, false, nil},
	} {
		capacity := DefaultReadCapacity()
		if bytes.Contains(c.data, nested) {
			capacity.RegistryVersion = 3 // Earlier readers have no depth limit.
		}
		if c.refused != nil {
			capacity.DecodedBytesPerRead = resyncMax - 1
		}
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(t.Context(), c.data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				file := observed.result.File
				if len(file.Segments) != c.segments {
					t.Fatalf("%d segments, want %d", len(file.Segments), c.segments)
				}
				var refused *place
				note := func(inFile bool, findings []Finding) {
					for _, f := range findings {
						if f.Code == FindingExceedsCapacity && f.Reason == ReasonTotalDecoded {
							if refused != nil {
								t.Fatal("the refusal is reported twice")
							}
							refused = &place{inFile, *f.Position}
						}
					}
				}
				note(true, file.Findings)
				for _, s := range file.Segments {
					note(false, s.Findings)
				}
				if !reflect.DeepEqual(refused, c.refused) {
					t.Errorf("refusal at %+v, want %+v", refused, c.refused)
				}
				if n := len(file.Segments); n != 0 && file.Segments[n-1].Opener.Displaced != c.displaced {
					t.Errorf("displaced %v, want %v", !c.displaced, c.displaced)
				}
			})
		}
	}
}

// TestCandidatesOnBothSidesOfATornItem reads an item that ends with a resync item in
// its place, and after it a torn item that holds another. The scan of the torn item
// covers the item before it, and each accepted resync item begins a segment (P1
// section 6.7). When the total admits one candidate only, the second is refused in
// the segment that the first began.
func TestCandidatesOnBothSidesOfATornItem(t *testing.T) {
	w, err := newSegmentWriter(SegmentOptions{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	// A malformed snapshot locator does not lose framing.
	first := resyncItemAt(t, len(w.data)+4)
	data := slices.Concat(w.data, []byte{0x82, 6, 0x58, byte(len(first))}, first)
	data = append(data, 0x82, 5, 0x59, 0xff, 0xff)
	data = append(data, resyncItemAt(t, len(data))...)
	for _, c := range []struct {
		name               string
		candidates         uint64
		segments, refusals int
	}{
		{"both admitted", 2, 3, 0},
		{"one admitted", 1, 2, 1},
	} {
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = 3
		capacity.DecodedBytesPerRead = (c.candidates+1)*resyncMax - 1
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(t.Context(), data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				segments := observed.result.File.Segments
				if len(segments) != c.segments {
					t.Fatalf("%d segments, want %d", len(segments), c.segments)
				}
				refusals := 0
				for _, f := range segments[len(segments)-1].Findings {
					if f.Code == FindingExceedsCapacity && f.Reason == ReasonTotalDecoded {
						refusals++
					}
				}
				if refusals != c.refusals {
					t.Errorf("%d refusals in the last segment, want %d", refusals, c.refusals)
				}
			})
		}
	}
}

// TestDepthRefusalIsReportedWhereItIsMet feeds an item nested too deeply after items
// whose loss is not decided yet. The refusal stands at the octet that meets it (P7
// section 3.8), so from that octet on the current point agrees with a whole read of the
// same bytes, and each point handed over agrees with a whole read up to its position.
// After a first item of no format nothing is read, and nothing is refused (P1 section 2.3).
func TestDepthRefusalIsReportedWhereItIsMet(t *testing.T) {
	header := []byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	unread := slices.Clone(header)
	unread[10] = 0
	_, waiting := plainFrame(hash("gts2 header", header), snapshotType, []byte{0x80}, nil)
	waiting = append(waiting, 0x80)
	sound := slices.Clone(waiting)
	waiting[len(waiting)-3] ^= 1
	// long is refused after more bytes than the reader keeps of one item.
	long := slices.Concat([]byte{0x82, 0x59, 0x13, 0x88}, make([]byte, 5000))
	for _, c := range []struct {
		name          string
		before, start []byte
		depth         int
	}{
		{"header", header, nil, 1025},
		{"one lost item", slices.Concat(header, []byte{0x80}), nil, 1025},
		{"three lost items", slices.Concat(header, []byte{0x80, 0x80, 0x80}), nil, 1025},
		{"unreadable header and a lost item", slices.Concat(unread, []byte{0x80}), nil, 1025},
		{"waiting frame", slices.Concat(header, waiting), nil, 1025},
		{"waiting frame and a lost item", slices.Concat(header, waiting, []byte{0x80}), nil, 1025},
		{"lost items before a long item", slices.Concat(header, []byte{0x80, 0x80}), long, 1024},
		{"lost item and a frame before a long item", slices.Concat(header, []byte{0x80}, sound), long, 1024},
		{"first item of no format", []byte{0x80}, nil, 1025},
		{"first item of no format before a long item", []byte{0x80}, long, 1024},
	} {
		t.Run(c.name, func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion, capacity.StoredBytesPerFrame = 3, 0
			nested := bytes.Repeat([]byte{0x81}, c.depth+4)
			data := slices.Concat(c.before, c.start, nested)
			agree := func(what string, p StreamPoint, at int) {
				t.Helper()
				whole, _, err := ReadWhole(t.Context(), data[:at], capacity, ReadInputs{})
				if err != nil {
					t.Fatal(err)
				}
				got, want := p.Result.File, whole.File
				// A point inside an item declares no end, so it reports no torn tail.
				if want.End != EndTorn && (got.End != want.End || !reflect.DeepEqual(got.Findings, want.Findings)) {
					t.Errorf("%s at %d: end %v, findings %+v; want %v, %+v", what, at, got.End, got.Findings, want.End, want.Findings)
				}
				lengths := func(f FileResult) (list []uint64) {
					for _, s := range f.Segments {
						list = append(list, s.Length)
					}
					return list
				}
				if a, b := lengths(got), lengths(want); !slices.Equal(a, b) {
					t.Errorf("%s at %d: segment lengths %v, want %v", what, at, a, b)
				}
			}
			forward := capacity
			forward.Access = AccessForward
			r, history, err := NewForwardReader(t.Context(), forward, ReadInputs{})
			if err != nil {
				t.Fatal(err)
			}
			refused := len(data) - 4 // the count of octets up to the refused one
			if _, err := r.Feed(data[:refused], history); err != nil {
				t.Fatal(err)
			}
			for at := refused; ; at++ {
				p, err := r.Point(false, history)
				if err != nil {
					t.Fatal(err)
				}
				agree("current point", p, at)
				latest := history.Latest()
				agree("latest point", latest, int(latest.At))
				if at == len(data) {
					break
				}
				if _, err := r.Feed(data[at:at+1], history); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestFrameThatOnlyADepthRefusalFollows reads a frame whose damaged identifier waits for
// the item after it. When that item is refused for its depth, the frame is broken in the
// result and does not enter the arrival listing (P7 section 3.1).
func TestFrameThatOnlyADepthRefusalFollows(t *testing.T) {
	data := []byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	first, frame := plainFrame(hash("gts2 header", data), snapshotType, []byte{0x80}, nil)
	data = slices.Concat(data, frame, []byte{0x80})
	_, frame = plainFrame(first, snapshotType, []byte{0x80}, []byte("b"))
	data = slices.Concat(data, frame, []byte{0x80})
	data[len(data)-3] ^= 1
	data = append(data, bytes.Repeat([]byte{0x81}, 1026)...)
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion, capacity.Access = 3, AccessForward
	r, history, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed(data, history); err != nil {
		t.Fatal(err)
	}
	p, err := r.Point(false, history)
	if err != nil {
		t.Fatal(err)
	}
	if frames := p.Result.File.Segments[0].Frames; len(frames) != 2 || frames[1].Link != LinkStateBroken {
		t.Errorf("frames %+v, want the second one broken", frames)
	}
	if len(p.Listing) != 1 || p.Listing[0].Position != 1 {
		t.Errorf("listing %+v, want the first frame only", p.Listing)
	}
}

// TestClosedSegmentKeepsItsUnprotectedTail puts a second segment after one that ends with
// an unprotected tail. The finding of the closed segment stays, also when one step decides
// a lost item at its end and the next opener.
func TestClosedSegmentKeepsItsUnprotectedTail(t *testing.T) {
	parity := budgetFile(t, "../P1/parity-critical-newer.bin")
	header := []byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}
	nested := bytes.Repeat([]byte{0x81}, 1026)
	candidate := resyncItemAt(t, len(parity)+2)
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 3
	tails := func(s SegmentResult) (list []Finding) {
		for _, f := range s.Findings {
			if f.Code == FindingUnprotectedTail {
				list = append(list, f)
			}
		}
		return list
	}
	for name, after := range map[string][]byte{
		"header":                               header,
		"lost item, header and depth refusal":  slices.Concat([]byte{0x80}, header, nested),
		"two lost items, header and a refusal": slices.Concat([]byte{0x80, 0x80}, header, nested),
		// The accepted candidate begins inside the last item, which is then none.
		"candidate in a lost item": slices.Concat([]byte{0x58, byte(len(candidate))}, candidate),
	} {
		t.Run(name, func(t *testing.T) {
			data := slices.Concat(parity, after)
			whole, err := observeSnapshotWhole(t.Context(), data, capacity, 0)
			if err != nil {
				t.Fatal(err)
			}
			forward, err := observeSnapshotForward(t.Context(), data, capacity, 0)
			if err != nil {
				t.Fatal(err)
			}
			got, want := tails(forward.result.File.Segments[0]), tails(whole.result.File.Segments[0])
			if len(want) != 1 || !reflect.DeepEqual(got, want) {
				t.Errorf("tail findings %+v, want one: %+v", got, want)
			}
		})
	}
}
