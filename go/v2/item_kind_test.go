// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"reflect"
	"slices"
	"testing"
)

// TestItemKindOutsideTheRegistry judges an item whose kind the reader or the
// segment does not register (P1 section 2.2, step 4). The versions of the header
// and of the reader decide it, and a whole and a forward read agree.
func TestItemKindOutsideTheRegistry(t *testing.T) {
	unknown := func(kind uint64) Finding {
		return Finding{
			Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownItemKind,
			Subject: &Subject{Kind: SubjectItemKind, Value: kind}, Position: uintPointer(1),
		}
	}
	malformed := func(reason FindingReason) Finding {
		return Finding{
			Code: FindingMalformedValue, Reason: reason,
			Position: uintPointer(1), Offset: uintPointer(11), Length: uintPointer(3),
		}
	}
	for _, c := range []struct {
		name           string
		header, reader byte
		kind           byte
		want           Finding
	}{
		{"newer header", 3, 2, 7, unknown(7)},
		{"newer header, first reader", 2, 1, 9, unknown(9)},
		{"snapshot locator before the reader registers it", 3, 2, 6, unknown(6)},
		{"kind zero in a newer header", 3, 2, 0, malformed(ReasonUnregisteredValue)},
		{"same version", 3, 3, 7, malformed(ReasonUnregisteredValue)},
		{"same second version", 2, 2, 7, malformed(ReasonUnregisteredValue)},
		{"snapshot locator in the second version", 2, 2, 6, malformed(ReasonUnregisteredValue)},
		{"older header", 2, 3, 7, malformed(ReasonUnregisteredValue)},
		{"reader without a version", 1, 0, 7, malformed(ReasonUnregisteredValue)},
	} {
		w, err := newSegmentWriter(SegmentOptions{}, c.header)
		if err != nil {
			t.Fatal(err)
		}
		data := slices.Concat(w.data, []byte{0x82, c.kind, 1})
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = uint64(c.reader)
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(t.Context(), data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				var got []Finding
				for _, f := range observed.result.File.Segments[0].Findings {
					if f.Position != nil {
						got = append(got, f)
					}
				}
				if !reflect.DeepEqual(got, []Finding{c.want}) {
					t.Errorf("got %+v, want %+v", got, c.want)
				}
			})
		}
	}
}

// TestItemKindLosesFraming puts a resync item in its place inside an item whose
// kind is not in registry version 1. The item loses framing, and the resync item
// begins a segment, only where the header states version 1, whatever version the
// reader implements (P1-100). Kind zero loses framing in every segment.
func TestItemKindLosesFraming(t *testing.T) {
	for _, c := range []struct {
		name                 string
		header, reader, kind byte
		segments             int
		unreadable           bool
	}{
		{"first header", 1, 3, 7, 2, false},
		{"first header and reader", 1, 1, 6, 2, false},
		{"first header, kind of a later version", 1, 3, 6, 2, false},
		{"kind zero", 3, 3, 0, 2, false},
		{"same version", 3, 3, 7, 1, false},
		{"same second version", 2, 2, 7, 1, false},
		{"older header", 2, 3, 7, 1, false},
		{"older header, kind of a later version", 2, 3, 6, 1, false},
		{"newer header", 3, 2, 7, 1, false},
		{"malformed snapshot locator", 3, 3, 6, 1, false},
		{"unreadable first header", 1, 3, 7, 1, true},
	} {
		w, err := newSegmentWriter(SegmentOptions{}, c.header)
		if err != nil {
			t.Fatal(err)
		}
		if c.unreadable {
			w.data[len(w.data)-1] = 0 // The last option has no tag 0.
		}
		candidate := resyncItemAt(t, len(w.data)+4)
		data := slices.Concat(w.data, []byte{0x82, c.kind, 0x58, byte(len(candidate))}, candidate)
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion = uint64(c.reader)
		for access, observe := range map[string]func(context.Context, []byte, ReadCapacity, int) (snapshotObservation, error){
			"whole": observeSnapshotWhole, "forward": observeSnapshotForward,
		} {
			t.Run(c.name+"/"+access, func(t *testing.T) {
				observed, err := observe(t.Context(), data, capacity, 0)
				if err != nil {
					t.Fatal(err)
				}
				if n := len(observed.result.File.Segments); n != c.segments {
					t.Errorf("%d segments, want %d", n, c.segments)
				}
			})
		}
	}
}
