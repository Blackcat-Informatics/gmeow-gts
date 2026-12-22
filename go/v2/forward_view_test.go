// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.blackcatinformatics.ca/gts/model"
)

// boundaryPoint is what one item boundary hands over, with the work spent there.
type boundaryPoint struct {
	at      uint64
	result  []byte
	listing []ArrivalItem
	spent   WorkSpent
}

// readBoundaries feeds data and returns each boundary. again makes every prefix
// result read all held items again instead of growing the one before it.
func readBoundaries(t *testing.T, data []byte, capacity ReadCapacity, in ReadInputs, again bool) ([]boundaryPoint, error) {
	t.Helper()
	r, h, err := NewForwardReader(t.Context(), capacity, in)
	if err != nil {
		t.Fatal(err)
	}
	var points []boundaryPoint
	visit := func(h *ForwardHistory) {
		p := h.Latest()
		points = append(points, boundaryPoint{p.At, p.Result.Encode(), p.Listing, r.Spent()})
		if again {
			r.dropView()
		}
	}
	for err == nil && len(data) > 0 {
		var n int
		n, err = r.FeedTo(data[:min(len(data), 61)], h, visit)
		data = data[n:]
	}
	return points, err
}

// TestForwardHeldItemsKeepTheirResults compares each boundary of an undecided
// run with a reading of all its items from the start (P7 sections 2.2 and 3.8).
func TestForwardHeldItemsKeepTheirResults(t *testing.T) {
	var spec struct{ Cases []budgetVectorCase }
	if err := json.Unmarshal(budgetFile(t, "read__budget__sealed-example.json"), &spec); err != nil {
		t.Fatal(err)
	}
	c := spec.Cases[0]
	in := c.inputs(t)
	sealed := budgetFile(t, c.InputFile)
	frames := storedFrames(t, sealed)
	head, end := sealed[:11], frames[1].end
	lost := func(n int) []byte { return bytes.Repeat([]byte{0x80}, n) }
	resync := func(at int) []byte {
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
	// An item of n octets that ends inside a resync item, whose later octets are items.
	cut := func(before []byte, n int) []byte {
		return slices.Concat(before, []byte{0x58, byte(n)}, resync(len(before)+2))
	}
	leading := slices.Concat(head, lost(5))
	// One item reaches from the frames to just before the horizon of the first loss.
	filler := make([]byte, resyncMax-end-20)
	hidden := slices.Concat(leading, []byte{0x58, byte(len(resync(0)) + 2)}, resync(len(leading)+2))
	parity := budgetFile(t, "stream-parity.parity-unexplained.bin")
	// The frame of the second term ends past the horizon of the loss before it,
	// so no prefix result has read it when the live reader releases it. The next
	// frame has a literal whose datatype is that term.
	termFrames := func(list ...rdfTerm) (data []byte, ends []int) {
		w, err := newSegmentWriter(SegmentOptions{}, 3)
		if err != nil {
			t.Fatal(err)
		}
		for base, term := range list {
			content, payload, _, err := encodeRDFTerms(base, []rdfTerm{term}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Append(1, content, payload); err != nil {
				t.Fatal(err)
			}
			ends = append(ends, len(w.data))
		}
		return w.data, ends
	}
	iri := func(text string) rdfTerm { return rdfTerm{kind: model.Iri, text: text} }
	number := rdfTerm{kind: model.Literal, text: "5", form: 1, datatype: 1}
	long, ends := termFrames(iri("urn:a"), iri("urn:b"+strings.Repeat("x", resyncMax)), number, iri("urn:c"))
	terms := slices.Concat(long[:ends[0]], lost(1), long[ends[0]:])
	// The frame of the second term has a damaged identifier and waits for the
	// link of the frame after it, which ends exactly at the horizon of the loss.
	// The item between them is a malformed frame.
	linked, ends := termFrames(iri("urn:a"), iri("urn:b"), iri("urn:c"), number, iri("urn:d"))
	linked[ends[1]-2] ^= 1
	gap := resyncMax - (ends[2] - ends[0]) - 5
	healed := slices.Concat(linked[:ends[0]], lost(1), []byte{0x82, 9, 0x59, byte(gap >> 8), byte(gap)}, make([]byte, gap), linked[ends[0]:])
	for _, tc := range []struct {
		name   string
		data   []byte
		change func(*ReadCapacity, *ReadInputs)
	}{
		{"frames among losses", slices.Concat(leading, sealed[11:end], lost(40), sealed[end:]), nil},
		{"frames without their key", slices.Concat(leading, sealed[11:end], lost(40), sealed[end:]), func(_ *ReadCapacity, in *ReadInputs) { in.Sealing = SealingInput{} }},
		{"past the horizon", slices.Concat(leading, sealed[11:end], []byte{0x59, byte(len(filler) >> 8), byte(len(filler))}, filler, lost(60), sealed[end:frames[2].end], lost(9)), nil},
		{"terms that end past the horizon", terms, nil},
		{"terms healed at the horizon", healed, nil},
		{"parity", slices.Concat(parity, lost(30)), nil},
		{"no opener", slices.Concat(lost(5), sealed[:end], lost(5)), nil},
		{"candidate completed later", cut(leading, 60), nil},
		{"candidate claims later", cut(leading, 24), nil},
		{"framing lost", slices.Concat(leading, []byte{0xff}, lost(9), resync(len(leading)+10), lost(9)), nil},
		{"item limit", cut(leading, 60), func(c *ReadCapacity, _ *ReadInputs) { c.ItemsPerRead = 12 }},
		{"item limit after a candidate", slices.Concat(hidden, lost(30)), func(c *ReadCapacity, _ *ReadInputs) { c.ItemsPerRead = 28 }},
		{"decoded limit", slices.Concat(cut(leading, 60), lost(9)), func(c *ReadCapacity, _ *ReadInputs) { c.DecodedBytesPerRead = resyncMax - 1 }},
		{"credit refused", slices.Concat(leading, sealed[11:]), func(c *ReadCapacity, _ *ReadInputs) { c.CryptographicUnits = 703 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.Access, capacity.RegistryVersion = AccessForward, 3
			held := in
			if tc.change != nil {
				tc.change(&capacity, &held)
			}
			want, wantErr := readBoundaries(t, tc.data, capacity, held, true)
			got, gotErr := readBoundaries(t, tc.data, capacity, held, false)
			if fmt.Sprint(gotErr) != fmt.Sprint(wantErr) || len(got) != len(want) || len(got) < 6 {
				t.Fatalf("%d boundaries and %v, want %d and %v", len(got), gotErr, len(want), wantErr)
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Fatalf("boundary at %d differs: spent %+v, want %+v at %d", got[i].at, got[i].spent, want[i].spent, want[i].at)
				}
			}
		})
	}
}

// TestForwardHeldItemsAreReadOnce holds many malformed items undecided. Each
// adds its own events to the prefix result, and the items before it stay as read.
// A malformed sealed frame also records a use of its key.
func TestForwardHeldItemsAreReadOnce(t *testing.T) {
	for name, item := range map[string][]byte{
		"empty item":   {0x80},
		"sealed frame": {0x8b, 2, 18, 0xf5, 0xf4, 0x81, 0, 1, 1, 1, 1, 1, 0x80},
	} {
		t.Run(name, func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.Access, capacity.RegistryVersion = AccessForward, 3
			r, h, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Feed(slices.Concat([]byte{0x87, 1, 2, 3, 1, 0x81, 1, 0x81, 1, 0x81, 1}, item), h); err != nil {
				t.Fatal(err)
			}
			first := r.view
			if first == nil {
				t.Fatal("no prefix result is held")
			}
			// Decisions start one horizon after the first item and must keep the view.
			if _, err := r.Feed(bytes.Repeat(item, (resyncMax+64)/len(item)+1), h); err != nil {
				t.Fatal(err)
			}
			if r.view != first {
				t.Fatal("the held items were read again")
			}
			if n := len(first.decisions.starts); n > resyncMax/len(item)+2 {
				t.Fatalf("%d held items, want at most the horizon", n)
			}
		})
	}
}
