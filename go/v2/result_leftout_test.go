// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"os"
	"testing"
)

// The bytes before the first accepted resync item count once in left_out, as a damaged
// region or as a torn tail, in a whole read and in a forward read (P1-102, P7-79).
func TestBytesBeforeFirstResyncItemAreLeftOutOnce(t *testing.T) {
	for _, name := range []string{"resync-first-byte-foreign", "resync-first-item-torn"} {
		t.Run(name, func(t *testing.T) {
			whole, err := os.ReadFile("../../vectors/v2/P1/" + name + ".whole.bin")
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := ReadWhole(t.Context(), whole, DefaultReadCapacity(), ReadInputs{})
			if err != nil {
				t.Fatal(err)
			}
			if result.File.LeftOut != 1 {
				t.Errorf("whole read: left_out %d, want 1", result.File.LeftOut)
			}
			data, err := os.ReadFile("../../vectors/v2/P1/" + name + ".forward.bin")
			if err != nil {
				t.Fatal(err)
			}
			capacity := DefaultReadCapacity()
			capacity.Access = AccessForward
			reader, history, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
			if err != nil {
				t.Fatal(err)
			}
			for at := range data {
				if _, err := reader.Feed(data[at:at+1], history); err != nil {
					t.Fatal(err)
				}
			}
			point, err := reader.Point(true, history)
			if err != nil {
				t.Fatal(err)
			}
			if got := point.Result.File.LeftOut; got != 1 {
				t.Errorf("forward read: left_out %d, want 1", got)
			}
		})
	}
}
