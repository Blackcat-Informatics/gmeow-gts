// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"os"
	"path/filepath"
	"testing"
)

// The limits of an honoured hostile mark of the scope judge each frame of the scope after
// the capacity step, against their own totals, and refuse it as a capacity refusal does
// (P7 section 2.1). The limits are those of a reader that honours marks; the capacity
// admits the frame, which has 500 decoded and 619 stored octets.
func TestHostileScopeLimitsJudgeTheFramesOfTheScope(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(corpusDirectory, "P7", "marks-hostile-scope.honoured.bin"))
	if err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	admitted := Limits{
		StoredBytesPerFrame: 1 << 20, DecodedBytesPerFrame: 1 << 20, DecodedBytesPerRead: 1 << 20,
		LabelledLines: 1 << 20, LabellingUnits: 1 << 20, RebuiltBytesPerRead: 1 << 20,
		FormedBytesPerRead: 1 << 20, LabelledBytesPerRead: 1 << 20,
	}
	tests := []struct {
		name   string
		limits func(*Limits)
		reason Reason
		count  uint64
	}{
		{"limits admit the frame", func(*Limits) {}, "", 0},
		{"decoded size", func(l *Limits) { l.DecodedBytesPerFrame = 499 }, DecodedSize, 500},
		{"stored size", func(l *Limits) { l.StoredBytesPerFrame = 10 }, StoredSize, 0},
		{"total of the scope", func(l *Limits) { l.DecodedBytesPerRead = 499 }, TotalDecoded, 500},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limits := admitted
			test.limits(&limits)
			wire := ReadWith(data, capacity, ReadInputs{Marks: &limits})
			frame := wire.Segments[0].Items[1].Frame
			if test.reason == "" {
				if frame.Payload.State != Verified {
					t.Fatalf("payload %v, want verified", frame.Payload)
				}
				return
			}
			if frame.Payload.State != Unchecked || frame.Payload.Reason != test.reason || frame.Payload.Decoded != nil {
				t.Fatalf("payload %+v, want unchecked with %s", frame.Payload, test.reason)
			}
			if test.count != 0 && frame.Payload.Count != test.count {
				t.Fatalf("count %d, want %d", frame.Payload.Count, test.count)
			}
			if without := ReadWith(data, capacity, ReadInputs{}); without.Segments[0].Items[1].Frame.Payload.State != Verified {
				t.Fatalf("a reader that honours no mark refused the frame")
			}
		})
	}
}
