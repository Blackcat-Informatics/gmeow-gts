// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// TestSigListOrderIsWrittenByteForByte rebuilds P6/sig-list-order.bin: one blob frame whose
// signature list holds three records from independent composite keys. The writer sorts the records into ascending bytewise order
// (P6-52), so the order in which the keys are passed must not change the bytes. The test writes
// the frame twice, with the keys in two arrival orders, and both writes must equal the stored file.
func TestSigListOrderIsWrittenByteForByte(t *testing.T) {
	stored := vectorBytes(t, "sig-list-order.bin")
	frames := storedFrames(t, stored)
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	keyA, keyB := recoveredKeys()
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	composite, err := NewDeterministicCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	orders := map[string][]SigningKey{
		"B, A, C": {keyB, keyA, composite},
		"C, A, B": {composite, keyA, keyB},
	}
	for name, keys := range orders {
		t.Run(name, func(t *testing.T) {
			writer, err := NewSegmentWriter(SegmentOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.AppendSignedWith(frames[0].frameType, frames[0].content, frames[0].payload, keys...); err != nil {
				t.Fatal(err)
			}
			if got := writer.Bytes(); !bytes.Equal(got, stored) {
				t.Fatalf("the written segment differs from the stored file:\n got % x\nwant % x", got, stored)
			}
		})
	}
}
