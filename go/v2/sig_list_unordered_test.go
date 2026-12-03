// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// TestSigListUnorderedIsDerivedFromAWrittenFrame rebuilds P6/sig-list-unordered.bin. The writer
// writes the three composite signatures of P6/sig-list-order.bin in ascending bytewise order.
// Exchanging the records for A and B preserves their signatures and violates the list order.
func TestSigListUnorderedIsDerivedFromAWrittenFrame(t *testing.T) {
	stored := vectorBytes(t, "sig-list-unordered.bin")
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
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.AppendSignedWith(frames[0].frameType, frames[0].content, frames[0].payload, keyA, keyB, composite); err != nil {
		t.Fatal(err)
	}
	ordered := writer.Bytes()

	recordA := fixtureRecord(t, ordered, keyA)
	recordB := fixtureRecord(t, ordered, keyB)
	if len(recordA) != len(recordB) {
		t.Fatalf("the composite records differ in length: %d and %d", len(recordA), len(recordB))
	}
	positionA := occurrenceOnce(t, ordered, recordA)
	positionB := occurrenceOnce(t, ordered, recordB)
	unordered := bytes.Clone(ordered)
	copy(unordered[positionA:positionA+len(recordA)], recordB)
	copy(unordered[positionB:positionB+len(recordB)], recordA)
	if !bytes.Equal(unordered, stored) {
		t.Fatalf("the derived file differs from the stored one:\n got % x\nwant % x", unordered, stored)
	}
}

// fixtureRecord returns the encoded signature record of key within data: its prefix and its
// composite signature value, as written by the signer.
func fixtureRecord(t *testing.T, data []byte, key SigningKey) []byte {
	t.Helper()
	keyID := KeyIdentifier(key.Algorithm(), key.PublicKey())
	prefix := signatureRecordPrefix(keyID)
	return append(bytes.Clone(prefix), signatureValueAfter(t, data, prefix)...)
}

// occurrenceOnce returns the offset of the only occurrence of pattern in data, failing the test
// unless there is exactly one.
func occurrenceOnce(t *testing.T, data, pattern []byte) int {
	t.Helper()
	if count := bytes.Count(data, pattern); count != 1 {
		t.Fatalf("the pattern occurs %d times, want once", count)
	}
	return bytes.Index(data, pattern)
}
