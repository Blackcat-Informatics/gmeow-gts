// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"testing"
)

// TestSigListIndependenceIsWrittenWithLayout rebuilds P6/sig-list-independence.bin. The frame is
// signed by the writer with composite keys A and B. The first signature value
// is then byte-edited to 64 zero bytes, which is not a signature. The second is the writer's
// valid signature, so one result is invalid beside one valid result: each is judged as if alone. The test checks the item layout of the edited bytes against the
// stored file, not byte equality.
func TestSigListIndependenceIsWrittenWithLayout(t *testing.T) {
	stored := vectorBytes(t, "sig-list-independence.bin")
	frames := storedFrames(t, stored)
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	keyA, keyB := recoveredKeys()
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	frame := frames[0]
	if _, err := writer.AppendSignedWith(frame.frameType, frame.content, frame.payload, keyA, keyB); err != nil {
		t.Fatal(err)
	}
	written := writer.Bytes()

	idA := KeyIdentifier(CompositeAlgorithm, keyA.PublicKey())
	signedA := signatureValueAfter(t, written, signatureRecordPrefix(idA))
	edited := replaceOnce(t, written, append(signatureRecordPrefix(idA), signedA...), append(signatureRecordPrefix(idA), append(bytes.Clone(signedA[:mldsa65ValueLength]), make([]byte, 64)...)...))
	requireFixtureLayout(t, edited, stored)
}
