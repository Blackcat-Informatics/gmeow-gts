// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"testing"
)

// signatureRecordPrefix returns the encoding of a signature record up to its value: the array
// head, the composite algorithm and key identifier, followed by the signature byte-string head.
func signatureRecordPrefix(keyID Digest) []byte {
	out := arrayHead(3)
	out = appendUint(out, CompositeAlgorithm)
	out = appendBytes(out, keyID[:])
	return appendHead(out, 2, compositeValueLength)
}

// replaceOnce returns data with its single occurrence of old replaced by new. It fails the test
// unless old occurs exactly once, so an input whose layout has changed is refused.
func replaceOnce(t *testing.T, data, old, replacement []byte) []byte {
	t.Helper()
	if count := bytes.Count(data, old); count != 1 {
		t.Fatalf("the pattern occurs %d times, want once", count)
	}
	return bytes.Replace(data, old, replacement, 1)
}

// TestCovNotValidIsWrittenWithLayout rebuilds P6/cov-not-valid.bin. The frame is written by the
// writer, signed by composite keys A and B; both signature values are then
// byte-edited into the stored values, which are not signatures: the first is zero, and the
// second holds 00..3f, which the reader refuses as a non-canonical scalar. The identifiers do
// not depend on signature values, so the edit changes no other byte. The test checks the item
// layout of the edited bytes against the stored file, not byte equality.
func TestCovNotValidIsWrittenWithLayout(t *testing.T) {
	stored := vectorBytes(t, "cov-not-valid.bin")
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
	idB := KeyIdentifier(CompositeAlgorithm, keyB.PublicKey())
	signedA := signatureValueAfter(t, written, signatureRecordPrefix(idA))
	signedB := signatureValueAfter(t, written, signatureRecordPrefix(idB))

	edited := replaceOnce(t, written, append(signatureRecordPrefix(idA), signedA...), append(signatureRecordPrefix(idA), append(bytes.Clone(signedA[:mldsa65ValueLength]), make([]byte, 64)...)...))
	second := make([]byte, 64)
	for i := range second {
		second[i] = byte(i)
	}
	edited = replaceOnce(t, edited, append(signatureRecordPrefix(idB), signedB...), append(signatureRecordPrefix(idB), append(bytes.Clone(signedB[:mldsa65ValueLength]), second...)...))
	requireFixtureLayout(t, edited, stored)
}

// recoveredKeys returns the deterministic composite fixture signers A and B.
func recoveredKeys() (CompositeKey, CompositeKey) {
	seed03ea := make([]byte, ed25519.SeedSize)
	seed0b79 := make([]byte, ed25519.SeedSize)
	for i := range seed03ea {
		seed03ea[i] = byte(0x20 + i)
		seed0b79[i] = byte(i)
	}
	return fixtureKey(seed03ea), fixtureKey(seed0b79)
}

// signatureValueAfter returns the composite signature value that follows prefix in data, failing the test
// unless prefix occurs exactly once.
func signatureValueAfter(t *testing.T, data, prefix []byte) []byte {
	t.Helper()
	if count := bytes.Count(data, prefix); count != 1 {
		t.Fatalf("the signature record occurs %d times, want once", count)
	}
	start := bytes.Index(data, prefix) + len(prefix)
	return data[start : start+compositeValueLength]
}

// fixtureKey reproduces the deterministic composite key assigned to a corpus identity.
func fixtureKey(seed []byte) CompositeKey {
	legacy := ed25519.NewKeyFromSeed(seed)
	id := KeyIdentifier(1, legacy.Public().(ed25519.PublicKey))
	input := append([]byte("gts2 fixture composite signer\x00"), id[:]...)
	derived := sha512.Sum512(input)
	key, err := NewDeterministicCompositeKey(derived[:])
	if err != nil {
		panic(err)
	}
	return key
}
