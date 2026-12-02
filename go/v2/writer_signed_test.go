// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

// TestEd25519HonestIsWrittenByteForByte rebuilds the corpus file P6/ed25519-honest.bin: its
// header, its blob frame and its commit signed with the key of seed 00..1f. The writer's bytes
// must equal the stored file, which the verifier also accepts.
func TestEd25519HonestIsWrittenByteForByte(t *testing.T) {
	stored := vectorBytes(t, "ed25519-honest.bin")
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)

	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const headerLength = 11
	frame := stored[headerLength:]
	if frame[0] != 0x8b || frame[1] != 2 {
		t.Fatalf("the blob frame does not start at the header end: % x", frame[:2])
	}
	// The blob frame: 8b 02, type, critical, transparent, content, decoded length, payload digest,
	// storage [1], payload, identifier, signatures.
	position := 2 + 3
	contentEnd, reason := itemEnd(frame, position)
	if reason != "" {
		t.Fatalf("content: %s", reason)
	}
	content := frame[position:contentEnd]
	position = contentEnd + 1 // decoded length: one byte, the payload length of two
	digestEnd, reason := itemEnd(frame, position)
	if reason != "" {
		t.Fatalf("payload digest: %s", reason)
	}
	position = digestEnd + 2 // storage [1]
	if frame[position] != 0x42 {
		t.Fatalf("the payload is not a two byte string: % x", frame[position])
	}
	payload := frame[position+1 : position+3]
	if _, err := writer.Append(9, content, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CommitSigned(key); err != nil {
		t.Fatal(err)
	}
	got := writer.Bytes()
	if !bytes.Equal(got, stored) {
		t.Fatalf("the written segment differs from the stored file:\n got % x\nwant % x", got, stored)
	}
	for _, name := range honestSegmentFiles {
		if !bytes.Equal(got, vectorBytes(t, name)) {
			t.Errorf("P6/%s is not the written honest segment", name)
		}
	}
}

// honestSegmentFiles are the P6 input files that hold the honest segment of
// TestEd25519HonestIsWrittenByteForByte unchanged. Their cases read it with other declared
// inputs, such as the held and trusted keys, or check another value of it; auth-commit-valid
// repeats the read of ed25519-honest.
var honestSegmentFiles = []string{
	"auth-all.bin",
	"auth-commit-valid.bin",
	"auth-untrusted.bin",
	"cov-simple.bin",
	"ed25519-honest-reproduce.bin",
	"key-held-not-trusted.bin",
	"key-held-order.bin",
	"key-mismatch-algorithm.bin",
	"key-mismatch-bytes.bin",
	"key-mismatch-two-entries.bin",
	"key-trusted-not-held.bin",
	"proc-key-mismatch.bin",
	"proc-key-not-held.bin",
	"proc-trust-not-status.bin",
}

// TestAppendSignedRefusesATransparentFrame: a transparent frame carries no signature (P6-3), so
// the writer refuses to sign one and writes nothing.
func TestAppendSignedRefusesATransparentFrame(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	before := writer.Bytes()
	if _, err := writer.AppendSigned(parityType, nil, nil, key); err == nil || !strings.Contains(err.Error(), "P6-3") {
		t.Fatalf("a transparent frame was not refused by P6-3: %v", err)
	}
	if !bytes.Equal(writer.Bytes(), before) {
		t.Fatal("a refused transparent frame changed the segment")
	}
}

// TestSignaturesOfTwoKeysAreWrittenInOneOrder: the records of two keys are written in ascending
// bytewise order of their encodings (P6-52), whatever order the caller gives the keys.
func TestSignaturesOfTwoKeysAreWrittenInOneOrder(t *testing.T) {
	first := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	second := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, ed25519.SeedSize))
	// A blob content record: [digest of its unit, [1]].
	content := append(append([]byte{0x82, 0x58, 0x20}, bytes.Repeat([]byte{0x07}, 32)...), 0x81, 0x01)
	payload := []byte("ab")
	written := func(keys ...ed25519.PrivateKey) []byte {
		writer, err := NewSegmentWriter(SegmentOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.AppendSigned(9, content, payload, keys...); err != nil {
			t.Fatal(err)
		}
		return writer.Bytes()
	}
	if forward, reverse := written(first, second), written(second, first); !bytes.Equal(forward, reverse) {
		t.Fatalf("the signature order follows the key order:\n%x\n%x", forward, reverse)
	}
}

// TestCompositePublicKeyIsACopy: changing the bytes that PublicKey returns does not change the
// key: a second call returns the original bytes.
func TestCompositePublicKeyIsACopy(t *testing.T) {
	key, err := NewCompositeKey(bytes.Repeat([]byte{0x05}, 64))
	if err != nil {
		t.Fatal(err)
	}
	first := key.PublicKey()
	want := bytes.Clone(first)
	first[0] ^= 0xff
	if !bytes.Equal(key.PublicKey(), want) {
		t.Fatal("changing the returned public key changed the key")
	}
}

// TestCompositeSigningIsHedgedByDefault: the production constructor makes two different valid
// signatures of one subject. The explicit deterministic constructor reproduces one value.
func TestCompositeSigningIsHedgedByDefault(t *testing.T) {
	seed := bytes.Repeat([]byte{0x05}, 64)
	key, err := NewCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	deterministic, err := NewDeterministicCompositeKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	record := SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: KeyIdentifier(CompositeAlgorithm, key.PublicKey())}
	message := SignedMessage(record, Digest{}, Digest{})
	first, err := key.sign(message[:])
	if err != nil {
		t.Fatal(err)
	}
	second, err := key.sign(message[:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("the default composite signatures are equal")
	}
	held := []HeldKey{{KeyID: record.KeyID, Algorithm: record.Algorithm, PublicKey: key.PublicKey()}}
	for i, value := range [][]byte{first, second} {
		record.Value = value
		if result := VerifySignature(record, Digest{}, Digest{}, held); result.Status != SignatureValid {
			t.Fatalf("hedged signature %d: %s %s", i, result.Status, result.Reason)
		}
	}
	left, err := deterministic.sign(message[:])
	if err != nil {
		t.Fatal(err)
	}
	right, err := deterministic.sign(message[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Fatal("the explicit deterministic signatures differ")
	}
}

type failingSigningKey struct{}

func (failingSigningKey) Algorithm() uint64 { return CompositeAlgorithm }
func (failingSigningKey) PublicKey() []byte { return make([]byte, 1984) }
func (failingSigningKey) check() error      { return nil }
func (failingSigningKey) sign([]byte) ([]byte, error) {
	return nil, errors.New("random source failed")
}

// TestWriterBoundarySigningFailureWritesNothing: a signing failure returned by a key is returned
// to the caller and never retried through another signing mode. crypto/mldsa owns its random
// source internally, so this test exercises the writer boundary rather than replacing that source.
func TestWriterBoundarySigningFailureWritesNothing(t *testing.T) {
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	content := append(append([]byte{0x82, 0x58, 0x20}, bytes.Repeat([]byte{0x07}, 32)...), 0x81, 0x01)
	if _, err := writer.Append(9, content, []byte("ab")); err != nil {
		t.Fatal(err)
	}
	before := writer.Bytes()
	if _, err := writer.CommitSignedWith(failingSigningKey{}); err == nil || !strings.Contains(err.Error(), "random source failed") {
		t.Fatalf("the signing failure was not returned: %v", err)
	}
	if !bytes.Equal(writer.Bytes(), before) {
		t.Fatal("a signing failure changed the segment")
	}
}

// TestZeroValueKeysAreRefusedNotPanicked: a zero-value or nil key holds no private key, so the
// writer returns an error and writes nothing.
func TestZeroValueKeysAreRefusedNotPanicked(t *testing.T) {
	for name, key := range map[string]SigningKey{
		"nil":                nil,
		"zero ed25519 key":   Ed25519Key{},
		"zero composite key": CompositeKey{},
	} {
		t.Run(name, func(t *testing.T) {
			writer, err := NewSegmentWriter(SegmentOptions{})
			if err != nil {
				t.Fatal(err)
			}
			before := writer.Bytes()
			if _, err := writer.AppendSignedWith(9, nil, nil, key); err == nil {
				t.Fatal("the key was accepted")
			}
			if !bytes.Equal(writer.Bytes(), before) {
				t.Fatal("a refused key changed the segment")
			}
		})
	}
}
