// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// TestSubjectOtherSegmentIsDerivedFromTwoWrittenSegments rebuilds P6/subject-other-segment.bin.
// The file is two segments. The first is a header, two ordinary frames and a commit signed by the
// key of seed 01..01; the writer writes it. A resync opener then begins the second segment at the
// offset where it lands, with lineage present (P1-85): its previous_head is the head of the first
// segment and its ordinal is 1. The second segment repeats the frames of the first with the same
// content and payloads. The writer writes those frames and an unsigned commit. The commit's
// signature list is then replaced by the list that the stored file holds, which is the signature
// of the first segment's commit: it is valid over that commit's identifier and invalid over the
// second segment's, so the edit is the case. The edit refuses an input whose last byte is not the
// empty signature list of the unsigned commit.
func TestSubjectOtherSegmentIsDerivedFromTwoWrittenSegments(t *testing.T) {
	stored := vectorBytes(t, "subject-other-segment.bin")
	headerEnd, reason := itemEnd(stored, 0)
	if reason != "" {
		t.Fatalf("header: %s", reason)
	}
	first, firstEnd := storedFramesFrom(t, stored, headerEnd)
	if len(first) != 3 {
		t.Fatalf("the first segment has %d frames, want 3", len(first))
	}
	resyncEnd, reason := itemEnd(stored, firstEnd)
	if reason != "" {
		t.Fatalf("resync: %s", reason)
	}
	second, secondEnd := storedFramesFrom(t, stored, resyncEnd)
	if len(second) != 3 || secondEnd != len(stored) {
		t.Fatalf("the second segment has %d frames ending at %d, want 3 ending at %d", len(second), secondEnd, len(stored))
	}
	signer := fixtureKey(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	writer := readerInputOpener(1)
	for _, frame := range first[:2] {
		if _, err := writer.Append(frame.frameType, frame.content, frame.payload); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.CommitSignedWith(signer); err != nil {
		t.Fatal(err)
	}
	if err := writer.resync(1); err != nil {
		t.Fatal(err)
	}
	for _, frame := range second[:2] {
		if _, err := writer.Append(frame.frameType, frame.content, frame.payload); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	written := writer.Bytes()
	if last := written[len(written)-1]; last != 0x80 {
		t.Fatalf("the segment does not end with the empty signature list of its unsigned commit: % x", last)
	}
	edited := append(bytes.Clone(written[:len(written)-1]), first[2].signatures...)
	if !bytes.Equal(edited, stored) {
		t.Fatalf("the derived file differs from the stored one:\n got % x\nwant % x", edited, stored)
	}
}

// TestResyncWritesTheStoredOpenerAtRegistry3 checks every byte of the opener that Resync
// writes. After the first segment of P6/subject-other-segment.bin, the stored resync opener
// declares registry version 1. The writer's opener is the stored one with the registry version
// set to 3 (P2-15) and the identifier that follows from that field. Its lineage and offset are
// therefore the stored ones.
func TestResyncWritesTheStoredOpenerAtRegistry3(t *testing.T) {
	stored := vectorBytes(t, "subject-other-segment.bin")
	headerEnd, reason := itemEnd(stored, 0)
	if reason != "" {
		t.Fatalf("header: %s", reason)
	}
	first, firstEnd := storedFramesFrom(t, stored, headerEnd)
	resyncEnd, reason := itemEnd(stored, firstEnd)
	if reason != "" {
		t.Fatalf("resync: %s", reason)
	}
	writer := readerInputOpener(1)
	for _, frame := range first[:2] {
		if _, err := writer.Append(frame.frameType, frame.content, frame.payload); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.CommitSignedWith(fixtureKey(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Resync(); err != nil {
		t.Fatal(err)
	}
	written := writer.Bytes()
	if len(written) != resyncEnd || !bytes.Equal(written[:firstEnd], stored[:firstEnd]) {
		t.Fatalf("the written prefix has %d bytes, want the %d stored bytes before and through the opener", len(written), resyncEnd)
	}
	// The opener is the array head 8b, ten fields, and the 32-byte identifier of those fields
	// under the head 8a. The registry version is the fourth field, after the two one-byte
	// fields and the 16-byte marker.
	want := bytes.Clone(stored[firstEnd:resyncEnd])
	const registryAt = 1 + 2 + 17
	fields := want[1 : len(want)-34]
	if want[registryAt] != 1 {
		t.Fatalf("the stored opener declares registry version %d, want 1", want[registryAt])
	}
	want[registryAt] = 3
	identifier := hash("gts2 header", append([]byte{0x8a}, fields...))
	copy(want[len(want)-32:], identifier[:])
	if got := written[firstEnd:]; !bytes.Equal(got, want) {
		t.Fatalf("the opener differs from the stored one at registry version 3:\n got % x\nwant % x", got, want)
	}
}
