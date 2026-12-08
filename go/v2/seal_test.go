// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func spacedHex(t *testing.T, text string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// The sealed frame of P8 section 13.4: the key schedule of 13.1, the associated
// data of 13.3, the padded plaintext P and the ciphertext C.
func sealedExample(t *testing.T) (aead, nonce, associated, plaintext, ciphertext []byte) {
	t.Helper()
	aead = spacedHex(t, "da2d6ab179deb700f11d6eb37ce9d9d0edf01cd46ca20f81d16975092e93e73f")
	nonce = spacedHex(t, "8d39c97fe3fff6d6cb75694d")
	associated = spacedHex(t, `8558203cf2458070a868d293d9daf5266129e819988dd9d36f2f615c87e58a03
		b637355820111111111111111111111111111111111111111111111111111111
		11111111114666696c652d310001`)
	plaintext = spacedHex(t, `8609820103182c58206866ca18c1bb3dede76969e9116f7feb78cd87e31d0758
		c71b8f6e30499a34568101582c82818301815820fd333553fcd5a9a21f2f02d8
		975a121d076261ab21681b642bd99ce82fb597ab034361626300000000000000`)
	ciphertext = spacedHex(t, `4d8061d22b2b99f41f372d1b76b9ac35d78ed7a428de87ca60a3efd529463149
		2d6d8b77b6ffccaad9fb802cafd620537c482c99b53ca5178a7c1685f7f6d41f
		f09f38d67913b4c782b91320718c5d92d927069d6bee5b02e50569a0ebed3b4d
		6f9df0b7c28ecb19c1a99a1f6d2a754b`)
	return aead, nonce, associated, plaintext, ciphertext
}

// TestKeyScheduleOpensTheSealedExample protects the key schedule of P8 section 5
// and the cipher against the worked example of 13.1 and 13.4: the schedule
// gives K_aead and K_commit, and the ciphertext opens to P. A flipped byte of
// the ciphertext or of the associated data does not open.
func TestKeyScheduleOpensTheSealedExample(t *testing.T) {
	var segmentKey [32]byte
	for i := range segmentKey {
		segmentKey[i] = byte(i)
	}
	derivedAEAD, derivedCommit := keySchedule(segmentKey)
	aead, nonce, associated, plaintext, ciphertext := sealedExample(t)
	if !bytes.Equal(derivedAEAD, aead) {
		t.Fatalf("K_aead %x", derivedAEAD)
	}
	if want := "0369b8f733f62e5debdac14665f5faa8530d24e5de5abdac5e8c40db2e909c89"; hex.EncodeToString(derivedCommit) != want {
		t.Fatalf("K_commit %x", derivedCommit)
	}
	opened, err := gcmSIVOpen(aead, nonce, associated, ciphertext)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("the example does not open: %v", err)
	}
	flipped := bytes.Clone(ciphertext)
	flipped[7] ^= 1
	if _, err := gcmSIVOpen(aead, nonce, associated, flipped); err == nil {
		t.Fatal("a changed ciphertext opened")
	}
	changed := bytes.Clone(associated)
	changed[len(changed)-1] ^= 1
	if _, err := gcmSIVOpen(aead, nonce, changed, ciphertext); err == nil {
		t.Fatal("changed associated data opened")
	}
}

// TestPadmeLengths protects the padded lengths of P8 section 6.5.
func TestPadmeLengths(t *testing.T) {
	for n, want := range map[uint64]uint64{0: 0, 1: 1, 2: 2, 82: 88, 89: 96, 100: 104, 129: 144, 1000: 1024, 1 << 27: 1 << 27} {
		if got := padme(n); got != want {
			t.Errorf("padme(%d) = %d, want %d", n, got, want)
		}
	}
}

// TestSealedSuppressNeedsItsKey protects P8 section 7.2 as check 7 uses it: an
// inner suppress frame counts only when the sealed frame opens. With the right
// segment key the unsigned sealed frame of evidence-suppress-sealed gives one
// unauthenticated suppress frame; with no key, or a key that fails the AEAD, it
// gives none; a sealing input that lists a key twice is refused.
func TestSealedSuppressNeedsItsKey(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "PF-evidence", "evidence-suppress-sealed.bin"))
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	for i := range id {
		id[i] = 0x11
	}
	var key, other [32]byte
	for i := range key {
		key[i], other[i] = byte(i), byte(i+1)
	}
	count := func(sealing SealingInput) uint64 {
		t.Helper()
		findings, err := ReadWith(data, DefaultReadCapacity(), ReadInputs{Sealing: sealing}).CheckEvidence()
		if err != nil {
			t.Fatal(err)
		}
		for _, finding := range findings {
			if finding.Check == EvidenceSuppressUnauthenticated {
				return *finding.Count
			}
		}
		return 0
	}
	if got := count(SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: key}}}); got != 1 {
		t.Errorf("with the key: %d unauthenticated suppress frames, want 1", got)
	}
	if got := count(SealingInput{}); got != 0 {
		t.Errorf("with no key: %d, want 0", got)
	}
	if got := count(SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: other}}}); got != 0 {
		t.Errorf("with a wrong key: %d, want 0", got)
	}
	duplicated := SealingInput{SegmentKeys: []SegmentKey{{KeyID: id, Key: key}, {KeyID: id, Key: key}}}
	var refused *SealingInputRefused
	_, err = ReadWith(data, DefaultReadCapacity(), ReadInputs{Sealing: duplicated}).CheckEvidence()
	if !errors.As(err, &refused) || refused.Reason != "duplicate_segment_key" || refused.Index != 1 {
		t.Errorf("a duplicate segment key gave %v", err)
	}
}
