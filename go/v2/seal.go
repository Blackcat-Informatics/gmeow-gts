// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"math/bits"
)

const (
	suppressType = 7
	keysType     = 17
	sealedType   = 18

	// sealingCipher is aes256_gcm_siv, the one sealing cipher of registry
	// version 2 (P8 section 3.2).
	sealingCipher = 1
	// maxKeyContext is max_key_context (P8 section 7.1).
	maxKeyContext = 64
	// sealedMembersInner is the highest sealed_inner_type of registry version 2.
	sealedMembersInner = 10
	// maxSealedPlaintext is max_sealed_plaintext (P8 section 7.1).
	maxSealedPlaintext = 1 << 27
	// maxFailedOpenings is max_failed_openings (P8 section 7.1).
	maxFailedOpenings = 1 << 10
	gcmSIVTagLength   = 16
)

// SegmentKey is an entry of the segment_keys list of a sealing input (P8
// section 4.4): the key identifier a key entry names and its segment key.
type SegmentKey struct {
	KeyID [32]byte
	Key   [32]byte
}

// SealingInput is the reader's key input for sealing (P8 section 4.4): the
// segment keys it holds directly and the recipient keys, in seed form, that
// unwrap a segment key from a recipient entry (P8 section 9).
type SealingInput struct {
	SegmentKeys   []SegmentKey
	RecipientKeys []RecipientKey
}

// RecipientKey is an entry of the recipient_keys list of a sealing input (P8
// sections 4.4 and 9.1): a recipient decapsulation key held as its 32-byte
// X-Wing seed, with the identifier that its public key must derive.
type RecipientKey struct {
	Suite          uint64
	RecipientKeyID [32]byte
	Seed           [32]byte
}

// SealingInputRefused is the typed refusal of a sealing input (P8 section 4.4): the
// reason and the zero-based index of the first entry that breaks a rule.
type SealingInputRefused struct {
	Reason string
	Index  int
}

func (e *SealingInputRefused) Error() string {
	return fmt.Sprintf("sealing input refused: %s at index %d", e.Reason, e.Index)
}

// refusal applies the first rule of P8 section 4.4: no two entries of SegmentKeys
// have one key identifier. It returns the refusal at the first entry that repeats
// an earlier one, in caller order.
func (in SealingInput) refusal() *SealingInputRefused {
	seen := make(map[[32]byte]bool, len(in.SegmentKeys))
	for index, entry := range in.SegmentKeys {
		if seen[entry.KeyID] {
			return &SealingInputRefused{Reason: "duplicate_segment_key", Index: index}
		}
		seen[entry.KeyID] = true
	}
	return nil
}

// Validate returns the *SealingInputRefused of the input, or nil when the input
// is valid (P8 section 4.4). It makes no debit: a read validates its input
// under the tag-9 schedule of P7 section 2.2.
func (in SealingInput) Validate() error {
	work := newWorkBudget(DefaultReadCapacity(), nil)
	if _, stop, refused := work.takeSealingInput(in); stop != nil {
		return stop
	} else if refused != nil {
		return refused
	}
	return nil
}

func (in SealingInput) segmentKey(id [32]byte) (key [32]byte, held bool) {
	for _, entry := range in.SegmentKeys {
		if entry.KeyID == id {
			return entry.Key, true
		}
	}
	return key, false
}

// keyEntry is an entry of the key table of a segment (P8 section 4.3).
type keyEntry struct {
	id         [32]byte
	cipher     uint64
	context    []byte
	recipients []recipientEntry
}

// resolution is the segment key of a key entry (P8 section 9.4): held is false
// when the entry has no candidate or its candidates conflict.
type resolution struct {
	key  [32]byte
	held bool
	// unwrapFailures is the number of admitted recipient entries that were tried
	// and did not unwrap; conflict is true when two candidates differ.
	unwrapFailures int
	conflict       bool
}

// recipientEntry is a recipient entry that its keys frame admits (P8 section 9.3):
// the entry names the key entry its frame adds as its target.
type recipientEntry struct {
	suite          uint64
	recipientKeyID [32]byte
	encapsulation  []byte
	wrapped        []byte
}

// keySchedule derives K_aead and K_commit from a segment key (P8 section 5).
func keySchedule(segmentKey [32]byte) (aead, commit []byte) {
	extract := hmac.New(sha256.New, make([]byte, 32))
	extract.Write(segmentKey[:])
	prk := extract.Sum(nil)
	expand := func(info []byte) []byte {
		mac := hmac.New(sha256.New, prk)
		mac.Write(info)
		mac.Write([]byte{1})
		return mac.Sum(nil)
	}
	return expand([]byte{0x82, 1, 1}), expand([]byte{0x82, 1, 2})
}

// padme is the padded length of n bytes (P8 section 6.5).
func padme(n uint64) uint64 {
	if n < 2 {
		return n
	}
	e := uint(bits.Len64(n) - 1)
	z := e - uint(bits.Len(e))
	return (n + 1<<z - 1) >> z << z
}

// decryptSealed runs steps 6 and 7 of P8 section 7.2: the cipher opens the
// ciphertext, and the commitment sv matches the associated data and the plaintext
// whole. It returns the reason of the first refusal, or zero with the plaintext.
func decryptSealed(aeadKey, commitKey, sv, associated, ciphertext []byte) ([]byte, FindingReason) {
	plaintext, err := gcmSIVOpen(aeadKey, sv[:12], associated, ciphertext)
	if err != nil {
		return nil, ReasonAEAD
	}
	mac := hmac.New(sha256.New, commitKey)
	mac.Write(associated)
	mac.Write(plaintext)
	if !hmac.Equal(mac.Sum(nil), sv) {
		return nil, ReasonCommitment
	}
	return plaintext, 0
}

// report adds a finding to the frame at item index i. With place, the finding is
// given the position, offset and length of the frame.
func (s Segment) report(i int, finding Finding, place bool) {
	item := s.Items[i]
	finding.Position = uintPointer(uint64(i))
	if place {
		finding.Offset, finding.Length = uintPointer(uint64(item.Offset)), uintPointer(uint64(item.End-item.Offset))
	}
	frame := item.Frame
	frame.Findings = append(frame.Findings, finding)
	sortFindings(frame.Findings)
}
