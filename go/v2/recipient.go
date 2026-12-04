// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/hpke"
	"crypto/subtle"
	"slices"
)

// P8 section 4.4 diagnoses caller key input independently of the file.
const (
	DuplicateSegmentKey   Reason = "duplicate_segment_key"
	DuplicateRecipientKey Reason = "duplicate_recipient_key"
	RecipientKeyMismatch  Reason = "recipient_key_mismatch"
)

// XWingSuite is the HPKE base mode key-wrap suite registered by P8 section 9.1.
const XWingSuite = 1

// RecipientIssue is the first rule of P8 section 9.3 that rejects a wrapper.
type RecipientIssue struct {
	Index  int
	Reason Reason
}

// KeyResolutionStatus is the outcome of resolving one segment key under P8 section 9.4.
type KeyResolutionStatus string

// Resolution yields one usable key, no candidate, or conflicting candidates.
const (
	KeyHeld     KeyResolutionStatus = "held"
	KeyNotHeld  KeyResolutionStatus = "segment_key_not_held"
	KeyConflict KeyResolutionStatus = "key_conflict"
)

// KeyResolution records the outcome at the first sealed frame under an entry.
// UnwrapFailures counts attempted wraps that failed. SealedFrames is the count
// of frames under the entry for a segment_key_not_held finding.
type KeyResolution struct {
	Status         KeyResolutionStatus
	UnwrapFailures uint64
	SealedFrames   uint64
}

type sealKeys struct {
	direct     map[[32]byte][32]byte
	recipients map[[32]byte]hpke.PrivateKey
}

// admitSealing validates direct inputs, then scans and orders the recipient
// list. A duplicate or unknown suite is refused before deriving a public key.
func (w *wireSignatureBudget) admitSealing(in SealingInput) (sealKeys, *SealingInputRefused) {
	var keys sealKeys
	if !w.admitFixed(len(in.SegmentKeys), 69) {
		return keys, nil
	}
	var refused *SealingInputRefused
	keys.direct, refused = in.segmentKeyIndex()
	if refused != nil {
		return keys, refused
	}
	initial := w.remaining
	for i := range in.RecipientKeys {
		// One array head, two bytes32 items, and the suite's uint head.
		size := uint64(69 + len(cborHead(0, in.RecipientKeys[i].Suite)))
		if !w.debit(StageKeyInput, 1+blocksOfEight(size), true) {
			return keys, nil
		}
	}
	if !w.orderInput(len(in.RecipientKeys), initial) || len(in.RecipientKeys) == 0 {
		return keys, nil
	}
	keys.recipients = make(map[[32]byte]hpke.PrivateKey, len(in.RecipientKeys))
	for i, recipient := range in.RecipientKeys {
		if recipient.Suite != XWingSuite {
			return keys, &SealingInputRefused{Reason: RecipientKeyMismatch, Index: i}
		}
		if _, duplicate := keys.recipients[recipient.RecipientKeyID]; duplicate {
			return keys, &SealingInputRefused{Reason: DuplicateRecipientKey, Index: i}
		}
		if !w.debit(StageKeyInput, 64+blocksOfEight(uint64(len(recipient.Seed))), true) {
			return keys, nil
		}
		private, err := hpke.MLKEM768X25519().NewPrivateKey(recipient.Seed[:])
		if err != nil {
			return keys, &SealingInputRefused{Reason: RecipientKeyMismatch, Index: i}
		}
		publicKey := appendBytes(appendUint(arrayHead(2), recipient.Suite), private.PublicKey().Bytes())
		if hash("gts2 recipient key id", publicKey) != recipient.RecipientKeyID {
			return keys, &SealingInputRefused{Reason: RecipientKeyMismatch, Index: i}
		}
		keys.recipients[recipient.RecipientKeyID] = private
	}
	return keys, nil
}

// resolve tries every admitted held wrapper, even after finding one candidate
// or a conflict. Secret results live only in the read's segment-local key table.
func (entry *keyEntry) resolve(opener Digest, keys sealKeys, work *wireSignatureBudget) KeyResolution {
	result := KeyResolution{Status: KeyNotHeld}
	entry.resolved = true
	if entry.cipher != sealingCipher {
		return result
	}
	entry.key, entry.held = keys.direct[entry.id]
	for _, recipient := range entry.recipients {
		private, held := keys.recipients[recipient.id]
		if !held {
			continue
		}
		if !work.debit(StageKeyResolution, 32+blocksOfEight(uint64(len(recipient.wrapped))), true) {
			return result
		}
		info := appendBytes(arrayHead(4), opener[:])
		info = appendUint(info, recipient.suite)
		info = appendBytes(info, recipient.id[:])
		info = appendBytes(info, entry.id[:])
		ciphertext := append(slices.Clone(recipient.encapsulation), recipient.wrapped...)
		unwrapped, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ciphertext)
		if err != nil || len(unwrapped) != len(entry.key) {
			result.UnwrapFailures++
			continue
		}
		candidate := [32]byte(unwrapped)
		if entry.held && subtle.ConstantTimeCompare(entry.key[:], candidate[:]) != 1 {
			result.Status = KeyConflict
		}
		entry.held, entry.key = true, candidate
	}
	if result.Status == KeyConflict {
		entry.held, entry.key = false, [32]byte{}
	} else if entry.held {
		result.Status = KeyHeld
	}
	return result
}
