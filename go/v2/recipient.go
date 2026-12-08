// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/hpke"
	"slices"
)

const (
	// hpkeBaseXWing is the key_wrap_suite of registry version 2 (P8 section 9.1).
	hpkeBaseXWing = 1
	// wrapEncapsulationLength and wrapWrappedLength are the lengths that P8-48 fixes.
	wrapEncapsulationLength = 1120
	wrapWrappedLength       = 48
)

// recipientPair names a recipient key by its suite and identifier (P8 section 4.4).
type recipientPair struct {
	suite uint64
	id    [32]byte
}

func recipientKeyLength(key RecipientKey) uint64 {
	return 1 + headLength(key.Suite) + bytesLength(len(key.RecipientKeyID)) + bytesLength(len(key.Seed))
}

// recipientDecapsulationKey derives the decapsulation key of an X-Wing seed and the
// identifier of its public key, H_ctx("gts2 recipient key id", E([suite, public_key])).
func recipientDecapsulationKey(suite uint64, seed [32]byte) (hpke.PrivateKey, [32]byte, error) {
	private, err := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
	if err != nil {
		return nil, [32]byte{}, err
	}
	public := private.PublicKey().Bytes()
	return private, hash("gts2 recipient key id", appendBytes(appendUint(arrayHead(2), suite), public)), nil
}

// takeSealingInput runs the sealing part of the caller key-input schedule (P7 section
// 2.2, tag 9; P8 section 4.4): the segment keys are scanned and ordered, and the first
// repeated identifier ends the schedule with a refusal before the recipient keys are
// scanned. Each recipient key is then scanned and ordered, and traversed in caller
// order: a repeat is refused, and for any other entry the derivation of its public
// key is debited before it runs, then its identifier is judged against the one the
// caller gave.
func (w *workBudget) takeSealingInput(in SealingInput) (readKeys, *ReadStopped, *SealingInputRefused) {
	keys := readKeys{sealing: in}
	if stop := scanList(w, in.SegmentKeys, segmentKeyLength); stop != nil {
		return keys, stop, nil
	}
	if refused := in.refusal(); refused != nil {
		return keys, nil, refused
	}
	if stop := scanList(w, in.RecipientKeys, recipientKeyLength); stop != nil {
		return keys, stop, nil
	}
	keys.recipients = make(map[recipientPair]hpke.PrivateKey, len(in.RecipientKeys))
	for index, entry := range in.RecipientKeys {
		pair := recipientPair{entry.Suite, entry.RecipientKeyID}
		if _, repeated := keys.recipients[pair]; repeated {
			return keys, nil, &SealingInputRefused{Reason: "duplicate_recipient_key", Index: index}
		}
		if entry.Suite != hpkeBaseXWing {
			return keys, nil, &SealingInputRefused{Reason: "recipient_key_mismatch", Index: index}
		}
		if stop := w.debitCryptographic(StageKeyInputValidation, primitiveCharge(recipientKeyCharge, uint64(len(entry.Seed)))); stop != nil {
			return keys, stop, nil
		}
		private, id, err := recipientDecapsulationKey(entry.Suite, entry.Seed)
		if err != nil || id != entry.RecipientKeyID {
			return keys, nil, &SealingInputRefused{Reason: "recipient_key_mismatch", Index: index}
		}
		keys.recipients[pair] = private
	}
	return keys, nil, nil
}

// resolveSegmentKey resolves the segment key of a key entry by P8 section 9.4,
// once for the read: the segment key the sealing input lists for the entry is a
// candidate, and so is the unwrap of every admitted recipient entry whose
// recipient key the reader holds, in the order of entries, each debited at tag 1
// before the unwrap. A failed unwrap gives no candidate. It returns the key when
// exactly one distinct candidate stands, and no key for none or a conflict.
func (s Segment) resolveSegmentKey(entry keyEntry, keys readKeys, work *workBudget) (resolution, *ReadStopped) {
	var out resolution
	if entry.cipher != sealingCipher {
		return out, nil
	}
	candidates := make(map[[32]byte]bool, 1+len(entry.recipients))
	if direct, held := keys.sealing.segmentKey(entry.id); held {
		candidates[direct] = true
	}
	for _, recipient := range entry.recipients {
		private, held := keys.recipients[recipientPair{recipient.suite, recipient.recipientKeyID}]
		if !held {
			continue
		}
		if stop := work.debitCryptographic(StageSealedKeyResolution, primitiveCharge(unwrapCharge, uint64(len(recipient.wrapped)))); stop != nil {
			return out, stop
		}
		info := appendBytes(arrayHead(4), s.Opener.ID[:])
		info = appendUint(info, recipient.suite)
		info = appendBytes(info, recipient.recipientKeyID[:])
		info = appendBytes(info, entry.id[:])
		unwrapped, ok := unwrapSegmentKey(private, info, recipient)
		if !ok {
			out.unwrapFailures++
			continue
		}
		candidates[unwrapped] = true
	}
	out.conflict = len(candidates) > 1
	if len(candidates) == 1 {
		for candidate := range candidates {
			out.key, out.held = candidate, true
		}
	}
	return out, nil
}

// unwrapSegmentKey opens one recipient entry (P8 section 9.2): HPKE base mode with
// the entry's encapsulation, wrapped key and the info of the entry. A decapsulation
// or AEAD failure, or a key of another length, is a failure of the entry.
func unwrapSegmentKey(private hpke.PrivateKey, info []byte, recipient recipientEntry) ([32]byte, bool) {
	sealed := append(slices.Clone(recipient.encapsulation), recipient.wrapped...)
	unwrapped, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if err != nil || len(unwrapped) != 32 {
		return [32]byte{}, false
	}
	return [32]byte(unwrapped), true
}
