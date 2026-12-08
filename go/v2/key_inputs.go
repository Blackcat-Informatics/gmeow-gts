// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/hpke"
	"math/bits"
	"slices"
)

// ReadInputs are the caller's typed inputs of a read other than its bytes and its
// capacity (P7 section 2.2, KEY INPUTS AND ACCESS MODE).
type ReadInputs struct {
	// TrustedKeys are the key identifiers the reader trusts (P6 section 3.3).
	TrustedKeys []Digest
	// HeldKeys are the public keys the reader verifies signatures with.
	HeldKeys []HeldKey
	// Sealing is the reader's key input for sealed frames (P8 section 4.4).
	Sealing SealingInput
	// RegistryVersion is the registry version the reader implements in full (P7
	// section 1.1). Zero means the newest this engine implements, version 2. A
	// reader of version 1 does not apply keys frames or open sealed frames.
	RegistryVersion uint64
	// Cancelled reports the caller's signal. It is observed immediately before
	// every debit and at every stage boundary of the read. Nil means no signal.
	Cancelled func() bool
	// Readers is the generations the reader claims to read (P7 section 5). Zero
	// means ReadersSecondOnly. Only BuildReadResult uses it.
	Readers ReadersClaim
	// Profiles are the profiles the reader implements, each with the number of its
	// checks that it runs (P7 section 1.1). Only BuildReadResult uses it: it runs the
	// checks 1 to that number of each profile that a segment declares, reports a
	// declared profile that is not listed as profile_not_checked, and writes the list
	// in ascending order of profile without repeats. ImplementedProfiles is the claim
	// of every check of every profile of this package.
	Profiles []ProfileChecks
	// Marks is the reader's own limits for hostile marks (P7 section 2.1); nil
	// honours no mark. Only BuildReadResult uses it.
	Marks *Limits
	// HoldsReferenceEncoder says that the reader holds the reference encoder of the
	// storage level (P7 section 5). Only the canonical check uses it. True is an error
	// (ErrReferenceEncoderUnavailable) in a build for which ReferenceEncoderHeld is false.
	HoldsReferenceEncoder bool
	// ReadFailure is a read of the input that fails: its bytes cannot be read
	// (P7 section 3.1). Nil means every byte can be read.
	ReadFailure *ReadFailure
}

// consistentKey names a held key whose identifier matches its public key.
type consistentKey struct {
	algorithm uint64
	id        Digest
}

// heldKeys are the canonical held keys of a read: the identifiers they name, and for
// each consistent key its public key. The identifier of every key is hashed once,
// under the tag-9 debit, and no verification hashes a public key again.
type heldKeys struct {
	known      map[Digest]bool
	consistent map[consistentKey][]byte
}

// readKeys is the validated key input of a read: what remains after the tag-9
// schedule of P7 section 2.2.
type readKeys struct {
	// trusted is the canonical set of trusted key identifiers.
	trusted []Digest
	held    heldKeys
	sealing SealingInput
	// registry is the registry version of the reader.
	registry uint64
	// keepsNoPayload is set for the inspection of the wire, which releases each decoded
	// payload and so opens no sealed frame.
	keepsNoPayload bool
	// recipients holds the decapsulation key of each recipient key of the sealing
	// input, derived once under the tag-9 debit.
	recipients map[recipientPair]hpke.PrivateKey
}

// headLength is the length of the deterministic CBOR head that carries argument.
func headLength(argument uint64) uint64 {
	switch {
	case argument < 24:
		return 1
	case argument <= 0xff:
		return 2
	case argument <= 0xffff:
		return 3
	case argument <= 0xffffffff:
		return 5
	}
	return 9
}

// bytesLength is the length of a byte string item of n bytes.
func bytesLength(n int) uint64 {
	return headLength(uint64(n)) + uint64(n)
}

// The logical sizes of the typed input entries (P7 THE CALLER KEY-INPUT SCHEDULE):
// the length of the deterministic encoding of the entry, computed from its typed
// fields so that no entry is encoded to measure it.
func trustedLength(key Digest) uint64 { return bytesLength(len(key)) }

func heldLength(key HeldKey) uint64 {
	return 1 + bytesLength(len(key.KeyID)) + headLength(key.Algorithm) + bytesLength(len(key.PublicKey))
}

func segmentKeyLength(key SegmentKey) uint64 {
	return 1 + bytesLength(len(key.KeyID)) + bytesLength(len(key.Key))
}

// scanList debits the scan of every entry of one caller list, each before the entry
// is inspected, and then the ordering of the list: R(m) times the sum of the scan
// charges. The sizes come from length, so calculating the ordering charge does not
// rescan the entries.
func scanList[E any](work *workBudget, entries []E, length func(E) uint64) *ReadStopped {
	var total uint64
	fits := true
	for _, entry := range entries {
		charge := scanCharge(length(entry))
		if stop := work.debitCryptographic(StageKeyInputValidation, charge); stop != nil {
			return stop
		}
		var carry uint64
		total, carry = bits.Add64(total, charge, 0)
		fits = fits && carry == 0
	}
	order, orderFits := orderingCharge(uint64(len(entries)), total)
	return work.debit(CryptographicCredit, StageKeyInputValidation, order, fits && orderFits)
}

// encodeHeld is the deterministic encoding [key_id, algorithm, public_key] of a held
// key entry, the key of the canonical order of P6 section 3.3.
func encodeHeld(key HeldKey) []byte {
	out := appendBytes(arrayHead(3), key.KeyID[:])
	out = appendUint(out, key.Algorithm)
	return appendBytes(out, key.PublicKey)
}

// identifierCharge is the tag-9 charge of computing the identifier of one held key
// of a performed algorithm, and false for an algorithm the reader does not perform.
func identifierCharge(algorithm uint64, publicKeyLength int) (uint64, bool) {
	switch algorithm {
	case Ed25519Algorithm:
		return primitiveCharge(keyIDChargeEd25519, uint64(publicKeyLength)), true
	case CompositeAlgorithm:
		return primitiveCharge(keyIDChargeComposite, uint64(publicKeyLength)), true
	}
	return 0, false
}

// canonicalHeld orders the held keys by their encoding, removes repeats, debits the
// identifier of every key of a performed algorithm before it is hashed, and caches
// the identifier test of P6 section 3.3.
func canonicalHeld(work *workBudget, keys []HeldKey) (heldKeys, *ReadStopped) {
	type entry struct {
		key     HeldKey
		encoded []byte
	}
	entries := make([]entry, len(keys))
	for index, key := range keys {
		entries[index] = entry{key, encodeHeld(key)}
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.encoded, b.encoded) })
	entries = slices.CompactFunc(entries, func(a, b entry) bool { return bytes.Equal(a.encoded, b.encoded) })
	held := heldKeys{known: make(map[Digest]bool, len(entries)), consistent: make(map[consistentKey][]byte, len(entries))}
	for _, entry := range entries {
		held.known[entry.key.KeyID] = true
		charge, performed := identifierCharge(entry.key.Algorithm, len(entry.key.PublicKey))
		if !performed {
			continue
		}
		if stop := work.debitCryptographic(StageKeyInputValidation, charge); stop != nil {
			return heldKeys{}, stop
		}
		if KeyIdentifier(entry.key.Algorithm, entry.key.PublicKey) == entry.key.KeyID {
			identity := consistentKey{entry.key.Algorithm, entry.key.KeyID}
			if _, present := held.consistent[identity]; !present {
				held.consistent[identity] = entry.key.PublicKey
			}
		}
	}
	return held, nil
}

// takeKeyInputs runs the caller key-input schedule of P7 section 2.2, tag 9, before a
// byte of the file is read: trusted keys, held keys, then the sealing input. It
// returns the stop of the first failed debit, or the refusal of P8 section 4.4 at
// the first duplicate segment key, which ends the schedule.
func (w *workBudget) takeKeyInputs(inputs ReadInputs) (readKeys, *ReadStopped, *SealingInputRefused) {
	keys := readKeys{registry: inputs.RegistryVersion}
	if keys.registry == 0 {
		keys.registry = 2
	}
	if stop := scanList(w, inputs.TrustedKeys, trustedLength); stop != nil {
		return keys, stop, nil
	}
	keys.trusted = slices.Clone(inputs.TrustedKeys)
	slices.SortFunc(keys.trusted, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	keys.trusted = slices.Compact(keys.trusted)
	if stop := scanList(w, inputs.HeldKeys, heldLength); stop != nil {
		return keys, stop, nil
	}
	held, stop := canonicalHeld(w, inputs.HeldKeys)
	if stop != nil {
		return keys, stop, nil
	}
	keys.held = held
	sealing, stop, refused := w.takeSealingInput(inputs.Sealing)
	if stop != nil || refused != nil {
		return keys, stop, refused
	}
	keys.sealing, keys.recipients = sealing.sealing, sealing.recipients
	return keys, nil, nil
}
