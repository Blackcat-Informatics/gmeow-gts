// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"cmp"
	"fmt"
	"math/bits"
	"slices"
)

// ReadStopped is the P7 budget outcome in place of a completed wire read.
type ReadStopped struct {
	Resource uint64
	Stage    uint64
}

// The cryptographic resource and the stages the ordinary wire verifier performs.
const (
	CryptographicCredit uint64 = 1
	StageSignature      uint64 = 5
	StageKeyInput       uint64 = 9
)

func (s ReadStopped) Error() string {
	return fmt.Sprintf("work budget exhausted: resource %d at stage %d", s.Resource, s.Stage)
}

// Encode returns the P7 read_stopped budget variant.
func (s ReadStopped) Encode() []byte {
	out := appendUint(arrayHead(3), 1)
	out = appendUint(out, s.Resource)
	return appendUint(out, s.Stage)
}

type wireSignatureBudget struct {
	remaining uint64
	stopped   *ReadStopped
}

func (b *wireSignatureBudget) debit(stage, units uint64) bool {
	if units > b.remaining {
		b.stopped = &ReadStopped{Resource: CryptographicCredit, Stage: stage}
		return false
	}
	b.remaining -= units
	return true
}

func blocksOfEight(length uint64) uint64 {
	return length/8 + (length%8+7)/8
}

// All held key records have the same array and identifier heads. Deterministic uint
// heads and byte string heads are ordered by the encoded value and length.
func compareHeld(a, b HeldKey) int {
	if order := bytes.Compare(a.KeyID[:], b.KeyID[:]); order != 0 {
		return order
	}
	if order := cmp.Compare(a.Algorithm, b.Algorithm); order != 0 {
		return order
	}
	if order := cmp.Compare(len(a.PublicKey), len(b.PublicKey)); order != 0 {
		return order
	}
	return bytes.Compare(a.PublicKey, b.PublicKey)
}

type heldPublic struct {
	public     []byte
	consistent bool
}

// admitHeld charges the raw list before ordering it, then each distinct composite
// key before identifying it. A missing return map plus a stop means admission failed.
func (b *wireSignatureBudget) admitHeld(keys []HeldKey) map[Digest]heldPublic {
	initial := b.remaining
	for i := range keys {
		key := &keys[i]
		publicSize := uint64(len(key.PublicKey))
		// [bytes32, uint, bytes]: one array head, a 34-byte identifier item,
		// then the algorithm head, public key head and public key bytes.
		size := 35 + uint64(len(cborHead(0, key.Algorithm))) + uint64(len(cborHead(2, publicSize))) + publicSize
		if !b.debit(StageKeyInput, 1+blocksOfEight(size)) {
			return nil
		}
	}
	if len(keys) == 0 {
		return nil
	}
	scanned := initial - b.remaining
	high, order := bits.Mul64(uint64(bits.Len(uint(len(keys)-1))), scanned)
	if high != 0 {
		b.stopped = &ReadStopped{Resource: CryptographicCredit, Stage: StageKeyInput}
		return nil
	}
	if !b.debit(StageKeyInput, order) {
		return nil
	}
	canonical := slices.Clone(keys)
	slices.SortFunc(canonical, compareHeld)
	canonical = slices.CompactFunc(canonical, func(a, b HeldKey) bool { return compareHeld(a, b) == 0 })
	held := make(map[Digest]heldPublic, len(canonical))
	for _, key := range canonical {
		entry := held[key.KeyID]
		if key.Algorithm == CompositeAlgorithm {
			if !b.debit(StageKeyInput, 64+blocksOfEight(uint64(len(key.PublicKey)))) {
				return nil
			}
			if KeyIdentifier(key.Algorithm, key.PublicKey) == key.KeyID && !entry.consistent {
				entry = heldPublic{public: key.PublicKey, consistent: true}
			}
		}
		held[key.KeyID] = entry
	}
	return held
}
