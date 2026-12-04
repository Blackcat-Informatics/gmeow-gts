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

// ReadStopped is a P7 budget or cancellation outcome in place of a completed
// wire read. Resource and Stage are meaningful only for a budget refusal.
type ReadStopped struct {
	Kind     uint64
	Resource uint64
	Stage    uint64
}

// The P7 read_stopped variants.
const (
	StoppedBudget    uint64 = 1
	StoppedCancelled uint64 = 2
)

// The cryptographic resource and the stages the ordinary wire verifier performs.
const (
	LabellingCredit          uint64 = 0
	CryptographicCredit      uint64 = 1
	StageOwnFoldLabelling    uint64 = 3
	StageFoldLabelling       uint64 = 4
	StageCanonicalCheck      uint64 = 6
	StageConverterLabelling  uint64 = 7
	StageConverterCompaction uint64 = 8
	StageKeyResolution       uint64 = 1
	StageSealedOpening       uint64 = 2
	StageSignature           uint64 = 5
	StageKeyInput            uint64 = 9
)

func (s ReadStopped) Error() string {
	if s.Kind == StoppedCancelled {
		return "read cancelled"
	}
	return fmt.Sprintf("work budget exhausted: resource %d at stage %d", s.Resource, s.Stage)
}

// Encode returns the P7 read_stopped variant.
func (s ReadStopped) Encode() []byte {
	if s.Kind == StoppedCancelled {
		return appendUint(arrayHead(1), StoppedCancelled)
	}
	out := appendUint(arrayHead(3), StoppedBudget)
	out = appendUint(out, s.Resource)
	return appendUint(out, s.Stage)
}

// WorkSpent reports the consumed P7 credits, including the debits before a refusal.
type WorkSpent struct {
	Labelling     uint64
	Cryptographic uint64
}

type wireSignatureBudget struct {
	converter          bool
	labellingRemaining uint64
	spent              WorkSpent
	done               <-chan struct{}
	remaining          uint64
	stopped            *ReadStopped
}

func (b *wireSignatureBudget) boundary() bool {
	select {
	case <-b.done:
		b.stopped = &ReadStopped{Kind: StoppedCancelled}
		return false
	default:
		return true
	}
}

func (b *wireSignatureBudget) debit(stage, units uint64, fits bool) bool {
	if !b.boundary() {
		return false
	}
	if !fits || units > b.remaining {
		b.stopped = &ReadStopped{Kind: StoppedBudget, Resource: CryptographicCredit, Stage: stage}
		return false
	}
	b.spent.Cryptographic += units
	b.remaining -= units
	return true
}

func blocksOfEight(length uint64) uint64 {
	return length/8 + (length%8+7)/8
}

// orderInput charges the sort bound even when the canonical lookup uses a map.
func (b *wireSignatureBudget) orderInput(count int, initial uint64) bool {
	rounds := uint64(bits.Len(uint(max(0, count-1))))
	high, order := bits.Mul64(rounds, initial-b.remaining)
	return b.debit(StageKeyInput, order, high == 0)
}

// Fixed-size input records are charged individually so cancellation and refusal
// are observed before the next offered entry is visited.
func (b *wireSignatureBudget) admitFixed(count int, encodedBytes uint64) bool {
	initial := b.remaining
	for range count {
		if !b.debit(StageKeyInput, 1+blocksOfEight(encodedBytes), true) {
			return false
		}
	}
	return b.orderInput(count, initial)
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
		if !b.debit(StageKeyInput, 1+blocksOfEight(size), true) {
			return nil
		}
	}
	if !b.orderInput(len(keys), initial) || len(keys) == 0 {
		return nil
	}
	canonical := slices.Clone(keys)
	slices.SortFunc(canonical, compareHeld)
	canonical = slices.CompactFunc(canonical, func(a, b HeldKey) bool { return compareHeld(a, b) == 0 })
	held := make(map[Digest]heldPublic, len(canonical))
	for _, key := range canonical {
		entry := held[key.KeyID]
		if key.Algorithm == CompositeAlgorithm {
			if !b.debit(StageKeyInput, 64+blocksOfEight(uint64(len(key.PublicKey))), true) {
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

// debitLabelling charges a logical L1 debit before any operation it admits.
func (b *wireSignatureBudget) debitLabelling(stage, units uint64, fits bool) *ReadStopped {
	if b.converter && stage != StageConverterCompaction {
		stage = StageConverterLabelling
	}
	if !b.boundary() {
		return b.stopped
	}
	if !fits || units > b.labellingRemaining {
		b.stopped = &ReadStopped{Kind: StoppedBudget, Resource: LabellingCredit, Stage: stage}
		return b.stopped
	}
	b.labellingRemaining -= units
	b.spent.Labelling += units
	return nil
}
