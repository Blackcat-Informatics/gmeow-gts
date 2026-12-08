// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"math"
	"math/bits"
)

// BudgetResource names one of the two credits of the work budget (P7 section 2.2).
type BudgetResource uint64

// The values of budget_resource (P2).
const (
	LabellingCredit     BudgetResource = 0
	CryptographicCredit BudgetResource = 1
)

func (r BudgetResource) String() string {
	if r == LabellingCredit {
		return "labelling"
	}
	return "cryptographic"
}

// Stage is the stage tag that every debit of the work budget names (P7 section 2.2,
// STAGE TAGS).
type Stage uint64

// The stage tags. This reader debits the cryptographic tags only; it runs no L1
// labelling, so the labelling tags 3, 4, 6, 7 and 8 name no debit of this engine.
const (
	StageSealedKeyResolution Stage = 1
	StageSealedOpening       Stage = 2
	StageOwnFoldLabelling    Stage = 3
	StageFoldLabelling       Stage = 4
	StageSignature           Stage = 5
	StageCanonicalCheck      Stage = 6
	StageConverterLabelling  Stage = 7
	StageConverterCompaction Stage = 8
	StageKeyInputValidation  Stage = 9
)

// StopKind is the variant of a read_stopped record (P7 section 1.1).
type StopKind uint64

// The variants of read_stopped.
const (
	// StoppedBudget is a credit that cannot cover the next debit.
	StoppedBudget StopKind = 1
	// StoppedCancelled is the caller's signal, observed at an observation point.
	StoppedCancelled StopKind = 2
)

// ReadStopped is the typed result of a read that a failed debit or the caller's
// signal ended (P7 section 2.2, THE RESULT read_stopped). A read that ends in it
// has no other result: no finding, digest or partial claim stands beside it.
// Resource and Stage are zero for StoppedCancelled.
type ReadStopped struct {
	Kind     StopKind
	Resource BudgetResource
	Stage    Stage
}

// Error describes the stop. A ReadStopped is returned as an error by every
// operation that needs a completed read.
func (s *ReadStopped) Error() string {
	if s.Kind == StoppedCancelled {
		return "read cancelled by the caller's signal"
	}
	return fmt.Sprintf("work budget exhausted: %s credit at stage %d", s.Resource, s.Stage)
}

// Encode returns the deterministic encoding of the read_stopped record:
// [1, resource, stage] for budget and [2] for cancelled.
func (s ReadStopped) Encode() []byte {
	if s.Kind == StoppedCancelled {
		return appendUint(arrayHead(1), uint64(StoppedCancelled))
	}
	out := appendUint(arrayHead(3), uint64(StoppedBudget))
	out = appendUint(out, uint64(s.Resource))
	return appendUint(out, uint64(s.Stage))
}

// WorkSpent is what a read debited from each credit before it ended.
type WorkSpent struct {
	Labelling     uint64
	Cryptographic uint64
}

// The cryptographic constants of P7 section 2.2: a charge is
// base + per_block * ceil(n / 8) for the length n that the table names.
const (
	signatureChargeEd25519   = 16
	signatureChargeComposite = 64
	keyIDChargeEd25519       = 8
	keyIDChargeComposite     = 64
	openingCharge            = 8
	unwrapCharge             = 32
	recipientKeyCharge       = 64
	chargePerBlock           = 1
)

// blocks is ceil(length / 8).
func blocks(length uint64) uint64 {
	return length/8 + (length%8+7)/8
}

// primitiveCharge is base + ceil(n / 8): the form of every cryptographic charge, at
// one unit for each block of eight bytes.
func primitiveCharge(base, length uint64) uint64 {
	return base + chargePerBlock*blocks(length)
}

// scanCharge is 1 + ceil(k / 8), the debit of one input entry whose deterministic
// encoding has k bytes.
func scanCharge(encodedLength uint64) uint64 {
	return 1 + blocks(encodedLength)
}

// rounds is R(k): ceil(log2 k) for k >= 2 and 0 below.
func rounds(items uint64) uint64 {
	if items < 2 {
		return 0
	}
	return uint64(bits.Len64(items - 1))
}

// orderingCharge is R(m) times the sum of the scan charges of a list of m
// entries. It reports false when the product exceeds 2^64 - 1, which no credit can
// hold (P7 DEBIT ORDER AND REFUSAL, rule 3).
func orderingCharge(entries, scanTotal uint64) (uint64, bool) {
	high, low := bits.Mul64(rounds(entries), scanTotal)
	return low, high == 0
}

// workBudget is the remaining value of the two credits of one read and the
// caller's signal. It is not safe for concurrent use.
type workBudget struct {
	credits   [2]uint64
	remaining [2]uint64
	cancelled func() bool
	// relabel states the stage that a debit of the labelling credit is made at instead
	// of its own: the converter debits every L1 run outside compaction at tag 7 (P9
	// section 6).
	relabel map[Stage]Stage
}

func newWorkBudget(capacity ReadCapacity, cancelled func() bool) *workBudget {
	credits := [2]uint64{capacity.LabellingUnits, capacity.CryptographicUnits}
	return &workBudget{credits: credits, remaining: credits, cancelled: cancelled}
}

// boundary observes the caller's signal at a stage boundary.
func (w *workBudget) boundary() *ReadStopped {
	if w.cancelled != nil && w.cancelled() {
		return &ReadStopped{Kind: StoppedCancelled}
	}
	return nil
}

// debit charges units to one credit before the operation that they measure. The
// signal is observed first, so a signal observed at the point of a failed debit
// gives cancelled. A charge above the remaining value, or one that did not fit 64
// bits (fits false), stops the read and takes nothing from the credit.
func (w *workBudget) debit(resource BudgetResource, stage Stage, units uint64, fits bool) *ReadStopped {
	if stop := w.boundary(); stop != nil {
		return stop
	}
	if resource == LabellingCredit {
		if relabelled, ok := w.relabel[stage]; ok {
			stage = relabelled
		}
	}
	if !fits || units > w.remaining[resource] {
		return &ReadStopped{Kind: StoppedBudget, Resource: resource, Stage: stage}
	}
	w.remaining[resource] -= units
	return nil
}

// debitCryptographic is debit against the cryptographic credit for a charge that
// fits 64 bits.
func (w *workBudget) debitCryptographic(stage Stage, units uint64) *ReadStopped {
	return w.debit(CryptographicCredit, stage, units, true)
}

func (w *workBudget) spent() WorkSpent {
	return WorkSpent{
		Labelling:     w.credits[LabellingCredit] - w.remaining[LabellingCredit],
		Cryptographic: w.credits[CryptographicCredit] - w.remaining[CryptographicCredit],
	}
}

// unlimitedCredit is the credit that no read of this engine exhausts.
const unlimitedCredit = math.MaxUint64
