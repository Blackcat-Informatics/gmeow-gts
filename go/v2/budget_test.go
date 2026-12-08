// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// budgetVectorRead loads the input and the key inputs of one case of a P7 work-budget
// entry, with the cryptographic credit given in place of the case's own.
func budgetVectorRead(t *testing.T, entry, label string) (data []byte, capacity ReadCapacity, inputs ReadInputs) {
	t.Helper()
	directory := filepath.Join("..", "..", "vectors", "v2", "P7")
	text, err := os.ReadFile(filepath.Join(directory, entry+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []budgetVectorCase `json:"cases"`
	}
	if err := json.Unmarshal(text, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if c.Label != label {
			continue
		}
		if data, err = os.ReadFile(filepath.Join(directory, c.InputFile)); err != nil {
			t.Fatal(err)
		}
		return data, DefaultReadCapacity(), c.inputs(t)
	}
	t.Fatalf("%s holds no case %q", entry, label)
	return nil, capacity, inputs
}

// TestDebitRules protects the debit rules of P7 section 2.2: a charge equal to the
// remaining credit succeeds and one unit above fails, a charge of zero never fails,
// a failed debit takes nothing, and a charge that does not fit 64 bits is a failed
// debit even against the largest credit.
func TestDebitRules(t *testing.T) {
	work := newWorkBudget(ReadCapacity{CryptographicUnits: 10}, nil)
	if stop := work.debitCryptographic(StageSignature, 0); stop != nil {
		t.Errorf("a charge of zero failed: %v", stop)
	}
	if stop := work.debitCryptographic(StageSignature, 11); stop == nil || stop.Kind != StoppedBudget ||
		stop.Resource != CryptographicCredit || stop.Stage != StageSignature {
		t.Errorf("a charge one above the credit gave %v", stop)
	}
	if work.remaining[CryptographicCredit] != 10 {
		t.Errorf("a failed debit took units: %d remain", work.remaining[CryptographicCredit])
	}
	if stop := work.debitCryptographic(StageSignature, 10); stop != nil || work.remaining[CryptographicCredit] != 0 {
		t.Errorf("the exact credit gave %v with %d remaining", stop, work.remaining[CryptographicCredit])
	}
	if stop := work.debitCryptographic(StageSignature, 0); stop != nil {
		t.Errorf("a charge of zero failed at zero credit: %v", stop)
	}
	largest := newWorkBudget(ReadCapacity{CryptographicUnits: math.MaxUint64}, nil)
	if stop := largest.debit(CryptographicCredit, StageKeyInputValidation, 0, false); stop == nil {
		t.Error("a charge that does not fit 64 bits succeeded")
	}
	if _, fits := orderingCharge(1<<40, 1<<60); fits {
		t.Error("an ordering charge above 2^64 - 1 reported that it fits")
	}
	if charge, fits := orderingCharge(2, 20); charge != 20 || !fits {
		t.Errorf("R(2) times 20 is %d (fits %v), want 20", charge, fits)
	}
}

// TestSignalIsObservedAtEveryPointOfTheRead protects P7-137 on a signed read: the
// signal stops the read at whichever observation point it is first observed, with
// cancelled and no claim, and a signal that comes after the last point is never
// observed. A signal observed at the point of the failed debit gives cancelled, not
// budget.
func TestSignalIsObservedAtEveryPointOfTheRead(t *testing.T) {
	data, capacity, inputs := budgetVectorRead(t, "read__budget__signatures-repeated", "credit-total")
	observations := func(capacity ReadCapacity, signalAt int) (WireResult, int) {
		calls := 0
		inputs.Cancelled = func() bool {
			calls++
			return calls == signalAt
		}
		return ReadWith(data, capacity, inputs), calls
	}
	complete, points := observations(capacity, 0)
	if complete.Stopped != nil || points < 10 {
		t.Fatalf("the unsignalled read gave %v after %d observations", complete.Stopped, points)
	}
	for at := 1; at <= points; at++ {
		result, _ := observations(capacity, at)
		if result.Stopped == nil || result.Stopped.Kind != StoppedCancelled || len(result.Segments) != 0 {
			t.Fatalf("a signal at observation %d of %d gave %+v", at, points, result)
		}
	}
	short := capacity
	short.CryptographicUnits = complete.Spent.Cryptographic - 1
	refused, last := observations(short, 0)
	if refused.Stopped == nil || refused.Stopped.Kind != StoppedBudget {
		t.Fatalf("a credit one unit short gave %v", refused.Stopped)
	}
	if result, _ := observations(short, last); result.Stopped == nil || result.Stopped.Kind != StoppedCancelled {
		t.Fatalf("a signal at the failed debit gave %v, want cancelled", result.Stopped)
	}
}

// TestSealedDebitsStopAtTheirOwnStage protects the stage tags and the event order of
// the worked example of the cryptographic credit: with 100 units of key inputs, the
// unwrap of the recipient entry (tag 1, 38 units) comes before the opening of the
// sealed frame (tag 2, 22 units), and both before the verification of the first
// signature (tag 5).
func TestSealedDebitsStopAtTheirOwnStage(t *testing.T) {
	data, capacity, inputs := budgetVectorRead(t, "read__budget__sealed-example", "credit-200")
	for _, tc := range []struct {
		credit uint64
		stage  Stage
	}{{99, StageKeyInputValidation}, {137, StageSealedKeyResolution}, {159, StageSealedOpening}, {179, StageSignature}} {
		capacity.CryptographicUnits = tc.credit
		result := ReadWith(data, capacity, inputs)
		if result.Stopped == nil || result.Stopped.Kind != StoppedBudget || result.Stopped.Stage != tc.stage {
			t.Errorf("credit %d gave %v, want stage %d", tc.credit, result.Stopped, tc.stage)
		}
	}
}

// TestRefusedSealingInputEndsTheKeySchedule protects P7-132: the first repeated
// segment key refuses the input after the scan and the ordering of the segment keys,
// before the recipient keys are scanned and before a byte of the file is read.
func TestRefusedSealingInputEndsTheKeySchedule(t *testing.T) {
	data, capacity, _ := budgetVectorRead(t, "read__budget__signature", "held-only-credit-42")
	key := SegmentKey{KeyID: Digest{1}, Key: [32]byte{2}}
	inputs := ReadInputs{Sealing: SealingInput{
		SegmentKeys:   []SegmentKey{key, key},
		RecipientKeys: []RecipientKey{{Suite: hpkeBaseXWing}},
	}}
	result := ReadWith(data, capacity, inputs)
	want := &SealingInputRefused{Reason: "duplicate_segment_key", Index: 1}
	if result.Refused == nil || *result.Refused != *want {
		t.Fatalf("refusal %v, want %v", result.Refused, want)
	}
	// Two scans of 1 + ceil(69 / 8) = 10 and the ordering R(2) * 20.
	if len(result.Segments) != 0 || result.Spent.Cryptographic != 40 {
		t.Errorf("the refused read holds %d segments and spent %d, want none and 40", len(result.Segments), result.Spent.Cryptographic)
	}
	if _, err := result.CheckEvidence(); err != error(result.Refused) {
		t.Errorf("CheckEvidence of a refused read returned %v", err)
	}
	if hex.EncodeToString(ReadStopped{Kind: StoppedBudget, Resource: CryptographicCredit, Stage: StageSealedOpening}.Encode()) != "83010102" {
		t.Error("read_stopped of the budget variant is not [1, 1, 2]")
	}
}
