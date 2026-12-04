// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestWireCancellationWinsOverInsufficientCreditAndEmptyDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	capacity := DefaultReadCapacity()
	capacity.CryptographicUnits = 0
	for _, keys := range [][]HeldKey{nil, {{Algorithm: CompositeAlgorithm}}} {
		read := ReadWireContext(ctx, nil, capacity, keys...)
		inspection := WireResult(InspectWireContext(ctx, nil, capacity, keys...))
		for _, result := range []WireResult{read, inspection} {
			if result.Stopped == nil || result.Stopped.Kind != StoppedCancelled ||
				!bytes.Equal(result.Stopped.Encode(), []byte{0x81, 2}) ||
				result.Dispatch != "" || len(result.Segments) != 0 {
				t.Fatalf("cancelled read exposed another outcome: %+v", result)
			}
		}
	}
}

func TestCancellationAfterAdmissionPrecedesFailingSignatureDebit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	work := wireSignatureBudget{remaining: 566, done: ctx.Done()}
	key, _ := recoveredKeys()
	public := key.PublicKey()
	id := KeyIdentifier(CompositeAlgorithm, public)
	held := work.admitHeld([]HeldKey{{KeyID: id, Algorithm: CompositeAlgorithm, PublicKey: public}})
	if work.stopped != nil || work.remaining != 0 {
		t.Fatalf("exact admission did not exhaust the credit: %+v", work)
	}
	cancel()
	record := SignatureRecord{Algorithm: CompositeAlgorithm, KeyID: id, Value: make([]byte, compositeValueLength)}
	results := verifyFrame([]SignatureRecord{record}, Digest{}, Digest{}, held, &work)
	if len(results) != 0 || work.stopped == nil || work.stopped.Kind != StoppedCancelled {
		t.Fatalf("cancelled verification published a result or budget stop: %v, %v", results, work.stopped)
	}
}

func TestWireSignatureCreditUsesRawAdmissionAndCanonicalVerification(t *testing.T) {
	key, _ := recoveredKeys()
	public := key.PublicKey()
	held := HeldKey{KeyID: KeyIdentifier(CompositeAlgorithm, public), Algorithm: CompositeAlgorithm, PublicKey: public}
	writer, err := NewSegmentWriter(SegmentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CommitSignedWith(key); err != nil {
		t.Fatal(err)
	}
	raw := writer.Bytes()
	for _, tc := range []struct {
		name          string
		input         []byte
		keys          []HeldKey
		credit, stage uint64
	}{
		{"zero-before-file", nil, []HeldKey{held}, 0, StageKeyInput},
		{"identifier-one-short", raw, []HeldKey{held}, 565, StageKeyInput},
		{"one-short", raw, []HeldKey{held}, 633, StageSignature},
		{"exact", raw, []HeldKey{held}, 634, 0},
		{"duplicates-exhaust-admission", raw, []HeldKey{held, held}, 1328, StageSignature},
		{"duplicates-exact", raw, []HeldKey{held, held}, 1396, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.CryptographicUnits = tc.credit
			read := ReadWire(tc.input, capacity, tc.keys...)
			inspection := WireResult(InspectWire(tc.input, capacity, tc.keys...))
			for _, result := range []WireResult{read, inspection} {
				if tc.stage != 0 {
					if result.Stopped == nil || !bytes.Equal(result.Stopped.Encode(), []byte{0x83, 1, 1, byte(tc.stage)}) {
						t.Fatalf("want stop at stage %d, got %v", tc.stage, result.Stopped)
					}
					if result.Dispatch != "" || len(result.Segments) != 0 || result.Stop != "" {
						t.Fatalf("wire observations exposed after a budget refusal: %+v", result)
					}
					if _, err := result.CheckEvidence(nil, SealingInput{}); !errors.Is(err, result.Stopped) {
						t.Fatalf("evidence did not propagate the stop: %v", err)
					}
					continue
				}
				if result.Stopped != nil || len(result.Segments) != 1 {
					t.Fatalf("exact credit did not complete: %+v", result)
				}
				signatures := result.Segments[0].Items[1].Frame.Signatures
				if len(signatures) != 1 || signatures[0].Status != SignatureValid {
					t.Fatalf("completed signature results: %+v", signatures)
				}
			}
		})
	}
}
