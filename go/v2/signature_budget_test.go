// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"testing"
)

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
