// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A read that states HoldsReferenceEncoder in a build without the encoder fails with
// ErrReferenceEncoderUnavailable and states no result (P7 section 4.4); the same read
// with the flag false completes with the storage level unchecked.
func TestHoldsReferenceEncoderNeedsTheEncoder(t *testing.T) {
	if ReferenceEncoderHeld() {
		t.Skip("this build holds the reference encoder")
	}
	data, err := os.ReadFile(filepath.Join(corpusDirectory, "P7", "marks-hostile-scope.ignored.bin"))
	if err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	holding := ReadInputs{HoldsReferenceEncoder: true}
	wire := ReadWith(data, capacity, holding)
	if !errors.Is(wire.Failed, ErrReferenceEncoderUnavailable) || len(wire.Segments) != 0 {
		t.Fatalf("Failed = %v with %d segments, want ErrReferenceEncoderUnavailable and none", wire.Failed, len(wire.Segments))
	}
	if result, stop := BuildReadResult(wire, capacity, holding); stop != nil || len(result.File.Segments) != 0 {
		t.Fatalf("BuildReadResult of a failed read = %v, %v", result, stop)
	}
	free := ReadInputs{}
	built, stop := BuildReadResult(ReadWith(data, capacity, free), capacity, free)
	if stop != nil || len(built.File.Segments) == 0 {
		t.Fatalf("read without the encoder: %v, %d segments", stop, len(built.File.Segments))
	}
}
