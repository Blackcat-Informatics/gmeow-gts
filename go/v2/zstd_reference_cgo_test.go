// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//go:build cgo && zstdref

package v2

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// A failed libzstd call prevents both a storage verdict and a conversion proof.
func TestNativeEncoderFailureAbortsStorageClaims(t *testing.T) {
	if !ReferenceEncoderHeld() {
		t.Skip("requires the P7 reference build of libzstd 1.5.7 on x86-64")
	}
	shortDestination := func(payload []byte) ([]byte, error) {
		return referenceCompressInto(payload, make([]byte, 1))
	}
	nativeFailure := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "libzstd reference encoder: Destination buffer is too small")
	}
	ctx := context.Background()
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 2
	work := newWork(ctx, capacity)
	file := budgetFile(t, "canonical__check__signature-added.bin")
	result, builder, err := readWhole(ctx, file, capacity, ReadInputs{HoldsReferenceEncoder: true}, &work, shortDestination)
	if !nativeFailure(err) || builder != nil || !reflect.DeepEqual(result, ReadResult{}) {
		t.Fatalf("whole read with a short native destination returned a partial result or unexpected error: %v", err)
	}
	source, _ := conversionExample(t)
	work = newWork(ctx, capacity)
	work.converter = true
	converted, stopped, err := convertWith(ctx, func() []byte { return source }, capacity, &work, shortDestination)
	if !nativeFailure(err) || stopped != nil || !reflect.DeepEqual(converted, Conversion{}) {
		t.Fatalf("conversion with a short native destination returned a partial result or unexpected error: %v", err)
	}
}
