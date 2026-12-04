// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func conversionExample(t *testing.T) ([]byte, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P9", "convert__example-9-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Cases []struct {
			Result struct {
				Conversions []struct {
					Source struct{ Hex string }
					Proof  string
				}
			}
		}
	}
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	fixture := suite.Cases[0].Result.Conversions[0]
	source, err := hex.DecodeString(fixture.Source.Hex)
	if err != nil {
		t.Fatal(err)
	}
	return source, fixture.Proof
}

// The P9 example spends 24731 units on the source, replays that ledger at
// compaction, then spends 74178 verifying the newly encoded candidate.
func TestConversionCreditIncludesCandidateRead(t *testing.T) {
	source, proof := conversionExample(t)
	for _, c := range []struct{ credit, stage uint64 }{{24730, 7}, {24731, 8}, {49461, 8}, {49462, 7}, {123639, 7}, {123640, 0}} {
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion, capacity.LabellingUnits = 2, c.credit
		got, spent, err := Convert(context.Background(), source, capacity)
		if c.stage != 0 {
			var stopped *ReadStopped
			if !errors.As(err, &stopped) || stopped.Stage != c.stage || !reflect.DeepEqual(got, Conversion{}) {
				t.Fatalf("credit %d: expected stop at %d, got stop %v, conversion stop %v", c.credit, c.stage, err, got.Stopped)
			}
		} else if err != nil || got.Stopped != nil || hex.EncodeToString(got.Proof.Encode()) != proof || spent.Labelling != c.credit {
			t.Fatalf("exact credit: %+v %v, proof %x, spent %+v", got.Stopped, err, got.Proof.Encode(), spent)
		}
	}
}
