// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

// The default capacity declares a registry 1 reader, and the candidate is judged at the
// registry version the writer writes, so the file equals that of a registry 3 capacity.
func TestConversionAtDefaultCapacityJudgesItsOwnOutput(t *testing.T) {
	source, _ := conversionExample(t)
	got, _, err := Convert(context.Background(), source, DefaultReadCapacity())
	if err != nil || got.Stopped != nil || len(got.File) == 0 {
		t.Fatalf("default capacity: stop %v, error %v", got.Stopped, err)
	}
	want, _, err := Convert(context.Background(), source, ReaderCapacity())
	if err != nil || want.Stopped != nil || !bytes.Equal(got.File, want.File) || got.Proof != want.Proof {
		t.Fatalf("registry 3 capacity: stop %v, error %v, file % x, want % x", want.Stopped, err, got.File, want.File)
	}
}

// Conversion compares the complete source reads before judging any item. A terminal
// framing failure is one item through the last byte, including for size admission.
func TestConversionSourceCapacityOrder(t *testing.T) {
	source, _ := conversionExample(t)
	headerEnd, reason := itemEnd(source, 0)
	if reason != "" {
		t.Fatal(reason)
	}
	header := source[:headerEnd]
	for _, c := range []struct {
		name          string
		tail          []byte
		items, stored uint64
		change        bool
		want          ConversionStop
	}{
		{"item-limit", bytes.Repeat([]byte{0x00}, 8192), 1, 1 << 20, false, ConversionStop{SourceExceedsCapacity, headerEnd}},
		{"changed-beyond-limit", bytes.Repeat([]byte{0x00}, 8192), 1, 1 << 20, true, ConversionStop{SourceNotDeterministic, 0}},
		{"oversized-terminal", bytes.Repeat([]byte{0xff}, headerEnd+1), 2, uint64(headerEnd), false, ConversionStop{SourceExceedsCapacity, headerEnd}},
		{"malformed-terminal", []byte{0xff, 0x00}, 2, 1 << 20, false, ConversionStop{SourceDamaged, headerEnd}},
		{"torn-terminal", []byte{0x81}, 2, 1 << 20, false, ConversionStop{SourceDamaged, headerEnd}},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := slices.Concat(header, c.tail)
			capacity := DefaultReadCapacity()
			capacity.ItemsPerRead, capacity.StoredBytesPerFrame = c.items, c.stored
			reads := 0
			got, _, err := ConvertReads(context.Background(), func() []byte {
				reads++
				if c.change && reads == 2 {
					data[len(data)-1]++
				}
				return data
			}, capacity)
			if err != nil || reads != 2 || got.Stopped == nil || *got.Stopped != c.want {
				t.Fatalf("got %v after %d reads, error %v, want %+v", got.Stopped, reads, err, c.want)
			}
		})
	}
}
