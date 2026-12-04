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
	"strings"
	"testing"
)

// budgetVectorCase is one case of the entries vectors/v2/P7/read__budget__*.
type budgetVectorCase struct {
	Label     string         `json:"label"`
	InputFile string         `json:"input_file"`
	Capacity  corpusCapacity `json:"capacity"`
	Read      struct {
		Signal      string   `json:"signal"`
		TrustedKeys []string `json:"trusted_keys"`
		HeldKeys    [][3]any `json:"held_keys"`
		Sealing     *struct {
			SegmentKeys []struct {
				KeyID      string `json:"key_id"`
				SegmentKey string `json:"segment_key"`
			} `json:"segment_keys"`
			RecipientKeys []struct {
				Suite          uint64 `json:"suite"`
				RecipientKeyID string `json:"recipient_key_id"`
				Seed           string `json:"seed"`
			} `json:"recipient_keys"`
		} `json:"sealing_input"`
	} `json:"read"`
	ReadStopped string `json:"read_stopped"`
	ReadResult  string `json:"read_result"`
	Result      struct {
		CryptographicKeyInput *uint64           `json:"cryptographic_key_input"`
		CryptographicTotal    *uint64           `json:"cryptographic_total"`
		LabellingTotal        *uint64           `json:"labelling_total"`
		DebitsByStage         map[string]uint64 `json:"debits_by_stage"`
	} `json:"result"`
}

func (c budgetVectorCase) inputs(t *testing.T) ReadInputs {
	t.Helper()
	var inputs ReadInputs
	for _, text := range c.Read.TrustedKeys {
		var key Digest
		decodeKey(t, text, key[:])
		inputs.TrustedKeys = append(inputs.TrustedKeys, key)
	}
	for _, entry := range c.Read.HeldKeys {
		var key HeldKey
		decodeKey(t, entry[0].(string), key.KeyID[:])
		key.Algorithm = uint64(entry[1].(float64))
		public, err := hex.DecodeString(entry[2].(string))
		if err != nil {
			t.Fatal(err)
		}
		key.PublicKey = public
		inputs.HeldKeys = append(inputs.HeldKeys, key)
	}
	if sealing := c.Read.Sealing; sealing != nil {
		for _, entry := range sealing.SegmentKeys {
			var key SegmentKey
			decodeKey(t, entry.KeyID, key.KeyID[:])
			decodeKey(t, entry.SegmentKey, key.Key[:])
			inputs.Sealing.SegmentKeys = append(inputs.Sealing.SegmentKeys, key)
		}
		for _, entry := range sealing.RecipientKeys {
			key := RecipientKey{Suite: entry.Suite}
			decodeKey(t, entry.RecipientKeyID, key.RecipientKeyID[:])
			decodeKey(t, entry.Seed, key.Seed[:])
			inputs.Sealing.RecipientKeys = append(inputs.Sealing.RecipientKeys, key)
		}
	}

	return inputs
}

// TestBudgetVectorsStopAtTheRecordedDebit checks both completed P7 records
// and budget or cancellation outcomes against the published bytes.
func TestBudgetVectorsStopAtTheRecordedDebit(t *testing.T) {
	directory := filepath.Join("..", "..", "vectors", "v2", "P7")
	names, err := filepath.Glob(filepath.Join(directory, "read__budget__*.json"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no budget vectors in %s: %v", directory, err)
	}
	for _, name := range names {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Cases []budgetVectorCase `json:"cases"`
		}
		if err := json.Unmarshal(text, &file); err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(name), ".json")
		for _, c := range file.Cases {
			t.Run(base+"/"+c.Label, func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(directory, c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				capacity, ok := c.Capacity.capacity()
				if !ok {
					t.Fatal("unknown access")
				}
				capacity.RegistryVersion = 2
				inputs := c.inputs(t)
				ctx := context.Background()
				if c.Read.Signal != "" {
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					ctx = cancelled
				}
				if c.ReadResult != "" && strings.HasPrefix(c.ReadResult, "8702") {
					inputs.ReadFirstGeneration = func(context.Context, []byte) ([]byte, error) {
						t.Fatal("generation-two input dispatched to legacy reader")
						return nil, nil
					}
				}
				result, spent, err := ReadWhole(ctx, data, capacity, inputs)
				var stopped *ReadStopped
				if err != nil && !errors.As(err, &stopped) {
					t.Fatal(err)
				}
				if c.ReadStopped != "" {
					if stopped == nil {
						t.Fatalf("the read completed; want read_stopped %s", c.ReadStopped)
					}
					if got := hex.EncodeToString(stopped.Encode()); got != c.ReadStopped {
						t.Fatalf("read_stopped %s, want %s", got, c.ReadStopped)
					}
					if !reflect.DeepEqual(result, ReadResult{}) {
						t.Fatal("stopped read exposed a partial result")
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected stopped read: %v", err)
				}
				if got := hex.EncodeToString(result.Encode()); got != c.ReadResult {
					at := 0
					for at < len(got) && at < len(c.ReadResult) && got[at] == c.ReadResult[at] {
						at++
					}
					t.Errorf("encoded read_result differs at hex digit %d of %d: got %s want %s", at, len(c.ReadResult), got[at:min(at+40, len(got))], c.ReadResult[at:min(at+40, len(c.ReadResult))])
				}
				if want := c.Result.CryptographicTotal; want != nil && spent.Cryptographic != *want {
					t.Fatalf("cryptographic units spent %d, want %d", spent.Cryptographic, *want)
				}
				want := c.Result.LabellingTotal
				if want == nil && len(c.Result.DebitsByStage) != 0 {
					var sum uint64
					for _, units := range c.Result.DebitsByStage {
						sum += units
					}
					want = &sum
				}
				if want != nil && spent.Labelling != *want {
					t.Fatalf("labelling units spent %d, want %d", spent.Labelling, *want)
				}
			})
		}
	}
}

type corpusCapacity struct {
	StoredBytesPerFrame  uint64 `json:"stored_bytes_per_frame"`
	DecodedBytesPerFrame uint64 `json:"decoded_bytes_per_frame"`
	LabellingUnits       uint64 `json:"labelling_units"`
	CryptographicUnits   uint64 `json:"cryptographic_units"`
	LabelledLines        uint64 `json:"labelled_lines"`
	DecodedBytesPerRead  uint64 `json:"decoded_bytes_per_read"`
	ItemsPerRead         uint64 `json:"items_per_read"`
	RebuiltBytesPerRead  uint64 `json:"rebuilt_bytes_per_read"`
	FormedBytesPerRead   uint64 `json:"formed_bytes_per_read"`
	LabelledBytesPerRead uint64 `json:"labelled_bytes_per_read"`
	Access               string `json:"access"`
}

func (c corpusCapacity) capacity() (ReadCapacity, bool) {
	access := map[string]Access{"whole": AccessWhole, "forward": AccessForward, "sparse": AccessSparse}[c.Access]
	return ReadCapacity{
		StoredBytesPerFrame: c.StoredBytesPerFrame, DecodedBytesPerFrame: c.DecodedBytesPerFrame,
		LabellingUnits: c.LabellingUnits, CryptographicUnits: c.CryptographicUnits,
		LabelledLines: c.LabelledLines, DecodedBytesPerRead: c.DecodedBytesPerRead,
		ItemsPerRead: c.ItemsPerRead, RebuiltBytesPerRead: c.RebuiltBytesPerRead,
		FormedBytesPerRead: c.FormedBytesPerRead, LabelledBytesPerRead: c.LabelledBytesPerRead,
		Access: access,
	}, access != 0
}

func budgetFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P7", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestWholeBudgetPreservesSegmentPhaseOrder(t *testing.T) {
	var signatures, openings struct{ Cases []budgetVectorCase }
	if err := json.Unmarshal(budgetFile(t, "read__budget__signature.json"), &signatures); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(budgetFile(t, "read__budget__sealed-example.json"), &openings); err != nil {
		t.Fatal(err)
	}
	held := signatures.Cases[0].inputs(t)
	held.TrustedKeys = nil
	seals := openings.Cases[0].inputs(t)
	one := budgetFile(t, "read__budget__one-quad.bin")
	canonical := budgetFile(t, "canonical__check__signature-added.bin")
	signed := budgetFile(t, "read__budget__signature.bin")
	sealed := budgetFile(t, "read__budget__sealed-example.bin")
	// The canonical and signed pair consumes 397 units in R15 and 424
	// in R18. The first remaining debit belongs to the first segment.
	for _, c := range []struct {
		name               string
		first, second      []byte
		inputs             ReadInputs
		lab, crypto, stage uint64
	}{
		{"closing-canonical-first", canonical, signed, held, 821, 566, StageCanonicalCheck},
		{"closing-signed-first", signed, canonical, held, 821, 566, StageSignature},
		{"content-own-first", one, sealed, seals, 0, 644, StageOwnFoldLabelling},
		{"content-sealed-first", sealed, one, seals, 0, 644, StageKeyResolution},
	} {
		t.Run(c.name, func(t *testing.T) {
			capacity := DefaultReadCapacity()
			capacity.RegistryVersion, capacity.LabellingUnits, capacity.CryptographicUnits = 2, c.lab, c.crypto
			got, _, err := ReadWhole(context.Background(), bytes.Join([][]byte{c.first, c.second}, nil), capacity, c.inputs)
			var stopped *ReadStopped
			if !errors.As(err, &stopped) || stopped.Stage != c.stage || !reflect.DeepEqual(got, ReadResult{}) {
				t.Fatalf("want stage %d and no record, got %v", c.stage, err)
			}
		})
	}
}

func TestFailedReadSuppressesFoldDebits(t *testing.T) {
	canonical := budgetFile(t, "canonical__check__signature-added.bin")
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion, capacity.LabellingUnits = 2, 0
	result, spent, err := ReadWhole(context.Background(), canonical, capacity, ReadInputs{ReadFailure: &ReadFailure{Offset: uint64(len(canonical)), Length: 64}})
	if err != nil {
		t.Fatal(err)
	}
	seg := result.File.Segments[0]
	if spent.Labelling != 0 || result.File.ContentDigest != nil || seg.ContentDigest != nil || seg.Canonical.Labelling.Reason != UncheckedReadFailed {
		t.Fatalf("failed prefix debits or canonical result: %+v, %+v", spent, seg.Canonical)
	}
}
