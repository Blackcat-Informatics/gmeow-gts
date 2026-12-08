// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	if c.Read.Signal != "" {
		inputs.Cancelled = func() bool { return true }
	}
	return inputs
}

// TestBudgetVectorsStopAtTheRecordedDebit reads every case of the P7 work-budget
// entries that the Go reader's inputs can state. A case that stops must give the
// recorded read_stopped, byte for byte, and no other claim; a case that completes
// must spend exactly the recorded cryptographic total and the recorded labelling
// total (the sum of the debits of each stage). A read that the wire read does not stop
// goes through BuildReadResult, which makes the L1 runs of the labelling credit.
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
				capacity, _ := c.Capacity.capacity()
				inputs := c.inputs(t)
				result := ReadWith(data, capacity, inputs)
				stopped := result.Stopped
				if stopped == nil && result.Refused == nil {
					_, stopped = BuildReadResult(result, capacity, inputs)
				}
				if c.ReadStopped != "" {
					if stopped == nil {
						t.Fatalf("the read completed; want read_stopped %s", c.ReadStopped)
					}
					if got := hex.EncodeToString(stopped.Encode()); got != c.ReadStopped {
						t.Fatalf("read_stopped %s, want %s", got, c.ReadStopped)
					}
					if result.Stopped != nil {
						if len(result.Segments) != 0 || result.Dispatch != "" {
							t.Fatalf("a stopped read holds claims: %d segments, dispatch %q", len(result.Segments), result.Dispatch)
						}
						if _, err := result.CheckEvidence(); !errors.Is(err, result.Stopped) {
							t.Fatalf("CheckEvidence of a stopped read: %v", err)
						}
					}
					return
				}
				if stopped != nil || result.Refused != nil {
					t.Fatalf("the read ended with %v %v; want a completed read", stopped, result.Refused)
				}
				spent := result.work.spent()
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
