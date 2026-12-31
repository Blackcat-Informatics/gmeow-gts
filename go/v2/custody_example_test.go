// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

type custodyView struct {
	Length         int
	SHA256, Commit string
}

// checkCustody reads with the key of B alone, then with the recovery input added. With
// backup it reads with that input first, so the last read restores a withdrawn key.
// name is the prefix of the two entries of exampleReads.
func checkCustody(t *testing.T, data []byte, view custodyView, name string, b SegmentKey, recovery SealingInput, backup bool) {
	t.Helper()
	sum := sha256.Sum256(data)
	if len(data) != view.Length || hex.EncodeToString(sum[:]) != view.SHA256 {
		t.Fatal("wrong custody input")
	}
	recovery.SegmentKeys = append(recovery.SegmentKeys, b)
	type step struct {
		input  SealingInput
		held   string
		scopes []string
	}
	opened := step{recovery, "both", []string{"A", "B"}}
	steps := []step{{SealingInput{SegmentKeys: []SegmentKey{b}}, "b_only", []string{"B"}}, opened}
	if backup {
		steps = append([]step{opened}, steps...)
	}
	for _, step := range steps {
		members := readExample(t, data, step.input, view.Commit, name+"/"+step.held)
		if len(members) != 2*len(step.scopes) {
			t.Fatal("wrong number of readable members")
		}
		for i, scope := range step.scopes {
			record := encArray(encText("sample"), encText(scope), encBytes([]byte("green")))
			unit := hash("gts2 unit", record)
			pin := encArray(encArray(encUint(1), encBytes(unit[:])), encUint(uint64(len(record))))
			inventory := encArray(encText("inventory"), encUint(1), encArray(pin, pin))
			for j, expected := range [][]byte{record, inventory} {
				member := members[2*i+j]
				raw, ok := member.bytes()
				if !ok || member.state != blobComplete || !bytes.Equal(raw, expected) {
					t.Fatalf("wrong bytes for scope %s member %d", scope, j)
				}
			}
		}
	}
}

// TestCustodyExample withdraws the key of A from each view of the custody file, then
// restores it from a surviving backup. The checkpoint and restored views are copies.
func TestCustodyExample(t *testing.T) {
	var base struct {
		Input  string `json:"input_file"`
		Scopes []struct {
			Key [2]string `json:"external_segment_key"`
		}
		Views struct {
			Original, Predecessor custodyView
			Checkpoint, Restored  string
		}
	}
	if err := json.Unmarshal(exampleBytes(t, "examples/custody.json"), &base); err != nil {
		t.Fatal(err)
	}
	views := base.Views
	if views.Checkpoint != "original" || views.Restored != "predecessor" {
		t.Fatal("unexpected copy source")
	}
	full := exampleBytes(t, "examples/"+base.Input)
	a, b := exampleSegmentKey(t, base.Scopes[0].Key), exampleSegmentKey(t, base.Scopes[1].Key)
	if len(full) != views.Original.Length || views.Predecessor.Length > len(full) {
		t.Fatal("wrong file extent")
	}
	for name, source := range map[string]string{
		"original": "original", "predecessor": "predecessor", "checkpoint": views.Checkpoint, "restored": views.Restored,
	} {
		t.Run(name, func(t *testing.T) {
			view := map[string]custodyView{"original": views.Original, "predecessor": views.Predecessor}[source]
			checkCustody(t, full[:view.Length], view, "custody.json/"+source, b, SealingInput{SegmentKeys: []SegmentKey{a}}, true)
		})
	}
}

// TestSurvivingAccess recovers A without its direct key through a recipient wrap,
// a shared secret and a retained derivation root.
func TestSurvivingAccess(t *testing.T) {
	var controls struct {
		Cases []struct {
			custodyView
			Path     string
			Input    string    `json:"input_file"`
			BKey     [2]string `json:"b_key"`
			Retained struct {
				ID        string `json:"a_id"`
				Root      string
				Recipient []json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(exampleBytes(t, "examples/custody-controls.json"), &controls); err != nil {
		t.Fatal(err)
	}
	if len(controls.Cases) != 3 {
		t.Fatal("unexpected recovery paths")
	}
	for _, c := range controls.Cases {
		t.Run(c.Path, func(t *testing.T) {
			b := exampleSegmentKey(t, c.BKey)
			var extra SealingInput
			var a SegmentKey
			decodeKey(t, c.Retained.ID, a.KeyID[:])
			switch c.Path {
			case "wrap":
				var r RecipientKey
				var id, seed string
				for i, out := range []any{&r.Suite, &id, &seed} {
					if err := json.Unmarshal(c.Retained.Recipient[i], out); err != nil {
						t.Fatal(err)
					}
				}
				decodeKey(t, id, r.RecipientKeyID[:])
				decodeKey(t, seed, r.Seed[:])
				extra.RecipientKeys = []RecipientKey{r}
			case "derived":
				var root [32]byte
				decodeKey(t, c.Retained.Root, root[:])
				derive := func(scope string) []byte {
					mac := hmac.New(sha256.New, root[:])
					mac.Write(encArray(encText("example.custody"), encUint(1), encText(scope)))
					return mac.Sum(nil)
				}
				if !bytes.Equal(derive("B"), b.Key[:]) {
					t.Fatal("wrong derivation for B")
				}
				copy(a.Key[:], derive("A"))
				extra.SegmentKeys = []SegmentKey{a}
			case "shared":
				a.Key = b.Key
				extra.SegmentKeys = []SegmentKey{a}
			default:
				t.Fatalf("unknown recovery path %q", c.Path)
			}
			checkCustody(t, exampleBytes(t, "examples/"+c.Input), c.custodyView, "custody-controls.json/"+c.Path, b, extra, false)
		})
	}
}
