// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

type recipientVector struct {
	evidenceVectorCase
	ReadStopped string `json:"read_stopped"`
	Result      struct {
		UnwrappedSK string `json:"unwrapped_sk"`
	} `json:"result"`
}

func recipientCases(t *testing.T, part, name string) []recipientVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", part, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []recipientVector }
	if err := json.Unmarshal(data, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("no cases in %s: %v", name, err)
	}
	return file.Cases
}

func (c recipientVector) read(t *testing.T, part string, registry uint64, inputs ReadInputs) WireResult {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", part, c.InputFile))
	if err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = registry
	capacity.CryptographicUnits = c.Capacity.CryptographicUnits
	inputs.Sealing = c.sealingInput(t)
	return ReadWith(t.Context(), data, capacity, inputs)
}

// This shared example checks all three operations of a sealed signed read:
// X-Wing resolution at stage 1, opening at stage 2 and verification at stage 5.
func TestRecipientBudgetExample(t *testing.T) {
	cases := recipientCases(t, "P7", "read__budget__sealed-example")
	registry, inputs := readInputs(t, cases[len(cases)-1].ReadResult)
	for _, c := range cases {
		t.Run(c.Label, func(t *testing.T) {
			result := c.read(t, "P7", registry, inputs)
			if result.Refused != nil {
				t.Fatal(result.Refused)
			}
			if c.ReadStopped != "" {
				if result.Stopped == nil || hex.EncodeToString(result.Stopped.Encode()) != c.ReadStopped || result.Dispatch != "" || len(result.Segments) != 0 {
					t.Fatalf("expected %s with no wire claims, got %v", c.ReadStopped, result.Stopped)
				}
				return
			}
			if result.Stopped != nil || result.Dispatch != SecondGeneration {
				t.Fatalf("exact credit: %v, %v", result.Stopped, result.Dispatch)
			}
			var resolved, signatures int
			for _, segment := range result.Segments {
				for _, item := range segment.Items {
					if f := item.Frame; f != nil {
						if f.KeyResolution != nil && f.KeyResolution.Status == KeyHeld {
							resolved++
						}
						for _, sig := range f.Signatures {
							if sig.Status == SignatureValid {
								signatures++
							}
						}
					}
				}
			}
			if resolved != 1 || signatures != 2 {
				t.Fatalf("exact credit resolved %d keys and verified %d signatures", resolved, signatures)
			}
		})
	}
}

// A rejected declaration adds no key. The public result reports the first
// P8-59 violation at the position and byte extent of the declaration.
func TestKeyDeclarationVectors(t *testing.T) {
	for _, name := range []string{
		"p8-flags", "p8-keys-storage", "p8-keys-empty", "p8-keys-counts", "p8-keys-context", "p8-keys-repeated", "p8-keys-precedence",
		"p8-layout-pass", "p8-layout-two-entries", "p8-layout-not-next", "p8-layout-early-use", "p8-layout-unused-entry", "p8-layout-first-use-order",
	} {
		t.Run(name, func(t *testing.T) {
			for _, c := range recipientCases(t, "P8", name) {
				registry, inputs := readInputs(t, c.ReadResult)
				inputs.Sealing = c.sealingInput(t)
				capacity := DefaultReadCapacity()
				capacity.RegistryVersion = registry
				wire, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P8", c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				result, _, err := ReadWhole(t.Context(), wire, capacity, inputs)
				if err != nil {
					t.Fatal(err)
				}
				if got := hex.EncodeToString(result.Encode()); got != c.ReadResult {
					t.Errorf("encoded read result differs from %s", name)
				}
			}
		})
	}
}

// P8-6 applies at the flag field even when no key declaration can be judged.
func TestKeyFrameFlagsBeforeLinkAndCapacity(t *testing.T) {
	c := recipientCases(t, "P8", "p8-flags")[0]
	wire, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P8", c.InputFile))
	if err != nil {
		t.Fatal(err)
	}
	openerEnd, reason := itemEnd(wire, 0)
	if reason != "" {
		t.Fatal(reason)
	}
	fields, reason := array(wire[openerEnd:], 11)
	if reason != "" {
		t.Fatal(reason)
	}
	for range 9 {
		fields.next()
	}
	id, reason := byteValue(fields.next(), 32)
	if reason != "" {
		t.Fatal(reason)
	}
	id[0] ^= 1
	for _, tc := range []struct {
		registry uint64
		findings int
	}{{1, 0}, {2, 1}} {
		capacity := DefaultReadCapacity()
		capacity.RegistryVersion, capacity.StoredBytesPerFrame = tc.registry, 0
		result, _, err := ReadWhole(t.Context(), wire, capacity, ReadInputs{})
		if err != nil {
			t.Fatal(err)
		}
		frame := result.File.Segments[0].Frames[0]
		if frame.Link != LinkStateBroken || frame.Payload.Tag != PayloadTagUnchecked {
			t.Fatalf("registry %d: link %v or payload %+v", tc.registry, frame.Link, frame.Payload)
		}
		count := 0
		for _, f := range frame.Findings {
			if f.Code == FindingMalformedValue {
				if f.Reason != ReasonForbiddenCombination || f.Position == nil || *f.Position != 1 ||
					f.Offset == nil || *f.Offset != uint64(openerEnd) || f.Length == nil || *f.Length != uint64(len(wire)-openerEnd) {
					t.Fatalf("registry %d: malformed flags finding %+v", tc.registry, f)
				}
				count++
			}
		}
		if count != tc.findings {
			t.Fatalf("registry %d: %d malformed flags findings", tc.registry, count)
		}
	}
}

func TestRecipientResolutionVectors(t *testing.T) {
	for _, name := range []string{"p8-wrap-kat", "p8-wrap-conflict", "p8-wrap-tamper", "p8-wrap-partial", "p8-wrap-trial-order", "p8-wrap-lengths", "p8-wrap-target", "p8-wrap-order", "p8-wrap-repeat-frames", "p8-wrap-precedence"} {
		t.Run(name, func(t *testing.T) {
			for _, c := range recipientCases(t, "P8", name) {
				registry, inputs := readInputs(t, c.ReadResult)
				result := c.read(t, "P8", registry, inputs)
				if result.Stopped != nil || result.Refused != nil {
					t.Fatalf("unexpected read outcome: %v %v", result.Stopped, result.Refused)
				}
				data, err := hex.DecodeString(c.ReadResult)
				if err != nil {
					t.Fatal(err)
				}
				var fields []any
				if err := cbor.Unmarshal(data, &fields); err != nil {
					t.Fatal(err)
				}
				segments := fields[6].([]any)[1].([]any)
				if len(result.Segments) != len(segments) {
					t.Fatalf("read %d segments, want %d", len(result.Segments), len(segments))
				}
				for i, segment := range segments {
					for _, item := range segment.([]any)[16].([]any) {
						frame := item.([]any)
						index := frame[0].(uint64)
						observed := result.Segments[i].Items[index].Frame
						judgeRecipientObservations(t, observed, frame[len(frame)-1].([]any))
					}
				}
				if c.Result.UnwrappedSK != "" {
					checkUnwrappedKey(t, c, result.Segments[0], registry)
				}
			}
		})
	}
}

// The sole wrap in the section 13.2 known-answer file must resolve to its
// published 32-byte plaintext. The public read result omits secret key bytes.
func checkUnwrappedKey(t *testing.T, c recipientVector, s Segment, registry uint64) {
	t.Helper()
	work := wireSignatureBudget{remaining: c.Capacity.CryptographicUnits}
	keys, refused := work.admitSealing(c.sealingInput(t))
	table := s.keyTable(registry)
	for i, item := range s.Items {
		if item.Frame != nil && item.Frame.Type == keysType {
			table.apply(s, i)
		}
	}
	if refused != nil || len(table.entries) != 1 {
		t.Fatalf("known-answer key table: %d entries, %v", len(table.entries), refused)
	}
	entry := &table.entries[0]
	resolution := entry.resolve(*s.Opener.ID, keys, &work)
	if resolution.Status != KeyHeld || hex.EncodeToString(entry.key[:]) != c.Result.UnwrappedSK {
		t.Fatal("resolved segment key differs from the P8 known answer")
	}
}

func judgeRecipientObservations(t *testing.T, frame *Frame, findings []any) {
	t.Helper()
	if frame.Type != keysType && frame.Type != sealedType {
		return
	}
	want := KeyResolution{Status: KeyHeld}
	var issues []Reason
	for _, entry := range findings {
		finding := entry.([]any)
		switch finding[0].(uint64) {
		case 7: // malformed_value for an individual wrapper in these keys frames
			reasons := map[int64]Reason{5: WrongLength, 6: OutOfRange, 8: UnorderedOrRepeated}
			issues = append(issues, reasons[optionNumber(t, finding[1])])
		case 49:
			want.Status = KeyNotHeld
			want.SealedFrames = uint64(optionNumber(t, finding[6]))
		case 50:
			want.UnwrapFailures++
		case 51:
			want.Status = KeyConflict
		}
	}
	if frame.Type == sealedType {
		if frame.KeyResolution == nil || *frame.KeyResolution != want {
			t.Fatalf("segment key resolution %+v, want %+v", frame.KeyResolution, want)
		}
	} else {
		var found []Reason
		for _, issue := range frame.RecipientIssues {
			found = append(found, issue.Reason)
		}
		if !slices.Equal(found, issues) {
			t.Fatalf("wrapper issues %v, want %v", found, issues)
		}
	}
}

// A duplicate must win over deriving the second seed, even if it mismatches.
func TestRecipientInputRefusalOrder(t *testing.T) {
	input := recipientCases(t, "P8", "p8-wrap-kat")[0].sealingInput(t)
	second := input.RecipientKeys[0]
	second.Seed[0] ^= 1
	input.RecipientKeys = append(input.RecipientKeys, second)
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 2
	read := func() WireResult { return ReadWith(t.Context(), nil, capacity, ReadInputs{Sealing: input}) }
	capacity.CryptographicUnits = 107 // two scans, sort, first derivation one short
	if result := read(); result.Stopped == nil || result.Stopped.Stage != StageKeyInput || result.Refused != nil {
		t.Fatalf("derivation one short: %v, %v", result.Stopped, result.Refused)
	}
	capacity.CryptographicUnits = 108
	var refused *SealingInputRefused
	if result := read(); !errors.As(result.Refused, &refused) || refused.Index != 1 || refused.Reason != DuplicateRecipientKey {
		t.Fatalf("duplicate input: %v", result.Refused)
	}
	input.RecipientKeys = []RecipientKey{second}
	if result := read(); !errors.As(result.Refused, &refused) || refused.Index != 0 || refused.Reason != RecipientKeyMismatch {
		t.Fatalf("mismatched seed: %v", result.Refused)
	}
	// The five-byte suite encoding raises the scan price from ten to eleven.
	input.RecipientKeys[0].Suite = 65536
	capacity.CryptographicUnits = 10
	if result := read(); result.Stopped == nil || result.Stopped.Stage != StageKeyInput {
		t.Fatalf("unknown suite scan one short: %v", result.Stopped)
	}
	capacity.CryptographicUnits = 11
	if result := read(); !errors.As(result.Refused, &refused) || refused.Reason != RecipientKeyMismatch {
		t.Fatalf("unknown suite after scan: %v", result.Refused)
	}
}
