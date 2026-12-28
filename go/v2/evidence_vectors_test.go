// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// profileViolationCode is the finding code of profile_violation.
const profileViolationCode = 46

// evidenceVectorCase is one case of a vector of vectors/v2/PF-evidence.
type evidenceVectorCase struct {
	Label     string `json:"label"`
	InputFile string `json:"input_file"`
	Capacity  struct {
		StoredBytesPerFrame  uint64 `json:"stored_bytes_per_frame"`
		DecodedBytesPerFrame uint64 `json:"decoded_bytes_per_frame"`
		DecodedBytesPerRead  uint64 `json:"decoded_bytes_per_read"`
		ItemsPerRead         uint64 `json:"items_per_read"`
		CryptographicUnits   uint64 `json:"cryptographic_units"`
	} `json:"capacity"`
	ReadResult string `json:"read_result"`
	Read       struct {
		RegistryVersion uint64 `json:"registry_version"`
		SealingInput    *struct {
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
}

// evidenceExpectation is a profile_violation finding of a read_result, with
// the field the runner compares; position and count are -1 where absent.
type evidenceExpectation struct {
	segment  int
	check    uint64
	position int64
	count    int64
}

// decodeKey fills into with the hexadecimal text, which must be exactly its length.
func decodeKey(t *testing.T, text string, into []byte) {
	t.Helper()
	decoded, err := hex.DecodeString(text)
	if err != nil || len(decoded) != len(into) {
		t.Fatalf("%q is not %d hexadecimal bytes: %v", text, len(into), err)
	}
	copy(into, decoded)
}

// sealingInput decodes the direct keys and recipient seeds of the corpus case.
func (c evidenceVectorCase) sealingInput(t *testing.T) SealingInput {
	t.Helper()
	var input SealingInput
	given := c.Read.SealingInput
	if given == nil {
		return input
	}
	for _, entry := range given.RecipientKeys {
		key := RecipientKey{Suite: entry.Suite}
		decodeKey(t, entry.RecipientKeyID, key.RecipientKeyID[:])
		decodeKey(t, entry.Seed, key.Seed[:])
		input.RecipientKeys = append(input.RecipientKeys, key)
	}
	for _, entry := range given.SegmentKeys {
		var key SegmentKey
		decodeKey(t, entry.KeyID, key.KeyID[:])
		decodeKey(t, entry.SegmentKey, key.Key[:])
		input.SegmentKeys = append(input.SegmentKeys, key)
	}
	return input
}

// optionValue returns the value of a present option [2, v] and whether it is present.
func optionValue(t *testing.T, option any) (any, bool) {
	t.Helper()
	items, ok := option.([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("option %v is not an array", option)
	}
	if items[0] == uint64(1) {
		return nil, false
	}
	if items[0] != uint64(2) || len(items) != 2 {
		t.Fatalf("option %v is neither absent nor present", option)
	}
	return items[1], true
}

// optionNumber reads an option(uint) as a number, or -1 when absent.
func optionNumber(t *testing.T, option any) int64 {
	t.Helper()
	value, present := optionValue(t, option)
	if !present {
		return -1
	}
	number, ok := value.(uint64)
	if !ok {
		t.Fatalf("option value %v is not a uint", value)
	}
	return int64(number)
}

// profileViolations collects the evidence profile_violation findings of a finding list.
func profileViolations(t *testing.T, segment int, findings any, into *[]evidenceExpectation) {
	t.Helper()
	list, ok := findings.([]any)
	if !ok {
		t.Fatalf("findings %v is not a list", findings)
	}
	for _, entry := range list {
		finding := entry.([]any)
		if finding[0] != uint64(profileViolationCode) {
			continue
		}
		subject, present := optionValue(t, finding[2])
		if !present {
			t.Fatalf("profile_violation has no subject")
		}
		fields := subject.([]any)
		if fields[0] != uint64(4) || fields[1] != uint64(EvidenceProfile) {
			continue
		}
		check := optionNumber(t, fields[2])
		if check < 0 {
			t.Fatalf("profile_violation subject %v has no check", fields)
		}
		*into = append(*into, evidenceExpectation{
			segment: segment, check: uint64(check),
			position: optionNumber(t, finding[3]), count: optionNumber(t, finding[6]),
		})
	}
}

// readInputs decodes the trusted and held keys that a read_result records as
// its inputs: the key identifiers of trusted_keys, and the key identifier,
// algorithm and public key of each held key.
func readInputs(t *testing.T, readResult string) (uint64, ReadInputs) {
	t.Helper()
	encoded, err := hex.DecodeString(readResult)
	if err != nil {
		t.Fatal(err)
	}
	var result []any
	if err := cbor.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	inputs := result[5].([]any)
	digest := func(value any) Digest {
		bytes, ok := value.([]byte)
		if !ok || len(bytes) != len(Digest{}) {
			t.Fatalf("key identifier %v is not a digest", value)
		}
		return Digest(bytes)
	}
	var trusted []Digest
	for _, id := range inputs[0].([]any) {
		trusted = append(trusted, digest(id))
	}
	var held []HeldKey
	for _, entry := range inputs[1].([]any) {
		fields := entry.([]any)
		held = append(held, HeldKey{KeyID: digest(fields[0]), Algorithm: fields[1].(uint64), PublicKey: fields[2].([]byte)})
	}
	return result[1].(uint64), ReadInputs{TrustedKeys: trusted, HeldKeys: held}
}

// expectedEvidenceFindings decodes the evidence profile_violation findings of
// a read_result: those of each segment and of each of its frames.
func expectedEvidenceFindings(t *testing.T, readResult string) []evidenceExpectation {
	t.Helper()
	encoded, err := hex.DecodeString(readResult)
	if err != nil {
		t.Fatal(err)
	}
	var result []any
	if err := cbor.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	file := result[6].([]any)
	if file[0] != uint64(2) {
		t.Fatalf("file_result tag %v is not second_generation", file[0])
	}
	var found []evidenceExpectation
	for _, entry := range file[1].([]any) {
		segment := entry.([]any)
		ordinal := int(segment[0].(uint64))
		for _, frame := range segment[16].([]any) {
			fields := frame.([]any)
			profileViolations(t, ordinal, fields[len(fields)-1], &found)
		}
		profileViolations(t, ordinal, segment[len(segment)-1], &found)
	}
	return found
}

func evidenceExpectations(findings []EvidenceFinding) []evidenceExpectation {
	var produced []evidenceExpectation
	for _, finding := range findings {
		expectation := evidenceExpectation{segment: finding.Segment, check: uint64(finding.Check), position: -1, count: -1}
		if finding.Position != nil {
			expectation.position = int64(*finding.Position)
		}
		if finding.Count != nil {
			expectation.count = int64(*finding.Count)
		}
		produced = append(produced, expectation)
	}
	return produced
}

func sortedExpectations(list []evidenceExpectation) []string {
	text := make([]string, 0, len(list))
	for _, e := range list {
		text = append(text, fmt.Sprintf("segment %d check %d position %d count %d", e.segment, e.check, e.position, e.count))
	}
	slices.Sort(text)
	return text
}

// TestEvidenceVectorsMatchTheGoChecks reads every case of vectors/v2/PF-evidence
// and compares its profile_violation findings of all eight checks with the ones
// CheckEvidence produces, with the trusted and held keys that each read_result
// records as its inputs and the sealing_input of the case.
func TestEvidenceVectorsMatchTheGoChecks(t *testing.T) {
	directory := filepath.Join("..", "..", "vectors", "v2", "PF-evidence")
	names, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no vector files in %s: %v", directory, err)
	}
	visited := 0
	for _, name := range names {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Cases []evidenceVectorCase `json:"cases"`
		}
		if err := json.Unmarshal(text, &file); err != nil {
			t.Fatal(err)
		}
		if len(file.Cases) == 0 {
			t.Fatalf("%s holds no case", name)
		}
		base := strings.TrimSuffix(filepath.Base(name), ".json")
		for _, c := range file.Cases {
			visited++
			t.Run(base+"/"+c.Label, func(t *testing.T) {
				expected := expectedEvidenceFindings(t, c.ReadResult)
				if base == "evidence-writer-filler-marks" {
					if len(expected) != 0 {
						t.Fatalf("expected no profile_violation, have %v", expected)
					}
					t.Log("the reader of this case claims no profile: Go does not judge its resync marks")
					return
				}
				data, err := os.ReadFile(filepath.Join(directory, c.InputFile))
				if err != nil {
					t.Fatal(err)
				}
				capacity := ReadCapacity{
					StoredBytesPerFrame: c.Capacity.StoredBytesPerFrame, DecodedBytesPerFrame: c.Capacity.DecodedBytesPerFrame,
					DecodedBytesPerRead: c.Capacity.DecodedBytesPerRead, ItemsPerRead: c.Capacity.ItemsPerRead,
					CryptographicUnits: c.Capacity.CryptographicUnits,
				}
				registry, inputs := readInputs(t, c.ReadResult)
				capacity.RegistryVersion = registry
				inputs.Sealing = c.sealingInput(t)
				if base == "evidence-suppress-sealed" {
					checkEvidenceCredit(t, data, capacity, inputs, expected)
				}
				findings, err := ReadWith(t.Context(), data, capacity, inputs).CheckEvidence()
				if err != nil {
					t.Fatal(err)
				}
				got, wanted := sortedExpectations(evidenceExpectations(findings)), sortedExpectations(expected)
				if !slices.Equal(got, wanted) {
					t.Fatalf("evidence findings\n got  %v\n want %v", got, wanted)
				}
				t.Logf("all eight checks judged: %d expected findings reproduced", len(expected))
			})
		}
	}
	t.Logf("visited %d cases of %d files", visited, len(names))
}

// The later segment's sealed opening costs 18 and precedes the earlier
// segment's signature verification (68). The three input lists cost 582.
func checkEvidenceCredit(t *testing.T, data []byte, capacity ReadCapacity, inputs ReadInputs, expected []evidenceExpectation) {
	t.Helper()
	for _, tc := range []struct{ credit, stage uint64 }{
		{0, StageKeyInput},
		{581, StageKeyInput},
		{599, StageSealedOpening},
		{600, StageSignature},
		{667, StageSignature},
	} {
		capacity.CryptographicUnits = tc.credit
		out := ReadWith(t.Context(), data, capacity, inputs)
		if out.Stopped == nil || out.Stopped.Stage != tc.stage || out.Stopped.Resource != CryptographicCredit || len(out.Segments) != 0 {
			t.Fatalf("credit %d: got %v, want stage %d", tc.credit, out.Stopped, tc.stage)
		}
	}
	capacity.CryptographicUnits = 668
	findings, err := ReadWith(t.Context(), data, capacity, inputs).CheckEvidence()
	if err != nil {
		t.Fatalf("exact credit failed: %v", err)
	}
	if !slices.Equal(sortedExpectations(evidenceExpectations(findings)), sortedExpectations(expected)) {
		t.Fatalf("exact credit changed the evidence findings: %v", findings)
	}
}
