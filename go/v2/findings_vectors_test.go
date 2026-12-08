// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// sealFindingCodes are the finding codes that the sealed-frame reader emits.
var sealFindingCodes = map[uint64]bool{20: true, 49: true, 50: true, 51: true, 52: true}

// vectorRead is the read key of a corpus case, as far as the Go reader takes it.
type vectorRead struct {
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
}

func (r vectorRead) inputs(t *testing.T) ReadInputs {
	c := budgetVectorCase{}
	c.Read.TrustedKeys, c.Read.HeldKeys, c.Read.Sealing = r.TrustedKeys, r.HeldKeys, r.Sealing
	return c.inputs(t)
}

// optional decodes an option [1] or [2, value] to its value.
func optional(t *testing.T, option any) (uint64, bool) {
	t.Helper()
	items, ok := option.([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("option %v", option)
	}
	if items[0].(uint64) == 1 {
		return 0, false
	}
	return items[1].(uint64), true
}

// findingText is the comparison form of a finding of a frame.
func findingText(segment int, finding Finding) string {
	number := func(value *uint64) string {
		if value == nil {
			return "-"
		}
		return fmt.Sprint(*value)
	}
	return fmt.Sprintf("seg %d code %d reason %d pos %s off %s len %s count %s", segment, finding.Code, finding.Reason,
		number(finding.Position), number(finding.Offset), number(finding.Length), number(finding.Count))
}

// readerRegistry is the registry version that a read_result records for its reader.
func readerRegistry(t *testing.T, readResult string) uint64 {
	t.Helper()
	raw, err := hex.DecodeString(readResult)
	if err != nil {
		t.Fatal(err)
	}
	var result []any
	if err := cbor.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result[1].(uint64)
}

// expectedSealFindings reads the sealed-frame findings of the frames of a read_result.
func expectedSealFindings(t *testing.T, readResult string) []string {
	t.Helper()
	raw, err := hex.DecodeString(readResult)
	if err != nil {
		t.Fatal(err)
	}
	var result []any
	if err := cbor.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	file := result[6].([]any)
	var found []string
	if file[0].(uint64) != 2 {
		return found
	}
	for index, entry := range file[1].([]any) {
		segment := entry.([]any)
		for _, frame := range segment[16].([]any) {
			for _, item := range frame.([]any)[10].([]any) {
				fields := item.([]any)
				code := fields[0].(uint64)
				if !sealFindingCodes[code] {
					continue
				}
				var finding Finding
				finding.Code = FindingCode(code)
				if reason, present := optional(t, fields[1]); present {
					finding.Reason = FindingReason(reason)
				}
				if code == 20 && finding.Reason != ReasonFailedOpenings {
					continue
				}
				for slot, target := range map[int]**uint64{3: &finding.Position, 4: &finding.Offset, 5: &finding.Length, 6: &finding.Count} {
					if value, present := optional(t, fields[slot]); present {
						*target = uintPointer(value)
					}
				}
				found = append(found, findingText(index, finding))
			}
		}
	}
	return found
}

func producedSealFindings(result WireResult) []string {
	var found []string
	for index, segment := range result.Segments {
		for _, item := range segment.Items {
			if item.Frame == nil {
				continue
			}
			for _, finding := range item.Frame.Findings {
				// The opening reports the findings of the inner payload and of the
				// envelope as well; the corpus is compared here for the sealing findings.
				if !sealFindingCodes[uint64(finding.Code)] || (finding.Code == FindingExceedsCapacity && finding.Reason != ReasonFailedOpenings) {
					continue
				}
				found = append(found, findingText(index, finding))
			}
		}
	}
	return found
}

// TestSealFindingsMatchTheCorpus reads every corpus case with a recorded read_result
// and compares the sealing findings (segment_key_not_held, unwrap_failed,
// key_conflict, seal_failed and exceeds_capacity with failed_openings) of its frames
// with the ones the reader emits, with the case's own keys.
func TestSealFindingsMatchTheCorpus(t *testing.T) {
	root := filepath.Join("..", "..", "vectors", "v2")
	corpus := os.DirFS(root)
	checked, skipped := 0, 0
	err := fs.WalkDir(corpus, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".json") || strings.Contains(path, "proposals") {
			return err
		}
		text, err := fs.ReadFile(corpus, path)
		if err != nil {
			return err
		}
		for _, c := range decodeResultCases(text) {
			data, err := fs.ReadFile(corpus, filepath.Join(filepath.Dir(path), c.InputFile))
			if err != nil || readerRegistry(t, c.ReadResult) > 2 {
				skipped++
				continue
			}
			t.Run(path+":"+c.Label, func(t *testing.T) {
				want := expectedSealFindings(t, c.ReadResult)
				inputs := c.Read.inputs(t)
				inputs.RegistryVersion = readerRegistry(t, c.ReadResult)
				result := ReadWith(data, DefaultReadCapacity(), inputs)
				if result.Stopped != nil || result.Refused != nil {
					t.Skipf("the read ended with %v %v", result.Stopped, result.Refused)
				}
				got := producedSealFindings(result)
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Fatalf("sealing findings\n got  %v\n want %v", got, want)
				}
			})
			checked++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("compared %d cases, skipped %d without a stored input or of a reader of a registry version above 2", checked, skipped)
}

// resultCase is a case of a corpus entry that records a read_result for a stored input.
type resultCase struct {
	Label      string     `json:"label"`
	InputFile  string     `json:"input_file"`
	ReadResult string     `json:"read_result"`
	Read       vectorRead `json:"read"`
}

// decodeResultCases returns the cases of a description that have an input and a
// read_result; a file that is not such a description has none.
func decodeResultCases(text []byte) []resultCase {
	var file struct {
		Cases []resultCase `json:"cases"`
	}
	var cases []resultCase
	if json.Unmarshal(text, &file) == nil {
		for _, c := range file.Cases {
			if c.ReadResult != "" && c.InputFile != "" {
				cases = append(cases, c)
			}
		}
	}
	return cases
}
