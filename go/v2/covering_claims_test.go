// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// coveringClaimCase is a case of P5/segment-summary or P5/source-index with the fields that a
// read decides; the plans of a selection are no part of it.
type coveringClaimCase struct {
	Label     string `json:"label"`
	InputFile string `json:"input_file"`
	Read      struct {
		Registry uint64 `json:"registry_version"`
	} `json:"read"`
	Capacity corpusCapacity `json:"capacity"`
	Result   struct {
		Range            string    `json:"range"`
		Membership       string    `json:"membership"`
		Fold             any       `json:"fold"`
		Finding          []any     `json:"finding"`
		Item             int       `json:"item"`
		Claim            string    `json:"claim"`
		VerifiedItems    []int     `json:"verified_items"`
		FindingsByItem   [][3]any  `json:"findings_by_item"`
		UnknownTypeItems []float64 `json:"unknown_frame_type_items"`
	} `json:"result"`
}

func coveringClaimReads(t *testing.T, name string, check func(*testing.T, coveringClaimCase, ReadResult)) {
	t.Helper()
	directory := filepath.Join("..", "..", "vectors", "v2", "P5")
	text, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []coveringClaimCase }
	if err := json.Unmarshal(text, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, c := range file.Cases {
		data, err := os.ReadFile(filepath.Join(directory, c.InputFile))
		if err != nil {
			t.Fatal(err)
		}
		for _, access := range []string{"whole", "forward"} {
			t.Run(c.Label+"/"+access, func(t *testing.T) {
				limits := c.Capacity
				limits.Access = access
				check(t, c, readAt(t, data, limits, c.Read.Registry, ReadInputs{}))
			})
		}
	}
}

// claimStatuses maps the reason of each judged claim of an item to its verdict.
func claimStatuses(result ReadResult, item int) map[FindingReason]StringIndexStatus {
	statuses := make(map[FindingReason]StringIndexStatus)
	if result.strings != nil {
		for _, claim := range result.strings.claims[0] {
			if claim.position == item {
				statuses[claim.reason] = claim.status
			}
		}
	}
	return statuses
}

// TestSummaryClaims reads each summary at item 3 of P5/segment-summary under both accesses and
// compares its admission, the verdict on each of its claims and its findings (P5-23a, P5-23c).
func TestSummaryClaims(t *testing.T) {
	const item = 3
	coveringClaimReads(t, "segment-summary.json", func(t *testing.T, c coveringClaimCase, result ReadResult) {
		want, statuses := c.Result, claimStatuses(result, item)
		for reason, status := range map[FindingReason]string{ReasonSummaryRange: want.Range, ReasonSummaryMembership: want.Membership} {
			if status != "" && string(statuses[reason]) != status {
				t.Errorf("%s is %q, want %q", reason, statuses[reason], status)
			}
		}
		found := findingsAt(result, item)
		switch {
		case want.Finding != nil:
			if len(found) != 1 || found[0].Code != stringIndexNames[want.Finding[0].(string)] || found[0].Reason.String() != want.Finding[1] {
				t.Errorf("findings %+v, want %v", found, want.Finding)
			}
		case len(found) != 0:
			t.Errorf("findings %+v, want none", found)
		}
		fold := result.File.Segments[0].Frames[item-1].Fold
		if want.Fold == "not_content" && fold.Tag != FoldTagNotContent {
			t.Errorf("fold %+v, want not_content", fold)
		}
		if _, opaque := want.Fold.([]any); opaque && fold.Tag != FoldTagOpaque {
			t.Errorf("fold %+v, want %v", fold, want.Fold)
		}
	})
}

// TestSourceIndexClaims reads the indexes of P5/source-index under both accesses and compares
// the set that the covered records verify, the findings of the others and the claim that a sealed
// frame leaves unverified (P5-23g, P5-23h).
func TestSourceIndexClaims(t *testing.T) {
	coveringClaimReads(t, "source-index.json", func(t *testing.T, c coveringClaimCase, result ReadResult) {
		want := c.Result
		verified := []int{}
		if result.strings != nil {
			for _, claim := range result.strings.claims[0] {
				if claim.status == StringIndexVerified {
					verified = append(verified, claim.position)
				}
			}
		}
		if want.VerifiedItems != nil && fmt.Sprint(verified) != fmt.Sprint(want.VerifiedItems) {
			t.Errorf("verified %v, want %v", verified, want.VerifiedItems)
		}
		if want.Claim != "" && string(claimStatuses(result, want.Item)[ReasonSourceIndex]) != want.Claim {
			t.Errorf("claim of item %d is %q, want %q", want.Item, claimStatuses(result, want.Item)[ReasonSourceIndex], want.Claim)
		}
		if want.VerifiedItems == nil && want.FindingsByItem == nil {
			return // The case states the claim of one item alone.
		}
		var found [][3]any
		var unknown []float64
		for _, frame := range result.File.Segments[0].Frames {
			for _, finding := range findingsAt(result, frame.Position) {
				switch finding.Code {
				case FindingIndexClaimFailed:
					found = append(found, [3]any{frame.Position, "index_claim_failed", finding.Reason.String()})
				case FindingMalformedValue:
					found = append(found, [3]any{frame.Position, "malformed_value", finding.Reason.String()})
				case FindingUnknownEnumerationValue:
					unknown = append(unknown, float64(frame.Position))
				}
			}
		}
		if fmt.Sprint(found) != fmt.Sprint(want.FindingsByItem) {
			t.Errorf("findings %v, want %v", found, want.FindingsByItem)
		}
		if fmt.Sprint(unknown) != fmt.Sprint(want.UnknownTypeItems) {
			t.Errorf("unknown types %v, want %v", unknown, want.UnknownTypeItems)
		}
	})
}

// TestClaimsAfterLostItem puts an opaque item that is not a frame into the files of the P5
// vectors. It leaves both claims of a summary behind it unverified, also with no frame between
// them (P5-23c). A string index is compared with a target before the item, but not with one
// behind it or one that it can have held (P5-23f).
func TestClaimsAfterLostItem(t *testing.T) {
	read := func(t *testing.T, name string, before int, access string) ReadResult {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P5", name))
		if err != nil {
			t.Fatal(err)
		}
		limits := corpusCapacity{}
		for _, c := range stringIndexCases(t) {
			if c.Input.Bytes == "" {
				limits = c.Capacity
			}
		}
		limits.Access = access
		frames := readAt(t, data, limits, 3, ReadInputs{}).File.Segments[0].Frames
		at := frames[before-1].Offset
		data = slices.Concat(data[:at], []byte{0x82, 9, 9}, data[at:])
		return readAt(t, data, limits, 3, ReadInputs{})
	}
	for _, access := range []string{"whole", "forward"} {
		for _, name := range []string{"true", "false-range", "false-membership"} {
			for before := 1; before <= 3; before++ {
				result := read(t, "segment-summary."+name+".bin", before, access)
				statuses, found := claimStatuses(result, 4), findingsAt(result, 4)
				if statuses[ReasonSummaryRange] != StringIndexUnverified || statuses[ReasonSummaryMembership] != StringIndexUnverified || len(found) != 0 {
					t.Errorf("%s summary %s, item lost before %d: %v, findings %+v", access, name, before, statuses, found)
				}
			}
		}
		for before, want := range map[int]StringIndexStatus{1: StringIndexUnverified, 2: StringIndexVerified} {
			index := stringIndexOf(read(t, "string-index.plain.bin", before, access), 3)
			if index == nil || index.status != want {
				t.Errorf("%s string index, item lost before %d: %+v, want %s", access, before, index, want)
			}
		}
	}
	for doubt, want := range map[bool]StringIndexStatus{false: StringIndexContradicts, true: StringIndexUnverified} {
		if got := new(stringIndexStore).compare(stringIndexBinding{}, unitFilter{}, doubt); got != want {
			t.Errorf("target not read, doubt %v: %s, want %s", doubt, got, want)
		}
	}
}
