// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

type stringIndexCase struct {
	Label        string           `json:"label"`
	InputFile    string           `json:"input_file"`
	EvidenceFile string           `json:"evidence_file"`
	Capacity     corpusCapacity   `json:"capacity"`
	Capacities   []corpusCapacity `json:"capacities_read"`
	Read         struct {
		Registry    uint64   `json:"registry_version"`
		TrustedKeys []string `json:"trusted_keys"`
		HeldKeys    [][3]any `json:"held_keys"`
	} `json:"read"`
	Input struct {
		Bytes string `json:"bytes_hex"`
	} `json:"input"`
	Result struct {
		Item          *uint64         `json:"item"`
		Claim         string          `json:"claim"`
		Fold          json.RawMessage `json:"fold"`
		Signature     string          `json:"signature"`
		Finding       []any           `json:"finding"`
		ContinueFold  bool            `json:"continue_fold"`
		VerifiedItems []uint64        `json:"verified_items"`
		ByItem        [][3]any        `json:"findings_by_item"`
		Plans         []struct {
			Literal string `json:"literal_hex"`
			Limit   uint64 `json:"probe_limit"`
			Plan    []any  `json:"plan"`
		} `json:"plans"`
		ScanOffsets [][]int  `json:"scan_offsets"`
		StreamOrder []int    `json:"stream_order"`
		StreamMatch []int    `json:"stream_match_offsets"`
		Keys        []string `json:"keys"`
	} `json:"result"`
}

func stringIndexCases(t *testing.T) []stringIndexCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P5", "string-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Cases []stringIndexCase }
	if err := json.Unmarshal(data, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	return file.Cases
}

func (c stringIndexCase) inputs(t *testing.T) ReadInputs {
	t.Helper()
	return budgetVectorCase{Read: struct {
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
	}{TrustedKeys: c.Read.TrustedKeys, HeldKeys: c.Read.HeldKeys}}.inputs(t)
}

// readAt reads data under capacity with the access it names and returns the result of
// the end of the stream for a forward read.
func readAt(t *testing.T, data []byte, limits corpusCapacity, registry uint64, inputs ReadInputs) ReadResult {
	t.Helper()
	capacity, ok := limits.capacity()
	if !ok {
		t.Fatalf("access %q", limits.Access)
	}
	capacity.RegistryVersion = registry
	if capacity.Access == AccessWhole {
		result, _, err := ReadWhole(context.Background(), data, capacity, inputs)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	reader, history, err := NewForwardReader(context.Background(), capacity, inputs)
	if err != nil {
		t.Fatal(err)
	}
	for at := 0; at < len(data); {
		n := min(len(data)-at, 97)
		if consumed, err := reader.Feed(data[at:at+n], history); err != nil || consumed != n {
			t.Fatalf("feed at %d: %d of %d, %v", at, consumed, n, err)
		}
		at += n
	}
	point, err := reader.Point(true, history)
	if err != nil {
		t.Fatal(err)
	}
	return point.Result
}

var stringIndexNames = map[string]FindingCode{
	"index_claim_failed": FindingIndexClaimFailed, "exceeds_capacity": FindingExceedsCapacity,
	"unknown_enumeration_value": FindingUnknownEnumerationValue, "malformed_value": FindingMalformedValue,
	"damaged_frame": FindingDamagedFrame,
}

// findingsAt returns the findings of the first segment at a position, from the segment and the frame.
func findingsAt(result ReadResult, position uint64) []Finding {
	segment := result.File.Segments[0]
	var found []Finding
	add := func(f Finding) {
		if f.Position != nil && *f.Position == position && f.Code != FindingUncommittedTail && f.Code != FindingSignatureUnverified && f.Code != FindingSignatureInvalid && !slices.ContainsFunc(found, func(g Finding) bool { return g.Code == f.Code && g.Reason == f.Reason }) {
			found = append(found, f)
		}
	}
	for _, f := range segment.Findings {
		add(f)
	}
	for _, f := range segment.Frames {
		for _, g := range f.Findings {
			add(g)
		}
	}
	return found
}

func stringIndexOf(result ReadResult, position uint64) *stringIndex {
	if result.strings == nil {
		return nil
	}
	for _, index := range result.strings.indexes {
		if uint64(index.position) == position {
			return index
		}
	}
	return nil
}

func planTarget(t *testing.T, plan []any) StringIndexTarget {
	t.Helper()
	fields := plan[1].([]any)
	target := StringIndexTarget{Position: uint64(fields[0].(float64)), Length: uint64(fields[3].(float64))}
	if option := fields[1].([]any); len(option) == 2 {
		member := uint64(option[1].(float64))
		target.Member = &member
	}
	name := fields[2].([]any)
	target.Name.Algorithm = uint64(name[0].(float64))
	decodeKey(t, name[1].(string), target.Name.Digest[:])
	return target
}

func planOption(digest *Digest) []any {
	if digest == nil {
		return []any{1}
	}
	return []any{2, hex.EncodeToString(digest[:])}
}

// targetUnit returns the exact decoded unit bytes of an occurrence for the scans.
func targetUnit(t *testing.T, data []byte, target StringIndexTarget) []byte {
	t.Helper()
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 3
	var ordinary []*Frame
	for _, item := range ReadWith(context.Background(), data, capacity, ReadInputs{}).Segments[0].Items {
		if f := item.Frame; f != nil && !f.Transparent && f.EffectiveID != nil {
			ordinary = append(ordinary, f)
		}
	}
	frame := ordinary[target.Position]
	if target.Member == nil {
		return frame.Payload.Decoded
	}
	content, failure := decodeBlobContent(frame.Type, frame.Content, frame.Payload.Decoded, frame.DecodedLength, false)
	if failure != nil {
		t.Fatal(failure.reason)
	}
	return content.pack[*target.Member].body
}

func scanOffsets(data, literal []byte) []int {
	found := []int{}
	for i := range data {
		if bytes.HasPrefix(data[i:], literal) {
			found = append(found, i)
		}
	}
	return found
}

// TestStringIndexCorpus drives the string index vectors under each access they name: the
// grammar, the R19 comparison, the findings and the P7 3.9b probe (P5 section 4.6).
func TestStringIndexCorpus(t *testing.T) {
	for _, c := range stringIndexCases(t) {
		if c.Input.Bytes != "" {
			continue
		}
		t.Run(c.Label, func(t *testing.T) {
			dir := filepath.Join("..", "..", "vectors", "v2", "P5")
			data, err := os.ReadFile(filepath.Join(dir, c.InputFile))
			if err != nil {
				t.Fatal(err)
			}
			evidenceData := data
			if c.EvidenceFile != "" {
				if evidenceData, err = os.ReadFile(filepath.Join(dir, c.EvidenceFile)); err != nil {
					t.Fatal(err)
				}
			}
			limits := c.Capacities
			if len(limits) == 0 {
				limits = []corpusCapacity{c.Capacity}
			}
			for _, access := range limits {
				t.Run(access.Access, func(t *testing.T) {
					inputs := c.inputs(t)
					result := readAt(t, data, access, c.Read.Registry, inputs)
					evidence := readAt(t, evidenceData, access, c.Read.Registry, inputs)
					c.check(t, data, result, evidence)
				})
			}
		})
	}
}

func (c stringIndexCase) check(t *testing.T, data []byte, result, evidence ReadResult) {
	t.Helper()
	want := c.Result
	segment := result.File.Segments[0]
	if item := want.Item; item != nil {
		frame := segment.Frames[slices.IndexFunc(segment.Frames, func(f FrameResult) bool { return f.Position == *item })]
		if want.Claim != "" {
			if index := stringIndexOf(result, *item); index == nil || string(index.status) != want.Claim {
				t.Errorf("claim %v, want %s", index, want.Claim)
			}
		}
		if len(want.Fold) != 0 {
			var fold any
			_ = json.Unmarshal(want.Fold, &fold)
			switch v := fold.(type) {
			case string:
				if frame.Fold.Tag != FoldTagNotContent {
					t.Errorf("fold %+v, want %s", frame.Fold, v)
				}
			case []any:
				if frame.Fold.Tag != FoldTagOpaque || fmt.Sprint(frame.Fold.Reason) != fmt.Sprint(map[string]OpaqueReason{"unknown_frame_type": OpaqueUnknownFrameType}[v[1].(string)]) {
					t.Errorf("fold %+v, want %v", frame.Fold, v)
				}
			}
		}
		if want.Signature == "valid" && (len(frame.Signatures) == 0 || frame.Signatures[0].Status != SignatureStatusValid) {
			t.Errorf("signature %+v", frame.Signatures)
		}
		found := findingsAt(result, *item)
		if want.Finding == nil {
			if len(found) != 0 {
				t.Errorf("unexpected findings %+v", found)
			}
		} else {
			code, reason := stringIndexNames[want.Finding[0].(string)], want.Finding[1].(string)
			if len(found) != 1 || found[0].Code != code || found[0].Reason.String() != reason {
				t.Errorf("findings %+v, want %v", found, want.Finding)
			}
			if len(want.Finding) == 3 {
				subject := want.Finding[2].([]any)
				if len(found) != 1 || found[0].Subject == nil || found[0].Subject.Kind != uint64(subject[0].(float64)) || found[0].Subject.Value != uint64(subject[1].(float64)) {
					t.Errorf("subject %+v, want %v", found[0].Subject, subject)
				}
			}
		}
	}
	if want.ContinueFold && slices.ContainsFunc(segment.Findings, func(f Finding) bool { return f.Code == FindingUnsupportedCritical }) {
		t.Error("the fold stopped at the unknown frame")
	}
	if want.VerifiedItems != nil {
		verified := []uint64{}
		for _, index := range result.strings.indexes {
			if index.status == StringIndexVerified {
				verified = append(verified, uint64(index.position))
			}
		}
		if !slices.Equal(verified, want.VerifiedItems) {
			t.Errorf("verified %v, want %v", verified, want.VerifiedItems)
		}
	}
	if want.ByItem != nil {
		var got [][3]any
		for _, frame := range segment.Frames {
			for _, f := range findingsAt(result, frame.Position) {
				if f.Code == FindingIndexClaimFailed || f.Code == FindingMalformedValue {
					got = append(got, [3]any{float64(frame.Position), map[FindingCode]string{FindingIndexClaimFailed: "index_claim_failed", FindingMalformedValue: "malformed_value"}[f.Code], f.Reason.String()})
				}
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want.ByItem) {
			t.Errorf("findings by item %v, want %v", got, want.ByItem)
		}
	}
	var scans [][]int
	for number, row := range want.Plans {
		literal, _ := hex.DecodeString(row.Literal)
		target := planTarget(t, row.Plan)
		plan := SelectStringIndex(data, evidence, 0, target, literal, row.Limit)
		got := []any{string(plan.Decision), row.Plan[1], planOption(plan.Index), planOption(plan.Signer)}
		wantPlan := []any{row.Plan[0], row.Plan[1], row.Plan[2], row.Plan[3]}
		if fmt.Sprint(got) != fmt.Sprint(wantPlan) {
			t.Errorf("plan %d: %v, want %v", number, got, wantPlan)
		}
		if want.ScanOffsets != nil {
			scans = append(scans, scanOffsets(targetUnit(t, data, target), literal))
		}
	}
	if want.ScanOffsets != nil && fmt.Sprint(scans) != fmt.Sprint(want.ScanOffsets) {
		t.Errorf("scans %v, want %v", scans, want.ScanOffsets)
	}
	if want.StreamOrder != nil {
		literal, _ := hex.DecodeString(want.Plans[0].Literal)
		var joined []byte
		for _, i := range want.StreamOrder {
			joined = append(joined, targetUnit(t, data, planTarget(t, want.Plans[i].Plan))...)
		}
		if got := scanOffsets(joined, literal); !slices.Equal(got, want.StreamMatch) {
			t.Errorf("stream matches %v, want %v", got, want.StreamMatch)
		}
	}
}

// TestStringIndexAfterMalformedItem holds each index behind the undecided loss of a
// malformed item. Every prefix result admits the index again until the item is decided,
// so each must leave the store of the segment as it was (P5 section 4.6), and the result at
// the end must carry the evidence for the probes of P7 section 3.9b.
func TestStringIndexAfterMalformedItem(t *testing.T) {
	compared := 0
	for _, c := range stringIndexCases(t) {
		if c.Input.Bytes != "" || c.Read.Registry != 3 {
			continue
		}
		t.Run(c.Label, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P5", c.InputFile))
			if err != nil {
				t.Fatal(err)
			}
			limits := c.Capacity
			if len(c.Capacities) != 0 {
				limits = c.Capacities[0]
			}
			read := func(data []byte, access string) (ReadResult, []FrameResult) {
				limits.Access = access
				result := readAt(t, data, limits, 3, c.inputs(t))
				var frames []FrameResult
				for _, f := range result.File.Segments[0].Frames {
					if f.FrameType != nil && *f.FrameType == stringIndexType {
						frames = append(frames, f)
					}
				}
				return result, frames
			}
			_, found := read(data, "whole")
			if len(found) == 0 {
				t.Skip("no string index frame")
			}
			at := int(found[0].Offset)
			data = slices.Concat(data[:at], []byte{0}, data[at:])
			wholeResult, whole := read(data, "whole")
			forwardResult, forward := read(data, "forward")
			if len(whole) != len(found) || len(forward) != len(found) {
				t.Fatalf("%d whole and %d forward index frames, want %d", len(whole), len(forward), len(found))
			}
			for i := range whole {
				if !reflect.DeepEqual(whole[i].Fold, forward[i].Fold) || !reflect.DeepEqual(whole[i].Findings, forward[i].Findings) {
					t.Errorf("position %d: forward %+v %+v, whole %+v %+v", whole[i].Position,
						forward[i].Fold, forward[i].Findings, whole[i].Fold, whole[i].Findings)
				}
				compared++
			}
			evidence := func(result ReadResult) (out [][3]any) {
				for _, index := range result.strings.indexes {
					out = append(out, [3]any{index.position, index.ordinary, index.status})
				}
				return out
			}
			if w, f := evidence(wholeResult), evidence(forwardResult); !reflect.DeepEqual(w, f) {
				t.Errorf("forward evidence %v, whole %v", f, w)
			}
			for number, row := range c.Result.Plans {
				literal, _ := hex.DecodeString(row.Literal)
				target := planTarget(t, row.Plan)
				w := SelectStringIndex(data, wholeResult, 0, target, literal, row.Limit)
				f := SelectStringIndex(data, forwardResult, 0, target, literal, row.Limit)
				if !reflect.DeepEqual(w, f) {
					t.Errorf("plan %d: forward %+v, whole %+v", number, f, w)
				}
			}
		})
	}
	if compared == 0 {
		t.Fatal("no string index frame was compared")
	}
}

// TestUnitKeysCorpus checks the P5-23e keys of the shared inputs.
func TestUnitKeysCorpus(t *testing.T) {
	for _, c := range stringIndexCases(t) {
		if c.Input.Bytes == "" {
			continue
		}
		t.Run(c.Label, func(t *testing.T) {
			input, _ := hex.DecodeString(c.Input.Bytes)
			got := []string{}
			for _, key := range UnitKeys(input) {
				got = append(got, fmt.Sprintf("%016x", key))
			}
			if !slices.Equal(got, c.Result.Keys) && (len(got) != 0 || len(c.Result.Keys) != 0) {
				t.Errorf("keys %v, want %v", got, c.Result.Keys)
			}
		})
	}
}

// TestStringIndexZeroBodyExclusion checks the valid exclusion whose exhaustive scan finds
// no occurrence. It uses plan 0 of the "plain" case in vectors/v2/P5/string-index.json:
// the decision is exclude, the signer is named, and the scan of the target unit is empty.
func TestStringIndexZeroBodyExclusion(t *testing.T) {
	var c stringIndexCase
	for _, candidate := range stringIndexCases(t) {
		if candidate.Label == "plain" {
			c = candidate
		}
	}
	if c.Label == "" {
		t.Fatal("no plain case")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P5", c.InputFile))
	if err != nil {
		t.Fatal(err)
	}
	result := readAt(t, data, c.Capacity, c.Read.Registry, c.inputs(t))
	row := c.Result.Plans[0]
	if row.Plan[0] != "exclude" {
		t.Fatalf("vector row decision %v, want exclude", row.Plan[0])
	}
	literal, _ := hex.DecodeString(row.Literal)
	target := planTarget(t, row.Plan)
	plan := SelectStringIndex(data, result, 0, target, literal, row.Limit)
	if plan.Decision != StringExclude || plan.Signer == nil {
		t.Fatalf("selection %+v, want an exclude with a signer", plan)
	}
	if scans := scanOffsets(targetUnit(t, data, target), literal); len(scans) != 0 {
		t.Fatalf("exhaustive scan %v, want no occurrence", scans)
	}
}
