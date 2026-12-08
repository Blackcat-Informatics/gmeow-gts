// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// corpusQuery is the query of a case that reads by range.
type corpusQuery struct {
	SegmentEnd  uint64            `json:"segment_end"`
	Target      []json.RawMessage `json:"target"`
	Suppression bool              `json:"suppression"`
}

func (q corpusQuery) query() (Query, error) {
	out := Query{SegmentEnd: q.SegmentEnd, Suppression: q.Suppression}
	var name string
	if len(q.Target) != 2 || json.Unmarshal(q.Target[0], &name) != nil {
		return out, fmt.Errorf("target %v", q.Target)
	}
	switch name {
	case "graph":
		out.Target = TargetGraph
		var graph *string
		if err := json.Unmarshal(q.Target[1], &graph); err != nil {
			return out, err
		}
		out.Graph = graph
	case "unit":
		out.Target = TargetUnit
		var digest string
		if err := json.Unmarshal(q.Target[1], &digest); err != nil {
			return out, err
		}
		var err error
		if out.Digest, err = hex.DecodeString(digest); err != nil {
			return out, err
		}
	default:
		return out, fmt.Errorf("target %q", name)
	}
	return out, nil
}

// runRangeCase reads the input of a case by range and compares the answer, the ranges
// read and the total charged with the recorded ones.
func runRangeCase(t testing.TB, entry corpusEntry, c corpusCase) corpusOutcome {
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...), Shape: "range"}
	}
	var wire corpusQuery
	if err := c.decode("query", &wire); err != nil {
		return fail("query: %v", err)
	}
	query, err := wire.query()
	if err != nil {
		return fail("query: %v", err)
	}
	var corpusCap corpusCapacity
	if err := c.decode("capacity", &corpusCap); err != nil {
		return fail("capacity: %v", err)
	}
	capacity, known := corpusCap.capacity()
	if !known || capacity.Access != AccessSparse {
		return fail("access %q", corpusCap.Access)
	}
	var read corpusRead
	registry := uint64(1)
	if c.has("read") {
		if err := c.decode("read", &read); err != nil {
			return fail("read: %v", err)
		}
		if read.RegistryVersion != nil {
			registry = *read.RegistryVersion
		}
	}
	want, err := c.hexBytes("answer")
	if err != nil {
		return fail("answer: %v", err)
	}
	var wantRanges [][2]uint64
	if err := c.decode("ranges", &wantRanges); err != nil {
		return fail("ranges: %v", err)
	}
	var wantCharged uint64
	if err := c.decode("charged", &wantCharged); err != nil {
		return fail("charged: %v", err)
	}
	data, skip, err := corpusInput(t, entry, c)
	if err != nil {
		return fail("input: %v", err)
	}
	if skip != "" {
		return corpusOutcome{Status: "skip", Reason: skip}
	}
	source := NewByteRanges(data, read.ReadFailure)
	answer, charged := ReadByRange(source, capacity, registry, query)
	if got := answer.Encode(); !bytes.Equal(got, want) {
		at := 0
		for at < len(got) && at < len(want) && got[at] == want[at] {
			at++
		}
		return fail("answer differs at byte %d: got %x want %x", at, got[min(at, len(got)):], want[min(at, len(want)):])
	}
	if !slices.Equal(source.Ranges, wantRanges) {
		at := 0
		for at < len(source.Ranges) && at < len(wantRanges) && source.Ranges[at] == wantRanges[at] {
			at++
		}
		var gotAt, wantAt any = "end", "end"
		if at < len(source.Ranges) {
			gotAt = source.Ranges[at]
		}
		if at < len(wantRanges) {
			wantAt = wantRanges[at]
		}
		return fail("ranges differ at %d of %d (want %d): read %v, want %v", at, len(source.Ranges), len(wantRanges), gotAt, wantAt)
	}
	if charged != wantCharged {
		return fail("charged %d, want %d", charged, wantCharged)
	}
	if c.has("items_plain") {
		var wantItems []map[string]json.RawMessage
		if err := c.decode("items_plain", &wantItems); err != nil {
			return fail("items_plain: %v", err)
		}
		if len(wantItems) != len(answer.Items) {
			return fail("items_plain has %d items, the answer %d", len(wantItems), len(answer.Items))
		}
		for i, item := range answer.Items {
			var got, want any
			plain := fmt.Sprintf(`{"subject":%s,"predicate":%s,"object":%s,"graph":%s}`, item.Value.Terms[0], item.Value.Terms[1], item.Value.Terms[2], item.Value.Terms[3])
			wantJSON, _ := json.Marshal(wantItems[i])
			if json.Unmarshal([]byte(plain), &got) != nil || json.Unmarshal(wantJSON, &want) != nil || !reflect.DeepEqual(got, want) {
				return fail("item %d is %s, want %s", i, plain, wantJSON)
			}
		}
	}
	return corpusOutcome{Status: "pass"}
}

// TestReadByRangeCorpus reads every case of the corpus that records an answer by range
// and compares the answer, the ranges it read in order and the total charged.
// GTS_CORPUS_FILTER=text restricts it to the cases whose "Part/entry:label" contains
// text; an unfiltered default run fails on a difference.
func TestReadByRangeCorpus(t *testing.T) {
	filter := os.Getenv("GTS_CORPUS_FILTER")
	passed, attempted := 0, 0
	for _, entry := range loadCorpus(t) {
		for _, c := range entry.Cases {
			if !c.has("answer") || !c.has("query") || !strings.Contains(entry.id(c), filter) {
				continue
			}
			attempted++
			outcome := runRangeCase(t, entry, c)
			switch outcome.Status {
			case "pass":
				passed++
			case "skip":
				attempted--
			default:
				t.Errorf("%s: %s", entry.id(c), outcome.Reason)
			}
		}
	}
	t.Logf("read by range: %d of %d cases agree", passed, attempted)
}
