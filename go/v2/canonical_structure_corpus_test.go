// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestCanonicalStructureAgreesWithTheCorpus judges the structure level of every claimed
// segment of the corpus and compares it with the canonical_result that the case records:
// the state of the level and, where the recorded first difference is a structure check,
// its position and check. A recorded first difference of the labelling level (a position
// below the structure difference, or the content digest) fixes only the state of the
// structure level, which then has to be a failure at a position not below it.
// GTS_CORPUS=strict makes a difference a failure; GTS_CORPUS_PART and GTS_CORPUS_FILTER
// restrict the cases as TestReadResultCorpus does.
func TestCanonicalStructureAgreesWithTheCorpus(t *testing.T) {
	strict := os.Getenv("GTS_CORPUS") == "strict"
	filter, only := os.Getenv("GTS_CORPUS_FILTER"), os.Getenv("GTS_CORPUS_PART")
	type tally struct{ attempted, agreed int }
	parts := make(map[string]*tally)
	var mismatches []string
	outcomes := make(map[string]int)
	for _, entry := range loadCorpus(t) {
		if only != "" && entry.Part != only {
			continue
		}
		for _, c := range entry.Cases {
			if !c.has("read_result") || c.has("read_stopped") || !strings.Contains(entry.id(c), filter) {
				continue
			}
			recordedBytes, _ := c.hexBytes("read_result")
			recorded, err := DecodeReadResult(recordedBytes)
			if err != nil || recorded.File.Tag == FileTagFirstGeneration {
				continue
			}
			claimed := false
			for _, segment := range recorded.File.Segments {
				if segment.Canonical.Claimed {
					outcomes["recorded claimed segments"]++
				}
			}
			for _, segment := range recorded.File.Segments {
				claimed = claimed || segment.Canonical.Claimed
			}
			if !claimed {
				continue
			}
			capacity := recorded.Capacity
			if c.has("capacity") {
				var corpusCap corpusCapacity
				if c.decode("capacity", &corpusCap) != nil {
					continue
				}
				capacity, _ = corpusCap.capacity()
			}
			if capacity.Access != AccessWhole || c.has("stream_points") || c.has("query") || c.has("answer") {
				continue
			}
			var read corpusRead
			if c.has("read") && c.decode("read", &read) != nil {
				continue
			}
			inputs, err := read.readInputs(&recorded)
			if err != nil {
				continue
			}
			data, skip, err := corpusInput(t, entry, c)
			if err != nil || skip != "" {
				continue
			}
			wire := ReadWith(data, capacity, inputs)
			if wire.Stopped != nil || wire.Refused != nil || wire.Dispatch == FirstGeneration {
				continue
			}
			build := &resultBuild{wire: wire, capacity: capacity, inputs: inputs, registry: 2, past: newPastCount(capacity.DecodedBytesPerRead)}
			for index, recordedSegment := range recorded.File.Segments {
				if !recordedSegment.Canonical.Claimed || index >= len(wire.Segments) {
					continue
				}
				own := build.content().own[index]
				if own == nil {
					outcomes["no own fold"]++
					continue
				}
				counts := parts[entry.Part]
				if counts == nil {
					counts = new(tally)
					parts[entry.Part] = counts
				}
				counts.attempted++
				outcomes[fmt.Sprintf("tag %d reason %d", recordedSegment.Canonical.Structure.Tag, recordedSegment.Canonical.Structure.Reason)]++
				if why := compareStructureLevel(build, index, own, recordedSegment.Canonical); why != "" {
					id := fmt.Sprintf("%s segment %d: %s", entry.id(c), index, why)
					mismatches = append(mismatches, id)
					if strict {
						t.Errorf("%s", id)
					}
					if filter != "" {
						dumpCanonical(t, build, index, own)
					}
					continue
				}
				counts.agreed++
			}
		}
	}
	for name, counts := range parts {
		t.Logf("%-14s agree %5d of %5d", name, counts.agreed, counts.attempted)
	}
	t.Logf("recorded structure states: %v", outcomes)
	for _, line := range mismatches {
		t.Log(line)
	}
}

// compareStructureLevel reports how the structure level of segment index differs from
// the recorded canonical result, or the empty string.
func compareStructureLevel(b *resultBuild, index int, own *contentFold, recorded CanonicalResult) string {
	diff, exceeds := b.canonicalStructure(index, own, own.labelled != nil)
	state := recorded.Structure
	switch {
	case state.Tag == CheckTagUnchecked:
		if state.Reason != UncheckedExceedsCapacity || !exceeds {
			return fmt.Sprintf("recorded unchecked %d, got diff %v exceeds %v", state.Reason, diff, exceeds)
		}
	case exceeds:
		return fmt.Sprintf("got exceeds_capacity, recorded tag %d", state.Tag)
	case state.Tag == CheckTagVerified:
		if diff != nil {
			return fmt.Sprintf("recorded verified, got diff position %d check %d", diff.position, diff.check)
		}
	default:
		if diff == nil {
			return "recorded failed, got verified"
		}
		first := recorded.FirstDifference
		switch {
		case first == nil:
			return "recorded failed without a first difference"
		case first.Check <= CheckIndex:
			if uint64(diff.position) != first.ItemPosition || diff.check != first.Check {
				return fmt.Sprintf("recorded diff position %d check %d, got position %d check %d", first.ItemPosition, first.Check, diff.position, diff.check)
			}
		case uint64(diff.position) < first.ItemPosition:
			return fmt.Sprintf("structure position %d below the recorded labelling difference at %d", diff.position, first.ItemPosition)
		}
	}
	return ""
}

// dumpCanonical prints the stored frames of segment index and the canonical frames of
// its own fold, to diagnose a difference.
func dumpCanonical(t *testing.T, b *resultBuild, index int, own *contentFold) {
	s := b.wire.Segments[index]
	for position, item := range s.Items {
		if item.Frame == nil {
			t.Logf("stored %d %s", position, item.Kind)
			continue
		}
		t.Logf("stored %d type %d content %x decoded %x", position, item.Frame.Type, item.Frame.Content, item.Frame.Payload.Decoded)
	}
	graph := newCanonicalGraph(own)
	blobs, _ := canonicalBlobFrames(own.blobs, nil)
	all := append(canonicalValueFrames(graph.valueOctets), blobs...)
	all = append(all, graph.frames()...)
	all = append(all, canonicalRecordFrames(own.records, graph.termIDs)...)
	for _, frame := range all {
		t.Logf("canonical type %d content %x payload %x", frame.kind, frame.content, frame.payload)
	}
}
