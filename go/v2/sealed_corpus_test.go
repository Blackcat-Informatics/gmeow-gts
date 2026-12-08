// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// This file measures the read_result of every whole-access case that holds a keys
// frame or a sealed frame, in every field except the content digests and the canonical
// result (the labelling and digest domains, which stand at the recorded value).
// GTS_CORPUS=strict makes a difference a failure; GTS_CORPUS_PART and GTS_CORPUS_FILTER
// restrict the cases; GTS_CORPUS_ALL prints every difference.

// holdsSealedFrames reports whether the read of data holds a frame of type keys or
// sealed in a segment of the read.
func holdsSealedFrames(wire WireResult) bool {
	for _, s := range wire.Segments {
		for _, item := range s.Items {
			if item.Frame != nil && (item.Frame.Type == keysType || item.Frame.Type == sealedType) {
				return true
			}
		}
	}
	return false
}

func graftDigests(built *ReadResult, recorded ReadResult) {
	file, from := &built.File, recorded.File
	file.ContentDigest = from.ContentDigest
	if len(file.Segments) != len(from.Segments) {
		return
	}
	for index := range file.Segments {
		s, r := &file.Segments[index], from.Segments[index]
		claimed := s.Canonical.Claimed
		s.Canonical, s.ContentDigest = r.Canonical, r.ContentDigest
		s.Canonical.Claimed = claimed
	}
}

// TestSealedDomainAgreesWithTheCorpus compares the read_result of every whole-access
// case that holds a keys or sealed frame with the recorded one.
func TestSealedDomainAgreesWithTheCorpus(t *testing.T) {
	strict := os.Getenv("GTS_CORPUS") == "strict"
	filter, only := os.Getenv("GTS_CORPUS_FILTER"), os.Getenv("GTS_CORPUS_PART")
	shapes := make(map[string]int)
	cases := make(map[string][]string)
	type tally struct{ attempted, agreed int }
	parts := make(map[string]*tally)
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
			inputs.Profiles = recorded.Profiles
			for _, f := range recorded.File.Findings {
				if f.Code == FindingReadFailed {
					inputs.ReadFailure = &ReadFailure{Offset: *f.Offset, Length: *f.Length}
				}
			}
			wire := ReadWith(data, capacity, inputs)
			if wire.Stopped != nil || wire.Refused != nil || !holdsSealedFrames(wire) {
				continue
			}
			built, _ := BuildReadResult(wire, capacity, inputs)
			graftDigests(&built, recorded)
			counts := parts[entry.Part]
			if counts == nil {
				counts = new(tally)
				parts[entry.Part] = counts
			}
			counts.attempted++
			if os.Getenv("GTS_SEALED_DUMP") != "" {
				t.Logf("%s recorded: %s\n built:    %s", entry.id(c), render(reflect.ValueOf(recorded)), render(reflect.ValueOf(built)))
			}
			d := firstDifference(recorded, built)
			if d == nil {
				counts.agreed++
				continue
			}
			shapes[d.shape()]++
			cases[d.shape()] = append(cases[d.shape()], entry.id(c))
			if filter != "" || os.Getenv("GTS_CORPUS_ALL") != "" {
				t.Logf("%s: %s", entry.id(c), d)
			}
			if strict {
				t.Errorf("%s: %s", entry.id(c), d)
			}
		}
	}
	for name, counts := range parts {
		t.Logf("%-14s agree %5d of %5d", name, counts.agreed, counts.attempted)
	}
	for _, shape := range sortedByCount(shapes) {
		ids := cases[shape]
		if len(ids) > 6 {
			ids = ids[:6]
		}
		t.Logf("differs %5d  %s   e.g. %s", shapes[shape], shape, strings.Join(ids, ", "))
	}
}
