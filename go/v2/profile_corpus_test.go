// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// profileFindingList lists every profile_violation and profile_not_checked of a result
// with the list that holds it, in list order.
func profileFindingList(result ReadResult) []string {
	var out []string
	note := func(where string, findings []Finding) {
		for _, f := range findings {
			if f.Code == FindingProfileViolation || f.Code == FindingProfileNotChecked {
				out = append(out, fmt.Sprintf("%s %x", where, f.Encode()))
			}
		}
	}
	note("file", result.File.Findings)
	for s, segment := range result.File.Segments {
		note(fmt.Sprintf("segment %d", s), segment.Findings)
		for f, frame := range segment.Frames {
			note(fmt.Sprintf("segment %d frame %d", s, f), frame.Findings)
		}
	}
	return out
}

// TestProfileChecksReproduceCorpus holds the profile checks to the findings that the
// corpus records for the six profile documents and for the profile entries of P2 and
// P7: each profile_violation and profile_not_checked stands in the list, at the
// position and with the count that the recorded result gives. Whole-result agreement is
// the business of TestReadResultCorpus; this test isolates the profile findings so that
// a profile regression is not hidden behind a field of another part.
func TestProfileChecksReproduceCorpus(t *testing.T) {
	checked := 0
	for _, entry := range loadCorpus(t) {
		for _, c := range entry.Cases {
			id := entry.id(c)
			if !c.has("read_result") || c.has("read_stopped") || !strings.HasPrefix(entry.Part, "PF-") && !strings.Contains(id, "profile") {
				continue
			}
			recordedBytes, err := c.hexBytes("read_result")
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			recorded, err := DecodeReadResult(recordedBytes)
			if err != nil || recorded.Capacity.Access != AccessWhole || recorded.File.Tag == FileTagFirstGeneration {
				continue
			}
			var read corpusRead
			if c.has("read") {
				if err := c.decode("read", &read); err != nil {
					t.Fatalf("%s: %v", id, err)
				}
			}
			if read.ReadFailure != nil || read.encoderSkip(&recorded) != "" {
				continue
			}
			inputs, err := read.readInputs(&recorded)
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			data, skip, err := corpusInput(t, entry, c)
			if err != nil || skip != "" {
				continue
			}
			built, stopped := BuildReadResult(ReadWith(data, recorded.Capacity, inputs), recorded.Capacity, inputs)
			if stopped != nil {
				continue
			}
			checked++
			if got, want := profileFindingList(built), profileFindingList(recorded); !slices.Equal(got, want) {
				t.Errorf("%s: profile findings\n got %q\nwant %q", id, got, want)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no corpus case was checked")
	}
	t.Logf("profile findings agree in %d cases", checked)
}
