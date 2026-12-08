// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/zeebo/blake3"
)

// The conversion harness runs every `conversions` entry of vectors/v2/P9 (and of the other
// parts): it converts the source of each, and compares the result and the proof, the
// conversion stop (reason and offset) or the read_stopped with the recorded ones. A result
// is compared byte for byte where the build holds the reference encoder (tag zstdref), and
// by its items (the header and, for each frame, its type, content record, decoded payload
// and identifier: the head claim of P9 section 2) where it does not. The proof is a
// function of the source alone and is always compared byte for byte. These variables
// control it, as for TestReadResultCorpus:
//
//	GTS_CORPUS=strict       a failing case fails the test
//	GTS_CORPUS_FILTER=text  run the cases whose "Part/entry:label" contains text

// recordedConversion is one entry of the `conversions` of a case.
type recordedConversion struct {
	Source struct {
		Hex    string `json:"hex"`
		Length uint64 `json:"length"`
		Blake3 string `json:"blake3"`
	} `json:"source"`
	Result *struct {
		Hex    string `json:"hex"`
		Length uint64 `json:"length"`
		Blake3 string `json:"blake3"`
	} `json:"result"`
	Proof   string `json:"proof"`
	Stopped *struct {
		Reason string `json:"reason"`
		Offset int    `json:"offset"`
	} `json:"stopped"`
	ReadStopped string `json:"read_stopped"`
}

// filesAgreeByItems compares two canonical files by their items and returns the first
// difference: the header bytes and, for each ordinary frame, its type, content record,
// decoded payload and identifier.
func filesAgreeByItems(got, want []byte) string {
	capacity := ReadCapacity{
		StoredBytesPerFrame: 1 << 30, DecodedBytesPerFrame: 1 << 30, LabellingUnits: unlimitedCredit,
		CryptographicUnits: unlimitedCredit, LabelledLines: 1 << 30, DecodedBytesPerRead: 1 << 40,
		ItemsPerRead: 1 << 30, RebuiltBytesPerRead: 1 << 40, FormedBytesPerRead: 1 << 40,
		LabelledBytesPerRead: 1 << 40, Access: AccessWhole,
	}
	read := func(data []byte) (header []byte, frames []Item, problem string) {
		wire := ReadWith(data, capacity, ReadInputs{})
		if len(wire.Segments) != 1 {
			return nil, nil, fmt.Sprintf("%d segments", len(wire.Segments))
		}
		items := wire.Segments[0].Items
		for _, item := range items[1:] {
			if item.Frame != nil && !item.Frame.Transparent {
				frames = append(frames, item)
			}
		}
		return data[items[0].Offset:items[0].End], frames, ""
	}
	gotHeader, gotFrames, problem := read(got)
	if problem != "" {
		return "the result has " + problem
	}
	wantHeader, wantFrames, problem := read(want)
	if problem != "" {
		return "the recorded result has " + problem
	}
	if !bytes.Equal(gotHeader, wantHeader) {
		return fmt.Sprintf("header %x, want %x", gotHeader, wantHeader)
	}
	if len(gotFrames) != len(wantFrames) {
		return fmt.Sprintf("%d frames, want %d", len(gotFrames), len(wantFrames))
	}
	for at := range gotFrames {
		a, b := gotFrames[at].Frame, wantFrames[at].Frame
		switch {
		case a.Type != b.Type:
			return fmt.Sprintf("frame %d has type %d, want %d", at, a.Type, b.Type)
		case !bytes.Equal(a.Content, b.Content):
			return fmt.Sprintf("frame %d (type %d) has another content record", at, a.Type)
		case !bytes.Equal(a.Payload.Decoded, b.Payload.Decoded):
			return fmt.Sprintf("frame %d (type %d) has another decoded payload", at, a.Type)
		case a.EffectiveID == nil || b.EffectiveID == nil || *a.EffectiveID != *b.EffectiveID:
			return fmt.Sprintf("frame %d (type %d) has another identifier", at, a.Type)
		}
	}
	return ""
}

// deviceCapacity applies to a conversion the capacity that the corpus does not record: the
// sub-minimum capacities of the cases that test the converter's limits (the notes of their
// entries). The case's own capacity stands for every other conversion.
func deviceCapacity(id string, at int, capacity ReadCapacity) ReadCapacity {
	switch strings.TrimSuffix(id, ":") {
	case "P9/convert/capacity-items":
		capacity.ItemsPerRead = []uint64{4, 3}[at]
	case "P9/convert/capacity-total":
		capacity.DecodedBytesPerRead = []uint64{300, 200}[at]
	case "P9/convert/order-earlier-item-wins":
		capacity.DecodedBytesPerFrame = 199
	case "P9/convert/capacity-rebuilt":
		if at == 0 {
			capacity.RebuiltBytesPerRead = 0
		}
	case "P9/convert/capacity-size":
		capacity.LabelledLines = []uint64{9, 10}[at]
	case "P9/convert/result-frame-above-capacity":
		if at == 1 {
			capacity.DecodedBytesPerFrame = 3000
		}
	}
	return capacity
}

// conversionSource is the source bytes of a recorded conversion: its hexadecimal, or the
// input of the case when the entry states only its length and BLAKE3 digest.
func conversionSource(t testing.TB, entry corpusEntry, c corpusCase, conversion recordedConversion, sourceFile string) ([]byte, error) {
	if conversion.Source.Hex != "" {
		return hex.DecodeString(conversion.Source.Hex)
	}
	data, err := readCorpusFile(t, entry, sourceFile)
	if err != nil || conversion.Source.Blake3 == "" {
		return data, err
	}
	sum := blake3.Sum256(data)
	if uint64(len(data)) != conversion.Source.Length || hex.EncodeToString(sum[:]) != conversion.Source.Blake3 {
		return nil, fmt.Errorf("%s is not the source that the case states", sourceFile)
	}
	return data, nil
}

// converterHoldsEncoder says whether the recorded converter holds the reference encoder
// that this build would have to hold to write the same stored bytes.
func converterHoldsEncoder(c corpusCase) bool {
	var converter struct {
		Holds *bool `json:"holds_reference_encoder"`
	}
	if !c.has("converter") || c.decode("converter", &converter) != nil || converter.Holds == nil {
		return true
	}
	return *converter.Holds
}

func runConversion(t testing.TB, entry corpusEntry, c corpusCase, conversion recordedConversion, capacity ReadCapacity, resultFile string) corpusOutcome {
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...)}
	}
	sourceFile := c.text("input_file")
	if c.has("source_file") {
		sourceFile = c.text("source_file")
	}
	source, err := conversionSource(t, entry, c, conversion, sourceFile)
	if err != nil {
		return fail("source: %v", err)
	}
	got, stopped, err := Convert(source, capacity, nil)
	if err != nil {
		return fail("convert: %v", err)
	}
	if conversion.ReadStopped != "" {
		if stopped == nil {
			return fail("the conversion did not end with a read_stopped")
		}
		if hex.EncodeToString(stopped.Encode()) != conversion.ReadStopped {
			return fail("read_stopped %x, want %s", stopped.Encode(), conversion.ReadStopped)
		}
		return corpusOutcome{Status: "pass", Reason: "read_stopped"}
	}
	if stopped != nil {
		return fail("the conversion ended with a read_stopped: %v", stopped)
	}
	if conversion.Stopped != nil {
		switch {
		case got.Stopped == nil:
			return fail("the conversion returned a result, the case records a stop (%s)", conversion.Stopped.Reason)
		case string(got.Stopped.Reason) != conversion.Stopped.Reason || got.Stopped.Offset != conversion.Stopped.Offset:
			return fail("stopped %s at %d, want %s at %d", got.Stopped.Reason, got.Stopped.Offset, conversion.Stopped.Reason, conversion.Stopped.Offset)
		}
		return corpusOutcome{Status: "pass", Reason: "stopped"}
	}
	if got.Stopped != nil {
		return fail("stopped %s at %d, the case records a result", got.Stopped.Reason, got.Stopped.Offset)
	}
	var want []byte
	switch {
	case conversion.Result != nil && conversion.Result.Hex != "":
		if want, err = hex.DecodeString(conversion.Result.Hex); err != nil {
			return fail("result: %v", err)
		}
	case conversion.Result != nil:
		// A result too large to list is stated by its length and digest: they hold
		// for the stored bytes of the reference encoder only.
		if conversion.Proof != "" && hex.EncodeToString(got.Proof.Encode()) != conversion.Proof {
			return fail("proof %x, want %s", got.Proof.Encode(), conversion.Proof)
		}
		if !ReferenceEncoderHeld() {
			return corpusOutcome{Status: "pass", Reason: "proof only: the result is stated by its digest"}
		}
		sum := blake3.Sum256(got.File)
		if uint64(len(got.File)) != conversion.Result.Length || hex.EncodeToString(sum[:]) != conversion.Result.Blake3 {
			return fail("the result differs from the stated length and digest")
		}
		return corpusOutcome{Status: "pass", Reason: "bytes"}
	case resultFile != "":
		if want, err = readCorpusFile(t, entry, resultFile); err != nil {
			return fail("result_file: %v", err)
		}
	}
	if conversion.Proof != "" && hex.EncodeToString(got.Proof.Encode()) != conversion.Proof {
		return fail("proof %x, want %s", got.Proof.Encode(), conversion.Proof)
	}
	switch {
	case want == nil:
		return corpusOutcome{Status: "pass", Reason: "proof"}
	case ReferenceEncoderHeld() && converterHoldsEncoder(c):
		if !bytes.Equal(got.File, want) {
			if difference := filesAgreeByItems(got.File, want); difference != "" {
				return fail("items: %s", difference)
			}
			return fail("the items agree and the stored bytes differ (%d bytes, want %d)", len(got.File), len(want))
		}
		return corpusOutcome{Status: "pass", Reason: "bytes"}
	}
	if difference := filesAgreeByItems(got.File, want); difference != "" {
		return fail("items: %s", difference)
	}
	return corpusOutcome{Status: "pass", Reason: "items only: the build or the case lacks the reference encoder"}
}

// TestConversionCorpus runs the conversions of the corpus.
func TestConversionCorpus(t *testing.T) {
	strict := os.Getenv("GTS_CORPUS") == "strict"
	filter := os.Getenv("GTS_CORPUS_FILTER")
	counts := map[string]int{}
	var failures []string
	attempted := 0
	for _, entry := range loadCorpus(t) {
		for _, c := range entry.Cases {
			if !c.has("result") && !c.has("proof") {
				continue
			}
			var recorded struct {
				Conversions []recordedConversion `json:"conversions"`
			}
			if c.has("result") && c.decode("result", &recorded) != nil || (len(recorded.Conversions) == 0 && !c.has("proof")) {
				continue
			}
			id := entry.id(c)
			if !strings.Contains(id, filter) {
				continue
			}
			var shape corpusCapacity
			if err := c.decode("capacity", &shape); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			capacity, _ := shape.capacity()
			conversions := recorded.Conversions
			if len(conversions) == 0 {
				var proof string
				_ = json.Unmarshal(c["proof"], &proof)
				conversions = []recordedConversion{{Proof: proof}}
			}
			for at, conversion := range conversions {
				attempted++
				resultFile := c.text("result_file")
				if c.has("source_file") {
					resultFile = c.text("input_file")
				}
				outcome := runConversion(t, entry, c, conversion, deviceCapacity(strings.TrimSuffix(id, ":"), at, capacity), resultFile)
				key := entry.Part + " " + outcome.Status + " " + outcome.Reason
				counts[key]++
				if outcome.Status == "fail" {
					failures = append(failures, fmt.Sprintf("%s[%d]: %s", id, at, outcome.Reason))
					if strict {
						t.Errorf("%s[%d]: %s", id, at, outcome.Reason)
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	t.Logf("conversions attempted: %d", attempted)
	for _, key := range keys {
		t.Logf("%4d  %s", counts[key], key)
	}
	for _, line := range failures {
		t.Logf("FAIL %s", line)
	}
}
