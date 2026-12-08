// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The compaction harness runs every case of vectors/v2 that records the compaction of its
// input (the keys `compaction` and `compaction_result`, vectors/v2/README.md) and counts
// the agreement of the outcome with the recorded one. A stopped outcome is compared as the
// bytes of its compaction_result. A written outcome is compared with the recorded canonical
// file: byte for byte where the build holds the reference encoder (tag zstdref), and by its
// items (header bytes, frame types, content records, decoded payloads and identifiers, the
// head claim of P7 section 4.1) where it does not. These environment variables control it:
//
//	GTS_CORPUS=strict       a failing case fails the test
//	GTS_CORPUS_FILTER=text  run the cases whose "Part/entry:label" contains text

// compactExpected is the recorded canonical file of a case: output_file, or the file of a
// written compaction_result.
func compactExpected(t testing.TB, entry corpusEntry, c corpusCase, file string) (want []byte, stopped bool, err error) {
	t.Helper()
	if file != "" {
		want, err = readCorpusFile(t, entry, file)
		return want, false, err
	}
	if c.has("output_file") {
		want, err = readCorpusFile(t, entry, c.text("output_file"))
		return want, false, err
	}
	record, err := c.hexBytes("compaction_result")
	if err != nil || len(record) == 0 {
		return nil, false, fmt.Errorf("compaction_result: %v", err)
	}
	if record[0] == 0x83 {
		return nil, true, nil
	}
	// [1, file]: the file is the byte string after the array head and the tag.
	head, reason := readHead(record, 2)
	if record[0] != 0x82 || reason != "" || head.major != 2 || head.end+int(head.value) != len(record) {
		return nil, false, errors.New("compaction_result is neither written nor stopped")
	}
	return record[head.end:], false, nil
}

// planMatches compares the items of the plan with the items of the recorded canonical
// file: the header bytes, and for each ordinary frame its type, content record, decoded
// payload and identifier. It returns the first difference.
func planMatches(plan *compactPlan, want []byte) string {
	wire := ReadWith(want, ReadCapacity{
		StoredBytesPerFrame: 1 << 30, DecodedBytesPerFrame: 1 << 30, LabellingUnits: unlimitedCredit,
		CryptographicUnits: unlimitedCredit, LabelledLines: 1 << 30, DecodedBytesPerRead: 1 << 40,
		ItemsPerRead: 1 << 30, RebuiltBytesPerRead: 1 << 40, FormedBytesPerRead: 1 << 40,
		LabelledBytesPerRead: 1 << 40, Access: AccessWhole,
	}, ReadInputs{})
	if len(wire.Segments) != 1 {
		return fmt.Sprintf("the recorded file has %d segments", len(wire.Segments))
	}
	items := wire.Segments[0].Items
	if got := want[items[0].Offset:items[0].End]; !bytes.Equal(got, plan.header) {
		return fmt.Sprintf("header %x, want %x", plan.header, got)
	}
	var frames []Item
	for _, item := range items[1:] {
		if item.Frame != nil && !item.Frame.Transparent {
			frames = append(frames, item)
		}
	}
	if len(frames) != len(plan.frames) {
		return fmt.Sprintf("%d frames, want %d", len(plan.frames), len(frames))
	}
	for at, frame := range plan.frames {
		got := frames[at].Frame
		switch {
		case got.Type != frame.kind:
			return fmt.Sprintf("frame %d has type %d, want %d", at, frame.kind, got.Type)
		case !bytes.Equal(got.Content, frame.content):
			return fmt.Sprintf("frame %d has content %x, want %x", at, frame.content, got.Content)
		case !bytes.Equal(got.Payload.Decoded, frame.payload):
			return fmt.Sprintf("frame %d (type %d) has another decoded payload", at, frame.kind)
		case got.EffectiveID == nil || *got.EffectiveID != frame.id:
			return fmt.Sprintf("frame %d (type %d) has another identifier", at, frame.kind)
		}
	}
	return ""
}

// compactProfile is the profile of a compaction case: the number, a profile name, or null
// for none.
func compactProfile(raw json.RawMessage) (uint64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var number uint64
	if json.Unmarshal(raw, &number) == nil {
		return number, nil
	}
	var name string
	if json.Unmarshal(raw, &name) == nil {
		if profile, known := map[string]uint64{
			"dist": 1, "evidence": 2, "stream": 3, "bundle": 4, "files": 5, "container": 6,
		}[name]; known {
			return profile, nil
		}
	}
	return 0, fmt.Errorf("compaction profile %s", raw)
}

// compactInputs are the inputs of the read of a compaction case: those of its `read`
// object, with the reference encoder only where this build holds it.
func compactInputs(c corpusCase, recorded *ReadResult) (ReadInputs, error) {
	var read corpusRead
	if c.has("read") {
		if err := c.decode("read", &read); err != nil {
			return ReadInputs{}, err
		}
	}
	inputs, err := read.readInputs(recorded)
	inputs.HoldsReferenceEncoder = inputs.HoldsReferenceEncoder && ReferenceEncoderHeld()
	return inputs, err
}

// runCompactionCase runs one case. The status is "pass", "fail" or "skip"; a pass says in
// its reason whether the file matched by its bytes or by its items.
func runCompactionCase(t testing.TB, entry corpusEntry, c corpusCase) corpusOutcome {
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...)}
	}
	var recorded *ReadResult
	if c.has("read_result") {
		raw, err := c.hexBytes("read_result")
		if err == nil {
			var decoded ReadResult
			if decoded, err = DecodeReadResult(raw); err == nil {
				recorded = &decoded
			}
		}
		if err != nil {
			return fail("read_result: %v", err)
		}
	}
	var capacity ReadCapacity
	switch {
	case c.has("capacity"):
		var recordedCapacity corpusCapacity
		if err := c.decode("capacity", &recordedCapacity); err != nil {
			return fail("capacity: %v", err)
		}
		capacity, _ = recordedCapacity.capacity()
	case recorded != nil:
		capacity = recorded.Capacity
	default:
		return corpusOutcome{Status: "skip", Reason: "no capacity"}
	}
	inputs, err := compactInputs(c, recorded)
	if err != nil {
		return fail("inputs: %v", err)
	}
	var settings struct {
		Profile    json.RawMessage `json:"profile"`
		SourceFile string          `json:"source_file"`
	}
	if c.has("compaction") {
		if err := c.decode("compaction", &settings); err != nil {
			return fail("compaction: %v", err)
		}
	}
	profile, err := compactProfile(settings.Profile)
	if err != nil {
		return fail("%v", err)
	}
	data, skip, err := corpusInput(t, entry, c)
	if err != nil {
		return fail("input: %v", err)
	}
	if skip != "" {
		return corpusOutcome{Status: "skip", Reason: skip}
	}
	// A case with a source_file compacts that file: its input_file is the canonical file.
	expectedFile := ""
	if settings.SourceFile != "" {
		expectedFile = c.text("input_file")
		if data, err = readCorpusFile(t, entry, settings.SourceFile); err != nil {
			return fail("source_file: %v", err)
		}
	}
	source, stop, err := newCompactionSource(data, capacity, inputs)
	switch {
	case stop != nil:
		return fail("the read stopped: %v", stop)
	case err != nil:
		return fail("source: %v", err)
	}
	denied, plan, err := source.compactFold(profile)
	if err != nil {
		return fail("compaction: %v", err)
	}
	if c.has("compaction_result") {
		if denied != nil {
			got := CompactionResult{Stopped: denied}.Encode()
			if want, _ := c.hexBytes("compaction_result"); !bytes.Equal(got, want) {
				return fail("compaction_result %x, want %x", got, want)
			}
			return corpusOutcome{Status: "pass", Reason: "stopped"}
		}
	}
	if denied != nil {
		return fail("compaction stopped with %v: %d", denied.Code, denied.Reason)
	}
	want, stoppedWanted, err := compactExpected(t, entry, c, expectedFile)
	switch {
	case err != nil:
		return fail("%v", err)
	case stoppedWanted:
		return fail("compaction wrote a file, the case records a stop")
	}
	if !ReferenceEncoderHeld() {
		if difference := planMatches(plan, want); difference != "" {
			return fail("items: %s", difference)
		}
		return corpusOutcome{Status: "pass", Reason: "items only: the build lacks the reference encoder"}
	}
	if file := plan.file(); !bytes.Equal(file, want) {
		if difference := planMatches(plan, want); difference != "" {
			return fail("items: %s", difference)
		}
		return fail("the items agree and the stored bytes differ (%d bytes, want %d)", len(file), len(want))
	}
	return corpusOutcome{Status: "pass", Reason: "bytes"}
}

// TestCompactionCorpus runs the compaction cases of the corpus.
func TestCompactionCorpus(t *testing.T) {
	strict := os.Getenv("GTS_CORPUS") == "strict"
	filter := os.Getenv("GTS_CORPUS_FILTER")
	counts := map[string]int{}
	var failures []string
	attempted := 0
	for _, entry := range loadCorpus(t) {
		for _, c := range entry.Cases {
			if !c.has("compaction") && !c.has("compaction_result") {
				continue
			}
			id := entry.id(c)
			if !strings.Contains(id, filter) {
				continue
			}
			attempted++
			outcomes := []corpusOutcome{runCompactionCase(t, entry, c)}
			if c.has("output_read_result") && c.has("output_file") {
				outcomes = append(outcomes, outputReadOutcome(t, entry, c))
			}
			for _, outcome := range outcomes {
				counts[outcome.Status+" "+outcome.Reason]++
				if outcome.Status == "fail" {
					failures = append(failures, id+": "+outcome.Reason)
					if strict {
						t.Errorf("%s: %s", id, outcome.Reason)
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
	t.Logf("compaction cases attempted: %d", attempted)
	for _, key := range keys {
		t.Logf("%4d  %s", counts[key], key)
	}
	for _, line := range failures {
		t.Logf("FAIL %s", line)
	}
}

// outputReadOutcome reads the canonical file that a compaction case records, with the
// inputs of its output_read (or of its read), and compares the read_result with the
// recorded output_read_result. A difference that stands only in the storage level of a
// canonical claim is the encoder's: a build that does not hold the reference encoder
// cannot state that level.
func outputReadOutcome(t testing.TB, entry corpusEntry, c corpusCase) corpusOutcome {
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...)}
	}
	raw, err := c.hexBytes("output_read_result")
	if err != nil {
		return fail("output_read_result: %v", err)
	}
	recorded, err := DecodeReadResult(raw)
	if err != nil {
		return fail("recorded output_read_result: %v", err)
	}
	file, err := readCorpusFile(t, entry, c.text("output_file"))
	if err != nil {
		return fail("output_file: %v", err)
	}
	var read corpusRead
	key := "read"
	if c.has("output_read") {
		key = "output_read"
	}
	if c.has(key) {
		if err := c.decode(key, &read); err != nil {
			return fail("%s: %v", key, err)
		}
	}
	inputs, err := read.readInputs(&recorded)
	if err != nil {
		return fail("inputs: %v", err)
	}
	inputs.HoldsReferenceEncoder = inputs.HoldsReferenceEncoder && ReferenceEncoderHeld()
	wire := ReadWith(file, recorded.Capacity, inputs)
	built, stop := BuildReadResult(wire, recorded.Capacity, inputs)
	if stop != nil {
		return fail("the read stopped: %v", stop)
	}
	if bytes.Equal(built.Encode(), raw) {
		return corpusOutcome{Status: "pass", Reason: "output read_result"}
	}
	d := firstDifference(recorded, built)
	if d == nil {
		return fail("encoded bytes differ with equal records")
	}
	if !ReferenceEncoderHeld() && strings.Contains(d.shape(), "canonical.storage") {
		return corpusOutcome{Status: "pass", Reason: "output read_result, storage level aside (no reference encoder)"}
	}
	return fail("output_read_result: %s", d.String())
}

// TestStorageChoiceCorpus judges the storage choice of P7 section 4.2 against the cases of
// canonical/constants/storage-choice: a payload is stored compressed exactly when its
// decoded length is at least 64 and the encoder output plus 16 is below it. The recorded
// lengths decide the rule in every build; with the reference encoder the stored bytes of
// the case are compared with the encoder's output as well.
func TestStorageChoiceCorpus(t *testing.T) {
	seen := 0
	for _, entry := range loadCorpus(t) {
		if entry.Name != "canonical/constants/storage-choice" {
			continue
		}
		for _, c := range entry.Cases {
			seen++
			var result struct {
				DecodedLength uint64 `json:"decoded_length"`
				EncoderLength uint64 `json:"encoder_output_length"`
				Storage       string `json:"storage"`
			}
			if err := c.decode("result", &result); err != nil {
				t.Fatalf("%s: %v", entry.id(c), err)
			}
			compressed := result.DecodedLength >= compressionFloor && result.EncoderLength+16 < result.DecodedLength
			if compressed != (result.Storage == "compressed") {
				t.Errorf("%s: the recorded lengths give compressed=%v, the case says %s", entry.id(c), compressed, result.Storage)
			}
			if !ReferenceEncoderHeld() {
				continue
			}
			decoded, err := readCorpusFile(t, entry, c.text("input_file"))
			if err != nil {
				t.Fatal(err)
			}
			stored, err := readCorpusFile(t, entry, strings.Replace(c.text("input_file"), ".decoded.bin", ".stored.bin", 1))
			if err != nil {
				t.Fatal(err)
			}
			want := decoded
			if compressed {
				want = stored
			}
			got := compressedPayload(decoded)
			if got == nil {
				got = decoded
			}
			if !bytes.Equal(got, want) || (compressed && !bytes.Equal(stored, got)) {
				t.Errorf("%s: the storage choice differs from the case", entry.id(c))
			}
		}
	}
	if seen == 0 {
		t.Fatal("canonical/constants/storage-choice has no case")
	}
}
