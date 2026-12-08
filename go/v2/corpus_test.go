// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The corpus harness reads every case of vectors/v2 that records a read_result (or
// a read_stopped) of a read with the access whole, runs the Go reader on the case's
// input with the inputs it states, builds the record with BuildReadResult and compares
// the encoded bytes with the recorded ones.
//
// It is the one harness of the port of the content reader. It logs the pass counts of
// each part and writes the PASS, FAIL and SKIP of every case to .stage/corpus-<run>.txt.
// A failing case fails the test unless corpusContradictions lists it, and a listed case
// that no longer fails fails the test as well, so the list cannot go stale. These
// environment variables control it:
//
//	GTS_CORPUS=report       a failing case does not fail the test
//	GTS_CORPUS_FILTER=text  run the cases whose "Part/entry:label" contains text
//	GTS_CORPUS_PART=P7      run the cases of one part (the first directory)

// corpusContradictions lists the cases whose recorded result contradicts the text of the
// specification. The Go reader follows the text and a vector is never edited, so each
// case is expected to fail, with the reason that the specification and the vector differ.
var corpusContradictions = map[string]string{
	"P2/finding/canonical_violated/index:": "P7 section 4.6 compares only an index that holds a content digest; " +
		"the vector records the labelling level failed",
	"P2/finding/canonical_violated/tie:": "P7 section 4.6 compares only an index that holds a content digest; " +
		"the vector records the labelling level failed",
	"P2/finding/labelling_refused/refusal_limit:": "a refusal_limit finding needs a mark that states a limit; " +
		"the case has no marks",
	"P3/broken-link-no-effective-identifier:": "P1 section 3.4 (P1-48) counts no frame without an effective " +
		"identifier, so the segment anchors 2 frames; the vector records 1",
	"P5/range-ill-typed-identifier:ill-typed-identity": "P1 section 3.4 (P1-48) counts no frame without an effective " +
		"identifier, so the segment anchors 2 frames; the vector records 0",
	"P3/labelling-limit-not-guaranteed:credit-total": "P7 section 1.1 (P7-2) writes the registry version 2 of a " +
		"read with the labelling credit; the read object says 1",
	"P3/labelling-limit-not-guaranteed:credit-2-pow-64-minus-1": "P7 section 1.1 (P7-2) writes the registry version 2 of a " +
		"read with the labelling credit; the read object says 1",
	"P7/read/labelling/limit:paley13-credit-total": "P7 section 1.1 (P7-2) writes the registry version 2 of a " +
		"read with the labelling credit; the read object says 1",
	"P7/read/labelling/limit:paley13-credit-large": "P7 section 1.1 (P7-2) writes the registry version 2 of a " +
		"read with the labelling credit; the read object says 1",
	"P5/index-after-stop:graph-directory-false": "P5 section 4.3 makes the graph entry [1,[5]] wrong_length, " +
		"a malformed_value; the vector records a stop with none",
	"PF-dist/dist-inconclusive-total:": "P7 section 4.6 states the storage level unchecked while a parity frame " +
		"is refused for total_decoded; the vector records verified",
}

// corpusOutcome is what the harness decided about one case.
type corpusOutcome struct {
	Status string // "pass", "fail" or "skip"
	Reason string // why a case was skipped, or the first difference of a failed one
	Shape  string // the first differing path without indexes, for a failed case
}

func (o corpusOutcome) line(id string) string {
	return fmt.Sprintf("%s\t%s\t%s", strings.ToUpper(o.Status), id, o.Reason)
}

// corpusCapacity is the capacity record of a case (P7 section 1.1).
type corpusCapacity struct {
	StoredBytesPerFrame  uint64 `json:"stored_bytes_per_frame"`
	DecodedBytesPerFrame uint64 `json:"decoded_bytes_per_frame"`
	LabellingUnits       uint64 `json:"labelling_units"`
	CryptographicUnits   uint64 `json:"cryptographic_units"`
	LabelledLines        uint64 `json:"labelled_lines"`
	DecodedBytesPerRead  uint64 `json:"decoded_bytes_per_read"`
	ItemsPerRead         uint64 `json:"items_per_read"`
	RebuiltBytesPerRead  uint64 `json:"rebuilt_bytes_per_read"`
	FormedBytesPerRead   uint64 `json:"formed_bytes_per_read"`
	LabelledBytesPerRead uint64 `json:"labelled_bytes_per_read"`
	Access               string `json:"access"`
}

func (c corpusCapacity) capacity() (ReadCapacity, bool) {
	access := map[string]Access{"whole": AccessWhole, "forward": AccessForward, "sparse": AccessSparse}[c.Access]
	return ReadCapacity{
		StoredBytesPerFrame: c.StoredBytesPerFrame, DecodedBytesPerFrame: c.DecodedBytesPerFrame,
		LabellingUnits: c.LabellingUnits, CryptographicUnits: c.CryptographicUnits,
		LabelledLines: c.LabelledLines, DecodedBytesPerRead: c.DecodedBytesPerRead,
		ItemsPerRead: c.ItemsPerRead, RebuiltBytesPerRead: c.RebuiltBytesPerRead,
		FormedBytesPerRead: c.FormedBytesPerRead, LabelledBytesPerRead: c.LabelledBytesPerRead,
		Access: access,
	}, access != 0
}

// corpusRead is the `read` object of a case: the inputs of the read that are not the
// default (vectors/v2/README.md). A field that a case leaves out is stated by the
// recorded read_result, which holds the capacity, inputs, profiles and marks of its
// read.
type corpusRead struct {
	Profiles        [][]uint64      `json:"profiles"`
	TrustedKeys     []string        `json:"trusted_keys"`
	HeldKeys        json.RawMessage `json:"held_keys"`
	SealingInput    json.RawMessage `json:"sealing_input"`
	RegistryVersion *uint64         `json:"registry_version"`
	Readers         string          `json:"readers"`
	HoldsEncoder    *bool           `json:"holds_reference_encoder"`
	ReadFailure     *ReadFailure    `json:"read_failure"`
	Signal          string          `json:"signal"`
}

func hexInto(text string, into []byte) error {
	data, err := hex.DecodeString(text)
	if err != nil || len(data) != len(into) {
		return fmt.Errorf("%q is not %d hexadecimal bytes", text, len(into))
	}
	copy(into, data)
	return nil
}

// heldKeys reads the held_keys of a case, which are written as lists
// [key_id, algorithm, public_key], as objects, or as key identifiers alone (the key
// is then the one the recorded record holds under that identifier).
func (r corpusRead) heldKeys(recorded []HeldKey) ([]HeldKey, error) {
	if len(r.HeldKeys) == 0 || string(r.HeldKeys) == "null" {
		return nil, nil
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(r.HeldKeys, &raw); err != nil {
		return nil, err
	}
	keys := make([]HeldKey, 0, len(raw))
	for _, entry := range raw {
		var (
			id        string
			algorithm uint64
			public    string
			list      []json.RawMessage
			object    struct {
				KeyID     string `json:"key_id"`
				Algorithm uint64 `json:"algorithm"`
				PublicKey string `json:"public_key"`
			}
		)
		switch {
		case json.Unmarshal(entry, &id) == nil:
			var key HeldKey
			if err := hexInto(id, key.KeyID[:]); err != nil {
				return nil, err
			}
			at := slices.IndexFunc(recorded, func(k HeldKey) bool { return k.KeyID == key.KeyID })
			if at < 0 {
				return nil, fmt.Errorf("held key %s is not in the recorded inputs", id)
			}
			keys = append(keys, recorded[at])
			continue
		case json.Unmarshal(entry, &list) == nil && len(list) == 3:
			if json.Unmarshal(list[0], &id) != nil || json.Unmarshal(list[1], &algorithm) != nil ||
				json.Unmarshal(list[2], &public) != nil {
				return nil, fmt.Errorf("held key %s", entry)
			}
		case json.Unmarshal(entry, &object) == nil:
			id, algorithm, public = object.KeyID, object.Algorithm, object.PublicKey
		default:
			return nil, fmt.Errorf("held key %s", entry)
		}
		key := HeldKey{Algorithm: algorithm}
		var err error
		if err = hexInto(id, key.KeyID[:]); err == nil {
			key.PublicKey, err = hex.DecodeString(public)
		}
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func (r corpusRead) sealingInput() (SealingInput, error) {
	var in SealingInput
	if len(r.SealingInput) == 0 || string(r.SealingInput) == "null" || string(r.SealingInput) == "[]" {
		return in, nil
	}
	var raw struct {
		SegmentKeys []struct {
			KeyID      string `json:"key_id"`
			SegmentKey string `json:"segment_key"`
		} `json:"segment_keys"`
		RecipientKeys []struct {
			Suite          uint64 `json:"suite"`
			RecipientKeyID string `json:"recipient_key_id"`
			Seed           string `json:"seed"`
		} `json:"recipient_keys"`
	}
	if err := json.Unmarshal(r.SealingInput, &raw); err != nil {
		return in, err
	}
	for _, entry := range raw.SegmentKeys {
		var key SegmentKey
		if err := hexInto(entry.KeyID, key.KeyID[:]); err != nil {
			return in, err
		}
		if err := hexInto(entry.SegmentKey, key.Key[:]); err != nil {
			return in, err
		}
		in.SegmentKeys = append(in.SegmentKeys, key)
	}
	for _, entry := range raw.RecipientKeys {
		key := RecipientKey{Suite: entry.Suite}
		if err := hexInto(entry.RecipientKeyID, key.RecipientKeyID[:]); err != nil {
			return in, err
		}
		if err := hexInto(entry.Seed, key.Seed[:]); err != nil {
			return in, err
		}
		in.RecipientKeys = append(in.RecipientKeys, key)
	}
	return in, nil
}

// encoderSkip is the reason a case is skipped in a build that does not hold the
// reference encoder (P7 section 4.4), as the python tests skip the cases that need it:
// the case declares a reader that holds it, or its recorded read_result states a storage
// level of verified or failed. It is empty when the build holds the encoder or the case
// does not need it.
func (r corpusRead) encoderSkip(recorded *ReadResult) string {
	if ReferenceEncoderHeld() {
		return ""
	}
	needs := r.HoldsEncoder != nil && *r.HoldsEncoder
	if r.HoldsEncoder == nil && recorded != nil && recorded.statesStorageLevel() {
		needs = true
	}
	if !needs {
		return ""
	}
	return "reference encoder not held (libzstd 1.5.7 on x86-64: build with -tags zstdref)"
}

// graftStorage copies the storage level of each claimed segment of the record into built,
// where built states it as unchecked for the reference encoder that its build lacks.
func graftStorage(built *ReadResult, recorded ReadResult) {
	if len(built.File.Segments) != len(recorded.File.Segments) {
		return
	}
	for index := range built.File.Segments {
		storage := &built.File.Segments[index].Canonical.Storage
		if storage.Tag == CheckTagUnchecked && storage.Reason == UncheckedEncoderNotHeld {
			*storage = recorded.File.Segments[index].Canonical.Storage
		}
	}
}

// statesStorageLevel reports whether a claimed segment of the record has the storage
// level verified or failed, which only a reader that holds the reference encoder states.
func (r ReadResult) statesStorageLevel() bool {
	for _, segment := range r.File.Segments {
		if segment.Canonical.Claimed && segment.Canonical.Storage.Tag != CheckTagUnchecked {
			return true
		}
	}
	return false
}

// statesEncoderNotHeld reports whether a segment of the record has the storage level
// unchecked because the reader did not hold the reference encoder.
func (r ReadResult) statesEncoderNotHeld() bool {
	for _, segment := range r.File.Segments {
		if storage := segment.Canonical.Storage; storage.Tag == CheckTagUnchecked && storage.Reason == UncheckedEncoderNotHeld {
			return true
		}
	}
	return false
}

// readInputs builds the ReadInputs of a case. What the `read` object leaves out
// is taken from the recorded read_result, which states the readers, the registry
// version, the profiles, the marks and the key lists of its read; a reader that holds
// the reference encoder is the default.
func (r corpusRead) readInputs(recorded *ReadResult) (ReadInputs, error) {
	inputs := ReadInputs{HoldsReferenceEncoder: ReferenceEncoderHeld(), ReadFailure: r.ReadFailure}
	if recorded != nil {
		// A recorded read_result states the failed read of its input by its finding
		// read_failed, which gives the offset and the length of the failed read.
		for _, found := range recorded.File.Findings {
			if found.Code == FindingReadFailed && found.Offset != nil && found.Length != nil && inputs.ReadFailure == nil {
				inputs.ReadFailure = &ReadFailure{Offset: *found.Offset, Length: *found.Length}
			}
		}
		inputs.Readers, inputs.RegistryVersion = recorded.Readers, recorded.RegistryVersion
		inputs.Marks = recorded.Marks
		inputs.Profiles = append(inputs.Profiles, recorded.Profiles...)
		inputs.TrustedKeys, inputs.HeldKeys = recorded.Inputs.TrustedKeys, recorded.Inputs.HeldKeys
	}
	if r.Readers != "" {
		inputs.Readers = map[string]ReadersClaim{"second_only": ReadersSecondOnly, "first_and_second": ReadersFirstAndSecond}[r.Readers]
		if inputs.Readers == 0 {
			return inputs, fmt.Errorf("readers %q", r.Readers)
		}
	}
	if r.RegistryVersion != nil {
		inputs.RegistryVersion = *r.RegistryVersion
	}
	if r.HoldsEncoder != nil {
		inputs.HoldsReferenceEncoder = *r.HoldsEncoder
	} else if recorded != nil && recorded.statesEncoderNotHeld() {
		// A case that does not declare holds_reference_encoder holds it unless its
		// recorded storage level says that the reader did not.
		inputs.HoldsReferenceEncoder = false
	}
	// An empty list states no profile input: the recorded record states the claim.
	if len(r.Profiles) != 0 {
		inputs.Profiles = nil
		for _, p := range r.Profiles {
			if len(p) != 2 {
				return inputs, fmt.Errorf("profile %v", p)
			}
			inputs.Profiles = append(inputs.Profiles, ProfileChecks{Profile: p[0], Checks: p[1]})
		}
	}
	if r.TrustedKeys != nil {
		inputs.TrustedKeys = nil
		for _, text := range r.TrustedKeys {
			var key Digest
			if err := hexInto(text, key[:]); err != nil {
				return inputs, err
			}
			inputs.TrustedKeys = append(inputs.TrustedKeys, key)
		}
	}
	if r.HeldKeys != nil {
		var recordedHeld []HeldKey
		if recorded != nil {
			recordedHeld = recorded.Inputs.HeldKeys
		}
		held, err := r.heldKeys(recordedHeld)
		if err != nil {
			return inputs, err
		}
		inputs.HeldKeys = held
	}
	sealing, err := r.sealingInput()
	if err != nil {
		return inputs, err
	}
	inputs.Sealing = sealing
	if r.Signal != "" {
		inputs.Cancelled = func() bool { return true }
	}
	return inputs, nil
}

// corpusInput reads the input bytes of a case: the stored or packed file, or the
// prefix of a corpus file that `input_cut` states. skip is the reason a case that
// names no usable input is skipped.
func corpusInput(t testing.TB, entry corpusEntry, c corpusCase) (data []byte, skip string, err error) {
	switch {
	case c.has("observation_result_file"):
		// The recorded read_result is that of the file that the observation was made
		// over, not of the input of the acceptance (P7 section 8).
		data, err = readCorpusFile(t, entry, c.text("observation_result_file"))
		if err == errAbsentInput {
			return nil, "input in ABSENT.md", nil
		}
		return data, "", err
	case c.has("input_file"):
		data, err = readCorpusFile(t, entry, c.text("input_file"))
		if err == errAbsentInput {
			return nil, "input in ABSENT.md", nil
		}
		return data, "", err
	case c.has("input_cut"):
		var cut struct {
			File   string `json:"file"`
			Length int    `json:"length"`
			SHA256 string `json:"sha256"`
		}
		if err := c.decode("input_cut", &cut); err != nil {
			return nil, "", err
		}
		// The file of a cut is named from the root of the corpus, as the part names it.
		file := strings.TrimPrefix(cut.File, entry.Part+"/")
		whole, err := readCorpusFile(t, entry, file)
		if err == errAbsentInput {
			return nil, "input in ABSENT.md", nil
		}
		if err != nil {
			return nil, "", err
		}
		if cut.Length > len(whole) {
			return nil, "", fmt.Errorf("input_cut length %d of a file of %d bytes", cut.Length, len(whole))
		}
		data = whole[:cut.Length]
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != cut.SHA256 {
			return nil, "", fmt.Errorf("input_cut digest differs from %s", cut.SHA256)
		}
		return data, "", nil
	case c.has("input_edit"):
		return nil, "input_edit", nil
	}
	return nil, "no input", nil
}

// runCorpusCase runs one case that records a read_result or a read_stopped.
func runCorpusCase(t testing.TB, entry corpusEntry, c corpusCase) corpusOutcome {
	skip := func(reason string) corpusOutcome { return corpusOutcome{Status: "skip", Reason: reason} }
	fail := func(format string, args ...any) corpusOutcome {
		return corpusOutcome{Status: "fail", Reason: fmt.Sprintf(format, args...), Shape: "harness"}
	}
	var recorded *ReadResult
	recordedBytes, err := c.hexBytes("read_result")
	if c.has("read_result") {
		if err != nil {
			return fail("read_result: %v", err)
		}
		decoded, err := DecodeReadResult(recordedBytes)
		if err != nil {
			return fail("recorded read_result: %v", err)
		}
		recorded = &decoded
		if decoded.File.Tag == FileTagFirstGeneration && decoded.Readers != ReadersFirstAndSecond {
			return fail("tag 1 file result of a reader that reads only generation 2")
		}
	}
	// A case without a capacity read with the capacity that its recorded record states.
	var capacity ReadCapacity
	switch {
	case c.has("capacity"):
		var corpusCap corpusCapacity
		if err := c.decode("capacity", &corpusCap); err != nil {
			return fail("capacity: %v", err)
		}
		var known bool
		if capacity, known = corpusCap.capacity(); !known {
			return fail("access %q", corpusCap.Access)
		}
	case recorded != nil:
		capacity = recorded.Capacity
	case c.has("stream_points"):
		capacity = DefaultReadCapacity()
	case c.has("answer"):
	default:
		return skip("no capacity")
	}
	switch {
	case c.has("query") || c.has("answer"):
		return runRangeCase(t, entry, c)
	case capacity.Access == AccessForward || c.has("stream_points"):
		return runStreamCase(t, entry, c, recorded, recordedBytes, capacity)
	case capacity.Access != AccessWhole:
		return skip("other access")
	}
	var read corpusRead
	if c.has("read") {
		if err := c.decode("read", &read); err != nil {
			return fail("read: %v", err)
		}
	}
	inputs, err := read.readInputs(recorded)
	if err != nil {
		return fail("inputs: %v", err)
	}
	// A case that needs the reference encoder in a build that does not hold it is
	// skipped, as the python tests skip it. Its other fields are still compared, with
	// the recorded storage level in place of the one that the read cannot state: a
	// difference there fails the case.
	encoderWhy := read.encoderSkip(recorded)
	inputs.HoldsReferenceEncoder = inputs.HoldsReferenceEncoder && encoderWhy == ""
	passed := func() corpusOutcome {
		if encoderWhy != "" {
			return skip(encoderWhy)
		}
		return corpusOutcome{Status: "pass"}
	}
	data, why, err := corpusInput(t, entry, c)
	if err != nil {
		return fail("input: %v", err)
	}
	if why != "" {
		return skip(why)
	}
	wire := ReadWith(data, capacity, inputs)
	if c.has("read_stopped") {
		want, err := c.hexBytes("read_stopped")
		if err != nil {
			return fail("read_stopped: %v", err)
		}
		stop := wire.Stopped
		if stop == nil {
			// A stop of the labelling credit or of the signal is made by the
			// result builder, which continues the same work budget.
			_, stop = BuildReadResult(wire, capacity, inputs)
		}
		if stop == nil {
			return corpusOutcome{Status: "fail", Reason: "read_stopped: the read completed", Shape: "read_stopped"}
		}
		if got := stop.Encode(); !bytes.Equal(got, want) {
			return corpusOutcome{Status: "fail", Reason: fmt.Sprintf("read_stopped %x, want %x", got, want), Shape: "read_stopped"}
		}
		return passed()
	}
	built, stopped := BuildReadResult(wire, capacity, inputs)
	if stopped != nil {
		return corpusOutcome{Status: "fail", Reason: "read stopped: " + stopped.Error(), Shape: "read_stopped"}
	}
	if wire.Refused != nil {
		return corpusOutcome{Status: "fail", Reason: "sealing input refused: " + wire.Refused.Error(), Shape: "refused"}
	}
	if recorded.File.Tag == FileTagFirstGeneration {
		// The first-generation result is that reader's own bytes (P9-3), which this
		// package does not produce: the recorded bytes stand in for them.
		built.File.FirstGeneration = recorded.File.FirstGeneration
	}
	if encoderWhy != "" {
		graftStorage(&built, *recorded)
	}
	if got := built.Encode(); !bytes.Equal(got, recordedBytes) {
		if d := firstDifference(*recorded, built); d != nil {
			return corpusOutcome{Status: "fail", Reason: d.String(), Shape: d.shape()}
		}
		return fail("encoded bytes differ with equal records")
	}
	if c.has("nested_results") {
		want, err := c.hexBytes("nested_results")
		if err != nil {
			return fail("nested_results: %v", err)
		}
		if got := EncodeNestedResults(built.Nested); !bytes.Equal(got, want) {
			return corpusOutcome{Status: "fail", Reason: nestedDifference(want, built.Nested), Shape: "nested_results"}
		}
	}
	return passed()
}

// TestReadResultCorpus runs the shared corpus harness; see the comment at the head
// of this file for what it runs and how it reports.
func TestReadResultCorpus(t *testing.T) {
	report := os.Getenv("GTS_CORPUS") == "report"
	filter, only := os.Getenv("GTS_CORPUS_FILTER"), os.Getenv("GTS_CORPUS_PART")
	type tally struct{ pass, fail, skip int }
	parts := make(map[string]*tally)
	skips := make(map[string]int)
	shapes := make(map[string]int)
	var lines []string
	attempted := 0
	for _, entry := range loadCorpus(t) {
		if only != "" && entry.Part != only {
			continue
		}
		for _, c := range entry.Cases {
			if !c.has("read_result") && !c.has("read_stopped") && !c.has("stream_points") && !c.has("answer") {
				continue
			}
			id := entry.id(c)
			if !strings.Contains(id, filter) {
				continue
			}
			attempted++
			counts := parts[entry.Part]
			if counts == nil {
				counts = new(tally)
				parts[entry.Part] = counts
			}
			outcome := runCorpusCase(t, entry, c)
			reason, contradicts := corpusContradictions[id]
			lines = append(lines, outcome.line(id))
			switch outcome.Status {
			case "pass":
				counts.pass++
			case "skip":
				counts.skip++
				skips[outcome.Reason]++
			default:
				counts.fail++
				shapes[outcome.Shape]++
				if !report && !contradicts {
					t.Errorf("%s: %s", id, outcome.Reason)
				}
			}
			if contradicts && outcome.Status != "fail" && !report {
				t.Errorf("%s: listed as contradicting the specification (%s) and %s", id, reason, outcome.Status)
			}
		}
	}
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	slices.Sort(names)
	var pass, fail, skip int
	for _, name := range names {
		counts := parts[name]
		pass, fail, skip = pass+counts.pass, fail+counts.fail, skip+counts.skip
		t.Logf("%-14s pass %5d  fail %5d  skip %5d", name, counts.pass, counts.fail, counts.skip)
	}
	t.Logf("attempted %d: pass %d, fail %d, skip %d", attempted, pass, fail, skip)
	for _, reason := range sortedByCount(skips) {
		t.Logf("skipped %5d  %s", skips[reason], reason)
	}
	for _, shape := range sortedByCount(shapes)[:min(15, len(shapes))] {
		t.Logf("first difference %5d  %s", shapes[shape], shape)
	}
	run := time.Now().UTC().Format("20060102T150405Z")
	directory := filepath.Join("..", "..", ".stage")
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	listing := filepath.Join(directory, "corpus-"+run+".txt")
	if err := os.WriteFile(listing, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("case list written to %s", listing)
}

// sortedByCount lists the keys of counts by descending count, then by name.
func sortedByCount(counts map[string]int) []string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if counts[a] != counts[b] {
			return counts[b] - counts[a]
		}
		return strings.Compare(a, b)
	})
	return keys
}

// nestedDifference says where the nested results differ from the recorded list: the
// first record whose bytes differ, with the first differing field of its result.
func nestedDifference(want []byte, got []NestedResult) string {
	var recorded [][]cbor.RawMessage
	if err := cbor.Unmarshal(want, &recorded); err != nil {
		return fmt.Sprintf("nested_results: %v", err)
	}
	if len(recorded) != len(got) {
		return fmt.Sprintf("nested_results: %d records, want %d", len(got), len(recorded))
	}
	for index, record := range recorded {
		result, err := DecodeReadResult(record[2])
		if err != nil {
			return fmt.Sprintf("nested_results[%d]: %v", index, err)
		}
		if bytes.Equal(got[index].Result.Encode(), record[2]) {
			continue
		}
		if d := firstDifference(result, got[index].Result); d != nil {
			return fmt.Sprintf("nested_results[%d] %s", index, d.String())
		}
		return fmt.Sprintf("nested_results[%d]: encoded bytes differ with equal records", index)
	}
	return "nested_results: names or depths differ"
}
