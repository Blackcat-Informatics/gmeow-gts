// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Command observereads runs the shared v2 read vectors of a work list through the Go engine.
//
// usage: observereads WORK_TSV OBSERVATIONS_JSONL
//
// The work list is the one scripts/v2_read_work.py writes. Each observation row carries the
// read_result of the read in hex and, for a row whose sixth column is "profile", the profile
// report of the read.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	v2 "go.blackcatinformatics.ca/gts/v2"
)

type declaration struct {
	Readers             uint64      `json:"readers"`
	RegistryVersion     uint64      `json:"registry_version"`
	Profiles            [][2]uint64 `json:"profiles"`
	HoldsEncoder        bool        `json:"holds_reference_encoder"`
	CryptographicUnits  uint64      `json:"cryptographic_units"`
	RebuiltBytesPerRead uint64      `json:"rebuilt_bytes_per_read"`
	FormedBytesPerRead  uint64      `json:"formed_bytes_per_read"`
	SealingInput        *struct {
		SegmentKeys []struct {
			KeyID      hexKey `json:"key_id"`
			SegmentKey hexKey `json:"segment_key"`
		} `json:"segment_keys"`
		RecipientKeys []struct {
			Suite          uint64 `json:"suite"`
			RecipientKeyID hexKey `json:"recipient_key_id"`
			Seed           hexKey `json:"seed"`
		} `json:"recipient_keys"`
	} `json:"sealing_input"`
	Capacity struct {
		Access               string `json:"access"`
		StoredBytesPerFrame  uint64 `json:"stored_bytes_per_frame"`
		DecodedBytesPerFrame uint64 `json:"decoded_bytes_per_frame"`
		LabellingUnits       uint64 `json:"labelling_units"`
		LabelledLines        uint64 `json:"labelled_lines"`
		DecodedBytesPerRead  uint64 `json:"decoded_bytes_per_read"`
		LabelledBytesPerRead uint64 `json:"labelled_bytes_per_read"`
		ItemsPerRead         uint64 `json:"items_per_read"`
	} `json:"capacity"`
}

// hexKey is a value of 32 octets that a declaration writes in hexadecimal.
type hexKey [32]byte

// UnmarshalText refuses any text but 64 hexadecimal digits.
func (k *hexKey) UnmarshalText(text []byte) error {
	if len(text) != hex.EncodedLen(len(k)) {
		return fmt.Errorf("a key of %d hexadecimal digits, not %d", len(text), hex.EncodedLen(len(k)))
	}
	_, err := hex.Decode(k[:], text)
	return err
}

type observation struct {
	ID          string `json:"id"`
	SuiteSHA256 string `json:"suite_sha256"`
	InputSHA256 string `json:"input_sha256"`
	ReadResult  string `json:"read_result,omitempty"`
	// FirstGeneration is the first-generation reader's own result, which the checker
	// substitutes into the expected envelope of a first_and_second read.
	FirstGeneration string         `json:"first_generation_result,omitempty"`
	Result          *profileResult `json:"result,omitempty"`
	Error           string         `json:"error,omitempty"`
}

type profileResult struct {
	Profile [][2]uint64 `json:"profile"`
	Core    []string    `json:"core"`
}

func (d declaration) plan() (v2.ReadCapacity, v2.ReadInputs) {
	c := d.Capacity
	access := v2.AccessWhole
	if c.Access == "forward" {
		access = v2.AccessForward
	}
	capacity := v2.ReadCapacity{
		StoredBytesPerFrame: c.StoredBytesPerFrame, DecodedBytesPerFrame: c.DecodedBytesPerFrame,
		DecodedBytesPerRead: c.DecodedBytesPerRead, ItemsPerRead: c.ItemsPerRead,
		LabellingUnits: c.LabellingUnits, LabelledLines: c.LabelledLines,
		RebuiltBytesPerRead: d.RebuiltBytesPerRead, FormedBytesPerRead: d.FormedBytesPerRead,
		LabelledBytesPerRead: c.LabelledBytesPerRead, Access: access,
		CryptographicUnits: d.CryptographicUnits, RegistryVersion: d.RegistryVersion,
	}
	inputs := v2.ReadInputs{HoldsReferenceEncoder: d.HoldsEncoder && v2.ReferenceEncoderHeld()}
	for _, pair := range d.Profiles {
		inputs.Profiles = append(inputs.Profiles, v2.ProfileChecks{Profile: pair[0], Checks: pair[1]})
	}
	if sealing := d.SealingInput; sealing != nil {
		for _, key := range sealing.SegmentKeys {
			inputs.Sealing.SegmentKeys = append(inputs.Sealing.SegmentKeys, v2.SegmentKey{KeyID: key.KeyID, Key: key.SegmentKey})
		}
		for _, key := range sealing.RecipientKeys {
			inputs.Sealing.RecipientKeys = append(inputs.Sealing.RecipientKeys, v2.RecipientKey{Suite: key.Suite, RecipientKeyID: key.RecipientKeyID, Seed: key.Seed})
		}
	}
	if d.Readers == uint64(v2.ReadersFirstAndSecond) {
		inputs.ReadFirstGeneration = v2.ReadFirstGeneration
	}
	return capacity, inputs
}

var findingType = reflect.TypeOf(v2.Finding{})

// profileReport projects the profile report of a read: each failed check of a profile with its
// count of items, summed over every finding that names it, in ascending order of the check.
func profileReport(result v2.ReadResult) *profileResult {
	failed := map[uint64]uint64{}
	var visit func(reflect.Value)
	visit = func(value reflect.Value) {
		switch value.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !value.IsNil() {
				visit(value.Elem())
			}
		case reflect.Slice, reflect.Array:
			if value.Type().Elem().Kind() != reflect.Uint8 {
				for i := range value.Len() {
					visit(value.Index(i))
				}
			}
		case reflect.Struct:
			if value.Type() == findingType {
				finding := value.Interface().(v2.Finding)
				if finding.Code == v2.FindingProfileViolation && finding.Subject != nil &&
					finding.Subject.Kind == v2.SubjectProfile && finding.Subject.Check != nil {
					var count uint64
					if finding.Count != nil {
						count = *finding.Count
					}
					failed[*finding.Subject.Check] += count
				}
			}
			for i := range value.NumField() {
				if value.Type().Field(i).IsExported() {
					visit(value.Field(i))
				}
			}
		}
	}
	visit(reflect.ValueOf(result))
	checks := make([]uint64, 0, len(failed))
	for check := range failed {
		checks = append(checks, check)
	}
	slices.Sort(checks)
	report := &profileResult{Profile: [][2]uint64{}, Core: []string{}}
	for _, check := range checks {
		report.Profile = append(report.Profile, [2]uint64{check, failed[check]})
	}
	return report
}

// forwardChunk is the size of the pieces in which a forward read receives its input.
const forwardChunk = 4096

// readForward feeds data to a forward reader chunk by chunk and returns the result of the
// end-true stream point.
func readForward(data []byte, capacity v2.ReadCapacity, inputs v2.ReadInputs) (v2.ReadResult, error) {
	ctx := context.Background()
	if inputs.ReadFirstGeneration != nil {
		inputs.ReadFirstGeneration = nil
		inputs.ReadFirstGenerationPoint = func(ctx context.Context, offset uint64, _ *v2.ReadFailure) ([]byte, error) {
			return v2.ReadFirstGeneration(ctx, data[:min(offset, uint64(len(data)))])
		}
	}
	reader, history, err := v2.NewForwardReader(ctx, capacity, inputs)
	if err != nil {
		return v2.ReadResult{}, err
	}
	for rest := data; len(rest) > 0; {
		n, err := reader.Feed(rest[:min(forwardChunk, len(rest))], history)
		if err != nil {
			return v2.ReadResult{}, err
		}
		rest = rest[n:]
	}
	point, err := reader.Point(true, history)
	return point.Result, err
}

func observe(fields []string) observation {
	row := observation{ID: fields[0], SuiteSHA256: fields[1], InputSHA256: fields[2]}
	fail := func(kind string, err error) observation {
		fmt.Fprintf(os.Stderr, "%s: %s: %v\n", fields[0], kind, err)
		row.Error = kind
		return row
	}
	//nolint:gosec // the work list names the input files the caller asked to read.
	data, err := os.ReadFile(fields[3])
	if err != nil {
		return fail("input", err)
	}
	var decl declaration
	if err := json.Unmarshal([]byte(fields[4]), &decl); err != nil {
		return fail("declaration", err)
	}
	capacity, inputs := decl.plan()
	var result v2.ReadResult
	if capacity.Access == v2.AccessForward {
		result, err = readForward(data, capacity, inputs)
	} else {
		result, _, err = v2.ReadWhole(context.Background(), data, capacity, inputs)
	}
	var stopped *v2.ReadStopped
	var refused *v2.SealingInputRefused
	switch {
	case errors.As(err, &stopped):
		return fail("read-stopped", err)
	case errors.As(err, &refused):
		return fail("sealing-input-refused", err)
	case err != nil:
		return fail("error", err)
	}
	row.ReadResult = hex.EncodeToString(result.Encode())
	if result.File.Tag == v2.FileTagFirstGeneration {
		row.FirstGeneration = hex.EncodeToString(result.File.FirstGeneration)
	}
	if fields[5] == "profile" {
		row.Result = profileReport(result)
	}
	return row
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: observereads WORK_TSV OBSERVATIONS_JSONL")
		os.Exit(2)
	}
	//nolint:gosec // CLI explicitly reads the user-supplied work list.
	text, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	// A row that declares the P7 4.4 reference encoder needs a build that holds it. Without one the
	// reader would observe a different read from the declared one, so the run stops before reading.
	if !v2.ReferenceEncoderHeld() {
		for n, line := range strings.Split(string(text), "\n") {
			fields := strings.Split(line, "\t")
			if len(fields) != 6 {
				continue
			}
			var decl declaration
			if json.Unmarshal([]byte(fields[4]), &decl) == nil && decl.HoldsEncoder {
				fmt.Fprintf(os.Stderr, "work line %d declares the reference encoder, which this build does not hold: build with -tags zstdref and PKG_CONFIG_PATH from scripts/zstd-reference.sh\n", n+1)
				os.Exit(2)
			}
		}
	}
	var out strings.Builder
	for n, line := range strings.Split(string(text), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			fmt.Fprintf(os.Stderr, "work line %d: bad field count\n", n+1)
			os.Exit(2)
		}
		encoded, err := json.Marshal(observe(fields))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		out.Write(encoded)
		out.WriteByte('\n')
	}
	//nolint:gosec // CLI writes the user-requested output file.
	if err := os.WriteFile(os.Args[2], []byte(out.String()), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
