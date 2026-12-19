// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
)

// resultBuild is what the functions that fill the fields of a read_result read:
// the wire observations of the read, the capacity and the inputs it ran with. A
// function of a domain (result_commits.go, result_findings.go and the other
// result_*.go files) is a method of it that reads these and returns the value of
// the fields it owns; none of them writes another domain's field.
type resultBuild struct {
	encoder  storageEncoder
	wire     WireResult
	capacity ReadCapacity
	inputs   ReadInputs
	// registry is the registry version of the reader: the input, or 1 when the input
	// leaves it zero.
	registry uint64
	// past is the past count of the read (P7 section 1.2, THE PAST COUNT).
	past pastCount
	// content holds the observations of the content phase.
	content *contentRead
	// work is the work budget of the read, the one the wire read debited (P7 section
	// 2.2); labels holds what the labelling phase of the read made (label_run.go).
	marks          *markScope
	work           *wireSignatureBudget
	keys           admittedInputs
	payloads       *payloadBudget
	failedOpenings map[[32]byte]int
	labels         *labelState
	// profiled holds the findings of the profile checks by segment and position,
	// made on first use (profile.go).
	profiled map[[2]int][]Finding
	// strings are the segment folds whose string indexes the probe reads.
	strings []*segmentFold
	// parities holds the judgment of the parity frames of each segment, made on first use.
	parities map[int]*segmentParity
	// nestedFailure is the error that ended a nested read of PF-bundle.
	nestedFailure error
	// nested is the list nested_results of the nested reads of PF-bundle.
	nested []NestedResult
}

// ReadWhole reads a byte input with the whole-access P7 event sequence. The
// two totals count only successful debits, including those before an error.
// A refusal or cancellation returns the zero ReadResult and a *ReadStopped.
// Data and public verification key bytes may be borrowed by the result.
func ReadWhole(ctx context.Context, data []byte, capacity ReadCapacity, inputs ReadInputs) (ReadResult, WorkSpent, error) {
	work := newWork(ctx, capacity)
	result, _, err := readWhole(ctx, data, capacity, inputs, &work, availableEncoder())
	return result, work.spent, err
}

// readWhole shares the same two credits when P9 independently reads its candidate.
func readWhole(ctx context.Context, data []byte, capacity ReadCapacity, inputs ReadInputs, work *wireSignatureBudget, encoder storageEncoder) (ReadResult, *resultBuild, error) {
	if capacity.Access != 0 && capacity.Access != AccessWhole {
		return ReadResult{}, nil, errors.New("whole read requires whole access")
	}
	capacity.Access = AccessWhole
	for _, claim := range inputs.Profiles {
		if !slices.ContainsFunc(profileRegistry(), func(spec profileSpec) bool {
			return claim.Profile == spec.profile && claim.Checks > 0 && claim.Checks <= spec.checks
		}) {
			return ReadResult{}, nil, fmt.Errorf("unsupported profile %d with %d checks", claim.Profile, claim.Checks)
		}
	}
	if inputs.HoldsReferenceEncoder && encoder == nil {
		return ReadResult{}, nil, ErrReferenceEncoderUnavailable
	}

	keys, err := work.admitInputs(capacity, inputs)
	if err != nil {
		return ReadResult{}, nil, err
	}
	if !work.boundary() {
		return ReadResult{}, nil, work.stopped
	}
	if failure := inputs.ReadFailure; failure != nil && failure.Offset < uint64(len(data)) {
		data = data[:failure.Offset]
	}
	payloads := payloadBudget{capacity: capacity, marks: inputs.Marks}
	wire := walkWire(data, &payloads, true, work)
	wire.data, wire.trusted = data, keys.trusted
	if work.stopped != nil {
		return ReadResult{}, nil, work.stopped
	}
	b := resultBuild{encoder: encoder, wire: wire, capacity: capacity, inputs: inputs, registry: max(1, capacity.RegistryVersion),
		work: work, keys: keys, payloads: &payloads, failedOpenings: make(map[[32]byte]int),
		past: newPastCount(capacity.DecodedBytesPerRead)}
	readers := ReadersSecondOnly
	var legacy []byte
	if inputs.ReadFirstGeneration != nil {
		readers = ReadersFirstAndSecond
		if wire.Dispatch == FirstGeneration {
			legacy, err = inputs.ReadFirstGeneration(ctx, data)
			if err != nil {
				return ReadResult{}, nil, err
			}
		}
	}
	if err := b.finishWhole(); err != nil {
		return ReadResult{}, nil, err
	}
	result := ReadResult{
		Readers: readers, RegistryVersion: b.registry, Profiles: canonicalProfiles(inputs.Profiles),
		Capacity: capacity, Marks: inputs.Marks, Inputs: canonicalInputs(inputs), File: b.file(),
	}
	if b.nestedFailure != nil {
		return ReadResult{}, nil, b.nestedFailure
	}
	result.Nested = b.nested
	stores := make([]*stringIndexStore, len(b.strings))
	for i, fold := range b.strings {
		stores[i] = fold.strings
	}
	result.strings = collectStringEvidence(stores, capacity, data, nil)
	if result.File.Tag == FileTagFirstGeneration {
		result.File.FirstGeneration = legacy
	}
	if !work.boundary() {
		return ReadResult{}, nil, work.stopped
	}
	return result, &b, nil
}

// suppressedFold states the reason a read forms neither an own nor a file fold.
func (b *resultBuild) suppressedFold() UncheckedReason {
	if b.wire.Stop == ItemLimit || b.wire.Stop == NestingDepth {
		return UncheckedExceedsCapacity
	}
	if b.inputs.ReadFailure != nil {
		return UncheckedReadFailed
	}
	return 0
}

// canonicalProfiles writes the profiles of the claim in ascending order of profile
// without repeats (P7-2); of two entries for one profile the first stays.
func canonicalProfiles(profiles []ProfileChecks) []ProfileChecks {
	out := slices.Clone(profiles)
	slices.SortStableFunc(out, func(a, b ProfileChecks) int {
		switch {
		case a.Profile < b.Profile:
			return -1
		case a.Profile > b.Profile:
			return 1
		}
		return 0
	})
	return slices.CompactFunc(out, func(a, b ProfileChecks) bool { return a.Profile == b.Profile })
}

// canonicalInputs forms the two key lists as sets (P7-38, P6-14): ascending bytewise
// order of the deterministic encoding of each element, without repeats.
func canonicalInputs(inputs ReadInputs) ResultInputs {
	trusted := slices.Clone(inputs.TrustedKeys)
	slices.SortFunc(trusted, func(a, b Digest) int { return bytes.Compare(a[:], b[:]) })
	held := slices.Clone(inputs.HeldKeys)
	slices.SortFunc(held, compareHeld)
	held = slices.CompactFunc(held, func(a, b HeldKey) bool { return compareHeld(a, b) == 0 })
	return ResultInputs{TrustedKeys: slices.Compact(trusted), HeldKeys: held}
}

// file assembles the file_result of the read.
func (b *resultBuild) file() FileResult {
	if b.wire.Dispatch == FirstGeneration && b.inputs.ReadFirstGeneration != nil {
		return FileResult{Tag: FileTagFirstGeneration}
	}
	file := FileResult{
		Tag:           FileTagSecondGeneration,
		Findings:      mergeFindings(b.wireFileFindings(), b.fileFindings()),
		ContentDigest: b.fileContentDigest(),
		Visible:       b.visibility(),
		End:           b.fileEnd(),
	}
	for index := range b.wire.Segments {
		file.Segments = append(file.Segments, b.segment(index))
	}
	file.LeftOut = b.leftOut(file.Segments)
	return file
}
