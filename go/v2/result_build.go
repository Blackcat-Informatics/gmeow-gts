// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// resultBuild is what the functions that fill the fields of a read_result read:
// the wire observations of the read, the capacity and the inputs it ran with. A
// function of a domain (result_commits.go, result_findings.go and the other
// result_*.go files) is a method of it that reads these and returns the value of
// the fields it owns; none of them writes another domain's field.
type resultBuild struct {
	wire     WireResult
	capacity ReadCapacity
	inputs   ReadInputs
	// registry is the registry version of the reader: the input, or 2 when the input
	// leaves it zero.
	registry uint64
	// past is the past count of the read (P7 section 1.2, THE PAST COUNT).
	past pastCount
	// contentDone is the content read of the file, made on first use (fold_read.go).
	contentDone *contentRead
	// work is the work budget of the read, the one the wire read debited (P7 section
	// 2.2); labels holds what the labelling phase of the read made (label_run.go).
	work   *workBudget
	labels *labelState
	// profiled holds the findings of the profile checks by segment and position,
	// made on first use (profile.go).
	profiled map[[2]int][]Finding
	// arrival, when set, collects the arrival items of the graph frames as the content
	// fold passes them (stream_listing.go).
	arrival *arrivalSink
	// nested is set for the read of a nested file of the profile bundle, which runs no
	// nested reads of its own (profile_bundle.go).
	nested bool
	// tree is the nested reads of the outer read, made when the profile bundle is
	// judged; a nested file's build holds the tree of its outer read.
	tree *bundleTree
}

// BuildReadResult assembles the read_result record (P7 section 1.1) of a completed
// read of the access whole from the wire observations, the capacity the read ran
// with and the inputs of the caller. wire must be the result of ReadWith with that
// capacity and those inputs.
//
// A read that a failed debit or the caller's signal stopped has no read_result: the
// function returns the zero ReadResult and that ReadStopped, which encodes with
// ReadStopped.Encode (P7 section 2.2). A read that a sealing input that is not valid
// refused (wire.Refused, P7-12) has neither: the function returns the zero ReadResult
// and nil, and the caller reports the refusal.
//
// The fields that the wire layer determines are filled: readers, registry_version,
// profiles, capacity, marks and inputs (with the key lists written as sets, P7-38);
// for each segment its ordinal, offset, length, opener, header fields, transparent,
// anchored, committed and authenticated frames and authenticity; for each frame its
// position, offset, length, frame_type, link, payload, stored and signature outcomes;
// the findings that the sealed-frame reader attached to a frame; and the end of the
// file. The other fields stand at the neutral value that the file named in the
// comment of its function states, until the module that defines them is ported: the
// integrity, canonical result and content digest of a segment, the fold state and
// rebuilds of a frame, the finding lists, the visibility, the content digest of the
// file and left_out.
//
// A read that ReadWith ended with Failed has neither; the caller reports it. The
// inputs must be those of ReadWith.
//
// For a first generation input the file result has the tag FileTagFirstGeneration
// and no bytes: the result of the first-generation reader is the caller's to set.
func BuildReadResult(wire WireResult, capacity ReadCapacity, inputs ReadInputs) (ReadResult, *ReadStopped) {
	result, stop, _ := buildReadResult(wire, capacity, inputs, nil)
	return result, stop
}

// buildReadResult is BuildReadResult with an arrival sink for the content fold; it also
// returns the builder, whose content the arrival listing reads.
func buildReadResult(wire WireResult, capacity ReadCapacity, inputs ReadInputs, sink *arrivalSink) (ReadResult, *ReadStopped, *resultBuild) {
	if wire.Stopped != nil {
		return ReadResult{}, wire.Stopped, nil
	}
	if wire.Failed != nil || inputs.checkEncoder() != nil {
		// The inputs state a reference encoder that this build does not hold: there is
		// no read_result and no stop; the caller reports wire.Failed.
		//nolint:nilerr // see above
		return ReadResult{}, nil, nil
	}
	if wire.Refused != nil {
		//nolint:nilerr // a refused sealing input has no read_result and no stop; the caller reports wire.Refused
		return ReadResult{}, nil, nil
	}
	if capacity.Access == 0 {
		capacity.Access = AccessWhole
	}
	b := &resultBuild{wire: wire, capacity: capacity, inputs: inputs, registry: inputs.RegistryVersion, arrival: sink}
	if b.registry == 0 {
		b.registry = 2
	}
	b.past = newPastCount(capacity.DecodedBytesPerRead)
	b.work = wire.budget(capacity, inputs)
	if stop := b.runLabelling(); stop != nil {
		return ReadResult{}, stop, nil
	}
	result := ReadResult{
		Readers:         inputs.Readers,
		RegistryVersion: b.registry,
		Profiles:        canonicalProfiles(inputs.Profiles),
		Capacity:        capacity,
		Marks:           inputs.Marks,
		Inputs:          canonicalInputs(inputs),
		File:            b.file(),
	}
	if result.Readers == 0 {
		result.Readers = ReadersSecondOnly
	}
	result.Nested = b.finishNested(result)
	return result, nil, b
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
	type entry struct {
		key     HeldKey
		encoded []byte
	}
	entries := make([]entry, len(inputs.HeldKeys))
	for index, key := range inputs.HeldKeys {
		entries[index] = entry{key, encodeHeld(key)}
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.encoded, b.encoded) })
	entries = slices.CompactFunc(entries, func(a, b entry) bool { return bytes.Equal(a.encoded, b.encoded) })
	held := make([]HeldKey, len(entries))
	for index, e := range entries {
		held[index] = e.key
	}
	return ResultInputs{TrustedKeys: slices.Compact(trusted), HeldKeys: held}
}

// file assembles the file_result of the read.
func (b *resultBuild) file() FileResult {
	if b.wire.Dispatch == FirstGeneration && b.inputs.Readers == ReadersFirstAndSecond {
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
