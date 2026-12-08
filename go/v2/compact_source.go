// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
)

// This file ports python/src/gts/v2/compaction.py: the total function compact(S,
// profile) of P7 section 4.5, its source (a fold as read with the facts of the read
// that its cases name) and its outcome record.

// ErrNoWholeFold is the failure of a compaction whose source has no fold: the input is a
// first generation file or its read stopped at the item limit, so the whole read forms no
// fold of the file (P7 section 4.5).
var ErrNoWholeFold = errors.New("gts v2: compaction requires a second generation whole-read fold")

// ReadCoverage is the file-level coverage of the whole read that produced the fold: the
// end and the left_out of its read_result (P7 section 1.2, P7-85).
type ReadCoverage struct {
	End     FileEnd
	LeftOut uint64
}

// CoversContent reports whether the read covers the content of its file: nothing was
// left out and the end is before a torn tail.
func (c ReadCoverage) CoversContent() bool { return c.LeftOut == 0 && c.End < EndTorn }

// CompactionCode is the finding code of a stopped compaction.
type CompactionCode = FindingCode

// CompactionStop is the stopped outcome of a compaction: the finding code and the
// reason, with no reason (zero) for opaque_term.
type CompactionStop struct {
	Code   FindingCode
	Reason FindingReason
}

// CompactionResult is the outcome of a compaction with the coverage of its source read,
// delivered beside it (P7-85). Exactly one of File and Stopped is set.
type CompactionResult struct {
	// File is the canonical file of the fold: the items of P7 section 4.3 with an empty
	// signatures list on the commit.
	File []byte
	// Stopped is set when the compaction stopped and wrote no byte.
	Stopped *CompactionStop
	// ReferenceStorage says that the stored bytes of File are the canonical bytes of P7
	// section 4.4, which this build writes only when it holds the reference encoder. A
	// build that does not holds the head claim only (P7-22): every frame of File is
	// stored plain.
	ReferenceStorage bool
	Coverage         ReadCoverage
}

// Written reports whether the compaction wrote a file.
func (r CompactionResult) Written() bool { return r.Stopped == nil }

// Encode returns the deterministic encoding of the compaction_result record (P7 section
// 4.5): [1, file] or [2, code, option(reason)]. The coverage is delivered beside it.
func (r CompactionResult) Encode() []byte {
	if r.Stopped == nil {
		return encArray(encUint(1), encBytes(r.File))
	}
	option := encArray(encUint(1))
	if r.Stopped.Reason != 0 {
		option = encArray(encUint(2), encUint(uint64(r.Stopped.Reason)))
	}
	return encArray(encUint(2), encUint(uint64(r.Stopped.Code)), option)
}

// compactionSource is a fold as read with the observations of the same whole read.
type compactionSource struct {
	fold *contentFold
	// rebuilds are the rebuild outcomes of every declaration of the file, by location.
	rebuilds map[blobLocation]rebuildOutcome
	coverage ReadCoverage
	// digest and positions are the content digest and the final position of each blank
	// node, by pool term, of the labelling of the fold; both are nil when the labelling
	// was not made.
	digest    *Digest
	positions map[int]uint64
	// formedRefused says that a terms frame of the source was refused by the total
	// formed length; refusal is the reason that the labelling of the fold was refused.
	formedRefused bool
	refusal       FindingReason
}

func exceedsCapacity(reason FindingReason) *CompactionStop {
	return &CompactionStop{Code: FindingExceedsCapacity, Reason: reason}
}

// failedBlob is the stop of a present blob that no declaration rebuilds to its name and
// length (P7 section 4.5, case 4).
func failedBlob(declarations []blobDeclaration, rebuilds map[blobLocation]rebuildOutcome, length uint64) (*CompactionStop, error) {
	type pair struct {
		declaration blobDeclaration
		outcome     *rebuildOutcome
	}
	var rebuilt []pair
	for _, declaration := range declarations {
		if declaration.state == blobExternal {
			continue
		}
		var outcome *rebuildOutcome
		if found, ok := rebuilds[declaration.location]; ok {
			outcome = &found
		}
		rebuilt = append(rebuilt, pair{declaration, outcome})
	}
	if len(rebuilt) == 0 {
		return nil, errors.New("gts v2: a present blob lacks a folded declaration")
	}
	for _, item := range rebuilt {
		if item.outcome != nil && item.outcome.kind == rebuildRefused {
			return exceedsCapacity(ReasonTotalRebuilt), nil
		}
	}
	var available []pair
	anyOutcome := false
	for _, item := range rebuilt {
		anyOutcome = anyOutcome || item.outcome != nil
		if item.outcome == nil && item.declaration.state == blobUnchecked {
			return nil, errors.New("gts v2: compaction requires the rebuild outcomes of a whole read")
		}
		if item.declaration.state == blobComplete ||
			(item.outcome != nil && item.outcome.kind == rebuildIncomplete &&
				item.outcome.reason != ReasonChunk && !item.outcome.laterMissing) {
			available = append(available, item)
		}
	}
	if len(available) == 0 && anyOutcome {
		return &CompactionStop{Code: FindingMissingDependency, Reason: ReasonChunk}, nil
	}
	for _, item := range available {
		if item.declaration.length != length ||
			(item.outcome != nil && item.outcome.kind == rebuildIncomplete && item.outcome.reason == ReasonBlobLength) {
			return &CompactionStop{Code: FindingDamagedFrame, Reason: ReasonBlobLength}, nil
		}
	}
	return &CompactionStop{Code: FindingDamagedFrame, Reason: ReasonBlobDigest}, nil
}

// blobBytes is the bytes of every present blob of the fold, or the stop of the first
// present blob in ascending name that no declaration rebuilds (P7 section 4.5, case 4).
func (s *compactionSource) blobBytes() (map[blobRef][]byte, *CompactionStop, error) {
	byName := make(map[blobRef][]blobDeclaration)
	for _, declaration := range s.fold.declarations {
		byName[declaration.name] = append(byName[declaration.name], declaration)
	}
	present := make([]blobEntry, 0, len(s.fold.blobs.entries))
	for _, entry := range s.fold.blobs.entries {
		if entry.present() {
			present = append(present, entry)
		}
	}
	slices.SortFunc(present, func(a, b blobEntry) int { return bytes.Compare(nameEncoding(a.name), nameEncoding(b.name)) })
	verified := make(map[blobRef][]byte, len(present))
	for _, entry := range present {
		found := false
		for _, declaration := range byName[entry.name] {
			if declaration.state != blobComplete || declaration.length != entry.length {
				continue
			}
			body, held := declaration.bytes()
			if !held {
				return nil, nil, errors.New("gts v2: a verified blob declaration lacks its bytes")
			}
			verified[entry.name] = body
			found = true
			break
		}
		if !found {
			stop, err := failedBlob(byName[entry.name], s.rebuilds, entry.length)
			return nil, stop, err
		}
	}
	return verified, nil, nil
}

// compactFold runs P7 section 4.5 on the source: the stop of the first case that
// applies, or the plan of the canonical file.
func (s *compactionSource) compactFold(profile uint64) (*CompactionStop, *compactPlan, error) {
	switch {
	case s.formedRefused:
		return exceedsCapacity(ReasonTotalFormed), nil, nil
	case s.fold.graph.lines.heldRows || s.fold.records.held():
		return &CompactionStop{Code: FindingOpaqueTerm}, nil, nil
	case s.refusal != 0:
		return &CompactionStop{Code: FindingLabellingRefused, Reason: s.refusal}, nil, nil
	}
	verified, stop, err := s.blobBytes()
	if err != nil || stop != nil {
		return stop, nil, err
	}
	if s.digest == nil || s.positions == nil {
		return nil, nil, errors.New("gts v2: an admitted fold lacks its labelling")
	}
	plan, err := s.plan(verified, profile)
	return nil, plan, err
}

// Compact compacts the fold of the whole read of data: it reads the input with the
// capacity and inputs, folds it, runs L1 on the fold of the file and returns the canonical
// file of P7 section 4.3 or the stop of section 4.5, with the end and left_out of the
// read beside it (P7-85). profile is the value of the header's profile field, zero for
// none.
//
// A read that a failed debit of the labelling credit or the caller's signal ended returns
// that *ReadStopped. A first generation input, a read that stopped at the item limit and
// a read with no segment form no fold: ErrNoWholeFold. A written file holds compressed
// frames only with the reference encoder of P7 section 4.4 (ReferenceEncoderHeld); a
// build without it writes every frame plain, a conforming canonical file whose head claim
// is the same (CompactionResult.ReferenceStorage). The input must stay unchanged while the
// result is in use.
func Compact(data []byte, capacity ReadCapacity, inputs ReadInputs, profile uint64) (CompactionResult, *ReadStopped, error) {
	source, stop, err := newCompactionSource(data, capacity, inputs)
	if err != nil || stop != nil {
		return CompactionResult{}, stop, err
	}
	return source.compact(profile)
}

// compact is the function compact(S, profile) of P7 section 4.5.
func (s *compactionSource) compact(profile uint64) (CompactionResult, *ReadStopped, error) {
	stop, plan, err := s.compactFold(profile)
	if err != nil {
		return CompactionResult{}, nil, err
	}
	if stop != nil {
		return CompactionResult{Stopped: stop, Coverage: s.coverage}, nil, nil
	}
	return CompactionResult{File: plan.file(), ReferenceStorage: referenceEncoderHeld(), Coverage: s.coverage}, nil, nil
}

// newCompactionSource reads the input as a whole read and collects the fold of its file
// with the observations that compaction needs.
func newCompactionSource(data []byte, capacity ReadCapacity, inputs ReadInputs) (*compactionSource, *ReadStopped, error) {
	wire := ReadWith(data, capacity, inputs)
	switch {
	case wire.Stopped != nil:
		return nil, wire.Stopped, nil
	case wire.Refused != nil:
		return nil, nil, wire.Refused
	case wire.Failed != nil:
		return nil, nil, wire.Failed
	case wire.Dispatch == FirstGeneration:
		return nil, nil, ErrNoWholeFold
	}
	if capacity.Access == 0 {
		capacity.Access = AccessWhole
	}
	if capacity.Access != AccessWhole {
		return nil, nil, fmt.Errorf("gts v2: compaction needs a read with the access whole, not %v", capacity.Access)
	}
	b := &resultBuild{wire: wire, capacity: capacity, inputs: inputs, registry: inputs.RegistryVersion}
	if b.registry == 0 {
		b.registry = 2
	}
	b.past = newPastCount(capacity.DecodedBytesPerRead)
	b.work = wire.budget(capacity, inputs)
	if stop := b.runLabelling(); stop != nil {
		return nil, stop, nil
	}
	content := b.content()
	fold := content.file
	if fold == nil {
		return nil, nil, ErrNoWholeFold
	}
	source := &compactionSource{fold: fold, rebuilds: make(map[blobLocation]rebuildOutcome)}
	for _, segment := range content.blobs {
		for _, rebuild := range segment.rebuilds {
			source.rebuilds[rebuild.location] = rebuild.outcome
		}
	}
	for _, found := range content.findings {
		if found.Reason == ReasonTotalFormed && found.Code == FindingExceedsCapacity {
			source.formedRefused = true
		}
		if found.segment == -1 && found.Code == FindingLabellingRefused && source.refusal == 0 {
			source.refusal = found.Reason
		}
	}
	segments := make([]SegmentResult, 0, len(wire.Segments))
	source.coverage = ReadCoverage{End: b.fileEnd(), LeftOut: b.leftOut(segments)}
	if run := b.labels.file; run != nil {
		source.digest, source.positions = run.digest, run.blanks
	}
	return source, nil, nil
}
