// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

// This file ports python/src/gts/v2/conversion.py, _conversion_output.py and
// _conversion_result.py: the conversion of a first-generation file to the canonical file
// of its fold, with the detached proof of P9 section 7.

// ConversionProof is the four deterministic fields of the sidecar proof of P9 section 7:
// the digest of the source bytes, the content digest of the result, and the numbers of
// segments and signatures of the source.
type ConversionProof struct {
	SourceBytes      Digest
	Content          Digest
	SourceSegments   uint64
	SourceSignatures uint64
}

// Encode returns the deterministic conversion_proof record.
func (p ConversionProof) Encode() []byte {
	return encArray(encBytes(p.SourceBytes[:]), encBytes(p.Content[:]), encUint(p.SourceSegments), encUint(p.SourceSignatures))
}

// Conversion is the outcome of a conversion that no signal and no credit ended. Exactly
// one of Stopped and File is set: a stop writes no result and no proof (P9-12).
type Conversion struct {
	// File is the canonical file of the source fold, with the stored bytes of the
	// canonical form only when ReferenceStorage is set.
	File  []byte
	Proof ConversionProof
	// ReferenceStorage is set when the stored bytes of File are the canonical bytes of
	// P7 section 4.4; otherwise File makes the head claim only.
	ReferenceStorage bool
	Stopped          *ConversionStop
}

// ErrConversionCapacity is the failure of a conversion whose capacity cannot state a
// read of the whole file.
var ErrConversionCapacity = errors.New("gts v2: a conversion reads with the access whole")

// Convert reads source twice and returns the verified canonical file and its proof, or the
// conversion stop of P9 section 8 (P9-7). Every L1 run of the conversion debits the
// labelling credit of capacity: the runs outside compaction at stage tag 7 and the run of
// compaction at tag 8. A debit that the credit cannot cover, or a signal of cancelled
// observed at an observation point, returns the *ReadStopped; it is no conversion stop.
// capacity has the access whole. Convert does not change source.
func Convert(ctx context.Context, source []byte, capacity ReadCapacity) (Conversion, WorkSpent, error) {
	return ConvertReads(ctx, func() []byte { return source }, capacity)
}

// ConvertReads reads the source through read twice. A source that changes
// between the reads gives source_not_deterministic under P9 section 8.3.
func ConvertReads(ctx context.Context, read func() []byte, capacity ReadCapacity) (Conversion, WorkSpent, error) {
	if capacity.Access == 0 {
		capacity.Access = AccessWhole
	}
	if capacity.Access != AccessWhole {
		return Conversion{}, WorkSpent{}, ErrConversionCapacity
	}
	work := newWork(ctx, capacity)
	work.converter = true
	if !work.boundary() {
		return Conversion{}, work.spent, work.stopped
	}
	converted, stopped, err := convertWith(ctx, read, capacity, &work, availableEncoder())
	if stopped != nil {
		return Conversion{}, work.spent, stopped
	}
	if err != nil {
		return Conversion{}, work.spent, err
	}
	if !work.boundary() {
		return Conversion{}, work.spent, work.stopped
	}
	return converted, work.spent, nil
}

// converterCandidate is the canonical file that compaction wrote for the source fold and
// the content digest that the independent read of it must report.
type converterCandidate struct {
	file     []byte
	expected Digest
	source   *foldedSource
}

// sourceFoldedSize counts the folded frame contributions of the source before dictionary
// identifiers are assigned (python `_canonical_folded_size`).
func sourceFoldedSize(source *foldedSource) uint64 {
	var roots []int
	for _, row := range source.lines.lines {
		refs, _ := rowSlots(row)
		roots = append(roots, refs...)
	}
	namedRecordTerms(source.records, func(ref int) { roots = append(roots, ref) })
	for _, entry := range source.values {
		roots = append(roots, entry.ref)
	}
	reachable := reachableTerms(source.pool, roots)
	var nested uint64
	for _, term := range reachable {
		if term.kind == termTriple && reachable[term.parts[2]].kind == termTriple {
			nested++
		}
	}
	return uint64(len(source.lines.lines)+len(source.records.bindings)+len(source.records.suppression)+
		len(source.blobs.entries)+len(source.values)) + nested
}

// prepareConversion reads, labels and compacts the source (P9 section 6, steps 1 to 3).
func prepareConversion(read func() []byte, capacity ReadCapacity, work *wireSignatureBudget, encoder storageEncoder) (*converterCandidate, *ConversionStop, *ReadStopped, error) {
	source, stop, err := foldSource(read, capacity)
	if err != nil || stop != nil {
		return nil, stop, nil, err
	}
	fold := &contentFold{
		graph:        &graphResult{pool: source.pool, lines: source.lines, values: source.values},
		blobs:        source.blobs,
		records:      source.records,
		declarations: source.declarations,
		size:         sourceFoldedSize(source),
	}
	budget := &labellingBudget{labelledLines: capacity.LabelledLines, labelledBytes: capacity.LabelledBytesPerRead}
	labelled, reason, err := budget.labelledSetOf(fold, fold.size)
	if err != nil {
		return nil, nil, nil, err
	}
	if reason != 0 {
		return nil, &ConversionStop{SourceExceedsCapacity, 0}, nil, nil
	}
	fold.labelled = labelled
	build := &resultBuild{work: work}
	run, reason, err := build.labelFold(fold, StageConverterLabelling, nil)
	switch {
	case err != nil:
		if stopped := stopOf(err); stopped != nil {
			return nil, nil, stopped, nil
		}
		return nil, nil, nil, err
	case reason != 0:
		return nil, &ConversionStop{SourceExceedsCapacity, 0}, nil, nil
	}
	// Compaction takes this labelling as its own run of P7 4.3 step 1: the run is
	// debited again, at tag 8, before compaction starts.
	if err := labelling.Replay(&labelMeter{work: work, stage: StageConverterCompaction}, run.entries); err != nil {
		if stopped := stopOf(err); stopped != nil {
			return nil, nil, stopped, nil
		}
		return nil, nil, nil, err
	}
	compacting := &compactionSource{
		fold: fold, rebuilds: make(map[blobLocation]rebuildOutcome),
		digest: run.digest, positions: run.blanks,
	}
	compaction, plan, err := compacting.compactFold(0)
	if err != nil {
		return nil, nil, nil, err
	}
	if compaction != nil {
		if compaction.Code == FindingLabellingRefused {
			return nil, &ConversionStop{SourceExceedsCapacity, 0}, nil, nil
		}
		return nil, &ConversionStop{ContentMismatch, 0}, nil, nil
	}
	if run.digest == nil {
		return nil, nil, nil, errors.New("gts v2: a compacted fold lacks its content digest")
	}
	file, err := plan.file(encoder)
	if err != nil {
		return nil, nil, nil, err
	}
	return &converterCandidate{file: file, expected: *run.digest, source: source}, nil, nil, nil
}

// resultSegment is what step 4 of P9 section 6 needs of a segment of the result read.
type resultSegment struct {
	canonicalClaimed  bool
	structureVerified bool
	labellingVerified bool
	intact            bool
	contentDigest     *Digest
}

// resultRead is the projection of the whole read of the candidate for result admission.
type resultRead struct {
	segments        []resultSegment
	hasSegments     bool
	contentDigest   *Digest
	visibleComplete bool
	capacityRefused bool
	errorOrFatal    bool
}

// admittedDigest is the content digest when the conditions of step 4(b) hold.
func (r resultRead) admittedDigest() *Digest {
	if !r.hasSegments || len(r.segments) != 1 || r.errorOrFatal || !r.visibleComplete || r.contentDigest == nil {
		return nil
	}
	segment := r.segments[0]
	if segment.canonicalClaimed && segment.structureVerified && segment.labellingVerified && segment.intact &&
		segment.contentDigest != nil && *segment.contentDigest == *r.contentDigest {
		return r.contentDigest
	}
	return nil
}

// errorFindings are the finding codes that make a result read an error (python
// `_ERROR_FINDINGS`).
var errorFindings = map[FindingCode]struct{}{
	FindingUnsupportedRegistryVersion: {}, FindingUnsupportedCritical: {}, FindingMalformedValue: {},
	FindingDamagedFrame: {}, FindingCommitCountMismatch: {}, FindingCommitRootMismatch: {},
	FindingDeclaredOrderViolated: {}, FindingForwardReference: {}, FindingPositionConstraint: {},
	FindingIllFormedTerm: {}, FindingCanonicalViolated: {}, FindingParityMismatch: {},
	FindingRepairFailed: {}, FindingConflictingDeclaration: {},
}

// capacityRefusedBy reports whether the capacity refused something of the read (python
// `_capacity_refused`): the item limit, a payload above its frame or read limit, a refused
// formation, labelling or rebuild.
func capacityRefusedBy(b *resultBuild, result ReadResult) bool {
	if b.wire.Stop == ItemLimit {
		return true
	}
	for _, segment := range b.wire.Segments {
		for _, item := range segment.Items {
			frame := item.Frame
			if frame != nil && frame.Payload.State == Unchecked &&
				(frame.Payload.Reason == StoredSize || frame.Payload.Reason == DecodedSize || frame.Payload.Reason == TotalDecoded) {
				return true
			}
		}
	}
	for _, found := range allFindings(result) {
		if found.Code == FindingLabellingRefused || (found.Code == FindingExceedsCapacity && found.Reason == ReasonTotalFormed) {
			return true
		}
	}
	for _, segment := range result.File.Segments {
		for _, frame := range segment.Frames {
			for _, rebuild := range frame.Rebuilds {
				if rebuild.State.Tag == RebuildTagRefused {
					return true
				}
			}
		}
	}
	return false
}

// allFindings lists the findings of the file, its segments and their frames.
func allFindings(result ReadResult) []Finding {
	out := append([]Finding{}, result.File.Findings...)
	for _, segment := range result.File.Segments {
		out = append(out, segment.Findings...)
		for _, frame := range segment.Frames {
			out = append(out, frame.Findings...)
		}
	}
	return out
}

// segmentIntact is the intact judgement of P9 section 6 step 4 (python `_intact`).
func segmentIntact(b *resultBuild, result SegmentResult, ordinal int) bool {
	segment := b.wire.Segments[ordinal]
	if result.HeaderIdentifier == nil {
		return false
	}
	for _, item := range segment.Items {
		if item.Kind == DamagedRegion || item.Reason != "" {
			return false
		}
	}
	transparent := make(map[uint64]bool, len(result.TransparentFrames))
	for _, position := range result.TransparentFrames {
		transparent[position] = true
	}
	for _, frame := range result.Frames {
		if !transparent[frame.Position] && (frame.Link == LinkStateBroken || frame.Payload.Tag != PayloadTagVerified) {
			return false
		}
		for _, rebuild := range frame.Rebuilds {
			if rebuild.State.Tag == RebuildTagRefused || rebuild.State.Tag == RebuildTagNotRun {
				return false
			}
		}
	}
	findings := append([]Finding{}, result.Findings...)
	for _, frame := range result.Frames {
		findings = append(findings, frame.Findings...)
	}
	for _, found := range findings {
		if found.Code == FindingMalformedValue || found.Code == FindingDamagedFrame || found.Reason == ReasonTotalFormed {
			return false
		}
	}
	return true
}

// readCandidate reads the candidate independently with the converter's limits and the
// shared work budget, and projects the observations that result admission needs. The
// candidate is this writer's output, so the read declares the registry version the writer
// writes, whatever version the capacity declares for the source.
func readCandidate(ctx context.Context, file []byte, capacity ReadCapacity, work *wireSignatureBudget) (resultRead, *ReadStopped, error) {
	capacity.RegistryVersion = writerRegistry
	result, b, err := readWhole(ctx, file, capacity, ReadInputs{}, work, nil)
	if work.stopped != nil {
		return resultRead{}, work.stopped, nil
	}
	if err != nil {
		return resultRead{}, nil, err
	}
	wire := b.wire
	refused := capacityRefusedBy(b, result)
	if refused || result.File.Tag == FileTagFirstGeneration {
		return resultRead{capacityRefused: refused}, nil, nil
	}
	failed := wire.PrefixGap != nil
	for _, found := range allFindings(result) {
		if _, error := errorFindings[found.Code]; error {
			failed = true
		}
	}
	for _, segment := range result.File.Segments {
		for _, frame := range segment.Frames {
			for _, signature := range frame.Signatures {
				failed = failed || signature.Status == SignatureStatusInvalid
			}
		}
	}
	read := resultRead{
		hasSegments: true, contentDigest: result.File.ContentDigest, visibleComplete: result.File.Visible.Complete,
		errorOrFatal: failed,
	}
	for ordinal, segment := range result.File.Segments {
		read.segments = append(read.segments, resultSegment{
			canonicalClaimed:  segment.Canonical.Claimed,
			structureVerified: segment.Canonical.Structure.Tag == CheckTagVerified,
			labellingVerified: segment.Canonical.Labelling.Tag == CheckTagVerified,
			intact:            segmentIntact(b, segment, ordinal),
			contentDigest:     segment.ContentDigest,
		})
	}
	return read, nil, nil
}

// convertWith runs P9 conversion with the whole result read at the same capacity.
func convertWith(ctx context.Context, read func() []byte, capacity ReadCapacity, work *wireSignatureBudget, encoder storageEncoder) (Conversion, *ReadStopped, error) {
	candidate, stop, stopped, err := prepareConversion(read, capacity, work, encoder)
	switch {
	case stopped != nil || err != nil:
		return Conversion{}, stopped, err
	case stop != nil:
		return Conversion{Stopped: stop}, nil, nil
	}
	observed, stopped, err := readCandidate(ctx, candidate.file, capacity, work)
	switch {
	case stopped != nil || err != nil:
		return Conversion{}, stopped, err
	case observed.capacityRefused:
		return Conversion{Stopped: &ConversionStop{SourceExceedsCapacity, 0}}, nil, nil
	}
	if admitted := observed.admittedDigest(); admitted == nil || !bytes.Equal(admitted[:], candidate.expected[:]) {
		return Conversion{Stopped: &ConversionStop{ContentMismatch, 0}}, nil, nil
	}
	source := candidate.source
	if stop := source.visibilityStop(); stop != nil {
		return Conversion{Stopped: stop}, nil, nil
	}
	return Conversion{
		File: candidate.file, ReferenceStorage: encoder != nil,
		Proof: ConversionProof{
			SourceBytes: source.digest, Content: candidate.expected,
			SourceSegments: uint64(source.segments), SourceSignatures: uint64(source.signatures),
		},
	}, nil, nil
}
