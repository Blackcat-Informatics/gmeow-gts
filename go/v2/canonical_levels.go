// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"go.blackcatinformatics.ca/gts/v2/labelling"
	"slices"
)

// This file ports python/src/gts/v2/content.py `_canonical_levels` and `_storage_state`:
// the three levels of the canonical check of a claimed segment and the first difference
// that they give (P7 section 4.6).

// indexDigests are the content digests that the checked index frames of segment ordinal
// claim, by position: absent (nil) for an index frame whose payload a capacity refused.
// An index after the fold stopped is not read (python `index_digests`).
func (b *resultBuild) indexDigests(ordinal int) map[int]*Digest {
	s := b.wire.Segments[ordinal]
	stopAt := -1
	for _, found := range b.content.findings {
		if found.segment == ordinal && found.Code == FindingUnsupportedCritical && found.Position != nil {
			if at := int(*found.Position); stopAt < 0 || at < stopAt {
				stopAt = at
			}
		}
	}
	out := make(map[int]*Digest)
	checked := b.checkedIndexes(ordinal)
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil || b.kindOfFrame(item) != indexType || stopAt >= 0 && stopAt < position {
			continue
		}
		if claim := checked[position]; claim != nil {
			if _, digest := indexClaimsAboutFold(frame.Payload.Decoded); digest != nil {
				out[position] = digest
			}
		} else if envelopeHolds(frame) && frame.Link != Broken && payloadRefused(frame) {
			out[position] = nil
		}
	}
	return out
}

// canonicalOf judges the canonical claim of segment ordinal, whose own fold has been
// labelled by run (nil when the labelling was refused or not made). It returns nil for a
// segment that claims no canonical head.
func (b *resultBuild) canonicalOf(ordinal int, fold *contentFold, run *labelRun) (*canonicalOutcome, error) {
	s := b.wire.Segments[ordinal]
	if !canonicalClaimed(s) {
		return nil, nil
	}
	rebuilt := b.content.blobs[ordinal]
	refusedPayloads := false
	contentRefused := false
	for _, item := range s.Items {
		if item.Frame != nil && payloadRefused(item.Frame) {
			refusedPayloads = true
			if kind := b.kindOfFrame(item); kind != commitType && kind != indexType && kind != parityType {
				contentRefused = true
			}
		}
	}
	refused := make(map[blobLocation]bool)
	for _, rebuild := range rebuilt.rebuilds {
		if rebuild.outcome.kind == rebuildRefused {
			refused[rebuild.location] = true
		}
	}
	declared := make(map[blobLocation]bool, len(rebuilt.declarations))
	for _, declaration := range rebuilt.declarations {
		declared[declaration.location] = true
	}
	refusedOutside := false
	for location := range refused {
		if !declared[location] {
			refusedOutside = true
		}
	}
	formed := slices.ContainsFunc(fold.findings, func(f contentFinding) bool {
		return f.Code == FindingExceedsCapacity && f.Reason == ReasonTotalFormed
	})
	result := CanonicalResult{Claimed: true}

	structure, structureCapacity := b.canonicalStructure(ordinal, fold, run != nil)
	result.Structure = checkState(structure != nil, structureCapacity)

	indexes := b.indexDigests(ordinal)
	indexPosition, haveIndex := 0, false
	for position := range indexes {
		if !haveIndex || position > indexPosition {
			indexPosition, haveIndex = position, true
		}
	}
	indexDigest := indexes[indexPosition]
	var labellingDifference *canonicalDifference
	switch {
	case formed || contentRefused || refusedOutside || indexPosition != 0 && indexDigest == nil:
		result.Labelling = CheckState{Tag: CheckTagUnchecked, Reason: UncheckedExceedsCapacity}
	case run == nil:
		result.Labelling = CheckState{Tag: CheckTagUnchecked, Reason: UncheckedLabellingRefused}
	default:
		if err := labelling.Replay(&labelMeter{work: b.work, stage: StageCanonicalCheck}, run.entries); err != nil {
			return nil, err
		}
		var err error
		labellingDifference, err = b.labellingDifference(ordinal, fold, run)
		if err != nil {
			return nil, err
		}
		if indexDigest != nil && *indexDigest != Digest(run.result.Sequence.Digest) &&
			(labellingDifference == nil || indexPosition < labellingDifference.position) {
			labellingDifference = &canonicalDifference{position: indexPosition, check: CheckContentDigest}
		}
		result.Labelling = checkState(labellingDifference != nil, false)
	}
	difference := structure
	if labellingDifference != nil && (structure == nil || labellingDifference.position < structure.position) {
		difference = labellingDifference
	}
	if difference != nil {
		result.FirstDifference = &CanonicalDifference{Check: difference.check, ItemPosition: uint64(difference.position)}
	}

	switch {
	case refusedPayloads:
		result.Storage = CheckState{Tag: CheckTagUnchecked, Reason: UncheckedExceedsCapacity}
	case !b.inputs.HoldsReferenceEncoder:
		result.Storage = CheckState{Tag: CheckTagUnchecked, Reason: UncheckedEncoderNotHeld}
	default:
		matches, err := b.storageLevel(ordinal)
		if err != nil {
			return nil, err
		}
		result.Storage = checkState(!matches, false)
	}
	return &canonicalOutcome{result}, nil
}

// checkState is a check_state: `unchecked` with exceeds_capacity, `failed` (the storage
// state `differs`) or `verified`.
func checkState(failed, exceedsCapacity bool) CheckState {
	switch {
	case exceedsCapacity:
		return CheckState{Tag: CheckTagUnchecked, Reason: UncheckedExceedsCapacity}
	case failed:
		return CheckState{Tag: CheckTagFailed}
	}
	return CheckState{Tag: CheckTagVerified}
}
