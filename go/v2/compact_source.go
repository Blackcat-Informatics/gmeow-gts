// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"

	"slices"
)

// This file ports python/src/gts/v2/compaction.py: the total function compact(S,
// profile) of P7 section 4.5, its source (a fold as read with the facts of the read
// that its cases name) and its outcome record.

type compactionStop struct {
	Code   FindingCode
	Reason FindingReason
}

// compactionSource is a fold as read with the observations of the same whole read.
type compactionSource struct {
	fold *contentFold
	// rebuilds are the rebuild outcomes of every declaration of the file, by location.
	rebuilds map[blobLocation]rebuildOutcome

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

func exceedsCapacity(reason FindingReason) *compactionStop {
	return &compactionStop{Code: FindingExceedsCapacity, Reason: reason}
}

// failedBlob is the stop of a present blob that no declaration rebuilds to its name and
// length (P7 section 4.5, case 4).
func failedBlob(declarations []blobDeclaration, rebuilds map[blobLocation]rebuildOutcome, length uint64) (*compactionStop, error) {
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
		return &compactionStop{Code: FindingMissingDependency, Reason: ReasonChunk}, nil
	}
	for _, item := range available {
		if item.declaration.length != length ||
			(item.outcome != nil && item.outcome.kind == rebuildIncomplete && item.outcome.reason == ReasonBlobLength) {
			return &compactionStop{Code: FindingDamagedFrame, Reason: ReasonBlobLength}, nil
		}
	}
	return &compactionStop{Code: FindingDamagedFrame, Reason: ReasonBlobDigest}, nil
}

// blobBytes is the bytes of every present blob of the fold, or the stop of the first
// present blob in ascending name that no declaration rebuilds (P7 section 4.5, case 4).
func (s *compactionSource) blobBytes() (map[blobRef][]byte, *compactionStop, error) {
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
func (s *compactionSource) compactFold(profile uint64) (*compactionStop, *compactPlan, error) {
	switch {
	case s.formedRefused:
		return exceedsCapacity(ReasonTotalFormed), nil, nil
	case s.fold.graph.lines.heldRows || s.fold.records.held():
		return &compactionStop{Code: FindingOpaqueTerm}, nil, nil
	case s.refusal != 0:
		return &compactionStop{Code: FindingLabellingRefused, Reason: s.refusal}, nil, nil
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
