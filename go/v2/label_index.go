// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// closingClaim is the claim of the closing index of a segment about the own fold:
// the statistics as written and the content digest as written (P5 section 4.1).
type closingClaim struct {
	position   int
	statistics []byte
	digest     *Digest
	// directoryFailed says that the claims about the frames before the index (its
	// type runs and graph directory) already failed, so that its statistics are not
	// compared again.
	directoryFailed bool
}

// closingIndex finds the index frame whose claims about the own fold the read compares
// (P7 section 3.5, R19; python/src/gts/v2/index.py, `check_prefix_claims`): the checked
// index that is the last ordinary frame of the segment, when no ordinary frame before it
// is opaque.
func (b *resultBuild) closingIndex(ordinal int) *closingClaim {
	checked := b.checkedIndexes(ordinal)
	if len(checked) == 0 {
		return nil
	}
	s := b.wire.Segments[ordinal]
	last := -1
	for position, item := range s.Items {
		if item.Frame != nil && !item.Frame.Transparent {
			last = position
		}
	}
	if checked[last] == nil || s.Items[last].Frame.structural {
		return nil
	}
	opaque := b.content.segments[ordinal].opaque
	for position := range last {
		if item := s.Items[position]; item.Frame != nil && !item.Frame.Transparent {
			if _, isOpaque := opaque[position]; isOpaque {
				return nil
			}
		}
	}
	claim := &closingClaim{position: last}
	claim.statistics, claim.digest = indexClaimsAboutFold(s.Items[last].Frame.Payload.Decoded)
	for _, note := range b.prefixClaimFindings(ordinal)[last] {
		if note.Reason == ReasonIndexDirectory {
			claim.directoryFailed = true
		}
	}
	return claim
}

// indexClaimsAboutFold reads the statistics and the content digest of a payload that
// passed the grammar of an index: the bytes of its third element and its fifth, an
// option of a digest.
func indexClaimsAboutFold(payload []byte) (statistics []byte, digest *Digest) {
	at, ends := 1, make([]int, 7)
	ends[0] = 1
	for field := 1; field <= 6; field++ {
		end, reason := itemEnd(payload, at)
		if reason != "" {
			return nil, nil
		}
		ends[field], at = end, end
	}
	statistics = payload[ends[2]:ends[3]]
	option := payload[ends[4]:ends[5]]
	if len(option) == 36 && bytes.HasPrefix(option, []byte{0x82, 0x02, 0x58, 0x20}) {
		var found Digest
		copy(found[:], option[4:])
		digest = &found
	}
	return statistics, digest
}

// foldStatistics is the deterministic encoding of the statistics record that an index
// states about the labelled set of an own fold: the count of lines, of records and of
// blank nodes, and the count of each predicate (P5 section 4.1; no nested term record
// and no term node is counted).
func foldStatistics(fold *contentFold, blankNodes int) []byte {
	records := len(recordBodies(fold.records, fold.blobs, fold.graph.values))
	out := appendHead(nil, 4, 4)
	out = appendHead(out, 0, uint64(len(fold.graph.lines.lines)))
	out = appendHead(out, 0, uint64(records))
	out = appendHead(out, 0, uint64(blankNodes))
	out = appendHead(out, 4, uint64(len(fold.graph.predicates)))
	for _, predicate := range fold.graph.predicates {
		out = appendHead(out, 4, 2)
		out = appendHead(out, 0, predicate.predicate)
		out = appendHead(out, 0, predicate.count)
	}
	return out
}

// checkClosingIndex compares the closing index of the own fold of segment ordinal with
// the labelling of the fold (R19): a statistics record that differs gives
// `index_claim_failed` with `index_directory` unless the directory already failed, and a
// content digest that differs gives it with `index_digest`. A fold whose labelling is
// refused is not compared.
func (b *resultBuild) checkClosingIndex(ordinal int, fold *contentFold, run *labelRun) {
	if run == nil {
		return
	}
	closing := b.closingIndex(ordinal)
	if closing == nil {
		return
	}
	var reasons []FindingReason
	if !closing.directoryFailed && !bytes.Equal(closing.statistics, foldStatistics(fold, len(run.blanks))) {
		reasons = append(reasons, ReasonIndexDirectory)
	}
	if !sameDigest(closing.digest, run.digest) {
		reasons = append(reasons, ReasonIndexDigest)
	}
	content := b.content
	for _, reason := range reasons {
		found := contentFinding{ordinal, Finding{
			Code: FindingIndexClaimFailed, Reason: reason, Position: uintPointer(uint64(closing.position)),
		}}
		content.findings = append(content.findings, found)
		// The canonical check counts the findings of the own fold (P7 section 4.6).
		fold.findings = append(fold.findings, found)
	}
	content.byPlace = nil
}

// sameDigest reports whether two optional digests are both absent or equal.
func sameDigest(a, b *Digest) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
