// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// committedFrames is the committed_frames of segment index: the number of ordinary
// frames up to and including the last valid commit (P5, "The committed prefix"). It is
// the CommittedFrames of Segment.CheckCommits, which ports P5 "The checks of a
// commit"; a segment whose opener is not readable has none.
//
// This domain also owns the commit findings (commit_count_mismatch,
// commit_root_mismatch, uncommitted_tail) that result_findings.go lists, from
// CommitSummary.Mismatches and TailFrames (python/src/gts/v2/commit.py).
func (b *resultBuild) committedFrames(index int) uint64 {
	s := b.wire.Segments[index]
	if s.headerOutcome() != openerReadable {
		return 0
	}
	return s.CheckCommits().CommittedFrames
}
