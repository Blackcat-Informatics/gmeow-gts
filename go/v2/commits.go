// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

const indexType = 15
const structuralIndexType = 21

func (f *Frame) isIndex() bool {
	return f.Type == indexType || f.structural
}

// CommitMismatch reports the failed claims of one commit. ExpectedCount is the
// number of ordinary frames before it, including earlier commits and indexes.
type CommitMismatch struct {
	Offset        int
	ExpectedCount uint64
	CountMismatch bool
	RootMismatch  bool
}

// CommitSummary describes the observed prefix of a segment. CommittedFrames
// includes the last valid commit, or is zero when there is none. TailFrames
// excludes indexes and frames without effective IDs. ValidCommits lists, in
// wire order, the indexes into Segment.Items of the valid commits, which are
// their positions.
type CommitSummary struct {
	CommittedFrames uint64
	TailFrames      uint64
	HasIndex        bool
	Mismatches      []CommitMismatch
	ValidCommits    []int
}

// CheckCommits checks P5 commit claims in a segment produced by ReadWire.
// Link, stored, and payload damage are reported independently by ReadWire.
func (s Segment) CheckCommits() CommitSummary {
	var summary CommitSummary
	if s.Opener.ID == nil {
		return summary
	}
	progress := newCommitProgress(*s.Opener.ID)
	for i, item := range s.Items {
		check, valid := progress.observe(i, item)
		if check.CountMismatch || check.RootMismatch {
			summary.Mismatches = append(summary.Mismatches, check)
		}
		if valid {
			summary.ValidCommits = append(summary.ValidCommits, i)
		}
	}
	summary.HasIndex, summary.CommittedFrames, summary.TailFrames = progress.hasIndex, progress.committed, progress.tailCount
	return summary
}

// commitProgress checks a commit against the range before inserting that
// frame's own identifier. Its tail can be restated at each stream point.
type commitProgress struct {
	prefix               prefixRange
	committed, tailCount uint64
	tailStart            int
	hasIndex             bool
}

func newCommitProgress(opener Digest) commitProgress {
	var p commitProgress
	p.prefix.push(opener)
	return p
}

func (p *commitProgress) observe(position int, item Item) (CommitMismatch, bool) {
	var mismatch CommitMismatch
	valid := false
	f := item.Frame
	if f == nil {
		return mismatch, false
	}
	if f.isIndex() {
		p.hasIndex = true
	}
	if f.Type == commitType && f.Malformed == "" && f.contentWithinCapacity {
		mismatch = p.prefix.checkCommit(item.Offset, f.Content)
		valid = !mismatch.CountMismatch && !mismatch.RootMismatch && (f.Link == Linked || f.Link == Healed)
	}
	if valid {
		p.committed, p.tailCount = p.prefix.count, 0
	}
	if f.EffectiveID != nil {
		if !valid && !f.isIndex() {
			if p.tailCount == 0 {
				p.tailStart = position
			}
			p.tailCount++
		}
		p.prefix.push(*f.EffectiveID)
	}
	return mismatch, valid
}

func (r *prefixRange) checkCommit(offset int, content []byte) CommitMismatch {
	// ReadWire checked the complete [count, digest] record.
	values, _ := array(content, 2)
	count, _ := uintValue(values.next())
	root, _ := byteValue(values.next(), len(Digest{}))
	expected := r.root()
	return CommitMismatch{
		Offset: offset, ExpectedCount: r.count - 1,
		CountMismatch: count != r.count-1, RootMismatch: !bytes.Equal(root, expected[:]),
	}
}
