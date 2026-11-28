// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// EvidenceProfile is the value of the evidence profile in a header's profile field.
const EvidenceProfile = 2

// EvidenceCommitCadence is Ne of the evidence profile: the most ordinary frames
// that a commit interval may hold.
const EvidenceCommitCadence = 1024

// EvidenceCheck is the number of a check of the evidence profile.
type EvidenceCheck uint64

// The evidence checks that this package judges.
const (
	// EvidenceCommitInterval fails when a commit interval holds more than
	// EvidenceCommitCadence frames.
	EvidenceCommitInterval EvidenceCheck = 2
	// EvidenceUncommittedTail fails when the uncommitted tail holds a frame.
	EvidenceUncommittedTail EvidenceCheck = 3
	// EvidenceNoCommit fails when the segment holds no valid commit.
	EvidenceNoCommit EvidenceCheck = 8
)

// EvidenceFinding is one failed check of the evidence profile: the finding
// profile_violation with the profile evidence and the check Check. Position and
// Count are nil where the check leaves them absent.
type EvidenceFinding struct {
	// Segment is the index of the segment in WireResult.Segments.
	Segment int
	Check   EvidenceCheck
	// Position is the position of a frame of the segment, the index of its
	// item in Segment.Items; the opener has position zero.
	Position *uint64
	Count    *uint64
}

// CheckEvidence runs the evidence checks 2, 3 and 8 on every segment whose
// opener has an identifier and declares the evidence profile. Findings are
// ordered by segment, then check number, then position. It runs no other check
// of the profile, and it reports nothing for a segment of another profile.
func (r WireResult) CheckEvidence() []EvidenceFinding {
	var findings []EvidenceFinding
	for index, segment := range r.Segments {
		if segment.Opener.ID == nil || segment.Opener.Profile != EvidenceProfile {
			continue
		}
		findings = append(findings, segment.checkEvidence(index)...)
	}
	return findings
}

// checkEvidence judges one segment from its commit summary. Check 2 gives one
// finding for each commit interval, and checks 3 and 8 at most one each.
func (s Segment) checkEvidence(index int) []EvidenceFinding {
	summary := s.CheckCommits()
	valid := make(map[int]bool, len(summary.ValidCommits))
	for _, item := range summary.ValidCommits {
		valid[item] = true
	}
	var findings []EvidenceFinding
	var run uint64
	var overAt int
	endInterval := func() {
		if run > EvidenceCommitCadence {
			findings = append(findings, evidenceFinding(index, EvidenceCommitInterval, uint64(overAt), run))
		}
		run = 0
	}
	for i, item := range s.Items {
		if item.Frame == nil || item.Frame.EffectiveID == nil {
			continue
		}
		if valid[i] {
			endInterval()
			continue
		}
		run++
		if run == EvidenceCommitCadence+1 {
			overAt = i
		}
	}
	endInterval()
	if summary.TailFrames > 0 {
		first := 0
		if n := len(summary.ValidCommits); n > 0 {
			first = summary.ValidCommits[n-1] + 1
		}
		for i := first; i < len(s.Items); i++ {
			frame := s.Items[i].Frame
			if frame != nil && frame.EffectiveID != nil && frame.Type != indexType {
				findings = append(findings, evidenceFinding(index, EvidenceUncommittedTail, uint64(i), summary.TailFrames))
				break
			}
		}
	}
	if len(summary.ValidCommits) == 0 {
		findings = append(findings, EvidenceFinding{Segment: index, Check: EvidenceNoCommit})
	}
	return findings
}

func evidenceFinding(segment int, check EvidenceCheck, position, count uint64) EvidenceFinding {
	return EvidenceFinding{Segment: segment, Check: check, Position: &position, Count: &count}
}
