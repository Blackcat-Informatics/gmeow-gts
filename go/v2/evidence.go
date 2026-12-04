// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"slices"
)

// EvidenceProfile is the value of the evidence profile in a header's profile field.
const EvidenceProfile = 2

// EvidenceCommitCadence is Ne of the evidence profile: the most ordinary frames
// that a commit interval may hold.
const EvidenceCommitCadence = 1024

// EvidenceCheck is the number of a check of the evidence profile.
type EvidenceCheck uint64

// The evidence checks.
const (
	// EvidenceLineage fails for a segment after the first whose lineage is not
	// checked.
	EvidenceLineage EvidenceCheck = 1
	// EvidenceCommitInterval fails when a commit interval holds more than
	// EvidenceCommitCadence frames.
	EvidenceCommitInterval EvidenceCheck = 2
	// EvidenceUncommittedTail fails when the uncommitted tail holds a frame.
	EvidenceUncommittedTail EvidenceCheck = 3
	// EvidenceCommitUnsigned fails for a commit frame that has no signature of
	// the composite algorithm.
	EvidenceCommitUnsigned EvidenceCheck = 4
	// EvidenceCommitUnauthenticated fails for a commit frame that has a
	// composite signature and none that authenticates.
	EvidenceCommitUnauthenticated EvidenceCheck = 5
	// EvidenceSignatureAlgorithm fails for a frame that has a signature of an
	// algorithm other than the composite one.
	EvidenceSignatureAlgorithm EvidenceCheck = 6
	// EvidenceSuppressUnauthenticated fails once for the file when a folded
	// suppress frame is not authenticated.
	EvidenceSuppressUnauthenticated EvidenceCheck = 7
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

// CheckEvidence runs the evidence checks on every segment whose opener has an
// identifier and declares the evidence profile, and check 7 once for the file.
// Findings are ordered by segment, then check number, then position. It reports
// nothing for a segment of another profile. Check 7 counts the folded suppress
// frames of every segment of the file that are not authenticated, clear or
// opened from a sealed frame, and reports one finding, with no position and
// that count, at the last segment whose opener is readable and declares the
// profile; a file with no such segment has none.
//
// Checks 4, 5 and 6 read the signature results that ReadWire computed with the
// held keys it was given; trusted holds the key identifiers the reader trusts,
// and a signature authenticates only when its key identifier is among them.
// The reader keeps no retirement table, so no algorithm is treated as retired.
//
// Check 7 opens sealed frames with sealing (P8 section 7.2) at the capacity of
// the read, and stops the fold of a segment of a registry version above 2 at a
// critical frame of an unknown type, at a suppress frame, clear or inner, whose
// first violation in byte order is an unknown tag, and at an opened sealed frame
// of an unknown inner type (P2-59, P2-62, P8-33); later frames of the segment
// add nothing. The limits: the total decoded length of inner payloads is not
// charged against the read; recipient keys are not supported (see SealingInput);
// and an unknown value in the content record of a frame of another type does not
// stop the fold. It returns an error, and no findings, when sealing is not
// valid.
func (r WireResult) CheckEvidence(trusted []Digest, sealing SealingInput) ([]EvidenceFinding, error) {
	if r.Stopped != nil {
		return nil, r.Stopped
	}
	if err := sealing.Validate(); err != nil {
		return nil, err
	}
	var findings []EvidenceFinding
	last := -1
	for index, segment := range r.Segments {
		if segment.Opener.ID == nil || segment.Opener.Profile != EvidenceProfile {
			continue
		}
		if segment.openerReadable() {
			last = index
		}
		if index > 0 && !r.Lineage(index).Checked {
			findings = append(findings, EvidenceFinding{Segment: index, Check: EvidenceLineage})
		}
		findings = append(findings, segment.checkEvidence(index, trusted)...)
	}
	if last >= 0 {
		if count := r.unauthenticatedSuppress(trusted, sealing); count > 0 {
			findings = append(findings, EvidenceFinding{Segment: last, Check: EvidenceSuppressUnauthenticated, Count: &count})
		}
	}
	slices.SortStableFunc(findings, func(a, b EvidenceFinding) int {
		return cmp.Or(cmp.Compare(a.Segment, b.Segment), cmp.Compare(a.Check, b.Check))
	})
	return findings, nil
}

// checkEvidence judges one segment from its commit summary and signature
// results. Checks 2, 4, 5 and 6 give one finding for each interval or frame
// that fails, and checks 3 and 8 at most one each.
func (s Segment) checkEvidence(index int, trusted []Digest) []EvidenceFinding {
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
	findings = append(findings, s.checkSignatures(index, valid, trusted)...)
	if len(summary.ValidCommits) == 0 {
		findings = append(findings, EvidenceFinding{Segment: index, Check: EvidenceNoCommit})
	}
	return findings
}

func evidenceFinding(segment int, check EvidenceCheck, position, count uint64) EvidenceFinding {
	return EvidenceFinding{Segment: segment, Check: check, Position: &position, Count: &count}
}

// checkSignatures judges checks 4, 5 and 6 from the signature results of the
// frames, in that order. A frame whose signatures were not read, because its
// signatures element is malformed or over capacity, has no result and is not
// judged. valid marks the positions of valid commits.
func (s Segment) checkSignatures(index int, valid map[int]bool, trusted []Digest) []EvidenceFinding {
	var unsigned, unauthenticated, algorithm []EvidenceFinding
	for i, item := range s.Items {
		frame := item.Frame
		if frame == nil || !frame.signed {
			continue
		}
		var composite, other uint64
		var authenticated bool
		for _, result := range frame.Signatures {
			if result.Algorithm != CompositeAlgorithm {
				other++
				continue
			}
			composite++
			if valid[i] && result.Status == SignatureValid && slices.Contains(trusted, result.KeyID) {
				authenticated = true
			}
		}
		if frame.Type == commitType {
			switch {
			case composite == 0:
				unsigned = append(unsigned, EvidenceFinding{Segment: index, Check: EvidenceCommitUnsigned, Position: itemPosition(i)})
			case !authenticated:
				unauthenticated = append(unauthenticated, EvidenceFinding{Segment: index, Check: EvidenceCommitUnauthenticated, Position: itemPosition(i)})
			}
		}
		if other > 0 {
			algorithm = append(algorithm, evidenceFinding(index, EvidenceSignatureAlgorithm, uint64(i), other))
		}
	}
	return append(append(unsigned, unauthenticated...), algorithm...)
}

func itemPosition(item int) *uint64 {
	position := uint64(item)
	return &position
}
