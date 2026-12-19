// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file is the profile mechanism of P7 section 6: a registry of the profiles that
// the reader implements, each with its checks, and the step PROFILE CHECKS (R21) that
// runs the checks of the profile that a segment declares and files each failure as a
// profile_violation in the list that P7 section 1.4 gives it.

// The values of the profile table of P2 section 4.5, the profiles that this package
// implements.
const (
	ProfileDist      uint64 = 1
	ProfileEvidence  uint64 = EvidenceProfile
	ProfileStream    uint64 = 3
	ProfileBundle    uint64 = 4
	ProfileFiles     uint64 = 5
	ProfileContainer uint64 = 6
	ProfileRollset   uint64 = 7
)

// profileSpec is a profile the reader implements: its value, the number of its checks
// (P2-23: dense from 1, in its own document) and the function that runs them.
type profileSpec struct {
	profile uint64
	checks  uint64
	// run runs the checks 1 to upto of the profile over the read and returns each
	// failure, with the segment whose list it stands in.
	run func(b *resultBuild, upto uint64) []profileFound
}

// profileFound is a profile_violation and the segment whose findings hold it.
type profileFound struct {
	segment int
	Finding
}

// profileRegistry lists the profiles of the reader in ascending order of profile value.
// The profile documents define the checks; the files profile_*.go run them. It is a
// function because the checks of the bundle profile read nested files by the same
// procedure as the outer read.
func profileRegistry() []profileSpec {
	return []profileSpec{
		{ProfileDist, distChecks, (*resultBuild).checkDistProfile},
		{ProfileEvidence, 8, (*resultBuild).checkEvidenceProfile},
		{ProfileStream, streamChecks, (*resultBuild).checkStreamProfile},
		{ProfileBundle, bundleChecks, (*resultBuild).checkBundleProfile},
		{ProfileFiles, filesChecks, (*resultBuild).checkFilesProfile},
		{ProfileContainer, containerChecks, (*resultBuild).checkContainerProfile},
		{ProfileRollset, rollsetChecks, (*resultBuild).checkRollsetProfile},
	}
}

// ImplementedProfiles is the claim of a reader that runs every check of every profile
// this package implements, in the form of ReadInputs.Profiles and the field profiles of
// a read_result (P7-2).
func ImplementedProfiles() []ProfileChecks {
	specs := profileRegistry()
	claim := make([]ProfileChecks, len(specs))
	for index, spec := range specs {
		claim[index] = ProfileChecks{Profile: spec.profile, Checks: spec.checks}
	}
	return claim
}

// profileViolation is the finding profile_violation of a check of a profile (P7 section
// 6, item 4): the subject [4, profile, present(check)], no reason and the location
// fields that the profile states.
func profileViolation(profile, check uint64, position, count *uint64) Finding {
	return Finding{
		Code:     FindingProfileViolation,
		Subject:  &Subject{Kind: SubjectProfile, Value: profile, Check: uintPointer(check)},
		Position: position, Count: count,
	}
}

// declaresProfile reports whether segment index has a readable header that declares
// the profile.
func (b *resultBuild) declaresProfile(index int, profile uint64) bool {
	s := b.wire.Segments[index]
	return s.headerOutcome() == openerReadable && s.Opener.Profile == profile
}

// declaringSegments lists the segments that declare the profile, in file order.
func (b *resultBuild) declaringSegments(profile uint64) []int {
	var out []int
	for index := range b.wire.Segments {
		if b.declaresProfile(index, profile) {
			out = append(out, index)
		}
	}
	return out
}

// profileFindings runs PROFILE CHECKS for every profile that a segment declares and
// the reader implements, with the number of checks it states, and indexes the findings
// by segment and position (-1 for none), as the findings of the content fold are
// indexed. A profile that the reader implements and that the access does not run is
// reported as profile_not_checked (P7 section 3.7).
func (b *resultBuild) profileFindings() map[[2]int][]Finding {
	if b.profiled != nil {
		return b.profiled
	}
	b.profiled = make(map[[2]int][]Finding)
	if len(b.wire.Segments) == 0 || b.wire.Stop == ItemLimit || b.wire.Stop == NestingDepth {
		return b.profiled
	}
	for _, spec := range profileRegistry() {
		at := slices.IndexFunc(b.profileClaim(), func(claim ProfileChecks) bool { return claim.Profile == spec.profile })
		if at < 0 || len(b.declaringSegments(spec.profile)) == 0 {
			continue
		}
		upto := min(b.profileClaim()[at].Checks, spec.checks)
		var found []profileFound
		switch {
		case b.capacity.Access != AccessWhole && spec.profile != ProfileStream:
			for _, segment := range b.declaringSegments(spec.profile) {
				found = append(found, profileFound{segment, Finding{
					Code:    FindingProfileNotChecked,
					Subject: &Subject{Kind: SubjectProfile, Value: spec.profile},
				}})
			}
		case upto > 0:
			found = spec.run(b, upto)
		}
		for _, f := range found {
			key := [2]int{f.segment, -1}
			if f.Position != nil {
				key[1] = int(*f.Position)
			}
			b.profiled[key] = append(b.profiled[key], f.Finding)
		}
	}
	return b.profiled
}

// profileClaim is the profiles the reader states: the input in the order of P7-2.
func (b *resultBuild) profileClaim() []ProfileChecks { return canonicalProfiles(b.inputs.Profiles) }

// profileFindingsAt lists the profile findings that stand at the given segment (-1 for
// the file) and position (-1 for none).
func (b *resultBuild) profileFindingsAt(segment, position int) []Finding {
	return b.profileFindings()[[2]int{segment, position}]
}
