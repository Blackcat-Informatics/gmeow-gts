// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// checkEvidenceProfile runs the checks 1 to upto of the profile evidence (PF-evidence,
// section 5): checks 1 to 6 and 8 for every segment that declares it and check 7 once
// for the file, at the last such segment. CheckEvidence decides them from the results
// of the core.
func (b *resultBuild) checkEvidenceProfile(upto uint64) []profileFound {
	found, err := b.wire.CheckEvidence()
	if err != nil {
		return nil
	}
	var out []profileFound
	for _, f := range found {
		if uint64(f.Check) > upto || !b.declaresProfile(f.Segment, ProfileEvidence) {
			continue
		}
		out = append(out, profileFound{f.Segment, profileViolation(ProfileEvidence, uint64(f.Check), f.Position, f.Count)})
	}
	return out
}
