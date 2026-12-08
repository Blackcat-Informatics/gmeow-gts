// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// canonicalOutcome is the canonical_result of a segment that claims the canonical
// head, with the L1 run of its own fold when the labelling level ran.
type canonicalOutcome struct {
	result CanonicalResult
}

// notClaimed is the canonical_result of a segment that claims no canonical head (P7
// section 4.6): every level is `unchecked` with `not_claimed`.
func notClaimed() CanonicalResult {
	state := CheckState{Tag: CheckTagUnchecked, Reason: UncheckedNotClaimed}
	return CanonicalResult{Structure: state, Labelling: state, Storage: state}
}

// itemLimitCanonical is the canonical_result of a claimed segment of a read that
// stopped at items_per_read: every level is `unchecked` with `exceeds_capacity`.
func itemLimitCanonical() *canonicalOutcome {
	state := CheckState{Tag: CheckTagUnchecked, Reason: UncheckedExceedsCapacity}
	return &canonicalOutcome{CanonicalResult{Claimed: true, Structure: state, Labelling: state, Storage: state}}
}

// canonicalReason is the reason of the finding canonical_violated for a check: the
// reasons of P2 run from `header` to `content_digest` in the order of canonical_check.
func canonicalReason(check CanonicalCheck) FindingReason { return FindingReason(64 + uint64(check)) }

// canonical is the canonical_result of segment index (P7 section 4.6).
func (b *resultBuild) canonical(index int) CanonicalResult {
	if outcome := b.labels.canonical[index]; outcome != nil {
		return outcome.result
	}
	return notClaimed()
}
