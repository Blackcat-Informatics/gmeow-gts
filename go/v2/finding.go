// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"slices"
)

// FindingCode is a value of finding_code (P2, with P8 section 3.4 for the sealing
// codes).
type FindingCode uint64

// The finding codes that the sealed-frame reader emits.
const (
	FindingExceedsCapacity   FindingCode = 20
	FindingSegmentKeyMissing FindingCode = 49 // segment_key_not_held
	FindingUnwrapFailed      FindingCode = 50
	FindingKeyConflict       FindingCode = 51
	FindingSealFailed        FindingCode = 52
)

// FindingReason is a value of the reason enumeration that a finding carries; zero is
// absent.
type FindingReason uint64

// The reasons that the sealed-frame findings carry (P8 section 3.5).
const (
	ReasonFailedOpenings FindingReason = 96
	ReasonAEAD           FindingReason = 97
	ReasonCommitment     FindingReason = 98
)

// Finding is a typed finding (P7 section 1.1, the record finding): the code, the
// reason when the code has one, the subject when its code has one, and the numeric
// fields that its code gives (P2 section 5.2). A nil field is absent. Position is the
// position of a frame of its segment, the index of its item in Segment.Items.
type Finding struct {
	Code     FindingCode
	Reason   FindingReason
	Subject  *Subject
	Position *uint64
	Offset   *uint64
	Length   *uint64
	Count    *uint64
}

func uintPointer(value uint64) *uint64 { return &value }

// sortFindings orders the findings of one frame by code, keeping the order of equal
// codes (P7 section 1.4).
func sortFindings(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int { return cmp.Compare(a.Code, b.Code) })
}
