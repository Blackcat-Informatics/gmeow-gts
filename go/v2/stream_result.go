// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file turns the read_result of a prefix read as a file into the read_result that
// the access forward gives (P7 section 3.7, STEPS BY ACCESS and FIELDS BY ACCESS).

// forwardFindingCodes are the codes of the steps that the access forward does not run
// (R9, R15, R17, R18 and R22) and of the findings that need the fold of the file.
var notRunByForward = map[FindingCode]bool{
	FindingRepaired:               true,
	FindingRepairFailed:           true,
	FindingLabellingRefused:       true,
	FindingCanonicalViolated:      true,
	FindingSuppressionUnmatched:   true,
	FindingBindingUnanchored:      true,
	FindingUnreferencedUnit:       true,
	FindingConflictingDeclaration: true,
}

// notRunReason holds the reasons of missing_dependency that belong to steps that a forward
// read does not run: R14 finds no chunk missing and R17 resolves no referent.
var notRunReason = map[FindingReason]bool{
	ReasonChunk: true, ReasonBlob: true, ReasonFrame: true, ReasonState: true, ReasonStateUnavailable: true,
}

// forwardFindings removes from the findings of a list those that a forward read does not
// make.
func forwardFindings(findings []Finding) []Finding {
	if findings == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool {
		if f.Code == FindingIndexClaimFailed {
			// R19 compares frame_count, head and range_root alone.
			switch f.Reason {
			case ReasonIndexDigest, ReasonIndexMembers, ReasonIndexDirectory, ReasonSealedMembers:
				return true
			}
		}
		// R14 charges and rebuilds no declaration, so no chunk is found missing.
		return notRunByForward[f.Code] || f.Code == FindingMissingDependency && notRunReason[f.Reason]
	})
}

// forwardResult adapts result, which is the read_result that the access whole gives to the
// bytes of a prefix, to the access forward.
func forwardResult(result ReadResult) ReadResult {
	result.Capacity.Access = AccessForward
	file := &result.File
	if file.Tag != FileTagSecondGeneration {
		return result
	}
	file.ContentDigest = nil
	file.Findings = forwardFindings(file.Findings)
	for i := range file.Segments {
		seg := &file.Segments[i]
		seg.ContentDigest = nil
		if seg.Opener.Tag == OpenerTagResync && seg.Opener.Displaced && seg.Opener.Past != PastAbsent {
			seg.Opener.Past = PastNotChecked
		}
		seg.Findings = forwardFindings(seg.Findings)
		if seg.Canonical.Claimed {
			unchecked := CheckState{Tag: CheckTagUnchecked, Reason: UncheckedAccess}
			seg.Canonical = CanonicalResult{Claimed: true, Structure: unchecked, Labelling: unchecked, Storage: unchecked}
		}
		notRun := false
		for j := range seg.Frames {
			frame := &seg.Frames[j]
			frame.Findings = forwardFindings(frame.Findings)
			for k := range frame.Rebuilds {
				frame.Rebuilds[k].State = RebuildState{Tag: RebuildTagNotRun}
				notRun = true
			}
		}
		if notRun && seg.Integrity == IntegrityIntact {
			seg.Integrity = IntegrityIntactUnchecked
		}
	}
	return result
}
