// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"cmp"
	"slices"
	"sync"
)

// This file produces the findings of the wire domains: generation dispatch, framing,
// the opener, the items that are not frames, the link, payload and stored checks of a
// frame, the signature outcomes, the lineage and the claims of the closing items
// (python/src/gts/v2/findings.py), and merges them with the findings of the content
// fold into the lists of P7 section 1.4. Each list is sorted by the step of the
// procedure of P7 section 3 that produced the finding, then by position (a finding
// with no position first), then by the bytes of the encoding.

// stepFinding is a finding with the step of the procedure that produced it.
type stepFinding struct {
	Finding
	step int
}

// wireStep is the step of the procedure of P7 section 3 that produces each finding
// code. A code that several steps produce takes the step of its commonest producer
// here, and findingStep states the others.
var wireStep = map[FindingCode]int{
	FindingEmptyInput:                 1,
	FindingNotThisFormat:              1,
	FindingUnsupportedGeneration:      1,
	FindingUndelimitableInput:         2,
	FindingTornTail:                   2,
	FindingReadFailed:                 2,
	FindingUnsupportedRegistryVersion: 3,
	FindingLineageBegins:              3,
	FindingLineageMismatch:            3,
	FindingMalformedValue:             11,
	FindingUnknownEnumerationValue:    11,
	FindingUnsupportedCritical:        11,
	FindingChainBreak:                 5,
	FindingHealedLink:                 5,
	FindingStoredCheckMismatch:        6,
	FindingDamagedFrame:               7,
	FindingParityDamaged:              8,
	FindingParityMismatch:             8,
	FindingParityUnexplained:          8,
	FindingParityStale:                8,
	FindingRepairFailed:               9,
	FindingRepaired:                   9,
	FindingUnprotectedTail:            10,
	FindingDeclaredOrderViolated:      15,
	FindingForwardReference:           15,
	FindingPositionConstraint:         15,
	FindingIllFormedTerm:              15,
	FindingOpaqueTerm:                 15,
	FindingCommitCountMismatch:        13,
	FindingCommitRootMismatch:         13,
	FindingUncommittedTail:            13,
	FindingUnreferencedUnit:           14,
	FindingConflictingDeclaration:     14,
	FindingMissingDependency:          17,
	FindingSuppressionUnmatched:       17,
	FindingBindingUnanchored:          17,
	FindingLabellingRefused:           18,
	FindingIndexClaimFailed:           19,
	// A clear frame that names a unit only sealed packs hold (P8 section 3.4).
	53:                         11,
	FindingSignatureInvalid:    20,
	FindingSignatureUnverified: 20,
	FindingProfileViolation:    21,
	FindingProfileNotChecked:   21,
	FindingCanonicalViolated:   22,
	FindingSegmentKeyMissing:   11,
	FindingUnwrapFailed:        11,
	FindingKeyConflict:         11,
	FindingSealFailed:          11,
}

// findingStep is the step of the procedure that produces a finding of the given
// code and reason (P7 section 1.4, ORDER).
func findingStep(code FindingCode, reason FindingReason) int {
	switch {
	case code == FindingExceedsCapacity:
		switch reason {
		case ReasonItemCount:
			return 2
		case ReasonStoredSize, ReasonDecodedSize, ReasonTotalDecoded, ReasonNestingDepth:
			return 7
		case ReasonTotalRebuilt:
			return 14
		}
		return 11
	case code == FindingUnknownEnumerationValue && reason == ReasonUnknownItemKind:
		// The items step judges an item's kind. joinFrameFindings gives that step to the
		// unknown frame type of an envelope.
		return 4
	case code == FindingMissingDependency && reason == ReasonChunk:
		// UNITS AND VALUES (R14) reports the missing chunk of a declaration.
		return 14
	}
	return wireStep[code]
}

var (
	reasonCodesOnce sync.Once
	reasonCodes     map[Reason]FindingReason
)

// reasonCode is the code of the reason enumeration that a wire reason names.
func reasonCode(reason Reason) FindingReason {
	reasonCodesOnce.Do(func() {
		reasonCodes = make(map[Reason]FindingReason, len(findingReasonNames))
		for code, name := range findingReasonNames {
			reasonCodes[Reason(name)] = code
		}
	})
	return reasonCodes[reason]
}

// stepped is a finding at the step its code and reason give.
func stepped(f Finding) stepFinding { return stepFinding{f, findingStep(f.Code, f.Reason)} }

// at is a finding of an item of the segment: position, offset and length of the item.
func at(code FindingCode, reason FindingReason, position, offset, end int, step int) stepFinding {
	return stepFinding{Finding{
		Code: code, Reason: reason, Position: uintPointer(uint64(position)),
		Offset: uintPointer(uint64(offset)), Length: uintPointer(uint64(end - offset)),
	}, step}
}

// compareStepped orders findings by step, then position (absent first), then encoding.
func compareStepped(a, b stepFinding) int {
	if c := cmp.Compare(a.step, b.step); c != 0 {
		return c
	}
	switch {
	case a.Position == nil && b.Position != nil:
		return -1
	case a.Position != nil && b.Position == nil:
		return 1
	case a.Position != nil && *a.Position != *b.Position:
		return cmp.Compare(*a.Position, *b.Position)
	}
	return bytes.Compare(a.Encode(), b.Encode())
}

func sortStepped(findings []stepFinding) { slices.SortStableFunc(findings, compareStepped) }

// mergeFindings is the list of findings that stands in a record: the findings of the
// wire domains with the findings of the content fold, in the order of P7 section 1.4.
// The finding of the fold stands at the step its code and reason give.
func mergeFindings(wire []stepFinding, fold []Finding) []Finding {
	all := slices.Clone(wire)
	for _, f := range fold {
		all = append(all, stepped(f))
	}
	if len(all) == 0 {
		return nil
	}
	sortStepped(all)
	out := make([]Finding, len(all))
	for index, f := range all {
		out[index] = f.Finding
	}
	return out
}

// insertFindings adds findings to a list that stands in the order of P7 section 1.4. The
// findings of the list keep their order: a code and a reason do not give the step of each,
// since the items step and the content step both produce malformed_value.
func insertFindings(added []stepFinding, listed []Finding) []Finding {
	out := slices.Clone(listed)
	for _, f := range added {
		at := len(out)
		for at > 0 && compareStepped(stepped(out[at-1]), f) > 0 {
			at--
		}
		out = slices.Insert(out, at, f.Finding)
	}
	return out
}

// hasFinding reports whether findings holds one of code at position.
func hasFinding(findings []Finding, code FindingCode, position int) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool {
		return f.Code == code && f.Position != nil && *f.Position == uint64(position)
	})
}
