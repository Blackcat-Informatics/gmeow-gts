// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
)

// LineageOutcome is the result of comparing the lineage of one segment with the
// segment before it.
type LineageOutcome struct {
	// Checked is true when the lineage is present, the opener outcome of the
	// segment and of the segment before it are readable, and neither field
	// disagrees. No other segment has a checked lineage.
	Checked bool
	// HeadMismatch is true when previous_head is not the head of the previous
	// segment: lineage_mismatch with the reason head.
	HeadMismatch bool
	// OrdinalMismatch is true when the lineage ordinal is not one more than the
	// lineage ordinal of the previous segment, or when the lineage of the first
	// segment of the file is present: lineage_mismatch with the reason ordinal.
	OrdinalMismatch bool
}

// Lineage compares the lineage of the segment at index with the segment before
// it. The ordinal is compared only when the previous segment has a lineage. The
// result is the zero value when the segment has no lineage, when its opener is
// not readable, or, for a segment after the first, when the opener of the
// previous segment is not readable. It panics when index is outside
// WireResult.Segments.
func (r WireResult) Lineage(index int) LineageOutcome {
	segment := r.Segments[index]
	if !segment.openerReadable() || segment.Opener.Lineage == nil {
		return LineageOutcome{}
	}
	if index == 0 {
		return LineageOutcome{OrdinalMismatch: true}
	}
	previous := r.Segments[index-1]
	if !previous.openerReadable() {
		return LineageOutcome{}
	}
	lineage := segment.Opener.Lineage
	outcome := LineageOutcome{HeadMismatch: !bytes.Equal(lineage.PreviousHead, previous.Head[:])}
	if before := previous.Opener.Lineage; before != nil {
		outcome.OrdinalMismatch = before.Ordinal == math.MaxUint64 || lineage.Ordinal != before.Ordinal+1
	}
	outcome.Checked = !outcome.HeadMismatch && !outcome.OrdinalMismatch
	return outcome
}

// openerReadable reports whether the opener outcome of the segment is readable:
// the opener has no reason and its hash algorithm is available.
func (s Segment) openerReadable() bool {
	return s.Items[0].Reason == "" && s.Opener.ID != nil
}
