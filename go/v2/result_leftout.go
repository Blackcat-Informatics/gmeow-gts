// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// leftOut is the left_out of the file (P7 section 1.2, P7-79): the number of frames
// and items left out of the fold, the sum of each opaque frame of a readable segment,
// each opaque item that is not a frame (but a closing item), each damaged region, each
// torn_tail finding and, for a segment whose opener is unreadable or has no links, each
// item after its opener (python/src/gts/v2/_read_coverage.py, `file_coverage`).
func (b *resultBuild) leftOut(segments []SegmentResult) uint64 {
	_ = segments
	var left uint64
	for _, finding := range b.wireFileFindings() {
		if finding.Code == FindingTornTail {
			left++
		}
	}
	// No segment holds the damaged region before the first accepted resync item (P1-102).
	if gap := b.wire.PrefixGap; gap != nil && gap.Reason == UndelimitableInput {
		left++
	}
	for ordinal, s := range b.wire.Segments {
		content := b.content.segments[ordinal]
		if content == nil {
			left += uint64(len(s.Items) - 1)
			continue
		}
		left += uint64(len(content.opaque))
		for _, item := range s.Items {
			if item.Kind == OpaqueItem || item.Kind == DamagedRegion {
				left++
			}
		}
	}
	return left
}
