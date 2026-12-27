// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// integrity is the integrity_state of segment index (P7 section 1.3, INTEGRITY),
// from the observations of the wire walk and from the finding lists of the segment
// result seg, which hold the findings of every domain (python/src/gts/v2/segment_result.py,
// `_integrity`): not_checked for a segment whose opener has no links, damaged for an
// unreadable opener or any damage to an item, a frame, a link or a payload, and
// intact_unchecked where a payload or a declaration was left unchecked.
func (b *resultBuild) integrity(index int, seg SegmentResult) IntegrityState {
	s := b.wire.Segments[index]
	switch s.headerOutcome() {
	case openerLinksUnavailable:
		return IntegrityNotChecked
	case openerUnreadable:
		return IntegrityDamaged
	}
	unchecked := false
	for _, item := range s.Items {
		switch item.Kind {
		case DamagedRegion:
			return IntegrityDamaged
		case OpaqueItem:
			if item.Reason != UnknownItemKind {
				return IntegrityDamaged
			}
		case OffsetsItem, LocatorItem, SnapshotLocatorItem:
			if item.Reason != "" {
				return IntegrityDamaged
			}
		}
		if frame := item.Frame; frame != nil && !frame.Transparent && frame.Malformed != "" && frame.Type != parityType {
			return IntegrityDamaged
		}
	}
	transparent := make(map[uint64]bool, len(seg.TransparentFrames))
	for _, position := range seg.TransparentFrames {
		transparent[position] = true
	}
	// The link and payload states are those of the frame results, which state the payload
	// of an opened sealed frame as its inner payload does.
	for _, frame := range seg.Frames {
		if transparent[frame.Position] {
			continue
		}
		if (frame.Link != LinkStateLinked && frame.Link != LinkStateHealed) || frame.Payload.Tag == PayloadTagDamaged {
			return IntegrityDamaged
		}
		unchecked = unchecked || frame.Payload.Tag == PayloadTagUnchecked
	}
	judge := func(findings []Finding) bool {
		for _, f := range findings {
			if f.Position != nil && transparent[*f.Position] {
				continue
			}
			switch integrityAfter(IntegrityIntact, f) {
			case IntegrityDamaged:
				return true
			case IntegrityIntactUnchecked:
				unchecked = true
			}
		}
		return false
	}
	damaged := judge(seg.Findings)
	for _, frame := range seg.Frames {
		damaged = judge(frame.Findings) || damaged
	}
	switch {
	case damaged:
		return IntegrityDamaged
	case unchecked:
		return IntegrityIntactUnchecked
	}
	return IntegrityIntact
}

// integrityAfter applies a finding about a non-transparent item to its prior
// integrity. Enum order places damage above an unchecked declaration.
func integrityAfter(prior IntegrityState, f Finding) IntegrityState {
	if prior == IntegrityNotChecked {
		return prior
	}
	switch f.Code {
	case FindingMalformedValue, FindingDamagedFrame, FindingSealFailed:
		return IntegrityDamaged
	case FindingExceedsCapacity:
		if f.Reason == ReasonTotalRebuilt || f.Reason == ReasonTotalFormed || f.Reason == ReasonDecodedSize {
			return max(prior, IntegrityIntactUnchecked)
		}
	}
	return prior
}
