// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// futureGeometry reports whether the parity frame at position of the segment has a
// geometry that this reader does not know.
func futureGeometry(frame *Frame, newer bool) bool {
	if frame == nil || frame.Type != parityType {
		return false
	}
	fields, reason := array(frame.Content, 5)
	if reason != "" {
		return false
	}
	geometry, reason := uintValue(fields.next())
	return reason == "" && geometry > 1 && newer && frame.cleanParity && envelopeHolds(frame) && frame.Link != Broken
}

// openedSealed is what the opening of segment index gave to the content phase (seal_open.go):
// the keys frames that the segment applies, the inner frame of each sealed frame that
// opened, and the opaque reason of each that did not.
func (b *resultBuild) openedSealed(index int) *sealedOpening {
	if opening := b.wire.Segments[index].opening; opening != nil {
		return opening
	}
	return newSealedOpening()
}

// judgeMemberClaims judges the claims and the runs of the sealed member indexes of segment
// ordinal after its fold (P8 section 8.3). Each failed claim or run is one index_claim_failed
// with the reason sealed_members (P8-44 and P8-45).
func (b *resultBuild) judgeMemberClaims(ordinal int, content *segmentContent, findings *[]contentFinding) {
	opened := b.openedSealed(ordinal)
	if len(opened.innerTypes) == 0 {
		return
	}
	packs := make(map[int]*blobContent)
	for _, blob := range content.blobs {
		if blob.content.isPack {
			packs[blob.position] = blob.content
		}
	}
	var views []*memberView
	var counted uint64
	for position, item := range b.wire.Segments[ordinal].Items {
		frame := item.Frame
		if frame == nil || frame.Transparent {
			continue
		}
		view := &memberView{
			position: position, sealed: frame.Type == sealedType,
			innerType: opened.innerTypes[position], member: opened.members[position],
		}
		if frame.EffectiveID != nil {
			ordinal := counted
			view.ordinal = &ordinal
			counted++
		}
		if index, ok := sealedKeyIndex(item); ok {
			view.keyIndex = &index
		}
		if pack := packs[position]; view.innerType == sealedPack && pack != nil {
			view.packUnits = make(map[int][32]byte)
			for index, m := range pack.pack {
				if m.isUnit() {
					view.packUnits[index] = m.digest
				}
			}
		}
		views = append(views, view)
	}
	for _, position := range judgeMemberClaims(views) {
		*findings = append(*findings, b.frameFinding(ordinal, position, FindingIndexClaimFailed, ReasonSealedMembers))
	}
}
