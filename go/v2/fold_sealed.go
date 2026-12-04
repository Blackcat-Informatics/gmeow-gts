// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// futureGeometry reports whether the parity frame at position of the segment has a
// geometry that this reader does not know.
func (b *resultBuild) futureGeometry(ordinal, position int) bool {
	frame := b.wire.Segments[ordinal].Items[position].Frame
	if frame == nil || frame.Type != parityType {
		return false
	}
	fields, reason := array(frame.Content, 5)
	if reason != "" {
		return false
	}
	geometry, reason := uintValue(fields.next())
	return reason == "" && geometry > 1 && b.wire.Segments[ordinal].Opener.Registry > b.registry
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

// judgeMemberIndexes judges the layout, claims and runs of the sealed member indexes of
// segment ordinal after its fold (P8 section 8.3), which counts the members of a pack
// only when its inner frame passes the fold. A refused member index becomes opaque with
// malformed; each failed claim or run is one index_claim_failed with the reason
// sealed_members (P8-44 and P8-45).
func (b *resultBuild) judgeMemberIndexes(ordinal int, content *segmentContent, findings *[]contentFinding) {
	opened := b.openedSealed(ordinal)
	if len(opened.members) == 0 && len(opened.inner) == 0 {
		return
	}
	s := b.wire.Segments[ordinal]
	packs := make(map[int]*blobContent)
	for _, blob := range content.blobs {
		if blob.content.isPack {
			packs[blob.position] = blob.content
		}
	}
	var views []*memberView
	var counted uint64
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		view := &memberView{position: position, transparent: frame.Transparent, sealed: frame.Type == sealedType}
		if !frame.Transparent && frame.EffectiveID != nil {
			ordinal := counted
			view.ordinal = &ordinal
			counted++
		}
		if index, ok := sealedKeyIndex(item); ok {
			view.keyIndex = &index
		}
		inner := opened.inner[position]
		member, isMember := opened.members[position]
		view.resolved = inner != nil || isMember
		view.isPack = inner != nil && inner.Type == 13
		if pack, held := packs[position]; view.isPack && held {
			view.packUnits = make(map[int][32]byte)
			for index, m := range pack.pack {
				if m.kind == memberChunk || m.kind == memberBlob {
					view.packUnits[index] = m.digest
				}
			}
		}
		view.isMemberIndex, view.member = isMember, member
		views = append(views, view)
	}
	judgement := judgeMemberIndexes(views)
	broken := make([]int, 0, len(judgement.broken))
	for position := range judgement.broken {
		broken = append(broken, position)
	}
	slices.Sort(broken)
	for _, position := range broken {
		reason := judgement.broken[position]
		content.opaque[position] = struct{}{}
		content.reasons[position] = OpaqueMalformed
		*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(reason)))
	}
	for _, position := range judgement.claims {
		*findings = append(*findings, b.frameFinding(ordinal, position, FindingIndexClaimFailed, ReasonSealedMembers))
	}
}
