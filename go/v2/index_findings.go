// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// indexFinding is an index_claim_failed finding of the frame at position (P5 section
// 4.3).
func indexFinding(position int, reason FindingReason) stepFinding {
	return stepFinding{Finding{
		Code: FindingIndexClaimFailed, Reason: reason, Position: uintPointer(uint64(position)),
	}, findingStep(FindingIndexClaimFailed, 0)}
}

// checkedIndexes are the index frames of segment index whose payload passes the
// grammar of P5 section 4.1, by position (python/src/gts/v2/content.py,
// `checked_indexes`). The grammar of a frame after the fold stopped is the lenient one
// of an index written for a later registry version.
//
// TODO(B2): an index frame inside a sealed frame stands in the segment as its inner
// frame (P8 section 6.7); the sealed content port supplies those frames.
func (b *resultBuild) checkedIndexes(index int) map[int]*indexPayload {
	s := b.wire.Segments[index]
	if b.sealedSegment(s) {
		// Each index frame of a sealed segment is forbidden and opaque (P8-28): none is checked.
		return nil
	}
	stopAt := -1
	for _, found := range b.content().findings {
		if found.segment == index && found.Code == FindingUnsupportedCritical && found.Position != nil {
			if at := int(*found.Position); stopAt < 0 || at < stopAt {
				stopAt = at
			}
		}
	}
	checked := make(map[int]*indexPayload)
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil || frame.Link == Broken || !envelopeHolds(frame) || frame.Payload.State != Verified {
			continue
		}
		if kind := b.frameType(item); kind == nil || *kind != indexType {
			continue
		}
		if checkIndexPayload(frame.Payload.Decoded, s.Opener.Registry, stopAt >= 0 && stopAt < position) != nil {
			continue
		}
		if claim := parseIndexPayload(frame.Payload.Decoded); claim != nil {
			checked[position] = claim
		}
	}
	return checked
}

// prefixClaimFindings are the index_claim_failed findings of the claims that an index
// states about the frames before it, by position (python/src/gts/v2/index.py,
// `check_prefix_claims`): the head and count, the range root, the frame-type runs and
// graph directory, and the pack members.
//
// TODO(B2): the claims of the closing index about the statistics and the content
// digest of the fold of the segment (`index_directory` for the statistics,
// `index_digest`) need the labelled fold; the sealed member index claim
// (`sealed_members`, P8 section 8.3) needs the opened sealed frames.
func (b *resultBuild) prefixClaimFindings(index int) map[int][]stepFinding {
	indexes := b.checkedIndexes(index)
	if len(indexes) == 0 {
		return nil
	}
	s := b.wire.Segments[index]
	content := b.content().segments[index]
	rows := make(map[int][]sourceRow)
	for _, graph := range content.graph {
		if graph.frame.rows != nil {
			rows[graph.position] = graph.frame.rows.rows
		}
	}
	packs := make(map[int][]foldPackMember)
	for _, blob := range content.blobs {
		if blob.content != nil && blob.content.isPack {
			packs[blob.position] = blob.content.pack
		}
	}
	var history prefixRange
	history.push(*s.Opener.ID)
	head := *s.Opener.ID
	claims := newIndexClaims()
	last := 0
	for position := range indexes {
		last = max(last, position)
	}
	found := make(map[int][]stepFinding)
	graphAvailable, packsAvailable := true, true
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		if payload := indexes[position]; payload != nil {
			count, claimedHead, ok := indexContent(frame.Content)
			if !ok || count != history.count-1 || claimedHead != head {
				found[position] = append(found[position], indexFinding(position, ReasonIndexHead))
			}
			if payload.root != history.root() {
				found[position] = append(found[position], indexFinding(position, ReasonIndexRoot))
			}
			if !payload.runsHold(claims) || graphAvailable && !payload.directoryHolds(claims) {
				found[position] = append(found[position], indexFinding(position, ReasonIndexDirectory))
			}
			if packsAvailable && !payload.membersHold(claims) {
				found[position] = append(found[position], indexFinding(position, ReasonIndexMembers))
			}
			if position == last {
				break
			}
		}
		if frame.EffectiveID == nil {
			continue
		}
		head = *frame.EffectiveID
		history.push(head)
		kind := b.frameType(item)
		if kind != nil {
			if _, isRows := rowPayloadSizes[*kind]; isRows && rows[position] == nil {
				graphAvailable = false
			}
			if *kind == packFrameType && packs[position] == nil {
				packsAvailable = false
			}
		}
		claims.observe(kind, rows[position], packs[position])
	}
	return found
}

// indexContent reads the content record of an index frame: the count of frames before
// it and the head.
func indexContent(content []byte) (count uint64, head Digest, ok bool) {
	pair, reason := readHead(content, 0)
	if reason != "" || pair.major != 4 || pair.value != 2 {
		return 0, head, false
	}
	n, reason := readHead(content, pair.end)
	if reason != "" || n.major != 0 {
		return 0, head, false
	}
	size, reason := readHead(content, n.end)
	if reason != "" || size.major != 2 || size.value != 32 || size.end+32 > len(content) {
		return 0, head, false
	}
	copy(head[:], content[size.end:size.end+32])
	return n.value, head, true
}
