// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
)

// This file answers a query for the units of one digest (P7 section 3.9, THE FRAMES OF
// THE TARGET and FETCH for the target unit).

// unitDigest reads the unit digest, the first element of the content record of a chunk
// or blob frame, from the head that has been read.
func (p *rangeProc) unitDigest(rf *rangeFrame) (Digest, bool) {
	content := p.r.view(rf.starts[4], rf.contentEnd-rf.starts[4])
	array, reason := readHead(content, 0)
	var digest Digest
	if reason != "" || array.major != 4 || array.value == 0 || len(content) < array.end+2+len(digest) {
		return digest, false
	}
	raw, reason := byteValue(content[array.end:array.end+2+len(digest)], len(digest))
	if reason != "" {
		return digest, false
	}
	copy(digest[:], raw)
	return digest, true
}

// fetchUnits answers a query for the units of the target digest.
func (p *rangeProc) fetchUnits() ([]AnswerItem, error) {
	var target Digest
	copy(target[:], p.query.Digest)
	var named []memberClaim
	for _, claim := range p.index.members {
		if claim.digest != target {
			continue
		}
		if claim.ordinaryPosition >= p.index.frameCount || p.index.typeOf(claim.ordinaryPosition) != packFrameType {
			return nil, rangeStop(RangeIndexClaims)
		}
		named = append(named, claim)
	}
	var frames []uint64
	for _, k := range slices.Concat(p.index.framesOfType(chunkFrameType), p.index.framesOfType(blobFrameType)) {
		rf, err := p.coveredHead(p.index.itemOf(k), p.index.typeOf(k), contentStrings)
		if err != nil {
			return nil, err
		}
		if digest, ok := p.unitDigest(rf); ok && digest == target {
			frames = append(frames, k)
		}
	}
	for _, claim := range named {
		frames = append(frames, claim.ordinaryPosition)
	}
	slices.Sort(frames)
	frames = slices.Compact(frames)
	var items []AnswerItem
	for _, k := range frames {
		item := p.index.itemOf(k)
		_, f, err := p.readCovered(item, p.index.typeOf(k))
		if err != nil {
			return nil, err
		}
		found, err := p.unitsOf(item, f, target, named, k)
		if err != nil {
			return nil, err
		}
		items = append(items, found...)
	}
	return items, nil
}

// unitsOf verifies the units of the digest in one fetched frame and returns their items.
func (p *rangeProc) unitsOf(item int, f *frameFields, target Digest, named []memberClaim, k uint64) ([]AnswerItem, error) {
	content, failure := decodeBlobContent(f.Type, f.Content, f.Payload.Decoded, f.DecodedLength, p.opener.Registry)
	if failure != nil {
		return nil, rangeStop(RangePayload)
	}
	if !content.isPack {
		member := content.member
		if member == nil || member.digest != target || hash(unitContext, f.Payload.Decoded) != target {
			return nil, rangeStop(RangePayload)
		}
		return []AnswerItem{{Position: uint64(item), Value: ItemValue{Kind: "unit", Unit: f.Payload.Decoded}}}, nil
	}
	var items []AnswerItem
	claimed := make(map[uint64]bool)
	for _, claim := range named {
		if claim.ordinaryPosition != k {
			continue
		}
		if claim.memberIndex >= uint64(len(content.pack)) {
			return nil, rangeStop(RangeContradiction)
		}
		member := content.pack[claim.memberIndex]
		if (member.kind != memberChunk && member.kind != memberBlob) || member.digest != target {
			return nil, rangeStop(RangeContradiction)
		}
		claimed[claim.memberIndex] = true
	}
	for index, member := range content.pack {
		if (member.kind == memberChunk || member.kind == memberBlob) && member.digest == target && !claimed[uint64(index)] {
			return nil, rangeStop(RangeContradiction)
		}
	}
	for _, claim := range named {
		if claim.ordinaryPosition != k {
			continue
		}
		member := content.pack[claim.memberIndex]
		if hash(unitContext, member.body) != target {
			return nil, rangeStop(RangePayload)
		}
		index := claim.memberIndex
		items = append(items, AnswerItem{Position: uint64(item), Member: &index, Value: ItemValue{Kind: "unit", Unit: member.body}})
	}
	slices.SortFunc(items, func(a, b AnswerItem) int { return compareUints(*a.Member, *b.Member) })
	return items, nil
}

// contentStrings is the policy of a head read alone: the strings of the content record.
func contentStrings(path []uint64, _, _, _ uint64) bool { return len(path) > 0 && path[0] == 4 }
