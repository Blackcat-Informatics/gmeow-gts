// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"sort"
)

// This file holds the index of a read by range (P7 section 3.9): step THE INDEX
// VERIFIED, which verifies the index that the locator names and reads its claims, and
// step PLACE, which places the covered frames among the items that the offsets item
// gives.

// spanLength is the length of a span of the stream (P5 section 6.3).
const spanLength = 4194304

// directoryRange is a range of a graph_directory entry: rows of one frame type.
type directoryRange struct {
	frameType, firstFrame, firstRow, rowCount uint64
}

// directoryEntry is a graph_entry of the index: the graph and its ranges.
type directoryEntry struct {
	named  bool
	id     uint64
	ranges []directoryRange
}

// memberClaim is an entry of pack_members.
type memberClaim struct {
	digest                        Digest
	ordinaryPosition, memberIndex uint64
}

// indexClaimsRead is the index of the segment as the read holds it: the frame, its
// claims and the placement of the covered frames.
type indexClaimsRead struct {
	frame      *rangeFrame
	frameCount uint64
	runs       []indexRun
	directory  []directoryEntry
	members    []memberClaim
	// covered lists the items taken as covered frames when the items before the index
	// are not exactly the covered frames; it is nil in the other case.
	covered []int
	direct  bool
	// runEnds[i] is the number of covered frames in the runs 0 to i.
	runEnds []uint64
}

// itemOf is the item number of the covered frame of ordinary position k.
func (c *indexClaimsRead) itemOf(k uint64) int {
	if c.direct {
		return int(k) + 1
	}
	return c.covered[k]
}

// typeOf is the frame type that type_runs names for the covered frame of ordinary
// position k.
func (c *indexClaimsRead) typeOf(k uint64) uint64 {
	run := sort.Search(len(c.runEnds), func(i int) bool { return c.runEnds[i] > k })
	return c.runs[run].frameType
}

// verifyFrame makes checks 2 to 4 of LOCAL VERIFICATION OF A FRAME on a frame that has
// been read whole, with the predecessor value of check 1. A failed check has its reason
// as the error.
func (p *rangeProc) verifyFrame(rf *rangeFrame, pred Digest) (*frameFields, error) {
	item := p.r.item(rf)
	if end, reason := itemEnd(item, 0); reason != "" || end != len(item) {
		return nil, rangeStop(RangePayload)
	}
	f := decodeFrame(item, p.opener.Registry > 1, p.registry)
	if f.Malformed != "" {
		return nil, rangeStop(RangePayload)
	}
	computed := f.computeID(pred)
	if computed == nil || f.StoredID == nil || *computed != *f.StoredID {
		return nil, rangeStop(RangeIdentifier)
	}
	if f.storage.tag == 2 {
		if err := p.r.charge(f.DecodedLength); err != nil {
			return nil, err
		}
	}
	budget := payloadBudget{capacity: p.r.capacity, reader: p.registry}
	budget.capacity.DecodedBytesPerRead = ^uint64(0)
	f.Payload = budget.check(&f)
	if f.Payload.State != Verified {
		return nil, rangeStop(RangePayload)
	}
	return &f, nil
}

// verifyIndex is step THE INDEX VERIFIED, with the check of the placement that follows
// it: the item before the index, the checks of the index itself, its claims and the
// placement of the covered frames.
func (p *rangeProc) verifyIndex() error {
	pred, reason, err := p.itemBefore(p.indexItem)
	switch {
	case err != nil:
		return err
	case reason != 0:
		return rangeStop(reason)
	}
	rf := p.index.frame
	rf.end = p.itemEndOf(p.indexItem)
	f, err := p.verifyFrame(rf, pred)
	if err != nil {
		return err
	}
	if failure := checkIndexPayload(f.Payload.Decoded, p.opener.Registry, false); failure != nil {
		return rangeStop(RangePayload)
	}
	content, ok := parseIndexContent(f.Content)
	if !ok {
		return rangeStop(RangePayload)
	}
	p.scope.FrameCount = &content
	claims, ok := readIndexClaims(f.Payload.Decoded)
	if !ok {
		return rangeStop(RangePayload)
	}
	claims.frame, claims.frameCount = rf, content
	p.index = claims
	if !claims.propertiesHold() {
		return rangeStop(RangeIndexClaims)
	}
	for _, run := range claims.runs {
		if run.frameType == keysType || run.frameType == sealedType {
			return rangeStop(RangeSealed)
		}
	}
	return p.place()
}

// parseIndexContent reads frame_count from the content record [frame_count, head] of
// an index frame.
func parseIndexContent(content []byte) (uint64, bool) {
	pair, reason := readHead(content, 0)
	if reason != "" || pair.major != 4 || pair.value != 2 {
		return 0, false
	}
	count, reason := readHead(content, pair.end)
	return count.value, reason == "" && count.major == 0
}

// readIndexClaims reads the type_runs, the graph_directory and the pack_members of an
// index payload that passed its grammar.
func readIndexClaims(payload []byte) (*indexClaimsRead, bool) {
	at := 0
	failed := false
	next := func(major byte) head {
		h, reason := readHead(payload, at)
		if reason != "" || h.major != major {
			failed = true
			return head{}
		}
		at = h.end
		return h
	}
	skip := func() {
		end, reason := itemEnd(payload, at)
		if reason != "" {
			failed = true
			return
		}
		at = end
	}
	c := new(indexClaimsRead)
	next(4)
	for range next(4).value {
		next(4)
		kind, count := next(0), next(0)
		c.runs = append(c.runs, indexRun{frameType: kind.value, typed: true, count: count.value})
	}
	for range next(4).value {
		next(4)
		var entry directoryEntry
		graph := next(4)
		switch kind := next(0); {
		case kind.value == 2 && graph.value == 2:
			entry.named, entry.id = true, next(0).value
		case kind.value == 1 && graph.value == 1:
		default:
			failed = true
		}
		for range next(4).value {
			next(4)
			frameType, firstFrame, firstRow, rowCount := next(0), next(0), next(0), next(0)
			entry.ranges = append(entry.ranges, directoryRange{frameType.value, firstFrame.value, firstRow.value, rowCount.value})
		}
		c.directory = append(c.directory, entry)
		if failed {
			return nil, false
		}
	}
	skip() // statistics
	skip() // range_root
	skip() // content_digest
	for range next(4).value {
		next(4)
		digest := next(2)
		if digest.value != 32 || at+32 > len(payload) {
			return nil, false
		}
		var member memberClaim
		copy(member.digest[:], payload[at:at+32])
		at += 32
		member.ordinaryPosition = next(0).value
		member.memberIndex = next(0).value
		c.members = append(c.members, member)
	}
	return c, !failed && at == len(payload)
}

// propertiesHold makes the checks of THE INDEX VERIFIED that follow the grammar: the
// three properties of type_runs and the properties of graph_directory and pack_members
// of each list in itself.
func (c *indexClaimsRead) propertiesHold() bool {
	var sum uint64
	c.runEnds = make([]uint64, len(c.runs))
	for i, run := range c.runs {
		if run.count < 1 || (i > 0 && c.runs[i-1].frameType == run.frameType) || sum+run.count < sum {
			return false
		}
		sum += run.count
		c.runEnds[i] = sum
	}
	if sum != c.frameCount {
		return false
	}
	for i, entry := range c.directory {
		if i > 0 {
			previous := c.directory[i-1]
			if entry.named && previous.named && entry.id <= previous.id || !entry.named {
				return false
			}
		}
		var last *directoryRange
		for k := range entry.ranges {
			r := &entry.ranges[k]
			switch r.frameType {
			case 2, 3, 4, 5:
			default:
				return false
			}
			if r.rowCount < 1 || last != nil && (r.firstFrame < last.firstFrame || r.firstFrame == last.firstFrame && r.firstRow <= last.firstRow) {
				return false
			}
			last = r
		}
	}
	for i := 1; i < len(c.members); i++ {
		a, b := c.members[i-1], c.members[i]
		order := bytes.Compare(a.digest[:], b.digest[:])
		if order > 0 || order == 0 && (a.ordinaryPosition > b.ordinaryPosition ||
			a.ordinaryPosition == b.ordinaryPosition && a.memberIndex >= b.memberIndex) {
			return false
		}
	}
	return true
}

// place is step PLACE: the covered frames among the items 1 to i_q - 1.
func (p *rangeProc) place() error {
	c := p.index
	if uint64(p.indexItem-1) == c.frameCount {
		c.direct = true
		return nil
	}
	if len(p.lens) == 0 {
		return rangeStop(RangePlacement)
	}
	s, e := p.lens[0], uint64(spanLength)
	for j := 1; j < p.indexItem; j++ {
		if s >= e {
			e += spanLength
			continue
		}
		c.covered = append(c.covered, j)
		s += p.lens[j]
	}
	if uint64(len(c.covered)) != c.frameCount {
		return rangeStop(RangePlacement)
	}
	return nil
}
