// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math/bits"
	"slices"
	"sort"

	"github.com/zeebo/blake3"
)

// This file judges the parity frames of a segment of geometry 1 (P5 sections 6.4 to
// 6.7): whether each frame supplies a usable table, which shards of the stream it covers
// no longer match their digests, and which bytes of the stream no parity frame protects
// (python/src/gts/v2/_parity_verify.py).

// paritySpanOctets is the longest span of the stream that one parity frame covers.
const paritySpanOctets = 4194304

// parityLayout is the geometry of the shards of a span (P5 section 6.1).
type parityLayout struct{ dataShards, parityShards, shardLength int }

func newParityLayout(length int) parityLayout {
	shard := min(4096, 1<<bits.Len(uint((length-1)/64)))
	shard = max(64, shard)
	data := (length + shard - 1) / shard
	return parityLayout{data, 4 * ((data + 63) / 64), shard}
}

func (l parityLayout) parityBytes() int { return l.parityShards * l.shardLength }

// parityCursor reads the strict CBOR the parity frame uses: shortest heads only.
type parityCursor struct {
	data   []byte
	pos    int
	failed bool
}

func (c *parityCursor) head(major byte) (uint64, bool) {
	h, reason := readHead(c.data, c.pos)
	if reason != "" || h.major != major || h.indefinite || !h.shortest {
		c.failed = true
		return 0, false
	}
	c.pos = h.end
	return h.value, true
}

func (c *parityCursor) record(count int) {
	if value, ok := c.head(4); ok && value != uint64(count) {
		c.failed = true
	}
}

func (c *parityCursor) uint() uint64 {
	value, _ := c.head(0)
	return value
}

// bytes reads a byte string of exactly length octets.
func (c *parityCursor) bytes(length int) []byte {
	value, ok := c.head(2)
	if !ok {
		return nil
	}
	if value != uint64(length) || c.pos+length > len(c.data) {
		c.failed = true
		return nil
	}
	out := c.data[c.pos : c.pos+length]
	c.pos += length
	return out
}

// parityFrameContent is the content record of a parity frame (P5 section 6.4).
type parityFrameContent struct {
	geometry, first, end uint64
	anchor, table        []byte
}

func readParityContent(raw []byte) (parityFrameContent, bool) {
	c := parityCursor{data: raw}
	c.record(5)
	out := parityFrameContent{geometry: c.uint(), first: c.uint(), end: c.uint()}
	out.anchor = c.bytes(32)
	out.table = c.bytes(32)
	return out, !c.failed
}

// paritySpan is a parity frame whose table holds.
type paritySpan struct {
	first, end    int
	payloadEnd    int
	layout        parityLayout
	dataDigests   [][]byte
	parityDigests [][]byte
	parity        []byte
}

// parityTable validates the payload of a parity frame against its layout and the table
// digest of its content (P5 section 6.4).
func parityTable(payload []byte, layout parityLayout, opener *Digest, table []byte) (paritySpan, bool) {
	c := parityCursor{data: payload}
	c.record(3)
	listStart := c.pos
	var lists [2][][]byte
	for i, count := range [2]int{layout.dataShards, layout.parityShards} {
		c.record(count)
		if c.failed {
			return paritySpan{}, false
		}
		for range count {
			lists[i] = append(lists[i], c.bytes(16))
		}
	}
	listEnd := c.pos
	parity := c.bytes(layout.parityBytes())
	if c.failed || c.pos != len(payload) {
		return paritySpan{}, false
	}
	hash := blake3.NewDeriveKey("gts2 parity table")
	_, _ = hash.Write([]byte{0x83, 0x58, 0x20})
	_, _ = hash.Write(opener[:])
	_, _ = hash.Write(payload[listStart:listEnd])
	if !bytes.Equal(hash.Sum(nil), table) {
		return paritySpan{}, false
	}
	return paritySpan{layout: layout, dataDigests: lists[0], parityDigests: lists[1], parity: parity}, true
}

func parityShardDigest(shard []byte) []byte {
	hash := blake3.NewDeriveKey("gts2 shard")
	_, _ = hash.Write(shard)
	return hash.Sum(nil)[:16]
}

// parityItemParts returns the content and the stored payload of the frame item from raw,
// the bytes of the item from its first octet. raw may be a prefix of the item: a payload
// cut short by it is returned as far as raw holds it.
func parityItemParts(raw []byte, item Item) (content, payload []byte, payloadEnd int, ok bool) {
	if item.End-item.Offset < 3 || len(raw) < 3 {
		return nil, nil, 0, false
	}
	v := itemValues{remaining: raw[2:]}
	defer func() {
		if recover() != nil {
			content, payload, payloadEnd, ok = nil, nil, 0, false
		}
	}()
	for range 3 {
		v.next()
	}
	content = v.next()
	for range 3 {
		v.next()
	}
	h, reason := readHead(v.remaining, 0)
	if reason != "" || h.major != 2 {
		return content, nil, 0, false
	}
	end := min(len(v.remaining), h.end+int(h.value))
	payloadEnd = item.Offset + 2 + len(raw[2:]) - (len(v.remaining) - end)
	return content, v.remaining[h.end:end], payloadEnd, true
}

// segmentParity is the judgment of the parity frames of one segment.
type segmentParity struct {
	findings []stepFinding
	// future holds the positions of parity frames of a geometry a newer registry names.
	future map[int]bool
}

type shardFailures struct {
	data, parity, unexplained map[int]bool
}

func (f shardFailures) stale() bool {
	return len(f.data) > 0 && len(f.data) == len(f.unexplained)
}

func parityFinding(code FindingCode, reason FindingReason, position int, count *uint64) stepFinding {
	return stepFinding{Finding{Code: code, Reason: reason, Position: uintPointer(uint64(position)), Count: count},
		wireStep[code]}
}

// passes reports whether the frame is a link-anchored frame that holds its bytes.
func parityPasses(frame *Frame) bool {
	if frame == nil || !envelopeHolds(frame) || frame.Link != Linked {
		return false
	}
	if frame.StoredMatches == nil {
		return frame.Payload.State == Verified
	}
	return *frame.StoredMatches
}

// parityPayloadFinding is the finding of a parity frame whose payload cannot be used.
func parityPayloadFinding(frame *Frame, item Item, position int) stepFinding {
	code, step := FindingDamagedFrame, wireStep[FindingDamagedFrame]
	var count *uint64
	if frame.Payload.State == Unchecked {
		code = FindingExceedsCapacity
		count = uintPointer(frame.Payload.Count)
	}
	found := at(code, reasonCode(frame.Payload.Reason), position, item.Offset, item.End, step)
	found.Count = count
	return found
}

// parityJudge tracks the spans earlier parity frames of a segment claimed.
type parityJudge struct {
	root     *Digest
	registry uint64
	starts   map[uint64]bool
	short    bool
}

// judge decides whether a known parity frame supplies a usable table. It returns the
// span, or a finding, or neither for a frame of a geometry this reader does not judge.
// raw holds the bytes of the item from its first octet, or a prefix of them.
func (j *parityJudge) judge(frame *Frame, item Item, raw []byte, position int, predecessor Digest) (span *paritySpan, finding *stepFinding) {
	damaged := parityFinding(FindingParityDamaged, 0, position, nil)
	if frame.Link == Broken {
		return nil, &damaged
	}
	valid := envelopeHolds(frame)
	content, payload, payloadEnd, parts := parityItemParts(raw, item)
	if !parts {
		return nil, &damaged
	}
	read, ok := readParityContent(content)
	if !ok {
		return nil, &damaged
	}
	if read.geometry > 1 && j.registry > 1 && frame.cleanParity {
		return nil, nil
	}
	length := read.end - read.first
	repeated := j.short || j.starts[read.first]
	j.starts[read.first] = true
	j.short = j.short || (length >= 1 && length < paritySpanOctets)
	if repeated || frame.Link != Linked || !valid || read.geometry != 1 || read.first%paritySpanOctets != 0 ||
		length < 1 || length > paritySpanOctets || !bytes.Equal(read.anchor, predecessor[:]) {
		return nil, &damaged
	}
	if frame.Payload.State == Unchecked {
		found := parityPayloadFinding(frame, item, position)
		return nil, &found
	}
	layout := newParityLayout(int(length))
	table, ok := parityTable(payload, layout, j.root, read.table)
	if !ok {
		return nil, &damaged
	}
	table.first, table.end, table.payloadEnd = int(read.first), int(read.end), payloadEnd
	return &table, nil
}

// parityStream is the stream of a segment that parity covers: the bytes of every item
// that is not transparent, in order, with the offset of each in the input.
type parityStream struct {
	data                    []byte
	starts, offsets         []int
	parts                   [][]byte
	end                     int
	failedStarts, failedEnd []int
}

// covered copies the bytes of the stream between first and end.
func (s *parityStream) covered(first, end int) []byte {
	var out []byte
	for index := sort.SearchInts(s.starts, first+1) - 1; index < sort.SearchInts(s.starts, end); index++ {
		start := s.starts[index]
		part := s.parts[index]
		low, high := max(first-start, 0), min(end-start, len(part))
		if low < high {
			out = append(out, part[low:high]...)
		}
	}
	return out
}

// shardFindings compares the covered bytes with the digests of the table.
func (s *parityStream) shardFindings(covered []byte, span *paritySpan, position int, findings *[]stepFinding) shardFailures {
	size := span.layout.shardLength
	actual := make([][]byte, len(span.dataDigests))
	for index := range actual {
		offset := index * size
		shard := make([]byte, size)
		if offset < len(covered) {
			copy(shard, covered[offset:min(offset+size, len(covered))])
		}
		actual[index] = parityShardDigest(shard)
	}
	return compareShards(actual, span, s.failedStarts, s.failedEnd, position, findings)
}

// compareShards compares the digests of the covered data shards and of the parity shards
// with the table of the span, and gives the findings of P5 "Checking a parity frame",
// stage 3. A mismatched data shard is explained when an item that does not pass, one of
// the sorted ranges failedStarts to failedEnd of the stream, overlaps it.
func compareShards(actual [][]byte, span *paritySpan, failedStarts, failedEnd []int, position int, findings *[]stepFinding) shardFailures {
	size := span.layout.shardLength
	failures := shardFailures{map[int]bool{}, map[int]bool{}, map[int]bool{}}
	for index, digest := range span.dataDigests {
		if bytes.Equal(actual[index], digest) {
			continue
		}
		failures.data[index] = true
		start := span.first + index*size
		at := sort.SearchInts(failedEnd, start+1)
		if at == len(failedStarts) || failedStarts[at] >= start+size {
			failures.unexplained[index] = true
		}
	}
	for row, digest := range span.parityDigests {
		if !bytes.Equal(parityShardDigest(span.parity[row*size:(row+1)*size]), digest) {
			failures.parity[row] = true
		}
	}
	if len(failures.data) > 0 {
		*findings = append(*findings, parityFinding(FindingParityMismatch, ReasonData, position, uintPointer(uint64(len(failures.data)))))
	}
	if len(failures.parity) > 0 {
		*findings = append(*findings, parityFinding(FindingParityMismatch, ReasonParity, position, uintPointer(uint64(len(failures.parity)))))
	}
	switch {
	case len(failures.data) > 0 && len(failures.unexplained) == len(failures.data):
		*findings = append(*findings, parityFinding(FindingParityStale, 0, position, nil))
	case len(failures.unexplained) > 0:
		*findings = append(*findings, parityFinding(FindingParityUnexplained, 0, position, uintPointer(uint64(len(failures.unexplained)))))
	}
	return failures
}

// parity judges the parity frames of segment index once.
func (b *resultBuild) parity(index int) *segmentParity {
	if b.parities == nil {
		b.parities = make(map[int]*segmentParity)
	}
	if judged, ok := b.parities[index]; ok {
		return judged
	}
	judged := b.judgeParity(index)
	b.parities[index] = judged
	return judged
}

func (b *resultBuild) judgeParity(index int) *segmentParity {
	s := b.wire.Segments[index]
	result := &segmentParity{future: map[int]bool{}}
	hasParity := slices.ContainsFunc(s.Items, func(item Item) bool { return item.Frame != nil && item.Frame.Type == parityType })
	if !hasParity || s.Opener.ID == nil || s.headerOutcome() != openerReadable {
		return result
	}
	data := b.wire.data
	predecessor := *s.Opener.ID
	judge := &parityJudge{root: s.Opener.ID, registry: s.Opener.Registry, starts: map[uint64]bool{}}
	openerPasses := false
	for _, item := range s.Items {
		if frame := item.Frame; frame != nil && !frame.Transparent {
			openerPasses = frame.Link == Linked || frame.Link == Healed
			break
		}
	}
	stream := &parityStream{data: data}
	protectedEnd, judgedAny := 0, false
	var repairs []*parityRepair
	for position, item := range s.Items {
		frame := item.Frame
		if resumed, ok := s.resumptions[position]; ok {
			// From the parity frame at which reading resumed, the predecessor is its anchor.
			predecessor = resumed
		}
		anchor := predecessor
		if frame != nil && frame.EffectiveID != nil {
			predecessor = *frame.EffectiveID
		}
		if frame != nil && frame.Type == parityType {
			span, finding := judge.judge(frame, item, data[item.Offset:item.End], position, anchor)
			switch {
			case span == nil && finding == nil:
				result.future[position] = true
				if frame.Payload.State != Verified {
					result.findings = append(result.findings, parityPayloadFinding(frame, item, position))
				}
				continue
			case finding != nil:
				judgedAny = true
				result.findings = append(result.findings, *finding)
			default:
				judgedAny = true
				if frame.Payload.State == Damaged {
					result.findings = append(result.findings, parityFinding(FindingParityDamaged, 0, position, nil))
				}
				last := -1
				if len(stream.starts) > 0 {
					last = stream.starts[len(stream.starts)-1]
				}
				if !(last < span.end && span.end <= stream.end) || (span.end-span.first < paritySpanOctets && span.end != stream.end) {
					result.findings = append(result.findings, parityFinding(FindingParityStale, 0, position, nil))
					continue
				}
				covered := stream.covered(span.first, span.end)
				failures := stream.shardFindings(covered, span, position, &result.findings)
				if !failures.stale() {
					protectedEnd = max(protectedEnd, span.end)
					if len(failures.data) != len(failures.unexplained) || len(failures.parity) > 0 {
						if repair := stream.solveSpan(span, failures, covered, position, span.payloadEnd); repair != nil {
							repairs = append(repairs, repair)
						} else {
							result.findings = append(result.findings, parityFinding(FindingRepairFailed, ReasonTooManyErasures, position, nil))
						}
					}
				}
			}
		}
		if frame != nil && frame.Transparent || item.Kind == OffsetsItem || item.Kind == LocatorItem {
			continue
		}
		stream.starts = append(stream.starts, stream.end)
		stream.parts = append(stream.parts, data[item.Offset:item.End])
		stream.offsets = append(stream.offsets, item.Offset)
		stream.end += item.End - item.Offset
		passes := openerPasses
		if position != 0 {
			passes = parityPasses(frame)
		}
		if !passes {
			stream.failedStarts = append(stream.failedStarts, stream.starts[len(stream.starts)-1])
			stream.failedEnd = append(stream.failedEnd, stream.end)
		}
	}
	if len(repairs) > 0 {
		rejected := b.rejectedSpans(index, repairs)
		for _, repair := range repairs {
			if rejected[repair.position] {
				result.findings = append(result.findings, parityFinding(FindingRepairFailed, ReasonVerifyFailed, repair.position, nil))
			} else {
				result.findings = append(result.findings, parityFinding(FindingRepaired, 0, repair.position, uintPointer(uint64(repair.count))))
			}
		}
	}
	if len(stream.parts) > 0 {
		unprotected := max(protectedEnd, len(stream.parts[0]))
		if judgedAny && unprotected < stream.end {
			at := sort.SearchInts(stream.starts, unprotected+1) - 1
			result.findings = append(result.findings, stepFinding{Finding{
				Code:   FindingUnprotectedTail,
				Offset: uintPointer(uint64(stream.offsets[at] + unprotected - stream.starts[at])),
				Length: uintPointer(uint64(stream.end - unprotected)),
			}, wireStep[FindingUnprotectedTail]})
		}
	}
	return result
}
