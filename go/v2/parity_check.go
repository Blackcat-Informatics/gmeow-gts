// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
	"sort"
)

// This file judges the parity frames of a segment, the digests of the shards they
// protect and the bytes that no span protects, and solves the shards that fail
// (P5 sections 6.6 and 6.7; python/src/gts/v2/_parity_verify.py).

// parityPatch is a run of bytes that a repair writes at an offset of the input.
type parityPatch struct {
	offset int
	data   []byte
}

// parityRepair is the candidate repair of one span.
type parityRepair struct {
	position    int
	count       uint64
	digestsHold bool
	data        []parityPatch
	parity      []parityPatch
}

// paritySpan is a parity frame that supplies a usable table.
type paritySpan struct {
	first, end uint64
	layout     parityLayout
	payload    []byte
}

// shardFailures are the shards of a span whose digests fail.
type shardFailures struct {
	dataDigests, parityDigests [][]byte
	parity                     []byte
	data, parityIndex          map[int]bool
	unexplained                map[int]bool
}

func (f shardFailures) stale() bool {
	return len(f.data) != 0 && len(f.data) == len(f.unexplained)
}

// parityNote is a finding of the parity domain; at is nil for a finding with no position.
func parityNote(code FindingCode, reason FindingReason, position int, count *uint64) stepFinding {
	return stepFinding{Finding{Code: code, Reason: reason, Position: uintPointer(uint64(position)), Count: count},
		findingStep(code, reason)}
}

func payloadNote(frame *Frame, item Item, position int) stepFinding {
	code := FindingDamagedFrame
	if frame.Payload.State == Unchecked {
		code = FindingExceedsCapacity
	}
	reason := reasonCode(frame.Payload.Reason)
	found := stepFinding{Finding{
		Code: code, Reason: reason, Position: uintPointer(uint64(position)),
		Offset: uintPointer(uint64(item.Offset)), Length: uintPointer(uint64(item.End - item.Offset)),
	}, findingStep(code, reason)}
	if code == FindingExceedsCapacity {
		found.Count = uintPointer(frame.Payload.Count)
	}
	return found
}

// parityJudge tracks the spans of a segment while its parity frames are judged.
type parityJudge struct {
	data     []byte
	opener   Digest
	registry uint64
	starts   map[uint64]bool
	short    bool
}

// judge decides whether the parity frame at position supplies a usable table: a span,
// a finding that says why not, or neither for a geometry that is not known (future).
func (j *parityJudge) judge(frame *Frame, item Item, position int, predecessor Digest) (span *paritySpan, note *stepFinding, future bool) {
	damaged := parityNote(FindingParityDamaged, 0, position, nil)
	if frame.Link == Broken {
		return nil, &damaged, false
	}
	valid := frame.Malformed == ""
	c := cborCursor{data: frame.Content}
	content, ok := readParityContent(&c)
	if !ok {
		return nil, &damaged, false
	}
	if content.geometry > 1 && j.registry > 1 && valid {
		return nil, nil, true
	}
	length := int64(content.end) - int64(content.first)
	repeated := j.short || j.starts[content.first]
	j.starts[content.first] = true
	j.short = j.short || (length >= 1 && length < paritySpanBytes)
	if repeated || frame.Link != Linked || !valid || content.geometry != 1 || content.first%paritySpanBytes != 0 ||
		length < 1 || length > paritySpanBytes || content.anchor != predecessor {
		return nil, &damaged, false
	}
	if frame.Payload.State == Unchecked {
		found := payloadNote(frame, item, position)
		return nil, &found, false
	}
	layout := layoutOf(int(length))
	payload := decodeFrame(j.data[item.Offset:item.End], j.registry > 1, implementedRegistry).storedPayload
	if !validTable(payload, layout, j.opener, content.table) {
		return nil, &damaged, false
	}
	return &paritySpan{content.first, content.end, layout, payload}, nil, false
}

// passes reports whether the frame passes its own checks: a valid envelope, a link
// that is linked and a payload or stored check that holds.
func passes(frame *Frame) bool {
	if frame == nil || frame.Malformed != "" || frame.Link != Linked {
		return false
	}
	if frame.storedPlain {
		return frame.Payload.State == Verified
	}
	return frame.StoredMatches != nil && *frame.StoredMatches
}

// checkParity judges the parity of the finished segment and records its findings. A
// segment with no parity frame has none.
func (s *Segment) checkParity(data []byte, budget *payloadBudget) {
	if s.Opener.ID == nil || !slices.ContainsFunc(s.Items, func(i Item) bool { return i.Frame != nil && i.Frame.Type == parityType }) {
		return
	}
	var notes []stepFinding
	future := make(map[int]bool)
	predecessor := *s.Opener.ID
	judge := &parityJudge{data: data, opener: predecessor, registry: s.Opener.Registry, starts: make(map[uint64]bool)}
	openerPasses := false
	for _, item := range s.Items {
		if frame := item.Frame; frame != nil && !frame.Transparent {
			openerPasses = frame.Link == Linked || frame.Link == Healed
			break
		}
	}
	var (
		parts                    [][]byte
		starts, offsets          []int
		failedStarts, failedEnds []int
		repairs                  []parityRepair
		streamEnd, protectedEnd  int
		judged                   bool
	)
	for position, item := range s.Items {
		frame := item.Frame
		anchorPredecessor := predecessor
		if frame != nil && frame.EffectiveID != nil {
			predecessor = *frame.EffectiveID
		}
		if frame != nil && frame.Type == parityType {
			if position > 0 && s.Items[position-1].Kind == DamagedRegion {
				c := cborCursor{data: frame.Content}
				content, _ := readParityContent(&c)
				anchorPredecessor, predecessor = content.anchor, content.anchor
			}
			span, note, isFuture := judge.judge(frame, item, position, anchorPredecessor)
			switch {
			case isFuture:
				future[position] = true
				if frame.Payload.State != Verified {
					notes = append(notes, payloadNote(frame, item, position))
				}
				continue
			case note != nil:
				judged = true
				notes = append(notes, *note)
			default:
				judged = true
				if frame.Payload.State == Damaged {
					notes = append(notes, parityNote(FindingParityDamaged, 0, position, nil))
				}
				first, end := int(span.first), int(span.end)
				if starts[len(starts)-1] >= end || end > streamEnd || (end-first < paritySpanBytes && end != streamEnd) {
					notes = append(notes, parityNote(FindingParityStale, 0, position, nil))
					break
				}
				covered := make([]byte, 0, end-first)
				for index := bisectRight(starts, first) - 1; index < bisectRight(starts, end-1); index++ {
					start := starts[index]
					covered = append(covered, parts[index][max(first-start, 0):min(end-start, len(parts[index]))]...)
				}
				failures := shardFindings(covered, span, first, position, failedStarts, failedEnds, &notes)
				if failures.stale() {
					break
				}
				protectedEnd = max(protectedEnd, end)
				if len(failures.data) != len(failures.unexplained) || len(failures.parityIndex) != 0 {
					repair := solveSpan(span, failures, covered, position, item.Offset, data, starts, offsets, parts)
					if repair == nil {
						notes = append(notes, parityNote(FindingRepairFailed, ReasonTooManyErasures, position, nil))
					} else {
						repairs = append(repairs, *repair)
					}
				}
			}
		}
		if (frame != nil && frame.Transparent) || item.Kind == OffsetsItem || item.Kind == LocatorItem {
			continue
		}
		starts = append(starts, streamEnd)
		parts = append(parts, data[item.Offset:item.End])
		offsets = append(offsets, item.Offset)
		streamEnd += item.End - item.Offset
		if (position == 0 && !openerPasses) || (position != 0 && !passes(frame)) {
			failedStarts = append(failedStarts, starts[len(starts)-1])
			failedEnds = append(failedEnds, streamEnd)
		}
	}
	if len(repairs) != 0 {
		rejected := s.rejectedSpans(data, repairs, budget)
		for _, repair := range repairs {
			if rejected[repair.position] {
				notes = append(notes, parityNote(FindingRepairFailed, ReasonVerifyFailed, repair.position, nil))
			} else {
				notes = append(notes, parityNote(FindingRepaired, 0, repair.position, uintPointer(repair.count)))
			}
		}
	}
	unprotected := max(protectedEnd, len(parts[0]))
	if judged && unprotected < streamEnd {
		index := bisectRight(starts, unprotected) - 1
		notes = append(notes, stepFinding{Finding{
			Code:   FindingUnprotectedTail,
			Offset: uintPointer(uint64(offsets[index] + unprotected - starts[index])), Length: uintPointer(uint64(streamEnd - unprotected)),
		}, findingStep(FindingUnprotectedTail, 0)})
	}
	s.parityNotes, s.parityFuture = notes, future
}

// bisectRight is the number of elements of the ascending list that are at most value.
func bisectRight(list []int, value int) int {
	return sort.Search(len(list), func(index int) bool { return list[index] > value })
}

// shardFindings compares the digests of the data and parity shards of a span with the
// table and records the findings of the failures.
func shardFindings(covered []byte, span *paritySpan, first, position int, failedStarts, failedEnds []int, notes *[]stepFinding) shardFailures {
	size := span.layout.shardLength
	c := cborCursor{data: span.payload}
	c.record(3)
	failures := shardFailures{data: map[int]bool{}, parityIndex: map[int]bool{}, unexplained: map[int]bool{}}
	for _, count := range [...]int{span.layout.dataShards, span.layout.parityShards} {
		c.record(uint64(count))
		var digests [][]byte
		for range count {
			digests = append(digests, c.bytes(16))
		}
		if failures.dataDigests == nil {
			failures.dataDigests = digests
		} else {
			failures.parityDigests = digests
		}
	}
	failures.parity = c.bytes(span.layout.parityBytes())
	for index, digest := range failures.dataDigests {
		offset := index * size
		shard := make([]byte, size)
		if offset < len(covered) {
			copy(shard, covered[offset:min(offset+size, len(covered))])
		}
		if string(parityShardDigest(shard)) == string(digest) {
			continue
		}
		failures.data[index] = true
		start := first + offset
		at := bisectRight(failedEnds, start)
		if at == len(failedStarts) || failedStarts[at] >= start+size {
			failures.unexplained[index] = true
		}
	}
	for row, digest := range failures.parityDigests {
		if string(parityShardDigest(failures.parity[row*size:(row+1)*size])) != string(digest) {
			failures.parityIndex[row] = true
		}
	}
	if len(failures.data) != 0 {
		*notes = append(*notes, parityNote(FindingParityMismatch, ReasonData, position, uintPointer(uint64(len(failures.data)))))
	}
	if len(failures.parityIndex) != 0 {
		*notes = append(*notes, parityNote(FindingParityMismatch, ReasonParity, position, uintPointer(uint64(len(failures.parityIndex)))))
	}
	switch {
	case len(failures.data) != 0 && len(failures.unexplained) == len(failures.data):
		*notes = append(*notes, parityNote(FindingParityStale, 0, position, nil))
	case len(failures.unexplained) != 0:
		*notes = append(*notes, parityNote(FindingParityUnexplained, 0, position, uintPointer(uint64(len(failures.unexplained)))))
	}
	return failures
}

// solveSpan solves the failed shards of a span, or reports no repair when a stripe has
// more erasures than the parity rows can solve.
func solveSpan(span *paritySpan, failures shardFailures, covered []byte, position, parityOffset int, data []byte, starts, offsets []int, parts [][]byte) *parityRepair {
	size := span.layout.shardLength
	solvedData, solvedParity, ok := solveShards(covered, failures.parity, size, failures.data, failures.parityIndex)
	if !ok {
		return nil
	}
	digestsHold := true
	var patches, parityPatches []parityPatch
	for _, index := range sortedKeys(solvedData) {
		shard := solvedData[index]
		digestsHold = digestsHold && string(parityShardDigest(shard)) == string(failures.dataDigests[index])
		if failures.unexplained[index] {
			continue
		}
		start := int(span.first) + index*size
		end := min(start+size, int(span.end))
		for part := bisectRight(starts, start) - 1; part < bisectRight(starts, end-1); part++ {
			partStart := starts[part]
			left, right := max(start, partStart), min(end, partStart+len(parts[part]))
			patches = append(patches, parityPatch{offsets[part] + left - partStart, shard[left-start : right-start]})
		}
	}
	if len(solvedParity) != 0 {
		fieldEnd := frameFieldEnd(data, parityOffset, 8) // the end of element 7: the payload
		parityStart := fieldEnd - len(failures.parity)
		for _, row := range sortedKeys(solvedParity) {
			shard := solvedParity[row]
			digestsHold = digestsHold && string(parityShardDigest(shard)) == string(failures.parityDigests[row])
			parityPatches = append(parityPatches, parityPatch{parityStart + row*size, shard})
		}
	}
	return &parityRepair{
		position, uint64(len(solvedData) - len(failures.unexplained) + len(solvedParity)),
		digestsHold, patches, parityPatches,
	}
}

func sortedKeys(m map[int][]byte) []int {
	keys := make([]int, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// frameFieldEnd is the offset of the end of element index (0 based, after the two
// head bytes) of the frame that starts at offset: the payload is element 7, so the end of the payload is where element 8 starts.
func frameFieldEnd(data []byte, offset, index int) int {
	at := offset + 2
	for range index {
		end, _ := itemEnd(data, at)
		at = end
	}
	return at
}
