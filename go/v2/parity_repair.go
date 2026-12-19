// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"sort"
)

// This file reconstructs the erased shards of a span from its parity rows and confirms
// the reconstruction over disjoint runs of the segment (P5 sections 6.4 and 7.2;
// python/src/gts/v2/_parity_repair.py).

const (
	parityDataColumns = 64
	parityRows        = 4
)

// gfCombine is the XOR over the held columns of each column scaled by its coefficient
// in parity row row. A nil column is erased and contributes nothing.
func gfCombine(columns [][]byte, row, size int) []byte {
	out := make([]byte, size)
	for column, block := range columns {
		if block != nil {
			xorInto(out, gfScale(block, gfCoefficient(row, column)))
		}
	}
	return out
}

// solveColumns solves the erased columns of one stripe from the held parity rows.
func solveColumns(columns, parity [][]byte, size int) map[int][]byte {
	var missing []int
	for column, block := range columns {
		if block == nil {
			missing = append(missing, column)
		}
	}
	type equation struct {
		row []byte
		rhs []byte
	}
	var equations []equation
	for row, block := range parity {
		if len(equations) == len(missing) {
			break
		}
		if block == nil {
			continue
		}
		coefficients := make([]byte, len(missing))
		for index, column := range missing {
			coefficients[index] = gfCoefficient(row, column)
		}
		rhs := slices.Clone(block)
		xorInto(rhs, gfCombine(columns, row, size))
		equations = append(equations, equation{coefficients, rhs})
	}
	for column := range equations {
		factor := gfInverse(equations[column].row[column])
		row := make([]byte, len(missing))
		for index, value := range equations[column].row {
			row[index] = gfMultiply(value, factor)
		}
		rhs := gfScale(equations[column].rhs, factor)
		equations[column] = equation{row, rhs}
		for other := range equations {
			if other == column {
				continue
			}
			factor := equations[other].row[column]
			updated := make([]byte, len(missing))
			for index, value := range equations[other].row {
				updated[index] = value ^ gfMultiply(row[index], factor)
			}
			next := slices.Clone(equations[other].rhs)
			xorInto(next, gfScale(rhs, factor))
			equations[other] = equation{updated, next}
		}
	}
	out := make(map[int][]byte, len(missing))
	for index, column := range missing {
		out[column] = equations[index].rhs
	}
	return out
}

// solveShards solves every erased shard, or reports false when a stripe has more than
// four erased shards.
func solveShards(covered, parity []byte, size int, badData, badParity map[int]bool) (data, rows map[int][]byte, ok bool) {
	depth := len(parity) / (size * parityRows)
	counts := make([]int, depth)
	for index := range badData {
		counts[index%depth]++
	}
	for index := range badParity {
		counts[index/parityRows]++
	}
	if slices.Max(counts) > parityRows {
		return nil, nil, false
	}
	data, rows = map[int][]byte{}, map[int][]byte{}
	dataCount := (len(covered) + size - 1) / size
	for stripe, count := range counts {
		if count == 0 {
			continue
		}
		var indices []int
		var columns [][]byte
		for index := stripe; index < dataCount; index += depth {
			indices = append(indices, index)
			if badData[index] {
				columns = append(columns, nil)
				continue
			}
			shard := make([]byte, size)
			copy(shard, covered[index*size:min((index+1)*size, len(covered))])
			columns = append(columns, shard)
		}
		first := stripe * parityRows
		blocks := make([][]byte, parityRows)
		for row := range blocks {
			if !badParity[first+row] {
				blocks[row] = parity[(first+row)*size : (first+row+1)*size]
			}
		}
		for column, shard := range solveColumns(columns, blocks, size) {
			columns[column] = shard
			data[indices[column]] = shard
		}
		for row, block := range blocks {
			if block == nil {
				rows[first+row] = gfCombine(columns, row, size)
			}
		}
	}
	return data, rows, true
}

// parityPatch replaces the bytes of the input from offset on.
type parityPatch struct {
	offset int
	data   []byte
}

// parityRepair is a candidate reconstruction of the shards one parity frame covers.
type parityRepair struct {
	position    int
	count       int
	digestsHold bool
	data        []parityPatch
	parity      []parityPatch
}

// solveSpan reconstructs the erased shards of a span (P5 section 7.2).
func (s *parityStream) solveSpan(span *paritySpan, failures shardFailures, covered []byte, position, parityEnd int) *parityRepair {
	size := span.layout.shardLength
	solvedData, solvedParity, ok := solveShards(covered, span.parity, size, failures.data, failures.parity)
	if !ok {
		return nil
	}
	repair := &parityRepair{position: position, digestsHold: true,
		count: len(solvedData) - len(failures.unexplained) + len(solvedParity)}
	for index, shard := range solvedData {
		repair.digestsHold = repair.digestsHold && bytes.Equal(parityShardDigest(shard), span.dataDigests[index])
		if failures.unexplained[index] {
			continue
		}
		start := span.first + index*size
		end := min(start+size, span.end)
		for part := sort.SearchInts(s.starts, start+1) - 1; part < sort.SearchInts(s.starts, end); part++ {
			partStart := s.starts[part]
			left, right := max(start, partStart), min(end, partStart+len(s.parts[part]))
			repair.data = append(repair.data, parityPatch{s.offsets[part] + left - partStart, shard[left-start : right-start]})
		}
	}
	for row, shard := range solvedParity {
		repair.digestsHold = repair.digestsHold && bytes.Equal(parityShardDigest(shard), span.parityDigests[row])
		repair.parity = append(repair.parity, parityPatch{parityEnd - len(span.parity) + row*size, shard})
	}
	return repair
}

// recheckFrame decodes the repaired frame at cursor and requires its stored check and
// its payload to hold, without charging the read.
func (b *resultBuild) recheckFrame(index int, item []byte, predecessor Digest) (*frameFields, bool) {
	s := b.wire.Segments[index]
	s.scoped, s.scope, s.ordinary = false, nil, nil
	fields := decodeFrame(item, s.Opener.Registry, b.capacity.RegistryVersion, b.capacity.StoredBytesPerFrame)
	if !envelopeHolds(&fields.Frame) {
		return nil, false
	}
	fields.checkLink(predecessor, nil)
	if fields.ComputedID == nil || fields.StoredID == nil || *fields.ComputedID != *fields.StoredID {
		return nil, false
	}
	budget := payloadBudget{capacity: b.capacity, marks: b.inputs.Marks}
	payload := budget.check(&fields, &s)
	if fields.storage.tag != 1 && (fields.StoredMatches == nil || !*fields.StoredMatches) {
		return nil, false
	}
	if payload.State != Verified && !(fields.storage.tag == 2 && payload.State == Unchecked) {
		return nil, false
	}
	return &fields, true
}

// walkRun walks the repaired items from cursor to the next boundary the input also has.
func (b *resultBuild) walkRun(index, cursor int, source, working []byte, boundaries map[int]bool, openerEnd int, predecessor Digest) (end int, holds bool, last *Digest) {
	for {
		next, reason := itemEnd(working, cursor)
		if reason != "" {
			return cursor, false, nil
		}
		if cursor == 0 {
			if next != openerEnd || !bytes.Equal(working[:next], source[:next]) {
				return next, false, nil
			}
		} else {
			if next-cursor < 2 || working[cursor] != 0x8b || working[cursor+1] != 0x02 {
				return next, false, nil
			}
			fields, ok := b.recheckFrame(index, working[cursor:next], predecessor)
			if !ok {
				return next, false, nil
			}
			if !fields.Transparent {
				id := *fields.StoredID
				last, predecessor = &id, id
			}
		}
		if boundaries[next] {
			return next, true, last
		}
		cursor = next
	}
}

// rejectedSpans checks the candidate copy once and propagates any failed run to its
// dependents (P5 section 7.2). It returns the positions of the parity frames whose
// repair does not hold.
func (b *resultBuild) rejectedSpans(index int, repairs []*parityRepair) map[int]bool {
	s := b.wire.Segments[index]
	rejected := map[int]bool{}
	hasData := false
	for _, repair := range repairs {
		if !repair.digestsHold {
			rejected[repair.position] = true
		}
		hasData = hasData || len(repair.data) > 0
	}
	if !hasData {
		return rejected
	}
	first, end := s.Items[0].Offset, s.Items[len(s.Items)-1].End
	source := b.wire.data[first:end]
	working := slices.Clone(source)
	starts := make([]int, len(s.Items))
	for i, item := range s.Items {
		starts[i] = item.Offset - first
	}
	touched := map[int]map[int]bool{}
	for _, repair := range repairs {
		for _, patch := range repair.data {
			copy(working[patch.offset-first:], patch.data)
			at := sort.SearchInts(starts, patch.offset-first+1) - 1
			if touched[at] == nil {
				touched[at] = map[int]bool{}
			}
			touched[at][repair.position] = true
		}
		for _, patch := range repair.parity {
			copy(working[patch.offset-first:], patch.data)
		}
	}
	boundaries := map[int]bool{len(working): true}
	for _, start := range starts {
		boundaries[start] = true
	}
	predecessor := *s.Opener.ID
	openerEnd := s.Items[0].End - first
	runCount, coveredUntil := 0, 0
	predecessorRun := -1
	failedSince := false
	runsBySpan := map[int]map[int]bool{}
	dependents := map[int]map[int]bool{}
	add := func(m map[int]map[int]bool, key, value int) {
		if m[key] == nil {
			m[key] = map[int]bool{}
		}
		m[key][value] = true
	}
	for position, cursor := range starts {
		if position < coveredUntil {
			continue
		}
		if touched[position] == nil {
			if frame := s.Items[position].Frame; frame != nil && frame.EffectiveID != nil {
				predecessor, predecessorRun, failedSince = *frame.EffectiveID, -1, false
			}
			continue
		}
		examinedEnd, holds, last := b.walkRun(index, cursor, source, working, boundaries, openerEnd, predecessor)
		coveredUntil = sort.SearchInts(starts[position+1:], examinedEnd) + position + 1
		participants := map[int]bool{}
		for at := position; at < coveredUntil; at++ {
			for span := range touched[at] {
				participants[span] = true
			}
		}
		run := runCount
		runCount++
		for span := range participants {
			add(runsBySpan, span, run)
			add(dependents, run, span)
			if predecessorRun >= 0 {
				add(dependents, predecessorRun, span)
			}
		}
		if !holds || failedSince {
			for span := range participants {
				rejected[span] = true
			}
		}
		if !holds {
			failedSince = true
		} else if last != nil {
			predecessor, predecessorRun, failedSince = *last, run, false
		}
	}
	pending := make([]int, 0, len(rejected))
	for span := range rejected {
		pending = append(pending, span)
	}
	for len(pending) > 0 {
		span := pending[0]
		pending = pending[1:]
		for run := range runsBySpan[span] {
			for dependent := range dependents[run] {
				if !rejected[dependent] {
					rejected[dependent] = true
					pending = append(pending, dependent)
				}
			}
			delete(dependents, run)
		}
	}
	return rejected
}
