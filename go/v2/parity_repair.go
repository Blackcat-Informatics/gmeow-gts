// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"sort"
)

// This file confirms the bytes that the repairs of a segment reconstruct, over the
// disjoint runs of its items, and rejects every repair that a failed run depends on
// (P5 section 7.2; python/src/gts/v2/_parity_repair.py).

// recheck requires a matching stored check before it charges the payload of a repaired
// frame to the read, and reports whether the payload holds (a compressed payload that
// capacity leaves unchecked passes).
func (b *payloadBudget) recheck(f *frameFields) bool {
	f.checkStored()
	if f.storage.tag != 1 && (f.StoredMatches == nil || !*f.StoredMatches) {
		return false
	}
	payload := b.check(f)
	return payload.State == Verified || (f.storage.tag == 2 && payload.State == Unchecked)
}

// walkRun walks the repaired items from start to the next boundary of the input that
// survives, and reports where it ended, whether every item held and the identifier of
// the last ordinary frame.
func walkRun(start int, source, working []byte, boundaries map[int]bool, openerEnd int, newer bool, predecessor Digest, budget *payloadBudget) (end int, holds bool, last *Digest) {
	cursor := start
	for {
		itemEnd, examined, reason := itemEndExamined(working, cursor)
		if reason != "" {
			return examined, false, last
		}
		if cursor == 0 {
			if itemEnd != openerEnd || !bytes.Equal(working[:itemEnd], source[:itemEnd]) {
				return itemEnd, false, nil
			}
		} else {
			if !bytes.HasPrefix(working[cursor:], []byte{0x8b, 0x02}) {
				return itemEnd, false, nil
			}
			f := decodeFrame(working[cursor:itemEnd], newer, budget.reader)
			if f.Malformed != "" {
				return itemEnd, false, nil
			}
			computed := f.computeID(predecessor)
			if computed == nil || f.StoredID == nil || *computed != *f.StoredID || !budget.recheck(&f) {
				return itemEnd, false, nil
			}
			if !f.Transparent {
				identifier := *f.StoredID
				last, predecessor = &identifier, identifier
			}
		}
		if boundaries[itemEnd] {
			return itemEnd, true, last
		}
		cursor = itemEnd
	}
}

// rejectedSpans checks the candidate copy once and propagates any failed run to the
// spans that depend on it. The result holds the positions of the rejected repairs.
func (s *Segment) rejectedSpans(data []byte, repairs []parityRepair, budget *payloadBudget) map[int]bool {
	rejected := make(map[int]bool)
	anyData := false
	for _, repair := range repairs {
		if !repair.digestsHold {
			rejected[repair.position] = true
		}
		anyData = anyData || len(repair.data) != 0
	}
	if !anyData {
		return rejected
	}
	first, last := s.Items[0].Offset, s.Items[len(s.Items)-1].End
	source := data[first:last]
	working := append([]byte(nil), source...)
	starts := make([]int, len(s.Items))
	for index, item := range s.Items {
		starts[index] = item.Offset - first
	}
	touched := make(map[int]map[int]bool)
	for _, repair := range repairs {
		for _, patch := range repair.data {
			copy(working[patch.offset-first:], patch.data)
			index := bisectRight(starts, patch.offset-first) - 1
			if touched[index] == nil {
				touched[index] = make(map[int]bool)
			}
			touched[index][repair.position] = true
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
	newer := s.Opener.Registry > 1
	openerEnd := s.Items[0].End - first

	runCount, coveredUntil := 0, 0
	predecessorRun := -1
	failedSincePredecessor := false
	runsBySpan := make(map[int]map[int]bool)
	dependents := make(map[int]map[int]bool)
	add := func(m map[int]map[int]bool, key, value int) {
		if m[key] == nil {
			m[key] = make(map[int]bool)
		}
		m[key][value] = true
	}
	for index, cursor := range starts {
		if index < coveredUntil {
			continue
		}
		if touched[index] == nil {
			if frame := s.Items[index].Frame; frame != nil && frame.EffectiveID != nil {
				predecessor, predecessorRun = *frame.EffectiveID, -1
				failedSincePredecessor = false
			}
			continue
		}
		examinedEnd, holds, lastOrdinary := walkRun(cursor, source, working, boundaries, openerEnd, newer, predecessor, budget)
		coveredUntil = index + 1 + sort.SearchInts(starts[index+1:], examinedEnd)
		participants := make(map[int]bool)
		for position := index; position < coveredUntil; position++ {
			for span := range touched[position] {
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
		if !holds || failedSincePredecessor {
			for span := range participants {
				rejected[span] = true
			}
		}
		if !holds {
			failedSincePredecessor = true
		} else if lastOrdinary != nil {
			predecessor, predecessorRun = *lastOrdinary, run
			failedSincePredecessor = false
		}
	}
	pending := make([]int, 0, len(rejected))
	for span := range rejected {
		pending = append(pending, span)
	}
	for len(pending) != 0 {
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
