// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

const resyncPrefixMax = 104

// ResyncRefusal records the first scanned opener refused by the read budget.
type ResyncRefusal struct {
	Position int
	Offset   int
	Length   int
	Count    uint64
}

type resyncScanner struct {
	data       []byte
	scannedEnd int
}

type scanPart struct {
	start int
	data  []byte
}

func (s *resyncScanner) scan(start, end int, budget *payloadBudget) (*Segment, *ResyncRefusal) {
	return s.scanParts(start, end, []scanPart{{0, s.data}}, budget)
}

// candidateBytes borrows one contiguous retained span where possible. A
// candidate spanning adjacent items fits in the fixed resync scratch buffer.
func candidateBytes(parts []scanPart, start, limit int, scratch []byte) []byte {
	n := 0
	for _, part := range parts {
		at := start + n - part.start
		if at < 0 {
			break
		}
		if at >= len(part.data) {
			continue
		}
		count := min(limit-n, len(part.data)-at)
		piece := part.data[at : at+count]
		if n == 0 && (count == limit || len(parts) == 1) {
			return piece
		}
		n += copy(scratch[n:], piece)
		if n == limit {
			break
		}
	}
	return scratch[:n]
}

func (s *resyncScanner) scanParts(start, end int, parts []scanPart, budget *payloadBudget) (*Segment, *ResyncRefusal) {
	if budget.exhausted {
		return nil, nil
	}
	var scratch []byte
	if len(parts) > 1 {
		scratch = make([]byte, resyncMax)
	}
	for i, part := range parts {
		from := max(start, s.scannedEnd, part.start) - part.start
		to := min(end-part.start, len(part.data))
		for from < to {
			index := bytes.IndexByte(part.data[from:to], 0x8b)
			if index < 0 {
				break
			}
			from += index + 1
			offset := part.start + from - 1
			prefix := candidateBytes(parts[i:], offset, resyncPrefixMax, scratch)
			if !resyncClaimsPlace(prefix, offset) {
				continue
			}
			if reason, count := budget.charge(resyncMax); reason != "" {
				return nil, &ResyncRefusal{Offset: offset, Length: resyncMax, Count: count}
			}
			source := candidateBytes(parts[i:], offset, resyncMax, scratch)
			size, reason := itemEnd(source, 0)
			if reason != "" {
				continue
			}
			opener, reason := readOpener(source[:size], offset, true, 1)
			if reason == "" && opener.ID != nil && bytes.Equal(opener.ID[:], source[size-32:size]) {
				s.scannedEnd = offset + 1
				return &Segment{Opener: opener, Head: opener.ID, framing: opener.framing, End: offset + size, Scanned: true,
					Items: []Item{{Kind: ResyncItem, Offset: offset, End: offset + size}}}, nil
			}
		}
	}
	s.scannedEnd = max(s.scannedEnd, end)
	return nil, nil
}

type boundary struct {
	offset, end int
	reason      Reason
	// refusedAt is the offset of the first byte of the refused item when the
	// reason is NestingDepth.
	refusedAt int
}

func (b boundary) stopOffset() int {
	if b.reason == NestingDepth {
		return b.refusedAt
	}
	return b.offset
}

type itemWalk struct {
	data   []byte
	offset int
	count  uint64
	limit  uint64
	// depthLimit is zero when no nesting bound applies.
	depthLimit int
	// examined follows offset while a recovery lookahead ends inside an item.
	examined int
	framer   itemFramer
	held     []boundary
}

func (w *itemWalk) delimit(limit int) (boundary, bool) {
	offset := w.offset
	if offset >= limit || w.count == w.limit {
		return boundary{}, false
	}
	if w.examined >= limit {
		return boundary{}, false
	}
	n, reason := w.framer.advance(w.data[w.examined:limit], w.depthLimit)
	w.examined += n
	if reason == TornTail && limit < len(w.data) {
		return boundary{}, false
	}
	end, refusedAt := w.examined, 0
	if reason == NestingDepth {
		refusedAt = end - 1
	}
	if reason != "" {
		end = len(w.data)
	}
	// An incomplete item is no item, and a reader does not count the item that it refuses for
	// its depth (P1 section 6.3a, STOP RULE).
	if reason != TornTail && reason != NestingDepth {
		w.count++
	}
	w.offset, w.examined = end, end
	w.framer = itemFramer{}
	return boundary{offset, end, reason, refusedAt}, true
}

func (w *itemWalk) take() (boundary, bool) {
	if len(w.held) != 0 {
		first := w.held[0]
		w.held = w.held[1:]
		return first, true
	}
	return w.delimit(len(w.data))
}

func (w *itemWalk) peek() (boundary, bool) {
	if len(w.held) == 0 {
		next, ok := w.delimit(len(w.data))
		if !ok {
			return boundary{}, false
		}
		w.held = append(w.held, next)
	}
	return w.held[0], true
}

// scanRefusal is a candidate of the recovery scan whose charge the total decoded
// length refused: a resync candidate, or a parity candidate when parity is set.
type scanRefusal struct {
	ResyncRefusal
	parity bool
}

// parityResumption is the parity candidate at which reading resumes.
type parityResumption struct {
	offset int
	anchor Digest
}

// recover scans for the first candidate that passes after the lost item failed (P5
// section 7.2, step 6). It returns the segment that an accepted resync item opens, or
// the parity candidate at which the segment continues, or the first refused charge.
// Parity candidates are tested only when parity, the segment being read, is given.
func (w *itemWalk) recover(s *resyncScanner, start int, failed boundary, budget *payloadBudget, parity *Segment) (*Segment, *parityResumption, *scanRefusal) {
	if failed.reason == "" {
		w.peek()
		limit := failed.end + min(len(w.data)-failed.end, resyncMax)
		for next, ok := w.delimit(limit); ok; next, ok = w.delimit(limit) {
			w.held = append(w.held, next)
		}
	}
	if w.count == w.limit {
		return nil, nil, nil
	}
	if failed.reason == TornTail && w.limit-w.count < 2 {
		// The damaged region before a parity candidate and the candidate count one item each,
		// so its acceptance would pass the limit (P1 section 6.7, THE ORDER, 4).
		parity = nil
	}
	segment, resumed, refusal := w.scanBoth(s, start, failed, budget, parity)
	switch {
	case segment != nil:
		w.count++
		w.offset, w.examined = segment.End, segment.End
		w.framer = itemFramer{}
		w.held = w.held[:0]
	case resumed != nil:
		// An incomplete item was not counted; the damaged region counts as one item.
		if failed.reason == TornTail {
			w.count++
		}
		w.offset, w.examined = resumed.offset, resumed.offset
		w.framer = itemFramer{}
		w.held = w.held[:0]
	}
	return segment, resumed, refusal
}

// scanBoth tests the candidates of both kinds in one pass in ascending offset: the
// resync candidates over their own run from start, the parity candidates from the
// first byte that cannot be delimited. The first that passes decides, or the first
// refusal by the total decoded length.
func (w *itemWalk) scanBoth(s *resyncScanner, start int, failed boundary, budget *payloadBudget, parity *Segment) (*Segment, *parityResumption, *scanRefusal) {
	resyncFrom, parityFrom := start, failed.offset
	for {
		found := -1
		if parity != nil {
			found = nextParityPrefix(w.data, parityFrom)
		}
		bound := failed.end
		if found >= 0 {
			bound = found
		}
		segment, refusal := s.scan(resyncFrom, bound, budget)
		if segment != nil {
			return segment, nil, nil
		}
		if refusal != nil {
			return nil, nil, &scanRefusal{ResyncRefusal: *refusal}
		}
		resyncFrom = max(resyncFrom, bound)
		if found < 0 {
			return nil, nil, nil
		}
		anchor, refused := parity.testParityCandidate(w.data, found, budget)
		switch {
		case anchor != nil:
			return nil, &parityResumption{offset: found, anchor: *anchor}, nil
		case refused != nil:
			return nil, nil, &scanRefusal{ResyncRefusal: *refused, parity: true}
		}
		parityFrom = found + 1
	}
}

func resyncClaimsPlace(prefix []byte, offset int) bool {
	if len(prefix) < 20 || !bytes.HasPrefix(prefix, []byte{0x8b, 5, 2, 0x50}) ||
		!bytes.Equal(prefix[4:20], resyncMarker[:]) {
		return false
	}
	// Walk just the five fields through the claim of place before charging.
	end := 20
	for range 5 {
		next, reason := itemEnd(prefix, end)
		if reason != "" {
			return false
		}
		end = next
	}
	values := itemValues{remaining: prefix[20:end]}
	var opener Opener
	digestLen, reason := readOpenerMetadata(&opener, &values, end, true, 1)
	if reason != "" || digestLen != 32 {
		return false
	}
	claimed, reason := uintValue(values.remaining)
	return reason == "" && claimed == uint64(offset)
}
