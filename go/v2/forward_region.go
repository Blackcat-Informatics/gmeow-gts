// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"

	"github.com/zeebo/blake3"
)

var resyncPattern = append([]byte{0x8b, 5, 2, 0x50}, resyncMarker[:]...)

// A region of permanently undelimitable bytes is scanned as it arrives. The
// matcher reads each prefix octet once. Only actual marker matches start a
// candidate walk, and each walk ends within resync_max bytes of its own start.
type forwardRegion struct {
	start   uint64
	prefix  []byte
	before  *wireObservation
	past    *blake3.Hasher
	matched int
	active  []regionCandidate
	refusal *ResyncRefusal
}

type regionCandidate struct {
	offset int
	placed bool
	walk   itemFramer
}

func (r *ForwardReader) beginRegion(batch *forwardBatch) error {
	if r.failPending(r.wire.prefix) {
		run := r.run
		run.region, run.witnessDone = true, true
		run.lastBoundary = run.at
		run.remaining--
		return r.finishIfReady(batch)
	}
	if p := r.segment.links.pending; p != nil && p.framing.link == Linked {
		r.segment.links.witness(nil)
		if err := r.release(p.item, false, batch); err != nil {
			return err
		}
	}
	r.wire.input.count++ // one irrecoverable region is one delimited item
	region := &forwardRegion{start: r.wire.input.start, past: r.pastAtStart}
	r.region = region
	r.terminal, r.terminalAt = UndelimitableInput, region.start
	region.prefix = r.wire.prefix
	if prev := r.previous; prev != nil && !prev.healed && prev.keptWhole() {
		region.before = prev
	}
	r.wire.prefix = nil
	if r.wire.input.count == r.wire.input.limit || r.wire.input.at-region.start > r.wire.prefixLimit {
		region.active = nil
		return nil
	}
	if before := region.before; before != nil {
		first := max(int(before.start)+1, r.scanner.scannedEnd)
		if first < int(before.end) {
			item, ended := region.scan(r, first, before.prefix[first-int(before.start):])
			if item != nil {
				return r.recoverRegion(region, *item, ended, batch)
			}
		}
	}
	item, ended := region.scan(r, int(region.start), region.prefix)
	if item != nil {
		return r.recoverRegion(region, *item, ended, batch)
	}
	return r.regionRefusal(region, batch)
}

func (r *ForwardReader) regionRefusal(region *forwardRegion, batch *forwardBatch) error {
	if refusal := region.refusal; refusal != nil {
		pos := r.segment.decisions.position
		if r.segment.links.pending != nil {
			pos++ // The frame before the region is not released yet.
		}
		if uint64(refusal.Offset) < region.start {
			pos--
		}
		if r.ordinal >= 0 {
			closeAt := region.start
			batch.events = append(batch.events, forwardEvent{closeAt: &closeAt})
			batch.at = region.start
		}
		batch.events = append(batch.events, forwardEvent{note: refusedCandidate(refusal, max(0, pos)), fileNote: r.ordinal < 0})
		region.refusal = nil
	}
	return nil
}

func (r *ForwardReader) advanceRegion(data []byte, batch *forwardBatch) (int, bool, error) {
	region := r.region
	start := r.wire.input.at
	n := len(data)
	if r.wire.input.count < r.wire.input.limit && start-region.start < r.wire.prefixLimit {
		n = int(min(uint64(n), r.wire.prefixLimit-(start-region.start)))
		region.prefix = keepPrefix(region.prefix, data[:n], r.wire.prefixLimit)
		if segment, end := region.scan(r, int(start), data[:n]); segment != nil {
			n = end - int(start)
			region.prefix = region.prefix[:uint64(end)-region.start]
			if r.past != nil {
				_, _ = r.past.Write(data[:n])
			}
			r.wire.input.at = uint64(end)
			batch.at = uint64(end)
			return n, true, r.recoverRegion(region, *segment, end, batch)
		}
	} else {
		region.active = nil
	}
	if r.past != nil {
		_, _ = r.past.Write(data[:n])
	}
	r.wire.input.at += uint64(n)
	batch.at = r.wire.input.at
	// The refusal is read before regionRefusal clears it: Go leaves the order of a
	// plain operand against a call unspecified, and a late read reports no refusal.
	refused := region.refusal != nil
	return n, refused, r.regionRefusal(region, batch)
}

func (g *forwardRegion) parts() []scanPart {
	var parts []scanPart
	if g.before != nil {
		parts = append(parts, scanPart{int(g.before.start), g.before.prefix})
	}
	return append(parts, scanPart{int(g.start), g.prefix})
}

func (g *forwardRegion) scan(r *ForwardReader, from int, data []byte) (*Segment, int) {
	if r.segment.decisions.content.crypto.payloads.exhausted {
		return nil, 0
	}
	parts := g.parts()
	var scratch [resyncMax]byte
	for len(data) > 0 {
		if g.matched == 0 && len(g.active) == 0 {
			first := bytes.IndexByte(data, resyncPattern[0])
			if first < 0 {
				break
			}
			from += first
			data = data[first:]
		}
		at, octet := from, data[:1]
		from++
		data = data[1:]
		live := g.active[:0]
		for _, c := range g.active {
			length := at + 1 - c.offset
			_, framing := c.walk.advance(octet, 0)
			if !c.placed {
				prefix := candidateBytes(parts, c.offset, min(length, resyncPrefixMax), scratch[:])
				if resyncClaimsPlace(prefix, c.offset) {
					why, count := r.segment.decisions.content.crypto.payloads.charge(resyncMax)
					if why != "" {
						g.refusal = &ResyncRefusal{Offset: c.offset, Length: resyncMax, Count: count}
						g.active = nil
						return nil, 0
					}
					c.placed = true
					r.scanner.scannedEnd = max(r.scanner.scannedEnd, c.offset+1)
				} else if length >= resyncPrefixMax {
					continue
				}
			}
			if c.placed && framing == "" {
				body := candidateBytes(parts, c.offset, length, scratch[:])
				op, why := readOpener(body, c.offset, true, 1)
				if why == "" && op.ID != nil && bytes.Equal(op.ID[:], body[len(body)-32:]) {
					return &Segment{Opener: op, Head: op.ID, End: at + 1, Scanned: true, Items: []Item{{Kind: ResyncItem, Offset: c.offset, End: at + 1}}}, at + 1
				}
			}
			if framing == TornTail && length < resyncMax {
				live = append(live, c)
			}
		}
		g.active = live
		switch octet[0] {
		case resyncPattern[g.matched]:
			g.matched++
		case resyncPattern[0]:
			g.matched = 1
		default:
			g.matched = 0
		}
		if g.matched == len(resyncPattern) {
			off := at + 1 - g.matched
			g.matched = 0
			if off >= r.scanner.scannedEnd {
				c := regionCandidate{offset: off}
				c.walk.advance(resyncPattern, 0)
				g.active = append(g.active, c)
			}
		}
	}
	return nil, 0
}

func (r *ForwardReader) recoverRegion(region *forwardRegion, s Segment, end int, batch *forwardBatch) error {
	item := s.Items[0]
	pos := uint64(item.Offset)
	closeAt := pos
	if pos > region.start {
		_, why := itemEnd(region.prefix[:pos-region.start], 0)
		length := pos - region.start
		code := FindingTornTail
		closeAt = region.start
		if why == UndelimitableInput {
			code = FindingUndelimitableInput
			closeAt = pos
			if r.ordinal >= 0 {
				gap := Item{Kind: DamagedRegion, Offset: int(region.start), End: int(pos)}
				if err := r.release(gap, false, batch); err != nil {
					return err
				}
				batch.events = append(batch.events, forwardEvent{damaged: true})
			}
		}
		note := Finding{Code: code, Offset: uintPointer(region.start), Length: uintPointer(length)}
		batch.events = append(batch.events, forwardEvent{note: &stepFinding{note, 2}, fileNote: true})
	}
	if r.ordinal >= 0 && pos < region.start && region.before != nil {
		// The bytes between the previous item and the accepted item are a torn tail of the
		// previous segment (P1-103); the segment closes at the start of those bytes.
		closeAt = region.before.start
		note := Finding{Code: FindingTornTail, Offset: uintPointer(region.before.start), Length: uintPointer(pos - region.before.start)}
		batch.events = append(batch.events, forwardEvent{note: &stepFinding{note, 2}, fileNote: true})
	}
	if r.ordinal >= 0 {
		batch.events = append(batch.events, forwardEvent{closeAt: &closeAt})
	}
	gateStart, gatePrefix, prior := region.start, region.prefix, region.past
	if pos < region.start {
		gateStart, gatePrefix, prior = region.before.start, region.before.prefix, region.before.past
	}
	if prior != nil {
		prior = prior.Clone()
		_, _ = prior.Write(gatePrefix[:pos-gateStart])
	}
	parts := region.parts()
	body := candidateBytes(parts, item.Offset, end-item.Offset, make([]byte, end-item.Offset))
	r.region = nil
	r.accepted++
	r.dispatch, r.terminal = SecondGeneration, ""
	r.scanner.scannedEnd = max(r.scanner.scannedEnd, item.Offset+1)
	r.resetWalk(uint64(end), r.wire.input.count+1, prior)
	if r.past != nil {
		_, _ = r.past.Write(body)
	}
	if err := r.open(&wireObservation{start: pos, end: uint64(end), prefix: bytes.Clone(body), past: prior}, item, s.Opener, true, batch); err != nil {
		return err
	}
	// A candidate wholly in an already received span can precede the byte
	// that established the failure. Its suffix is walked in the new segment.
	for _, part := range parts {
		at := max(0, end-part.start)
		if at < len(part.data) {
			if err := r.replay(part.data[at:], batch); err != nil {
				return err
			}
		}
	}
	return nil
}
