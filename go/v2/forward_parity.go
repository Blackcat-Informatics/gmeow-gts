// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"maps"
	"slices"
	"sort"
)

// This file runs R8 PARITY and R10 UNPROTECTED TAIL under forward access (P7 section 3.7,
// STEPS BY ACCESS; section 3.8, THE MEMORY OF A FORWARD READER; P7-59). The bytes of the
// stream of a segment are committed at each item boundary; each parity frame is judged at
// its arrival against the span state that the items before it left.

// parityHeldOctets is the length below which the bytes of an open span are held. From it on
// the shard length of a span is 4096 and only the shard digests are kept.
const parityHeldOctets = 262144

// parityShardOctets is the shard length of every span of at least parityHeldOctets bytes.
const parityShardOctets = 4096

// spanAccumulator is the state of one span of the stream.
type spanAccumulator struct {
	first, length int
	held          []byte
	digests       [][]byte
	shard         []byte
	// lost is true when bytes of the span did not reach the reader, or when an item of
	// more than stored_bytes_per_frame bytes reaches the end of the span: its digests are
	// not kept and its parity frame is not used.
	lost bool
}

func (a *spanAccumulator) write(p []byte) {
	a.length += len(p)
	if a.lost {
		return
	}
	if a.digests == nil && len(a.held)+len(p) < parityHeldOctets {
		a.held = append(a.held, p...)
		return
	}
	if a.digests == nil {
		held := a.held
		a.held = nil
		a.digests = make([][]byte, 0, paritySpanOctets/parityShardOctets)
		a.shardWrite(held)
	}
	a.shardWrite(p)
}

func (a *spanAccumulator) shardWrite(p []byte) {
	for len(p) > 0 {
		n := min(parityShardOctets-len(a.shard), len(p))
		a.shard = append(a.shard, p[:n]...)
		p = p[n:]
		if len(a.shard) == parityShardOctets {
			a.digests = append(a.digests, parityShardDigest(a.shard))
			a.shard = a.shard[:0]
		}
	}
}

func (a spanAccumulator) clone() spanAccumulator {
	a.held = slices.Clone(a.held)
	a.digests = slices.Clone(a.digests)
	a.shard = slices.Clone(a.shard)
	return a
}

// dataDigests returns the digest of each data shard of the span under layout, the last
// shard padded with zeros (P5, "Shards, stripes and parity shards").
func (a *spanAccumulator) dataDigests(layout parityLayout) [][]byte {
	if a.digests == nil {
		out := make([][]byte, layout.dataShards)
		for index := range out {
			shard := make([]byte, layout.shardLength)
			if offset := index * layout.shardLength; offset < len(a.held) {
				copy(shard, a.held[offset:])
			}
			out[index] = parityShardDigest(shard)
		}
		return out
	}
	out := slices.Clone(a.digests)
	if len(a.shard) > 0 {
		shard := make([]byte, parityShardOctets)
		copy(shard, a.shard)
		out = append(out, parityShardDigest(shard))
	}
	return out
}

// parityStreamState is the open span and the waiting spans of the stream, with its length.
type parityStreamState struct {
	open    spanAccumulator
	waiting []spanAccumulator
	end     int
}

// write appends bytes of an item to the stream. A span that they complete waits for its
// parity frame.
func (s *parityStreamState) write(p []byte) {
	for len(p) > 0 {
		n := min(paritySpanOctets-s.open.length, len(p))
		s.open.write(p[:n])
		s.end += n
		p = p[n:]
		s.roll()
	}
}

// skip appends n bytes that did not reach the reader; every span that they touch is lost.
func (s *parityStreamState) skip(n int) {
	for n > 0 {
		step := min(paritySpanOctets-s.open.length, n)
		s.open.lost = true
		s.open.held, s.open.digests, s.open.shard = nil, nil, nil
		s.open.length += step
		s.end += step
		n -= step
		s.roll()
	}
}

func (s *parityStreamState) roll() {
	if s.open.length == paritySpanOctets {
		s.waiting = append(s.waiting, s.open)
		s.open = spanAccumulator{first: s.end}
	}
}

func (s parityStreamState) clone() parityStreamState {
	s.open = s.open.clone()
	s.waiting = slices.Clone(s.waiting)
	return s
}

// span returns the kept state of the span first to end, or nil.
func (s *parityStreamState) span(first, end int) *spanAccumulator {
	for i := range s.waiting {
		if w := &s.waiting[i]; w.first == first && first+paritySpanOctets == end && !w.lost {
			return w
		}
	}
	if s.open.first == first && s.open.length == end-first && !s.open.lost {
		return &s.open
	}
	return nil
}

// parityCommitted is an item whose bytes the stream holds and whose release is awaited.
type parityCommitted struct {
	offset, start, end int
	included           bool
}

// parityPlace is the span that a parity frame not reported parity_damaged names.
type parityPlace struct{ first, end uint64 }

// paritySnapshot is the stream as a parity frame found it at its boundary.
type paritySnapshot struct {
	state parityStreamState
	last  int
	raw   []byte
}

// forwardParity is the parity state of the current segment of a forward read.
type forwardParity struct {
	active       bool
	capacity     uint64
	reader       uint64
	prefixLimit  uint64
	state        parityStreamState
	committedEnd uint64
	last         int
	// starts and offsets map each included item from its start in the stream to its
	// offset in the input, for the offset of the unprotected tail.
	starts, offsets []int
	headerLength    int
	committed       []parityCommitted
	failedStarts    []int
	failedEnd       []int
	firstOrdinary   int
	ordinaryPasses  bool
	judge           parityJudge
	predecessor     Digest
	snapshots       map[int]paritySnapshot
	places          map[int]parityPlace
	judgedAny       bool
	protectedEnd    int
	reported        *Finding

	// The item in progress: its bytes up to the kept prefix and, past it, the stream
	// as it stands with the item included, beside the stream without it.
	itemStart uint64
	buffer    []byte
	fork      *parityStreamState
	forkStart uint64
}

func newForwardParity(capacity ReadCapacity, prefixLimit uint64) *forwardParity {
	return &forwardParity{capacity: capacity.StoredBytesPerFrame, reader: capacity.RegistryVersion, prefixLimit: prefixLimit, last: -1, firstOrdinary: -1}
}

// clone returns an independent copy for a projection of the reader.
func (p *forwardParity) clone() *forwardParity {
	c := *p
	c.state = p.state.clone()
	c.starts, c.offsets = slices.Clone(p.starts), slices.Clone(p.offsets)
	c.committed = slices.Clone(p.committed)
	c.failedStarts, c.failedEnd = slices.Clone(p.failedStarts), slices.Clone(p.failedEnd)
	c.judge.starts = maps.Clone(p.judge.starts)
	c.snapshots = maps.Clone(p.snapshots)
	c.places = maps.Clone(p.places)
	c.buffer = slices.Clone(p.buffer)
	if p.fork != nil {
		fork := p.fork.clone()
		c.fork = &fork
	}
	return &c
}

// open starts the state of a segment at its opener. Parity is judged only in a segment
// whose opener is readable and has links.
func (p *forwardParity) open(o *wireObservation, item Item, op Opener) {
	*p = forwardParity{capacity: p.capacity, reader: p.reader, prefixLimit: p.prefixLimit, last: -1, firstOrdinary: -1}
	s := Segment{Opener: op, Items: []Item{item}}
	if op.ID == nil || s.headerOutcome() != openerReadable {
		return
	}
	p.active = true
	p.judge = parityJudge{root: op.ID, newer: newerSegment(op.Registry, p.reader), starts: map[uint64]bool{}}
	p.predecessor = *op.ID
	p.snapshots = map[int]paritySnapshot{}
	p.places = map[int]parityPlace{}
	p.commit(o, true, false)
	p.headerLength = p.state.end
}

// feed receives bytes of the item that starts at start as they arrive.
func (p *forwardParity) feed(start uint64, data []byte) {
	if !p.active {
		return
	}
	if start != p.itemStart {
		p.itemStart, p.buffer, p.fork = start, nil, nil
	}
	if p.fork != nil {
		p.fork.write(data)
		return
	}
	if uint64(len(p.buffer)+len(data)) <= p.prefixLimit {
		p.buffer = append(p.buffer, data...)
		return
	}
	// The item outgrows its kept prefix before its boundary decides whether it is in the
	// stream. Keep the stream before it for the excluded case and advance a second state
	// with its bytes for the included case (P7 section 3.8, SPAN STATE).
	fork := p.state.clone()
	fork.waiting = nil
	fork.write(p.buffer)
	fork.write(data)
	p.fork, p.forkStart, p.buffer = &fork, start, nil
}

// commit adds the item of o to the stream when it is included: every item but a
// transparent frame, an offsets item or a locator. parity is true for a frame of type
// parity, whose snapshot of the stream before it is kept for its judgement.
func (p *forwardParity) commit(o *wireObservation, included, parity bool) {
	if !p.active || o.start < p.committedEnd {
		return
	}
	p.committedEnd = o.end
	if parity {
		p.snapshots[int(o.start)] = paritySnapshot{state: p.state.clone(), last: p.last, raw: slices.Clone(o.prefix)}
	}
	start := p.state.end
	forked := p.fork != nil && p.forkStart == o.start
	switch {
	case !included:
	case forked:
		p.state = *p.fork
	case o.keptWhole():
		p.state.waiting = nil
		p.state.write(o.prefix)
	default:
		p.state.waiting = nil
		p.state.skip(int(o.end - o.start))
	}
	p.fork, p.buffer = nil, nil
	if included {
		if o.end-o.start > p.capacity {
			// No digest is kept for a span whose end an item of more than
			// stored_bytes_per_frame bytes reaches (STEPS BY ACCESS, R8).
			p.state.waiting = nil
		}
		p.last = start
		p.starts = append(p.starts, start)
		p.offsets = append(p.offsets, int(o.start))
	}
	p.committed = append(p.committed, parityCommitted{offset: int(o.start), start: start, end: p.state.end, included: included})
}

// release records whether the item at position passes and judges a parity frame. It
// returns the findings of a parity frame and the range of the item in the stream.
func (p *forwardParity) release(item Item, position int) ([]stepFinding, *parityCommitted) {
	if !p.active {
		return nil, nil
	}
	var entry *parityCommitted
	for len(p.committed) > 0 && p.committed[0].offset <= item.Offset {
		head := p.committed[0]
		p.committed = p.committed[1:]
		if head.offset == item.Offset {
			entry = &head
		}
	}
	frame := item.Frame
	if entry != nil && entry.included && position != 0 && !parityPasses(frame) {
		p.failedStarts = append(p.failedStarts, entry.start)
		p.failedEnd = append(p.failedEnd, entry.end)
	}
	if frame != nil && !frame.Transparent && p.firstOrdinary < 0 {
		p.firstOrdinary = position
		p.ordinaryPasses = frame.Link == Linked || frame.Link == Healed
	}
	anchor := p.predecessor
	if frame != nil && frame.EffectiveID != nil {
		p.predecessor = *frame.EffectiveID
	}
	if frame == nil || frame.Type != parityType {
		return nil, entry
	}
	snapshot, ok := p.snapshots[item.Offset]
	delete(p.snapshots, item.Offset)
	if !ok {
		return nil, entry
	}
	findings := p.judgeFrame(frame, item, position, anchor, snapshot)
	damaged := slices.ContainsFunc(findings, func(f stepFinding) bool { return f.Code == FindingParityDamaged })
	if content, _, _, ok := parityItemParts(snapshot.raw, item); ok && !damaged {
		if record, ok := readParityContent(content); ok {
			p.places[position] = parityPlace{record.first, record.end}
		}
	}
	return findings, entry
}

func (p *forwardParity) judgeFrame(frame *Frame, item Item, position int, anchor Digest, snapshot paritySnapshot) []stepFinding {
	var findings []stepFinding
	span, finding := p.judge.judge(frame, item, snapshot.raw, position, anchor)
	switch {
	case span == nil && finding == nil:
		if frame.Payload.State != Verified {
			findings = append(findings, parityPayloadFinding(frame, item, position))
		}
		return findings
	case finding != nil:
		p.judgedAny = true
		return append(findings, *finding)
	}
	p.judgedAny = true
	if frame.Payload.State == Damaged {
		findings = append(findings, parityFinding(FindingParityDamaged, 0, position, nil))
	}
	stream := snapshot.state
	if snapshot.last >= span.end || span.end > stream.end || (span.end-span.first < paritySpanOctets && span.end != stream.end) {
		return append(findings, parityFinding(FindingParityStale, 0, position, nil))
	}
	kept := stream.span(span.first, span.end)
	if kept == nil {
		// Judged at stages 1 and 2 only and not used (STEPS BY ACCESS, R8).
		return findings
	}
	failedStarts, failedEnd := p.failedStarts, p.failedEnd
	if p.firstOrdinary < 0 || p.firstOrdinary >= position || !p.ordinaryPasses {
		failedStarts = append([]int{0}, failedStarts...)
		failedEnd = append([]int{p.headerLength}, failedEnd...)
	}
	failures := compareShards(kept.dataDigests(span.layout), span, failedStarts, failedEnd, position, &findings)
	if !failures.stale() {
		p.protectedEnd = max(p.protectedEnd, span.end)
	}
	return findings
}

// tail is the unprotected_tail finding of the stream as it stands, or nil (R10, over the
// parity frames used).
func (p *forwardParity) tail() *Finding {
	if !p.active || !p.judgedAny || len(p.starts) == 0 {
		return nil
	}
	unprotected := max(p.protectedEnd, p.headerLength)
	if unprotected >= p.state.end {
		return nil
	}
	at := sort.SearchInts(p.starts, unprotected+1) - 1
	return &Finding{
		Code:   FindingUnprotectedTail,
		Offset: uintPointer(uint64(p.offsets[at] + unprotected - p.starts[at])),
		Length: uintPointer(uint64(p.state.end - unprotected)),
	}
}

// region adds to the stream the bytes from start to end, which cannot be delimited and end
// at an accepted resync item (P5 sections 6.3 and 7.2A). No later frame of the segment
// names them.
func (p *forwardParity) region(start, end uint64) {
	if !p.active {
		return
	}
	p.starts, p.offsets = append(p.starts, p.state.end), append(p.offsets, int(start))
	p.state.skip(int(end - start))
}

// close hands over the last tail of the current segment. An item that was not released
// is no item of the segment: an accepted resync candidate begins inside it.
func (p *forwardParity) close(batch *forwardBatch) {
	if len(p.committed) > 0 {
		p.state.end = p.committed[0].start
	}
	p.tailEvent(batch)
}

// tailEvent appends to batch the replacement of the unprotected_tail finding of the
// current segment when it changed since the last boundary.
func (p *forwardParity) tailEvent(batch *forwardBatch) {
	next := p.tail()
	if sameTail(next, p.reported) {
		return
	}
	p.reported = next
	event := forwardEvent{tail: true}
	if next != nil {
		event.note = &stepFinding{*next, wireStep[FindingUnprotectedTail]}
	}
	batch.events = append(batch.events, event)
}

func sameTail(a, b *Finding) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a.Offset == *b.Offset && *a.Length == *b.Length
}
