// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"github.com/zeebo/blake3"
	"math"
	"slices"
)

// forwardRun accounts for the physical walk between the failed item's end and
// its P1 §6.7 decision. The bytes after G can be replayed at a new alignment only when
// the decision point fits the per-item kept prefix.
type forwardRun struct {
	failed, before *wireObservation
	after          []byte
	at, horizon    uint64
	lastBoundary   uint64
	prefixLimit    uint64
	witnessDone    bool
	refused        bool // a depth refusal ended the walk
	region         bool
	remaining      uint64
	next           itemFramer
	depth          int
}

func newForwardRun(before, failed *wireObservation, remaining uint64, depth int, prefixLimit uint64) *forwardRun {
	return &forwardRun{before: before, failed: failed, at: failed.end, lastBoundary: failed.end,
		horizon: min(failed.end, math.MaxUint64-resyncMax) + resyncMax, remaining: remaining, depth: depth, prefixLimit: prefixLimit}
}

func (r *forwardRun) decided(end bool) bool {
	return end || r.refused || r.remaining == 0 || r.witnessDone && r.at >= r.horizon
}

// advance returns the input used by the run, leaving bytes after the decision
// point for the next wire step. Framing losses in held bytes count one region.
func (r *forwardRun) advance(data []byte) (int, Reason) {
	start := r.at
	for len(data) > 0 && !r.decided(false) {
		part := data
		if r.witnessDone {
			part = part[:min(uint64(len(part)), r.horizon-r.at)]
		}
		n, reason := len(part), TornTail
		if !r.region {
			n, reason = r.next.advance(part, r.depth)
		}
		r.after = keepPrefix(r.after, part[:n], r.prefixLimit)
		r.at += uint64(n)
		data = data[n:]
		switch reason {
		case NestingDepth:
			r.refused = true
			return int(r.at - start), reason
		case UndelimitableInput:
			r.region = true
			fallthrough
		case "":
			r.lastBoundary = r.at
			r.witnessDone = true
			r.remaining--
			r.next = itemFramer{}
			return int(r.at - start), ""
		}
	}
	return int(r.at - start), ""
}

// heldWitness supplies a complete witness already delimited by the healing
// step. The common item count includes it only once.
func (r *forwardRun) heldWitness(witness *wireObservation) {
	r.after = witness.prefix
	r.at, r.lastBoundary = witness.end, witness.end
	r.witnessDone = true
	r.remaining--
}

// scan refuses a run outside the kept prefix before inspecting or charging a
// candidate. The scan horizon still bounds the length of an individual opener.
func (r *forwardRun) scan(scanner *resyncScanner, budget *payloadBudget) (*Segment, *ResyncRefusal) {
	if r.remaining == 0 || !r.failed.keptWhole() || r.at-r.failed.end > r.prefixLimit {
		return nil, nil
	}
	failed := r.failed
	start := int(failed.start)
	var parts []scanPart
	if before := r.before; before != nil && before.keptWhole() {
		start = int(before.start) + 1
		parts = append(parts, scanPart{int(before.start), before.prefix})
	}
	parts = append(parts, scanPart{int(failed.start), failed.prefix}, scanPart{int(failed.end), r.after})
	return scanner.scanParts(start, int(failed.end), parts, budget)
}

// forwardRecovery retains a complete G and its withheld disposition while the
// physical walk establishes the P1 decision point. For a witness extending
// past the kept prefix, witnessCapture observes its body as it passes.
type forwardRecovery struct {
	*forwardRun
	item      Item
	opener    *Opener
	witnessed *pendingLink
	// awaits is the failed frame itself when the held item after it heals its link. It
	// takes its place as a pending frame again when the scan accepts no candidate.
	awaits         *pendingLink
	witnessCapture *wireCapture
	witness        *wireObservation
	countAtG       uint64
	torn           bool
	afterGHash     *blake3.Hasher
}

func (r *ForwardReader) startRecovery(before, failed *wireObservation, item Item, opener *Opener, witnessed *pendingLink) {
	count := r.wire.input.count
	if failed.end < r.wire.input.start {
		count--
	} // its witness was delimited by healing
	if before != nil && before.healed {
		before = nil
	}
	rec := &forwardRecovery{forwardRun: newForwardRun(before, failed, r.wire.input.limit-count, r.wire.input.depth, r.wire.prefixLimit),
		item: item, opener: opener, witnessed: witnessed, countAtG: count}
	if failed.past != nil && failed.keptWhole() {
		rec.afterGHash = failed.past.Clone()
		_, _ = rec.afterGHash.Write(failed.prefix)
	} else if failed.end == r.wire.input.start && r.past != nil {
		rec.afterGHash = r.past.Clone()
	}
	r.run = rec
}

func (r *ForwardReader) holdWitness(w *wireObservation, batch *forwardBatch) error {
	run := r.run
	run.heldWitness(w)
	if !w.keptWhole() {
		run.witness = w
	}
	return r.finishIfReady(batch)
}

func (r *ForwardReader) finishIfReady(batch *forwardBatch) error {
	if r.run != nil && r.run.decided(false) {
		return r.finishRecovery(batch)
	}
	return nil
}

func (r *ForwardReader) advanceRecovery(data []byte, batch *forwardBatch) (int, bool, error) {
	run := r.run
	// Past the kept prefix, only the original alignment can survive. Finish
	// observing that item once without retaining its remainder for replay.
	distance := run.at - run.failed.end
	if !run.witnessDone && distance < run.prefixLimit {
		data = data[:min(uint64(len(data)), run.prefixLimit-distance)]
	}
	if !run.witnessDone && distance == run.prefixLimit && run.witnessCapture == nil {
		capture := newWireCapture(r.segment.decisions.content.crypto.payloads.capacity)
		capture.prefixLimit = 0
		capture.lengths = r.lengths
		capture.input.at, capture.input.start, capture.input.count = run.failed.end, run.failed.end, run.countAtG
		run.witnessCapture = &capture
		r.captureWitness(run, run.after)
		capture.prefix, capture.prefixLimit = run.after, run.prefixLimit
	}
	n, reason := run.advance(data)
	if r.past != nil {
		_, _ = r.past.Write(data[:n])
	}
	if reason == NestingDepth {
		// The refusal ends the walk, so it also decides the run. The held bytes
		// meet the refusal again when they are read after the scan, unless the
		// refused item is longer than the kept prefix.
		beyond := run.witnessCapture != nil
		run.witnessCapture = nil
		err := r.finishRecovery(batch)
		if beyond && !r.dispatched {
			r.terminal, r.terminalAt = reason, run.at-1
		}
		batch.at = r.wire.input.start
		return n, true, err
	}
	if run.witnessCapture != nil {
		r.captureWitness(run, data[:n])
	}
	if !run.decided(false) {
		batch.at = run.at
		return n, run.at == run.lastBoundary, nil
	}
	fail := r.finishRecovery(batch)
	// The horizon can end the walk inside an item, which is no part of a segment yet.
	batch.at = r.boundaryReached()
	return n, true, fail
}

// boundaryReached is the end of the last complete item that the walk has passed.
func (r *ForwardReader) boundaryReached() uint64 {
	if r.run != nil {
		return r.run.lastBoundary
	}
	return r.wire.input.start
}

func (r *ForwardReader) captureWitness(run *forwardRecovery, part []byte) {
	predecessors := r.segment.links.predecessors()
	registry := r.segmentRegistry()
	for len(part) > 0 {
		itemStart := run.witnessCapture.input.start
		n, o, reason := run.witnessCapture.next(part, registry, predecessors)
		r.parity.feed(itemStart, part[:n])
		if reason != "" {
			return
		}
		part = part[n:]
		if o != nil {
			o.past = run.afterGHash
			run.witness = o
		}
	}
}

func (r *ForwardReader) finishRecovery(batch *forwardBatch) error {
	run := r.run
	physicalPast := r.past
	r.run = nil
	payloads := &r.segment.decisions.content.crypto.payloads
	if log := r.decisionLog; log != nil {
		log.starts = append(log.starts, forwardDecisionStart{run.failed.start, log.base + len(batch.events)})
	}
	charged, exhausted := payloads.total, payloads.exhausted
	found, refusal := run.scan(&r.scanner, payloads)
	// This scan can read past the last boundary, where the view ends, so a view
	// stands only when the scan met no candidate at all.
	if found != nil || payloads.total != charged || payloads.exhausted != exhausted {
		r.dropView()
	}
	// A first item that is an opener begins the segment that holds the refusal.
	opensFirst := r.ordinal < 0 && run.opener != nil
	if !opensFirst {
		r.reportRunRefusal(run, refusal, batch)
	}
	if run.torn && found == nil {
		return nil
	}
	if p := run.witnessed; p != nil {
		if found != nil && p.item.Frame != nil {
			p.fields.checkLink(p.before, nil)
		}
		r.segment.links.head = p.fields.EffectiveID
		if err := r.release(p.item, false, batch); err != nil {
			return err
		}
	} else if found != nil {
		r.segment.links.head = run.failed.headBefore
	}
	if found == nil {
		o := run.failed
		switch {
		case run.opener != nil:
			if err := r.open(o, run.item, *run.opener, false, batch); err != nil {
				return err
			}
			if opensFirst && refusal != nil {
				batch.events = append(batch.events, forwardEvent{note: refusedCandidate(refusal, 0)})
			}
		case run.awaits != nil:
			run.awaits.scanned, run.awaits.witnessed = true, nil
			r.segment.links.pending = run.awaits
			r.remember(o)
		case r.ordinal >= 0:
			if f := run.item.Frame; f != nil && f.EffectiveID != nil {
				r.segment.links.head = f.EffectiveID
			}
			if err := r.release(run.item, run.countAtG == r.wire.input.limit, batch); err != nil {
				return err
			}
			r.remember(o)
		default:
			// With no first opener or scanned recovery, dispatch ends this read.
			r.dispatch = NotThisFormat
			r.dispatched = true
			return nil
		}
		r.resetWalk(o.end, run.countAtG, run.afterGHash)
	} else {
		r.accepted++
		item := found.Items[0]
		pos := uint64(item.Offset)
		r.beforeScanned(run, pos, batch)
		parts := run.parts()
		body := candidateBytes(parts, item.Offset, item.End-item.Offset, make([]byte, item.End-item.Offset))
		prior := run.pastAt(pos)
		r.resetWalk(uint64(item.End), r.wire.input.limit-run.remaining+1, prior)
		if r.past != nil {
			_, _ = r.past.Write(body)
		}
		obs := &wireObservation{start: pos, end: uint64(item.End), prefix: slices.Clone(body), past: prior}
		r.dispatch = SecondGeneration
		if err := r.open(obs, item, found.Opener, true, batch); err != nil {
			return err
		}
		// All replay through G's end fits its kept prefix, including a
		// candidate beginning in the earlier physical item.
		for _, part := range parts[:len(parts)-1] {
			start := max(item.End-part.start, 0)
			if start < len(part.data) {
				if err := r.replay(part.data[start:], batch); err != nil {
					return err
				}
			}
		}
	}
	if w := run.witness; w != nil {
		r.past = physicalPast
		r.wire.input.count++
		r.wire.input.at, r.wire.input.start = w.end, w.end
		if err := r.boundary(w, batch); err != nil {
			return err
		}
		return nil
	}
	if run.witnessCapture != nil {
		// An oversized immediate item proved undelimitable. The physical
		// capture stopped on its first offending byte, beyond the kept prefix.
		r.wire = *run.witnessCapture
		r.pastAtStart, r.past = run.afterGHash, physicalPast
		return r.beginRegion(batch)
	}
	if found == nil {
		return r.resume(run, batch)
	}
	afterStart := max(0, int(r.wire.input.at)-int(run.failed.end))
	if afterStart > len(run.after) {
		return errors.New("accepted candidate exceeds recovery input")
	}
	return r.replay(run.after[afterStart:], batch)
}

// resume reads the bytes after a lost item whose scan accepted no candidate.
// The run has walked those bytes at the same alignment, so the run of the next
// lost item takes over the rest of that walk and its bytes are not walked again.
// A candidate accepted on the way moves the alignment and ends the reuse.
func (r *ForwardReader) resume(run *forwardRecovery, batch *forwardBatch) error {
	data := run.after
	walked, accepted := run.at-run.failed.end == uint64(len(data)), r.accepted
	for len(data) > 0 && (r.terminal == "" || r.region != nil) {
		started := r.run == nil
		n, _, err := r.ingest(data, batch)
		if err != nil {
			return err
		}
		data = data[n:]
		if next := r.run; next != nil && started && walked && r.accepted == accepted && len(data) > 0 && run.at <= next.horizon {
			next.inherit(run.forwardRun)
			if r.past != nil {
				_, _ = r.past.Write(data)
			}
			return r.finishIfReady(batch)
		}
	}
	return nil
}

// inherit continues the walk of earlier, which holds every byte from the end
// of its own item and passed the current boundary of this run.
func (r *forwardRun) inherit(earlier *forwardRun) {
	r.witnessDone = r.witnessDone || earlier.region || earlier.lastBoundary > r.at
	r.after = earlier.after[r.failed.end-earlier.failed.end:]
	r.at, r.lastBoundary, r.remaining = earlier.at, earlier.lastBoundary, earlier.remaining
	r.next, r.region, r.refused = earlier.next, earlier.region, earlier.refused
}

// reportRunRefusal names the item in which the refused candidate begins: the failed
// item or the one before it. A healed frame that the failed item witnessed is not
// released yet. A file without a segment has position zero.
func (r *ForwardReader) reportRunRefusal(run *forwardRecovery, refusal *ResyncRefusal, batch *forwardBatch) {
	if refusal == nil {
		return
	}
	position := r.segment.decisions.position
	if run.witnessed != nil {
		position++
	}
	if uint64(refusal.Offset) < run.failed.start {
		position--
	}
	batch.events = append(batch.events, forwardEvent{note: refusedCandidate(refusal, max(0, position)), fileNote: r.ordinal < 0})
}

func refusedCandidate(refusal *ResyncRefusal, position int) *stepFinding {
	return &stepFinding{Finding{
		Code: FindingExceedsCapacity, Reason: ReasonTotalDecoded, Position: uintPointer(uint64(position)),
		Offset: uintPointer(uint64(refusal.Offset)), Length: uintPointer(resyncMax), Count: uintPointer(refusal.Count),
	}, 7}
}

func (r *ForwardReader) beforeScanned(run *forwardRecovery, pos uint64, batch *forwardBatch) {
	closeAt := pos
	if pos > run.failed.start {
		length := pos - run.failed.start
		_, why := itemEnd(run.failed.prefix[:length], 0)
		closeAt = run.failed.start
		code := FindingTornTail
		if why == UndelimitableInput {
			code = FindingUndelimitableInput
			closeAt = pos
		}
		finding := Finding{Code: code, Offset: uintPointer(run.failed.start), Length: uintPointer(length)}
		batch.events = append(batch.events, forwardEvent{note: &stepFinding{finding, 2}, fileNote: true})
	}
	if r.ordinal >= 0 {
		batch.events = append(batch.events, forwardEvent{closeAt: &closeAt})
	}
}

func (run *forwardRecovery) pastAt(pos uint64) *blake3.Hasher {
	gate := run.failed
	if pos < gate.start {
		gate = run.before
	}
	prior := gate.past
	if prior != nil {
		prior = prior.Clone()
		_, _ = prior.Write(gate.prefix[:pos-gate.start])
	}
	return prior
}

type forwardEndpoint struct {
	dispatch              Dispatch
	terminal              Reason
	terminalAt, start, at uint64
	// awaitsCommit is true when the last segment ends with an admitted certification.
	awaitsCommit bool
}

func (r *ForwardReader) endpoint() forwardEndpoint {
	return forwardEndpoint{r.dispatch, r.terminal, r.terminalAt, r.wire.input.start, r.wire.input.at, r.segment.awaitsCommit()}
}

func (r *ForwardReader) tornRun() *forwardRecovery {
	in := r.wire.input
	before := r.previous
	if before != nil && before.healed {
		before = nil
	}
	torn := &wireObservation{start: in.start, end: in.at, prefix: r.wire.prefix,
		past: r.pastAtStart, headBefore: r.segment.links.head}
	return &forwardRecovery{forwardRun: newForwardRun(before, torn, in.limit-in.count, in.depth, r.wire.prefixLimit),
		countAtG: in.count, torn: true}
}

// projectRun runs the normal recovery and content paths over the unresolved
// kept prefix. Bytes beyond the last physical boundary contribute only when
// the end or failure is declared or framing is already irrecoverable.
func (r *ForwardReader) projectRun(eof, failed bool) (forwardWireProjection, forwardEndpoint, error) {
	var p forwardWireProjection
	run := r.run
	inFlight := eof && r.terminal == "" && r.wire.input.at > r.wire.input.start
	if !eof && !failed && r.holdsView() {
		return r.projectHeld()
	}
	r.dropView()
	if run == nil && r.segment.links.pending == nil && r.segment.decisions.keys == nil && !inFlight {
		return p, r.endpoint(), nil
	}
	var stop uint64
	if run != nil {
		stop = run.known()
		if eof || failed {
			stop = run.at
		}
	}
	v, err := r.newView(eof, false, stop)
	if err != nil {
		return p, forwardEndpoint{}, err
	}
	defer v.journal.undo()
	view, batch := v.reader, &v.batch
	for {
		if err := view.releasePending(eof || failed, batch); err != nil {
			return p, forwardEndpoint{}, err
		}
		in := view.wire.input
		if !eof || view.terminal != "" || in.at <= in.start || view.dispatched {
			break
		}
		// A proper prefix enters a scan only for this declared end. A
		// successful opener can leave a different trailing item in flight.
		view.run = view.tornRun()
		accepted := view.accepted
		if err := view.finishRecovery(batch); err != nil {
			return p, forwardEndpoint{}, err
		}
		// A candidate can end where the torn item starts, so the place of the walk
		// does not tell whether the scan accepted one.
		if view.accepted == accepted {
			break
		}
		if err := view.settle(batch); err != nil {
			return p, forwardEndpoint{}, err
		}
	}
	if err := view.segment.endKeys(batch); err != nil {
		return p, forwardEndpoint{}, err
	}
	view.parity.tailEvent(batch)
	batch.at = view.wire.input.start
	batch.stores = view.segment.decisions.content.stores
	p.run = batch
	return p, view.endpoint(), nil
}

// releasePending decides a frame whose link awaits the following item as the
// last frame of the prefix. final is true when the bytes of an incomplete item
// after it belong to the prefix.
func (r *ForwardReader) releasePending(final bool, batch *forwardBatch) error {
	p := r.segment.links.pending
	if p == nil {
		return nil
	}
	var held []byte
	if final {
		held = r.wire.prefix
	}
	if r.terminal == "" && r.failPending(held) {
		return r.settle(batch)
	}
	return r.releaseUnwitnessed(p, true, batch)
}

// releaseUnwitnessed releases the pending frame p with no item after it to heal it.
func (r *ForwardReader) releaseUnwitnessed(p *pendingLink, atLimit bool, batch *forwardBatch) error {
	r.segment.links.witness(nil)
	if p.witnessed != nil {
		if err := r.release(p.witnessed.item, false, batch); err != nil {
			return err
		}
	}
	return r.release(p.item, atLimit, batch)
}

// failPending starts the recovery of the frame whose link awaits the following
// item when no complete item follows, where the frame then fails the framing test (P1
// section 6.7). held is the
// start of the bytes after it, which the recovery reads again. It reports false when no
// such frame waits or when those bytes exceed the kept prefix, where no scan is made.
func (r *ForwardReader) failPending(held []byte) bool {
	p, in := r.segment.links.pending, r.wire.input
	if p == nil || !p.losesFraming() || in.at-in.start > r.wire.prefixLimit {
		return false
	}
	r.segment.links.witness(nil)
	r.startRecovery(r.beforePrevious, r.previous, p.item, nil, p.witnessed)
	r.run.after = slices.Clip(held)
	r.run.at += uint64(len(held))
	r.parity.buffer, r.parity.fork = nil, nil
	return true
}

func (run *forwardRecovery) parts() []scanPart {
	var parts []scanPart
	if run.before != nil && run.before.keptWhole() {
		parts = append(parts, scanPart{int(run.before.start), run.before.prefix})
	}
	return append(parts, scanPart{int(run.failed.start), run.failed.prefix}, scanPart{int(run.failed.end), run.after})
}

func (r *ForwardReader) resetWalk(at, count uint64, past *blake3.Hasher) {
	r.wire = newWireCapture(r.segment.decisions.content.crypto.payloads.capacity)
	r.wire.input.start, r.wire.input.at, r.wire.input.count = at, at, count
	r.past = past
	if past != nil {
		r.past = past.Clone()
	}
}

func (r *ForwardReader) replay(data []byte, batch *forwardBatch) error {
	for len(data) > 0 && (r.terminal == "" || r.region != nil) {
		n, _, err := r.ingest(data, batch)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
