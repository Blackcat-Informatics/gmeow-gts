// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// forwardView is the prefix result of an undecided run, kept from one item
// boundary to the next. Every item that the run holds is released on its reader,
// in the order in which the live reader will release it. A later boundary adds
// the items that arrived since. The items whose decision needs a following item
// stay open here and are finished on a second fork for each result.
//
// The view stands while the scan of each held item keeps its outcome. The live
// reader drops it when a scan can differ, before a release that would meet the
// content which the view has written ahead of it, and before a release that the
// view has not made itself.
type forwardView struct {
	reader  *ForwardReader
	journal *forwardJournal
	// settled is the length of the journal before the view wrote any content.
	settled int
	// batch holds the events of the held items, from the first undecided one.
	batch forwardBatch
	// decisions gives the place of the first event of each scanned item.
	decisions forwardDecisionLog
	watch     candidateWatch
	fed       uint64
}

type forwardDecisionLog struct {
	base   int // events dropped from the front of the batch
	starts []forwardDecisionStart
}

type forwardDecisionStart struct {
	offset uint64
	event  int
}

// wrote reports whether the view changed content that it shares with the live reader.
func (v *forwardView) wrote() bool { return len(*v.journal) != v.settled }

// released is the end of the input that the view has released: a frame whose
// link or keys a following item decides is still open there.
func (v *forwardView) released() uint64 {
	end := v.fed
	if p := v.reader.segment.links.pending; p != nil {
		end = min(end, uint64(p.offset()))
	}
	if k := v.reader.segment.decisions.keys; k != nil {
		end = min(end, uint64(k.item.Offset))
	}
	return end
}

func (r *ForwardReader) dropView() {
	if v := r.view; v != nil {
		v.journal.undo()
		r.view = nil
	}
}

// holdsView reports whether the run keeps every byte after its failed item and
// can still scan, so that a view can grow by those bytes alone.
func (r *ForwardReader) holdsView() bool {
	run := r.run
	return run != nil && run.witness == nil && run.witnessCapture == nil && run.remaining != 0 &&
		run.at-run.failed.end == uint64(len(run.after))
}

// known is the end of the held bytes that a prefix result reads: the last item
// boundary, or every byte once framing is lost.
func (r *forwardRun) known() uint64 {
	if r.region {
		return r.at
	}
	return r.lastBoundary
}

// newView forks the live reader and releases the held items of its run up to
// stop. keep is true for a view that outlives the current boundary.
func (r *ForwardReader) newView(terminal, keep bool, stop uint64) (*forwardView, error) {
	reader, journal := r.prefixFork(terminal)
	v := &forwardView{reader: reader, journal: journal, settled: len(*journal), fed: stop}
	v.batch.at = r.wire.input.start
	v.batch.deferred = append(v.batch.deferred, copyProgress(reader.segment.progress, r.segment.progress))
	reader.decisionLog = &v.decisions
	reader.segment.decisions.content.crypto.retained = keep
	if r.run != nil {
		reader.run = r.run.heldTo(stop)
	}
	if err := reader.settle(&v.batch); err != nil {
		journal.undo()
		return nil, err
	}
	return v, nil
}

// copyProgress starts the progress of a fork from its source once the deferred
// work of the source at this boundary is complete.
func copyProgress(to, from *forwardProgress) func() error {
	return func() error {
		*to = *from
		to.commits.prefix.peaks = slices.Clone(from.commits.prefix.peaks)
		return nil
	}
}

// heldTo copies the run with the bytes it holds up to stop.
func (run *forwardRecovery) heldTo(stop uint64) *forwardRecovery {
	held := *run
	window := *run.forwardRun
	held.forwardRun = &window
	held.item = cloneForwardItem(run.item)
	held.witnessed, held.awaits = clonePending(run.witnessed), clonePending(run.awaits)
	if window.at != stop {
		window.at, window.next = stop, itemFramer{}
	}
	window.after = window.after[:min(uint64(len(window.after)), stop-window.failed.end)]
	held.witnessCapture, held.witness = nil, nil
	if w := run.witness; w != nil && w.end <= stop {
		held.witness = cloneOption(w)
		held.witness.fields = cloneOption(w.fields)
	}
	return &held
}

// settle takes each open scan as undecided by a later byte, as the prefix read
// as a file does.
func (r *ForwardReader) settle(batch *forwardBatch) error {
	for r.run != nil {
		if err := r.finishRecovery(batch); err != nil {
			return err
		}
	}
	return nil
}

// grow brings the view to the last boundary of the run. It reports false when
// the held items have to be read again.
func (v *forwardView) grow(live *ForwardReader, stop uint64) (bool, error) {
	run := live.run
	if run.failed.end > v.fed || stop < v.fed || !v.release(run.failed.start) || v.nearLimit(run) {
		return false, nil
	}
	data := run.after[v.fed-run.failed.end : stop-run.failed.end]
	if v.watch.feed(data, v.fed, run.scanStart()) {
		return false, nil
	}
	v.fed = stop
	// The live reader discards an emptied set of receipts. Later work of the
	// view must reach the set that the live reader consults.
	own, shared := v.reader.segment.decisions.content.crypto, live.segment.decisions.content.crypto
	if shared.sealingReceipts == nil {
		shared.sealingReceipts = own.sealingReceipts
	}
	if v.reader.dispatched {
		return true, nil
	}
	if err := v.reader.replay(data, &v.batch); err != nil {
		return true, err
	}
	return true, v.reader.settle(&v.batch)
}

// release drops the events that the live reader has handed over: those before
// the scan of the item at offset, which is now its first undecided item.
func (v *forwardView) release(offset uint64) bool {
	log := &v.decisions
	at := slices.IndexFunc(log.starts, func(s forwardDecisionStart) bool { return s.offset >= offset })
	if at < 0 || log.starts[at].offset != offset {
		return false
	}
	log.starts = log.starts[at:]
	n := log.starts[0].event - log.base
	v.batch.events, log.base = v.batch.events[n:], log.base+n
	return true
}

// nearLimit reports whether the item count of the view can be decisive. An
// accepted candidate counts the items walked at the alignment of the lost item
// too, and that number grows with each held item.
func (v *forwardView) nearLimit(run *forwardRecovery) bool {
	in := v.reader.wire.input
	held := run.at - run.failed.start
	return v.reader.accepted != 0 && in.limit-in.count <= (v.reader.accepted+1)*held
}

// projectHeld gives the prefix result of an undecided run from its view.
func (r *ForwardReader) projectHeld() (forwardWireProjection, forwardEndpoint, error) {
	var p forwardWireProjection
	stop := r.run.known()
	if r.view != nil {
		ok, err := r.view.grow(r, stop)
		if err != nil {
			return p, forwardEndpoint{}, err
		}
		if !ok {
			r.dropView()
		}
	}
	if r.view == nil {
		v, err := r.newView(false, true, stop)
		if err != nil {
			return p, forwardEndpoint{}, err
		}
		v.watch.start(r.run.forwardRun, stop)
		r.view = v
	}
	v := r.view
	last, tail := v.reader, &forwardBatch{}
	if last.ordinal == r.ordinal {
		last.parity.reported = r.parity.reported
	}
	if last.segment.links.pending != nil || last.segment.decisions.keys != nil {
		fork, journal := last.prefixFork(false)
		defer journal.undo()
		tail.deferred = append(tail.deferred, copyProgress(fork.segment.progress, last.segment.progress))
		if err := fork.releasePending(false, tail); err != nil {
			return p, forwardEndpoint{}, err
		}
		if err := fork.segment.endKeys(tail); err != nil {
			return p, forwardEndpoint{}, err
		}
		last = fork
	}
	// The next boundary compares with what the live reader reported, so the
	// tail that this result adds is not remembered.
	reported := last.parity.reported
	last.parity.tailEvent(tail)
	last.parity.reported = reported
	v.batch.at = last.wire.input.start
	tail.at = v.batch.at
	held := v.batch
	held.events = slices.Clip(held.events)
	held.stores = last.segment.decisions.content.stores
	v.batch.deferred = nil
	p.run, p.tail = &held, tail
	return p, last.endpoint(), nil
}

// candidateWatch follows each place where the held bytes write the start of a
// resync item. An item already scanned keeps its outcome until such a place
// before the last boundary comes to claim its offset or completes its item.
type candidateWatch struct {
	matched int
	active  []watchedCandidate
}

type watchedCandidate struct {
	offset, length uint64
	head           []byte
	walk           itemFramer
	claims, done   bool
}

// scanStart is the first offset that the scan of the run examines.
func (r *forwardRun) scanStart() uint64 {
	if before := r.before; before != nil && before.keptWhole() {
		return before.start + 1
	}
	return r.failed.start
}

func (w *candidateWatch) start(run *forwardRun, stop uint64) {
	if before := run.before; before != nil && before.keptWhole() {
		w.feed(before.prefix[1:], before.start+1, 0)
	}
	if run.failed.keptWhole() {
		w.feed(run.failed.prefix, run.failed.start, 0)
	} else {
		*w = candidateWatch{}
	}
	w.feed(run.after[:stop-run.failed.end], run.failed.end, 0)
}

// feed takes the bytes at offset from. It reports whether they change the
// outcome at a place from first on that earlier bytes had started.
func (w *candidateWatch) feed(data []byte, from, first uint64) bool {
	start := from
	for len(data) > 0 {
		if w.matched == 0 && len(w.active) == 0 {
			next := bytes.IndexByte(data, resyncPattern[0])
			if next < 0 {
				break
			}
			from += uint64(next)
			data = data[next:]
		}
		for i := range w.active {
			w.active[i].take(data[:1])
		}
		switch data[0] {
		case resyncPattern[w.matched]:
			w.matched++
		case resyncPattern[0]:
			w.matched = 1
		default:
			w.matched = 0
		}
		from++
		data = data[1:]
		if w.matched == len(resyncPattern) {
			w.matched = 0
			c := watchedCandidate{offset: from - uint64(len(resyncPattern))}
			c.take(resyncPattern)
			w.active = append(w.active, c)
		}
	}
	changed := false
	live := w.active[:0]
	for _, c := range w.active {
		claimed := c.claims
		c.claims = claimed || resyncClaimsPlace(c.head, int(c.offset))
		if c.claims && (!claimed || c.done) && c.offset < start && c.offset >= first {
			changed = true
		}
		if !c.done && (c.claims || len(c.head) < resyncPrefixMax) {
			live = append(live, c)
		}
	}
	w.active = live
	return changed
}

func (c *watchedCandidate) take(data []byte) {
	if c.done {
		return
	}
	c.head = append(c.head, data[:min(len(data), resyncPrefixMax-len(c.head))]...)
	_, reason := c.walk.advance(data, 0)
	c.length += uint64(len(data))
	c.done = reason != TornTail || c.length >= resyncMax
}
