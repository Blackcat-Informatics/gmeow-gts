// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/zeebo/blake3"
)

// ForwardReader accepts successive chunks of one input. Calls on one reader
// run serially. The caller may reuse a chunk after Feed or FeedTo returns.
// The reader implements forward access for registry 1 through 3 declarations.
// Parity frames are judged at their arrival.
// A claimed stream profile is checked as PF-stream section 5 states for a read
// as a stream; every other declared profile receives the P7 profile_not_checked finding.
type ForwardReader struct {
	region         *forwardRegion
	lengths        []uint64
	lastIndex      int
	closing        forwardClosing
	run            *forwardRecovery
	view           *forwardView
	decisionLog    *forwardDecisionLog
	accepted       uint64 // candidates that a scan of this reader accepted
	scanner        resyncScanner
	beforePrevious *wireObservation
	pastAtStart    *blake3.Hasher

	wire        wireCapture
	parity      *forwardParity
	stream      *forwardStreamChecks
	segment     *forwardSegmentReader
	historyID   *byte
	at          uint64
	stop        error
	dispatch    Dispatch
	ordinal     int
	previous    *wireObservation
	failed      bool
	past        *blake3.Hasher
	pastLimit   uint64
	legacy      func(context.Context, uint64, *ReadFailure) ([]byte, error)
	ctx         context.Context
	generation  mapGeneration
	dispatched  bool
	terminal    Reason
	terminalAt  uint64
	firstEnd    uint64
	readFailure *ReadFailure
}

// ForwardHistory applies the reader's handovers to a caller-owned result and
// arrival listing. Keep it with the reader that created it.
type ForwardHistory struct {
	wire  forwardWireProjection
	state forwardResults
	at    uint64
	owner *byte
}

// NewForwardReader admits the supplied keys once. The reader holds the credit
// counters. The caller owns the history of all successfully decided boundaries.
// Set capacity.Access to AccessForward or zero. ReadInputs.Profiles accepts
// claims supported by the Go whole reader. A failure during key
// admission returns a stopped reader for Spent, a nil history and the error.
func NewForwardReader(ctx context.Context, capacity ReadCapacity, inputs ReadInputs) (*ForwardReader, *ForwardHistory, error) {
	if capacity.Access != 0 && capacity.Access != AccessForward {
		return nil, nil, errors.New("forward read requires forward access")
	}
	capacity.Access = AccessForward
	if capacity.RegistryVersion > 3 {
		return nil, nil, fmt.Errorf("%w: forward reader registry %d", errors.ErrUnsupported, capacity.RegistryVersion)
	}
	for _, p := range inputs.Profiles {
		if !slices.ContainsFunc(ImplementedProfiles(), func(implemented ProfileChecks) bool {
			return p.Profile == implemented.Profile && p.Checks > 0 && p.Checks <= implemented.Checks
		}) {
			return nil, nil, fmt.Errorf("%w: forward reader profile %d with %d checks", errors.ErrUnsupported, p.Profile, p.Checks)
		}
	}
	if inputs.ReadFirstGeneration != nil && inputs.ReadFirstGenerationPoint == nil {
		return nil, nil, errors.New("forward first-generation reads require ReadFirstGenerationPoint")
	}
	segment, err := newForwardSegmentReader(ctx, capacity, inputs)
	if err != nil {
		return &ForwardReader{segment: segment, stop: err}, nil, err
	}
	r := &ForwardReader{wire: newWireCapture(capacity), segment: segment, historyID: new(byte), ordinal: -1,
		past: blake3.NewDeriveKey(unitContext), pastLimit: capacity.DecodedBytesPerRead,
		legacy: inputs.ReadFirstGenerationPoint, ctx: ctx}
	r.parity = newForwardParity(capacity, r.wire.prefixLimit)
	r.stream = newForwardStreamChecks(inputs.Profiles)
	if f := inputs.ReadFailure; f != nil {
		failure := *f
		r.readFailure = &failure
	}
	h := &ForwardHistory{state: newForwardResults(capacity, inputs), owner: r.historyID}
	return r, h, nil
}

// Spent reports the successful work debits, including any preceding a refusal.
func (r *ForwardReader) Spent() WorkSpent { return r.segment.decisions.content.crypto.work.spent }

// Feed applies each successful decided boundary to history. When one boundary
// refuses a debit, the returned consumed count includes its deciding octet,
// and history describes the last successful handover even for a multi-item chunk.
func (r *ForwardReader) Feed(chunk []byte, h *ForwardHistory) (int, error) {
	return r.FeedTo(chunk, h, nil)
}

// FeedTo calls visit at every successful boundary, including boundaries inside
// one chunk. A visit can inspect history or take an independent snapshot.
func (r *ForwardReader) FeedTo(chunk []byte, h *ForwardHistory, visit func(*ForwardHistory)) (int, error) {
	if h == nil || h.owner != r.historyID {
		return 0, errors.New("forward history belongs to a different reader")
	}
	if r.failed {
		return 0, errors.New("forward input already failed")
	}
	if r.stop != nil {
		return 0, r.stop
	}
	work := r.segment.decisions.content.crypto.work
	start := r.at
	for {
		if !work.boundary() {
			r.stop = work.stopped
			break
		}
		if f := r.readFailure; f != nil && f.Offset == r.at {
			return int(r.at - start), r.Fail(f.Length, h)
		}
		if len(chunk) == 0 {
			break
		}
		if uint64(len(chunk)) > math.MaxInt-r.at {
			return int(r.at - start), errors.New("forward input exceeds addressable wire length")
		}
		if f := r.readFailure; f != nil && f.Offset > r.at {
			chunk = chunk[:min(uint64(len(chunk)), f.Offset-r.at)]
		}
		if r.dispatched || r.terminal != "" && r.region == nil {
			r.at += uint64(len(chunk))
			chunk = nil
			continue
		}
		batch := forwardBatch{}
		n, notify, err := r.ingest(chunk, &batch)
		r.at += uint64(n)
		chunk = chunk[n:]
		if err != nil {
			r.stop = err
			break
		}
		if !notify {
			continue
		}
		r.parity.tailEvent(&batch)
		if !work.boundary() {
			r.stop = work.stopped
			break
		}
		projected, err := r.wireProjection(false, nil)
		if err != nil {
			r.stop = err
			break
		}
		if err = batch.finish(); err == nil {
			err = projected.finish()
		}
		if err != nil {
			r.stop = err
			break
		}
		h.state.receive(batch)
		h.wire = projected
		h.at = r.at
		r.forgetReceipts()
		if visit != nil {
			visit(h)
		}
	}
	return int(r.at - start), r.stop
}

// ingest consumes at most one physical fragment. Recovery may replay retained
// bytes through this same path with the updated segment and item counter.
func (r *ForwardReader) ingest(data []byte, batch *forwardBatch) (int, bool, error) {
	if r.region != nil {
		return r.advanceRegion(data, batch)
	}
	if r.run != nil {
		return r.advanceRecovery(data, batch)
	}
	in := &r.wire.input
	if in.at == in.start && r.past != nil {
		r.pastAtStart = r.past.Clone()
	}
	predecessors := r.segment.links.predecessors()
	registry := r.segmentRegistry()
	r.wire.lengths = r.lengths
	itemStart := in.start
	n, o, reason := r.wire.next(data, registry, predecessors)
	r.parity.feed(itemStart, data[:n])
	if r.dispatch == "" {
		r.generation.feed(data[:n])
	}
	if r.past != nil {
		_, _ = r.past.Write(data[:n])
	}
	if reason != "" {
		if reason == UndelimitableInput {
			err := r.beginRegion(batch)
			batch.at = r.boundaryReached()
			return n, r.region == nil || len(batch.events) != 0, err
		}
		if reason == NestingDepth && r.failPending(r.wire.prefix) {
			if f := r.run.item.Frame; f != nil {
				f.unlisted = true
			}
			err := r.finishRecovery(batch)
			batch.at = r.wire.input.start
			return n, true, err
		}
		r.terminal, r.terminalAt = reason, in.start
		if reason == NestingDepth {
			r.terminalAt = in.at - 1
		}
		return n, false, nil
	}
	if o == nil {
		return n, false, nil
	}
	o.past = r.pastAtStart
	if err := r.boundary(o, batch); err != nil {
		return n, false, err
	}
	batch.at = o.end
	return n, true, nil
}

func (r *ForwardReader) forgetReceipts() {
	floor := int(r.wire.input.start)
	if p := r.segment.links.pending; p != nil {
		floor = min(floor, p.offset())
	}
	if p := r.segment.decisions.keys; p != nil {
		floor = min(floor, p.item.Offset)
	}
	if run := r.run; run != nil {
		floor = min(floor, run.item.Offset)
		if run.before != nil {
			floor = min(floor, int(run.before.start))
		}
		if p := run.witnessed; p != nil {
			floor = min(floor, p.item.Offset)
		}
	}
	r.segment.decisions.content.crypto.forgetBefore(floor)
}

func (r *ForwardReader) segmentRegistry() uint64 {
	if r.ordinal < 0 {
		return 0
	}
	return r.segment.decisions.content.fold.segment.Opener.Registry
}

func (r *ForwardReader) remember(o *wireObservation) {
	// Once delivered, the frame's captured field bodies and payload belong
	// to the consumer or its pending judgment. Only its kept prefix can
	// participate in the next recovery scan.
	prefix := *o
	if o.fields != nil {
		prefix.healed = o.fields.Link == Healed
	}
	prefix.fields, prefix.meta = nil, nil
	r.beforePrevious, r.previous = r.previous, &prefix
}

func (r *ForwardReader) boundary(o *wireObservation, batch *forwardBatch) error {
	atLimit := r.wire.input.count == r.wire.input.limit
	if r.dispatch == "" {
		r.firstEnd = o.end

		var d WireResult
		if o.prefix[0]>>5 == 5 || o.prefix[0]>>5 == 6 {
			d.Grammar, d.Generation = r.generation.grammar, r.generation.version
			d.classifyGeneration()
		} else {
			d.dispatch(o.prefix)
		}
		r.dispatch = d.Dispatch
		if d.Dispatch == FirstGeneration || d.Dispatch == UnsupportedGeneration {
			r.dispatched = true
			return nil
		}

	}
	o.headBefore = r.segment.links.head
	newer, snapshot := true, snapshotUnregistered
	if r.ordinal >= 0 {
		newer = newerSegment(r.segmentRegistry(), r.wire.reader)
		snapshot = snapshotKindIn(r.segmentRegistry(), r.wire.reader)
	}
	item := classifyItem(o.prefix, newer, snapshot)
	item.Offset, item.End = int(o.start), int(o.end)
	if r.ordinal >= 0 && item.Kind != HeaderItem && item.Kind != ResyncItem {
		frame := item.Kind == FrameItem && o.fields != nil
		transparent := frame && o.fields.Transparent
		r.parity.commit(o, !transparent && !item.Kind.closing(), frame && o.fields.Type == parityType)
		r.closing.keep(o)
	}
	var witnessed *pendingLink
	if p := r.segment.links.pending; p != nil {
		r.segment.links.witness(o.fields)
		if r.previous != nil {
			r.previous.healed = p.framing.link == Healed
		}
		if p.losesFraming() {
			r.startRecovery(r.beforePrevious, r.previous, p.item, nil, p.witnessed)
			if p.healed() {
				r.run.awaits = p
			}
			return r.holdWitness(o, batch)
		}
		if p.healed() {
			witnessed = p
		} else if err := r.release(p.item, false, batch); err != nil {
			return err
		}
		o.headBefore = r.segment.links.head
	}
	// A first item whose generation is not readable opens nothing (P1 section 2.3, steps 6 and 7).
	opens := r.ordinal >= 0 || r.dispatch != NotThisFormat
	if opens && (item.Kind == HeaderItem || item.Kind == ResyncItem) {
		var op Opener
		var reason Reason
		switch {
		case item.Kind == HeaderItem && o.meta != nil && o.meta.kind == HeaderItem:
			op, reason = o.meta.header()
		case o.keptWhole():
			op, reason = readOpener(o.prefix, int(o.start), item.Kind == ResyncItem, r.wire.reader)
		default:
			// A header has exactly seven fields and a resync opener has
			// at most resync_max encoded octets.
			header, _ := readHead(o.prefix, 0)
			switch {
			case !header.shortest:
				reason = NotDeterministic
			case item.Kind == HeaderItem || header.value != 11:
				reason = WrongLength
			default:
				reason = OutOfRange
			}
		}
		item.Reason = reason
		if !op.opens {
			r.startRecovery(r.previous, o, item, &op, nil)
			return r.finishIfReady(batch)
		}
		return r.open(o, item, op, false, batch)
	}
	if r.ordinal < 0 {
		r.startRecovery(nil, o, item, nil, nil)
		return r.finishIfReady(batch)
	}
	cur := r.segment.decisions.content.fold.segment
	failed := item.failsFraming(cur)
	switch {
	case r.segment.links.framing == nil:
	case item.Kind == FrameItem:
		if o.fields == nil {
			return errors.New("missing frame field observation")
		}
		item, failed = r.segment.links.observe(o, item, &r.segment.decisions.content.crypto.payloads, cur, atLimit)
	case item.Kind.closing():
		r.judgeClosing(&item, o)
		failed = item.Reason != "" && item.Kind != SnapshotLocatorItem
	}
	if cur.Opener.ID == nil {
		item = Item{Offset: item.Offset, End: item.End, Kind: UncheckedItem, enveloped: envelopedType(o.prefix)}
		if p := r.segment.links.pending; p != nil {
			p.item = item
		}
	}
	if failed {
		r.startRecovery(r.previous, o, item, nil, witnessed)
		return r.finishIfReady(batch)
	}
	pending := r.segment.links.pending
	if witnessed != nil && pending != nil && pending.fields.framingFailed {
		pending.witnessed, witnessed = witnessed, nil
	}
	if witnessed != nil {
		if err := r.release(witnessed.item, false, batch); err != nil {
			return err
		}
	}
	r.remember(o)
	if pending != nil {
		return nil
	}
	return r.release(item, atLimit, batch)
}

func (r *ForwardReader) judgeClosing(item *Item, o *wireObservation) {
	if m := o.meta; m != nil && m.kind == item.Kind {
		item.Reason = m.reason
		if item.Kind == SnapshotLocatorItem {
			r.closing.distance = m.distance
		}
		if item.Reason == "" && item.Kind == OffsetsItem && !m.match {
			item.ClosingClaimFailure = IndexOffsets
		}
		if item.Reason == "" && item.Kind == LocatorItem && (r.lastIndex < 0 || uint64(item.Offset-r.lastIndex) != m.distance) {
			item.ClosingClaimFailure = IndexLocator
		}
	} else {
		switch {
		case !o.keptWhole():
			item.Reason = WrongLength
		case item.Kind == OffsetsItem:
			_, item.Reason = checkOffsets(o.prefix, nil)
		default:
			_, item.Reason = locatorDistance(o.prefix)
		}
	}
}

func (r *ForwardReader) release(item Item, atLimit bool, batch *forwardBatch) error {
	// A frame reads and writes the content of its segment. An item that is not
	// a frame does neither unless it decides a keys frame.
	if v := r.view; v != nil && (item.Frame != nil || r.segment.decisions.keys != nil) && (v.wrote() || uint64(item.End) > v.released()) {
		r.dropView()
	}
	pos := r.segment.decisions.position
	notes, entry := r.parity.release(item, pos)
	if notes != nil {
		item.Frame.parityFindings = notes
	}
	item = r.closing.observe(item, pos, batch)
	r.lengths = append(r.lengths, uint64(item.End-item.Offset))
	if item.Frame != nil && item.Frame.isIndex() {
		r.lastIndex = item.Offset
	}
	if err := r.segment.release(item, atLimit, batch); err != nil {
		return err
	}
	r.stream.release(item, pos, entry, r.parity.places, batch)
	describeWireItem(item, pos, r.segment.progress, batch)
	return nil
}

func describeWireItem(item Item, pos int, progress *forwardProgress, batch *forwardBatch) {
	if why := item.ClosingClaimFailure; why != "" {
		note := Finding{Code: FindingIndexClaimFailed, Reason: reasonCode(why), Position: uintPointer(uint64(pos))}
		batch.events = append(batch.events, forwardEvent{note: &stepFinding{note, findingStep(note.Code, note.Reason)}})
	}
	switch {
	case item.Kind == OpaqueItem && item.Reason == UnknownItemKind:
		note := unknownItemKind(item, pos)
		batch.events = append(batch.events, forwardEvent{note: &note})
	case item.Reason != "" && (item.Kind == OpaqueItem || item.Kind.closing()):
		note := at(FindingMalformedValue, reasonCode(item.Reason), pos, item.Offset, item.End, 4)
		batch.events = append(batch.events, forwardEvent{note: &note})
	}
	if item.Kind == OpaqueItem || item.Kind == DamagedRegion || item.Kind == UncheckedItem {
		i := len(batch.events)
		batch.events = append(batch.events, forwardEvent{leftOut: true, enveloped: item.enveloped})
		batch.deferred = append(batch.deferred, func() error {
			progress.observe(item, pos, false, nil)
			batch.events[i].end = progress.end
			return nil
		})
	}
}

func (r *ForwardReader) open(o *wireObservation, item Item, op Opener, scanned bool, batch *forwardBatch) error {
	r.dropView()
	r.parity.close(batch)
	if err := r.segment.endKeys(batch); err != nil {
		return err
	}
	if !scanned && r.ordinal >= 0 {
		closeAt := o.start
		batch.events = append(batch.events, forwardEvent{closeAt: &closeAt})
	}
	result := r.openerReport(o, item, op, scanned)
	r.ordinal++
	r.lastIndex = -1
	r.closing = forwardClosing{evidence: publicationClose{start: int(o.start), opener: op, header: item.Kind == HeaderItem && item.Reason == ""}}
	r.lengths = []uint64{o.end - o.start}
	r.segment.start(r.ordinal, item, op, result, batch)
	r.parity.open(o, item, op)
	r.stream.open(item, op)
	r.beforePrevious, r.previous = nil, o
	return nil
}

func (r *ForwardReader) openerReport(o *wireObservation, item Item, op Opener, scanned bool) SegmentResult {
	s := Segment{Opener: op, Head: op.ID, Scanned: scanned, Items: []Item{item}}
	segs := []Segment{s}
	if last := r.segment.decisions.content.fold.segment; last != nil {
		prior := *last
		prior.Head = r.segment.links.head
		segs = []Segment{prior, s}
	}
	// Forward access reports profile_not_checked for every profile but a claimed
	// stream profile, including a profile implemented for whole access.
	b := resultBuild{registry: max(1, r.segment.decisions.content.crypto.payloads.capacity.RegistryVersion), wire: WireResult{Segments: segs}}
	if r.stream.claim > 0 {
		b.inputs.Profiles = []ProfileChecks{{Profile: ProfileStream, Checks: r.stream.claim}}
	}
	report := OpenerResult{Tag: OpenerTagHeader}
	if item.Kind == ResyncItem {
		stated, read := statedResyncOffset(o.prefix, b.registry)
		report = OpenerResult{Tag: OpenerTagResync, Reached: ReachWalked, Displaced: !read || stated != o.start, Past: PastAbsent}
		if scanned {
			report.Reached = ReachScanned
		}
		if resync := op.Resync; resync != nil {
			if item.Reason == "" {
				report.MarksIgnored = marksIgnored(resync, b.registry)
			}
			if item.Reason == "" && resync.Past != nil {
				report.Past = PastNotChecked
				if !resync.Displaced && op.ID != nil && o.start <= r.pastLimit && o.past != nil {
					report.Past = PastDiffers
					if bytes.Equal(o.past.Sum(nil), resync.Past) {
						report.Past = PastMatches
					}
				}
			}
		}
	}
	return openingSegment(r.ordinal+1, item, op, report, mergeFindings(b.wireSegmentFindings(len(segs)-1), nil))
}

// Point returns a snapshot of the current input. Declaring its end projects
// the received prefix as a file and leaves the reader available for more input.
func (r *ForwardReader) Point(end bool, h *ForwardHistory) (StreamPoint, error) {
	if h == nil || h.owner != r.historyID {
		return StreamPoint{}, errors.New("forward history belongs to a different reader")
	}
	if r.stop != nil {
		return StreamPoint{}, r.stop
	}
	if r.failed {
		if end {
			return StreamPoint{}, errors.New("end cannot be declared after a read failure")
		}
		return h.Latest(), nil
	}
	if !r.segment.decisions.content.crypto.work.boundary() {
		r.stop = r.segment.decisions.content.crypto.work.stopped
		return StreamPoint{}, r.stop
	}
	if !end && r.terminal == "" && (r.run == nil || !r.run.region) {
		p := h.Latest()
		p.At = r.at
		return p, nil
	}
	p := h.state.point(r.at, end)
	projection, err := r.wireProjection(end, nil)
	if err == nil {
		err = projection.finish()
	}
	if err != nil {
		if !end {
			r.stop = err
		}
		return StreamPoint{}, err
	}
	projection.apply(&p, h)
	if r.past != nil {
		var digest Digest
		r.past.Clone().Sum(digest[:0])
		stores := r.segment.decisions.content.stores
		if projection.run != nil {
			stores = projection.run.stores
		}
		p.Result.strings = collectStringEvidence(stores, p.Result.Capacity, nil, &digest)
	}
	if end && r.dispatch == FirstGeneration && r.legacy != nil {
		legacy, err := r.legacy(r.ctx, r.at, nil)
		if err != nil {
			return StreamPoint{}, err
		}
		p.Result.File = FileResult{Tag: FileTagFirstGeneration, FirstGeneration: slices.Clone(legacy)}
	}
	return p, nil
}

type forwardWireProjection struct {
	// run holds the events of the settled items and tail those of the items
	// that a following item can still change.
	run, tail *forwardBatch
	extra     []stepFinding
	end       FileEnd
	leftOut   uint64
	// misplaced refuses the certification that the declared end leaves without its commit.
	misplaced bool
}

func (w forwardWireProjection) finish() error {
	if err := w.run.finish(); err != nil {
		return err
	}
	return w.tail.finish()
}

func (w forwardWireProjection) apply(p *StreamPoint, h *ForwardHistory) {
	if w.run != nil {
		batch := *w.run
		if w.tail != nil {
			batch.events = slices.Concat(batch.events, w.tail.events)
		}
		batch.events = slices.Clone(batch.events)
		for i := range batch.events {
			e := &batch.events[i]
			if e.frame != nil {
				f := *e.frame
				f.frame = copyFrameResult(f.frame)
				e.frame = &f
			}
			if e.opened != nil {
				s := copySegmentResult(*e.opened)
				e.opened = &s
			}
			if e.note != nil {
				n := *e.note
				n.Finding = cloneFindings([]Finding{n.Finding})[0]
				e.note = &n
			}
		}
		result := forwardResults{result: p.Result, tailPosition: h.state.tailPosition, priorSuppress: h.state.priorSuppress}
		result.receive(batch)
		p.Result = result.result
	}
	if w.misplaced {
		result := forwardResults{result: p.Result}
		result.misplaceCertification()
		p.Result = result.result
	}
	f := &p.Result.File
	if w.end != 0 {
		f.End = w.end
	}
	f.LeftOut += w.leftOut
	if len(w.extra) != 0 {
		f.Findings = cloneFindings(placeFindings(w.extra, f.Findings))
	}
}

func (r *ForwardReader) wireProjection(end bool, failure *ReadFailure) (forwardWireProjection, error) {
	var p forwardWireProjection
	if r.dispatch == FirstGeneration && !end && failure == nil {
		return p, nil
	}
	finding := func(code FindingCode, start, length uint64) Finding {
		return Finding{Code: code, Offset: uintPointer(start), Length: uintPointer(length)}
	}
	var endpoint forwardEndpoint
	var err error
	p, endpoint, err = r.projectRun(end, failure != nil)
	if err != nil {
		return p, err
	}
	p.misplaced = end && endpoint.awaitsCommit
	switch endpoint.dispatch {
	case UnsupportedGeneration, FirstGeneration:
		if r.dispatch != FirstGeneration || r.legacy == nil {
			p.extra = append(p.extra, stepFinding{finding(FindingUnsupportedGeneration, 0, r.firstEnd), 1})
		}
	case NotThisFormat:
		p.extra = append(p.extra, stepFinding{finding(FindingNotThisFormat, 0, r.firstEnd), 1})
	case "":
		if end && r.at == 0 {
			p.extra = append(p.extra, stepFinding{Finding{Code: FindingEmptyInput}, 1})
		}
	}
	switch {
	case endpoint.terminal == ItemLimit || endpoint.terminal == NestingDepth:
		note := finding(FindingExceedsCapacity, endpoint.terminalAt, r.at-endpoint.terminalAt)
		note.Reason, note.Count = ReasonItemCount, uintPointer(r.wire.input.limit+1)
		if endpoint.terminal == NestingDepth {
			note.Length, note.Reason, note.Count = uintPointer(1), ReasonNestingDepth, uintPointer(nestingLimit+1)
		}
		p.extra = append(p.extra, stepFinding{note, 2})
		p.end = EndNotRead
	case endpoint.terminal == UndelimitableInput:
		p.extra = append(p.extra, stepFinding{finding(FindingUndelimitableInput, endpoint.terminalAt, r.at-endpoint.terminalAt), 2})
		p.end = EndUndelimitable
	case end && endpoint.at > endpoint.start:
		p.extra = append(p.extra, stepFinding{finding(FindingTornTail, endpoint.start, r.at-endpoint.start), 2})
		p.end = EndTorn
		p.leftOut++
	}
	if failure != nil {
		p.extra = append(p.extra, stepFinding{finding(FindingReadFailed, failure.Offset, failure.Length), 2})
		p.end = EndNotRead
	}
	return p, nil
}

// Fail records a failed read of length requested at the current byte offset.
// The final point has end false. A failed reader accepts no further input.
func (r *ForwardReader) Fail(requested uint64, h *ForwardHistory) error {
	if h == nil || h.owner != r.historyID {
		return errors.New("forward history belongs to a different reader")
	}
	if r.stop != nil {
		return r.stop
	}
	if r.failed {
		return errors.New("forward input already failed")
	}
	if !r.segment.decisions.content.crypto.work.boundary() {
		r.stop = r.segment.decisions.content.crypto.work.stopped
		return r.stop
	}
	p := h.state.point(r.at, false)
	projection, err := r.wireProjection(false, &ReadFailure{Offset: r.at, Length: requested})
	if err != nil {
		r.stop = err
		return err
	}
	if err = projection.finish(); err != nil {
		r.stop = err
		return err
	}
	projection.apply(&p, h)
	if r.dispatch == FirstGeneration && r.legacy != nil {
		result, err := r.legacy(r.ctx, r.at, &ReadFailure{Offset: r.at, Length: requested})
		if err != nil {
			r.stop = err
			return err
		}
		p.Result.File = FileResult{Tag: FileTagFirstGeneration, FirstGeneration: slices.Clone(result)}
	}
	h.state.result = p.Result
	h.wire = forwardWireProjection{}
	r.readFailure = nil
	h.at = r.at
	r.failed = true
	return nil
}

// Latest returns an independent snapshot of the last successful handover.
// It stays available after a refused boundary.
func (h *ForwardHistory) Latest() StreamPoint {
	p := h.state.point(h.at, false)
	h.wire.apply(&p, h)
	return p
}
