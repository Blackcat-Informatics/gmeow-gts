// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"slices"
)

// This file ports the per-segment content step of python/src/gts/v2/content.py
// (`_read_segment_content`): the frames of one segment in item order, the checks of
// their content before any value is rebuilt, the position at which the fold stops, and
// the opaque reason of each frame that the fold does not fold (P2 section 4.7,
// P7 section 3.3).

const lastRegisteredFrame = 16

// opaquePrecedence is the order of the opaque reasons of P2 (P2-30): the first reason
// that applies to a frame is the one it states.
var opaquePrecedence = [...]OpaqueReason{
	OpaqueMalformed, OpaqueChainBreak, OpaqueStopped, OpaqueDamaged, OpaqueUnsupportedCritical,
	OpaqueUnknownCodec, OpaqueExceedsCapacity, OpaqueMissingKey, OpaqueUnknownFrameType,
}

// reasonSet is a set of opaque reasons.
type reasonSet uint16

func (s *reasonSet) add(reason OpaqueReason) { *s |= 1 << reason }

// sealedSegment reports whether the segment holds a keys or sealed frame for a reader that
// knows those frame types (P8-28): it then has no index frame. A frame has its type by the
// value of element 1 alone (P1 section 2.6), so the rule holds in a segment of every version.
func (b *resultBuild) sealedSegment(s Segment) bool {
	return b.registry >= 2 && slices.ContainsFunc(s.Items, func(item Item) bool {
		return item.Frame != nil && (item.Frame.Type == keysType || item.Frame.Type == sealedType)
	})
}

// contentFinding is a finding of the content fold with the ordinal of its segment, or
// -1 when it stands in the findings of the file.
type contentFinding struct {
	segment int
	Finding
}

// graphAt is a graph frame of a segment with what its fold needs: whether the frame
// stands after an item that puts the dictionary in doubt, and the identifier prefix
// that a broken link before it hides.
type graphAt struct {
	position     int
	frame        graphFrame
	inDoubt      bool
	hiddenBefore idBound
}

// segmentContent is what the frames of one segment contribute to a fold.
type segmentContent struct {
	graph           []graphAt
	blobs           []blobFrameAt
	records         []recordFrame
	firstIneligible int
	opaque          map[int]struct{}
	reasons         map[int]OpaqueReason
	registry        uint64
	// foldedRecords are the positions of the record frames that the fold applies.
	foldedRecords map[int]struct{}
}

// frameAt is the item at a position with the frame that the fold reads there: the
// frame of the item, or the inner frame of an opened sealed frame (P8 section 6.7).
type frameAt struct {
	position int
	frame    *Frame
}

// envelopeHolds reports whether the envelope of the frame passes its grammar: the
// codec constraint is a defect of the payload, not of the envelope.
func envelopeHolds(f *Frame) bool { return f.Malformed == "" || f.Malformed == CodecConstraint }

// refusedBeforeContent reports whether a check before the content phase gave the frame its
// malformed_value. An item has one at most, the first, so the content phase adds no second
// (P1-9).
func (f *Frame) refusedBeforeContent() bool {
	return f.Malformed != ""
}

// payloadRefused reports whether a capacity refused the payload of the frame.
func payloadRefused(f *Frame) bool {
	return f.Payload.State == Unchecked &&
		(f.Payload.Reason == StoredSize || f.Payload.Reason == DecodedSize || f.Payload.Reason == TotalDecoded || f.Payload.Reason == NestingDepth)
}

// blocksStatePrefix reports whether a frame ends the prefix of a segment that can name
// a graph state (P3 section 7.2). admitted reports a frame that the fold judges in full and
// that contributes nothing to it.
func blocksStatePrefix(f *Frame, kind uint64, admitted bool) bool {
	switch {
	case f.Transparent:
		return false
	case f.Link == Broken:
		return true
	case kind == lastRegisteredFrame:
		return false
	}
	return !envelopeHolds(f) || f.Payload.State != Verified || f.Type < 1 || kind > lastRegisteredFrame && !admitted
}

// frameFinding builds a finding of the item at position of segment ordinal, with the
// bytes of the item when its code states them (P2 section 5.2).
func (b *resultBuild) frameFinding(ordinal, position int, code FindingCode, reason FindingReason) contentFinding {
	return contentFinding{ordinal, Finding{Code: code, Reason: reason, Position: uintPointer(uint64(position))}}
}

// itemFinding is a frame finding with the count that the refusal of a total states.
func (b *resultBuild) itemFinding(ordinal, position int, code FindingCode, reason FindingReason, count *uint64) contentFinding {
	found := b.frameFinding(ordinal, position, code, reason)
	found.Count = count
	return found
}

// recordContentError records the finding of a content failure at a frame and reports
// whether the failure stops the fold of the segment.
func (b *resultBuild) recordContentError(failure *contentFailure, ordinal, position int, findings *[]contentFinding) bool {
	switch {
	case failure.unknown:
		*findings = append(*findings, b.frameFinding(ordinal, position, FindingUnsupportedCritical, 0))
		return true
	case failure.formed:
		*findings = append(*findings, b.itemFinding(ordinal, position, FindingExceedsCapacity, ReasonTotalFormed, uintPointer(failure.count)))
	default:
		*findings = append(*findings, b.itemFinding(ordinal, position, FindingMalformedValue, reasonCode(failure.reason), nil))
	}
	return false
}

// segmentFold holds the R11/R12 state that one decided frame passes to the next.
type segmentFold struct {
	build                *resultBuild
	segment              *Segment
	ordinal              int
	lastCommit, docDoubt int
	graph                *graphContent
	out                  *segmentContent
	findings             *[]contentFinding
	opened               *sealedOpening
	table                *segmentKeyTable
	counted              uint64
	hiddenBefore         idBound
	stopped              bool
	stoppedAt            int
	sealedSegment        bool
	// wholeSegment is true when the segment holds every item that the read found in it.
	wholeSegment bool
	// ordinary is the position of the frame being judged among the ordinary frames.
	ordinary uint64
	// strings admits the string indexes of the segment; it is nil below registry 3.
	strings *stringIndexStore
	// ownsClaims is true when the claims of the segment have a dictionary of their own. A
	// forward read has one dictionary for a segment, which its graph fills.
	ownsClaims bool
	// covered holds the intervals that the summaries and source indexes admitted.
	covered coveredIntervals
}

func newSegmentContent(registry uint64) *segmentContent {
	return &segmentContent{
		firstIneligible: -1, opaque: make(map[int]struct{}), reasons: make(map[int]OpaqueReason),
		registry: registry, foldedRecords: make(map[int]struct{}),
	}
}

// readSegmentContent folds the frames of segment ordinal in item order. lastCommit is
// the position of the last valid commit, or 0.
func (b *resultBuild) readSegmentContent(ordinal int, formed *formedBudget, lastCommit int, findings *[]contentFinding) (*segmentContent, error) {
	s := &b.wire.Segments[ordinal]
	registry := s.Opener.Registry
	graph := newGraphContent(formed, registry > b.registry)
	out := newSegmentContent(registry)
	docDoubt := len(s.Items)
	for position, item := range s.Items {
		if item.Kind == OpaqueItem || item.Kind == DamagedRegion {
			docDoubt = position
			break
		}
	}
	opened := newSealedOpening()
	s.opening = opened
	// P8-28: a segment that holds a keys or sealed frame has no index frame. The header's
	// canonical is then a finding at position 0; each index frame is opaque with malformed and
	// has a malformed_value of forbidden_combination unless an earlier check gave it one (P1-9).
	sealedSegment := b.sealedSegment(*s)
	if sealedSegment && s.Opener.Canonical != 0 {
		*findings = append(*findings, b.frameFinding(ordinal, 0, FindingMalformedValue, ReasonForbiddenCombination))
	}
	r := segmentFold{
		build: b, segment: s, ordinal: ordinal, lastCommit: lastCommit, docDoubt: docDoubt,
		graph: graph, out: out, findings: findings, opened: opened, table: s.keyTable(b.registry), stoppedAt: -1, sealedSegment: sealedSegment, wholeSegment: true,
	}
	if min(registry, b.registry) >= 3 {
		r.strings = &stringIndexStore{segment: ordinal, claims: newClaimStore(newTermDictionary(newTermPool(), ordinal))}
		r.ownsClaims = true
	}
	b.strings = append(b.strings, &r)
	for position, item := range s.Items {
		if item.Frame == nil {
			continue
		}
		if err := r.accept(frameAt{position: position, frame: item.Frame}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *segmentFold) accept(wireFrame frameAt) error {
	b, s := r.build, r.segment
	if !b.work.boundary() {
		return b.work.stopped
	}
	frameOrdinal := r.counted
	wire := wireFrame.frame
	r.ordinary = frameOrdinal
	r.settle(wire)
	if !wire.Transparent && wire.EffectiveID != nil {
		r.counted++
	}
	if r.sealedSegment && s.Opener.Registry >= 2 && !r.stopped {
		switch wire.Type {
		case keysType:
			previous := len(r.table.entries)
			r.table.apply(*s, wireFrame.position)
			r.opened.applied[wireFrame.position] = len(r.table.entries) > previous
			for _, issue := range wire.RecipientIssues {
				s.reportSealed(wireFrame.position, Finding{Code: FindingMalformedValue, Reason: reasonCode(issue.Reason)}, true)
			}
		case sealedType:
			outcome := s.openFrame(wireFrame.position, frameOrdinal, r.table, b.keys.sealing, b.payloads, b.failedOpenings, b.work)
			if b.work.stopped != nil {
				return b.work.stopped
			}
			r.opened.record(s, wireFrame.position, r.settleSealed(outcome))
		}
	}
	return r.foldDecided(wireFrame, frameOrdinal)
}

// foldDecided folds a frame whose opening is decided. frameOrdinal counts the ordinary frames with an
// effective identifier before it.
func (r *segmentFold) foldDecided(wireFrame frameAt, frameOrdinal uint64) error {
	listed := wireFrame
	if inner := r.opened.inner[listed.position]; inner != nil {
		listed.frame = inner
	}
	var reasons reasonSet
	r.foldFrame(listed, &reasons)
	if r.breaksMemberLayout(wireFrame, frameOrdinal) {
		r.out.opaque[listed.position] = struct{}{}
		reasons.add(OpaqueMalformed)
		*r.findings = append(*r.findings, r.build.frameFinding(r.ordinal, listed.position, FindingMalformedValue, ReasonUnorderedOrRepeated))
		delete(r.opened.members, listed.position)
	}
	if r.strings != nil {
		r.observeOccurrence(wireFrame)
	}
	if _, opaque := r.out.opaque[listed.position]; !opaque {
		return nil
	}
	return r.finishOpaque(wireFrame, reasons)
}

// observeOccurrence retains an ordinary frame as an occurrence a later index can name or
// cover (P5 sections 4.5 to 4.7), after the frame itself was folded.
func (r *segmentFold) observeOccurrence(wireFrame frameAt) {
	f, out, claims := wireFrame.frame, r.out, r.strings.claims
	record := r.nameable(wireFrame.position)
	record.kind, record.known = f.Type, f.typeKnown && f.Type != 0 && f.Type <= lastKnownFrameType
	if n := len(out.graph); n != 0 && out.graph[n-1].position == wireFrame.position {
		event := &out.graph[n-1]
		terms := event.frame.terms
		if f.Type == sealedType {
			event.frame.sealed = true
			if terms != nil {
				terms.sealed = true
			}
		}
		if terms != nil {
			record.defines, record.firstTerm, record.terms = true, terms.idBase, uint64(len(terms.terms))
		}
		record.rows = event.frame.rows
		if r.ownsClaims {
			claims.define(event.frame, record.doubt)
		}
	}
	if n := len(out.records); n != 0 && out.records[n-1].location.position == wireFrame.position {
		record.hasEntries, record.entries = true, out.records[n-1].entries
	}
	if n := len(out.blobs); n != 0 && out.blobs[n-1].position == wireFrame.position {
		record.blob = out.blobs[n-1].content
	}
	if f.Transparent || f.EffectiveID == nil {
		return
	}
	claims.observe(record)
	r.strings.observe(f.Type, record.known, record.blob, record.doubt)
}

// nameable is a record without content that states which terms the frame at position can name.
func (r *segmentFold) nameable(position int) sourceRecord {
	record := sourceRecord{next: r.graph.next, doubt: position >= r.docDoubt}
	if position >= r.lastCommit {
		record.hiddenBefore = r.hiddenBefore
	}
	return record
}

func (r *segmentFold) foldFrame(listed frameAt, reasons *reasonSet) {
	b, s, out, graph, opened := r.build, r.segment, r.out, r.graph, r.opened
	ordinal, findings, registry := r.ordinal, r.findings, s.Opener.Registry
	position, f := listed.position, listed.frame
	kind, hasKind := f.Type, f.typeKnown
	holds := envelopeHolds(f)
	if !holds {
		reasons.add(OpaqueMalformed)
	}
	note := reasons.add
	previousCutoff := r.hiddenBefore
	if f.Link == Broken && !f.Transparent {
		r.hiddenBefore = graph.next
	}
	stoppedOrdinary := r.stopped && !f.Transparent && kind != lastRegisteredFrame
	if out.firstIneligible < 0 && (stoppedOrdinary || blocksStatePrefix(f, kind, kind >= snapshotType && heldFrameType(kind, min(registry, b.registry)))) {
		out.firstIneligible = position
	}
	decoded, hasDecoded := f.Payload.Decoded, holds && f.Link != Broken && f.Payload.State == Verified
	if hasKind && kind == lastRegisteredFrame {
		if futureGeometry(f, registry > b.registry) {
			out.opaque[position] = struct{}{}
			note(OpaqueUnknownFrameType)
			if !r.stopped && decoded != nil && hasDecoded {
				*findings = append(*findings, b.unknownFrameType(ordinal, position))
			}
		}
		return
	}
	out.opaque[position] = struct{}{}
	if !hasKind || kind == 0 {
		note(OpaqueMalformed)
		return
	}
	switch {
	case kind == commitType:
		if hasDecoded && !r.stopped {
			delete(out.opaque, position)
		}
		return
	case f.isIndex() && r.sealedSegment:
		if !f.refusedBeforeContent() {
			*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, ReasonForbiddenCombination))
		}
		note(OpaqueMalformed)
		return
	case f.isIndex():
		b.indexFrame(ordinal, position, decoded, hasDecoded, registry, f.structural, r.stopped, out, note, findings)
		return
	case (registry >= 2 && b.registry >= 2) && kind == keysType:
		if opened.applied[position] {
			delete(out.opaque, position)
		} else if hasDecoded && !r.stopped {
			note(OpaqueMalformed)
		}
		return
	case (registry >= 2 && b.registry >= 2) && kind == sealedType:
		// A sealed frame that did not open stays opaque (P8 sections 7.2 and 3.6). An
		// admitted member index gives the fold nothing.
		if opened.members[position] != nil {
			delete(out.opaque, position)
		}
		if content, held := opened.terms[position]; held && !r.stopped {
			r.addGraph(position, graph.read(1, content, nil, false), previousCutoff)
		}
		if reason, refused := opened.reasons[position]; refused {
			note(reason)
			if reason == OpaqueUnsupportedCritical && !r.stopped {
				r.stopped = true
				r.stoppedAt = position
			}
		}
		return
	case kind >= snapshotType && heldFrameType(kind, min(registry, b.registry)):
		if hasDecoded && !r.stopped {
			r.admitFrame(position, f, note)
		}
		return
	case kind > lastRegisteredFrame && f.Malformed != "" && (registry <= b.registry || heldFrameType(kind, b.registry)):
		// The version of the segment does not hold the type, or the envelope has another fault (P2-57).
		note(OpaqueMalformed)
		return
	case kind > lastRegisteredFrame:
		critical, known := f.Critical, f.flagsKnown
		switch {
		case known && critical:
			*findings = append(*findings, b.frameFinding(ordinal, position, FindingUnsupportedCritical, 0))
			note(OpaqueUnsupportedCritical)
			r.stopped = true
			if r.stoppedAt < 0 {
				r.stoppedAt = position
			}
		default:
			note(OpaqueUnknownFrameType)
			if known {
				*findings = append(*findings, b.unknownFrameType(ordinal, position))
			}
		}
		return
	case r.stopped:
		return
	}
	if kind <= 5 {
		var content []byte
		if f.contentWithinCapacity {
			content = f.Content
		}
		graphFrame := graph.read(kind, content, decoded, hasDecoded)
		if graphFrame.failure != nil {
			r.stopped = b.recordContentError(graphFrame.failure, ordinal, position, findings)
			note(graphFrame.failure.opaqueReason())
			if r.stopped && r.stoppedAt < 0 {
				r.stoppedAt = position
			}
			if out.firstIneligible < 0 && !f.Transparent {
				out.firstIneligible = position
			}
		}
		if graphFrame.terms != nil || graphFrame.rows != nil {
			delete(out.opaque, position)
		}
		if graphFrame.rows != nil && graphFrame.rows.holds != nil && !*graphFrame.rows.holds {
			*findings = append(*findings, b.frameFinding(ordinal, position, FindingDeclaredOrderViolated, 0))
		}
		r.addGraph(position, graphFrame, previousCutoff)
		return
	}
	if !holds || !hasDecoded {
		return
	}
	if kind == 6 || kind == 7 {
		entries, failure := decodeRecords(f.Content, decoded, registry > b.registry, kind == 7)
		if failure == nil {
			cutoff := idBound{}
			if position >= r.lastCommit {
				cutoff = previousCutoff
			}
			out.records = append(out.records, recordFrame{
				location: recordLocation{ordinal, position}, entries: entries,
				termLimit: graph.next, hiddenBefore: cutoff, inDoubt: position >= r.docDoubt,
			})
			delete(out.opaque, position)
			out.foldedRecords[position] = struct{}{}
			if kind == suppressType {
				s.foldedSuppressItems = append(s.foldedSuppressItems, position)
			}
			return
		}
		r.stopped = b.recordContentError(failure, ordinal, position, findings)
		note(failure.opaqueReason())
		if r.stopped && r.stoppedAt < 0 {
			r.stoppedAt = position
		}
		if out.firstIneligible < 0 && !f.Transparent {
			out.firstIneligible = position
		}
		return
	}
	content, failure := decodeBlobContent(kind, f.Content, decoded, f.DecodedLength, registry > b.registry)
	if failure != nil {
		r.stopped = b.recordContentError(failure, ordinal, position, findings)
		note(failure.opaqueReason())
		if r.stopped && r.stoppedAt < 0 {
			r.stoppedAt = position
		}
		if out.firstIneligible < 0 && !f.Transparent {
			out.firstIneligible = position
		}
		return
	}
	out.blobs = append(out.blobs, blobFrameAt{position, content})
	delete(out.opaque, position)
}

// addGraph gives the segment what the graph frame at position contributes. An id below cutoff is
// hidden by a broken link before the frame, unless a commit follows (P3 section 2.8).
func (r *segmentFold) addGraph(position int, frame graphFrame, cutoff idBound) {
	if position < r.lastCommit {
		cutoff = idBound{}
	}
	r.out.graph = append(r.out.graph, graphAt{position, frame, position >= r.docDoubt, cutoff})
}

// admitFrame judges the content record and the decoded payload of a frame of a type that
// registry version 3 adds, and compares the claims of an admitted index (R19). A value that only
// a later version can hold makes the frame one of unknown type (P2-62), and any other violation
// makes it malformed.
func (r *segmentFold) admitFrame(position int, f *Frame, note func(OpaqueReason)) {
	b, out := r.build, r.out
	newer := r.segment.Opener.Registry > b.registry
	decoded, ordinary := f.Payload.Decoded, r.ordinary
	var failure *contentFailure
	at := r.nameable(position)
	// A lost item leaves the claims after it unverified, also with no frame between them.
	r.strings.claims.blocked = r.strings.claims.blocked || at.doubt
	// failed holds the reasons of the claims that the segment contradicts.
	var failed []FindingReason
	switch f.Type {
	case snapshotType:
		failure = checkSnapshot(decoded)
	case certificationType:
		failure = checkCertification(r.segment.Items[0], r.segment.Opener, position, decoded)
		if failure == nil && r.wholeSegment && !certificationCloses(r.segment.Items) {
			failure = &contentFailure{reason: ForbiddenCombination}
		}
	case summaryType:
		var claims summaryClaims
		if claims, failure = r.covered.checkSummary(f.Content, decoded, f.DecodedLength, ordinary, newer); failure == nil {
			failed = r.strings.claims.compareSummary(position, claims, &at)
		}
	case statePageType:
		failure = checkStatePage(f.Content, uint64(len(decoded)), newer)
	case executableType:
		failure = checkExecutable(f.Content, decoded, f.DecodedLength, newer)
	case stringIndexType:
		var index *stringIndex
		if index, failure = r.strings.admit(position, *f.EffectiveID, f.Content, decoded, newer, at.doubt); failure == nil && index.status == StringIndexContradicts {
			failed = append(failed, ReasonStringIndex)
		}
	case sourceIndexType:
		var claim sourceClaims
		if claim, failure = r.covered.checkSourceIndex(f.Content, decoded, ordinary, newer); failure == nil &&
			r.strings.claims.compareSource(position, claim, decoded) {
			failed = append(failed, ReasonSourceIndex)
		}
	}
	if failure == nil {
		delete(out.opaque, position)
		for _, reason := range failed {
			*r.findings = append(*r.findings, b.frameFinding(r.ordinal, position, FindingIndexClaimFailed, reason))
		}
		return
	}
	if failure.unknown {
		note(OpaqueUnknownFrameType)
		*r.findings = append(*r.findings, b.unknownFrameType(r.ordinal, position))
	} else {
		note(OpaqueMalformed)
		*r.findings = append(*r.findings, b.frameFinding(r.ordinal, position, FindingMalformedValue, reasonCode(failure.reason)))
	}
	if out.firstIneligible < 0 && !f.Transparent {
		out.firstIneligible = position
	}
}

func (r *segmentFold) finishOpaque(listed frameAt, found reasonSet) error {
	position, f := listed.position, listed.frame
	if f.Link == Broken && !f.Transparent {
		found.add(OpaqueChainBreak)
	}
	if r.stoppedAt >= 0 && position > r.stoppedAt {
		found.add(OpaqueStopped)
	}
	switch {
	case f.Payload.State == Damaged:
		found.add(OpaqueDamaged)
		if f.Payload.Reason == CodecConstraint && f.Type != lastRegisteredFrame {
			found.add(OpaqueMalformed)
		}
	case f.Payload.Reason == UnknownCodec:
		found.add(OpaqueUnknownCodec)
	case payloadRefused(f):
		found.add(OpaqueExceedsCapacity)
	}
	reason, ok := OpaqueReason(0), false
	for _, candidate := range opaquePrecedence {
		if found&(1<<candidate) != 0 {
			reason, ok = candidate, true
			break
		}
	}
	if !ok && f.Transparent && f.Link == Broken {
		// Its content is not read, and a broken link makes only an ordinary frame
		// opaque (P7 section 1.3).
		delete(r.out.opaque, position)
		return nil
	}
	if !ok {
		return fmt.Errorf("gts v2: opaque frame at position %d of segment %d has no P2 reason", position, r.ordinal)
	}
	r.out.reasons[position] = reason
	return nil
}

// unknownFrameType is the finding of a frame type that the registry of the reader
// does not hold.
func (b *resultBuild) unknownFrameType(ordinal, position int) contentFinding {
	return b.frameFinding(ordinal, position, FindingUnknownEnumerationValue, ReasonUnknownFrameType)
}
