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
// knows those frame types (P8-28): it then has no index frame.
func (b *resultBuild) sealedSegment(s Segment) bool {
	return s.Opener.Registry >= 2 && b.registry >= 2 && slices.ContainsFunc(s.Items, func(item Item) bool {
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

// payloadRefused reports whether a capacity refused the payload of the frame.
func payloadRefused(f *Frame) bool {
	return f.Payload.State == Unchecked &&
		(f.Payload.Reason == StoredSize || f.Payload.Reason == DecodedSize || f.Payload.Reason == TotalDecoded || f.Payload.Reason == NestingDepth)
}

// blocksStatePrefix reports whether a frame ends the prefix of a segment that can name
// a graph state.
func blocksStatePrefix(f *Frame, kind uint64) bool {
	switch {
	case f.Transparent:
		return false
	case f.Link == Broken:
		return true
	case kind == lastRegisteredFrame:
		return false
	}
	return !envelopeHolds(f) || f.Payload.State != Verified || f.Type < 1 || f.Type >= lastRegisteredFrame && !f.structural && !f.stringIndex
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
	// strings admits the string indexes of the segment; it is nil below registry 3.
	strings *stringIndexStore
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
	// canonical is then a finding at position 0; each index frame is a malformed_value of
	// forbidden_combination and is opaque with malformed.
	sealedSegment := b.sealedSegment(*s)
	if sealedSegment && s.Opener.Canonical != 0 {
		*findings = append(*findings, b.frameFinding(ordinal, 0, FindingMalformedValue, ReasonForbiddenCombination))
	}
	r := segmentFold{
		build: b, segment: s, ordinal: ordinal, lastCommit: lastCommit, docDoubt: docDoubt,
		graph: graph, out: out, findings: findings, opened: opened, table: s.keyTable(b.registry), stoppedAt: -1, sealedSegment: sealedSegment,
	}
	if min(registry, b.registry) >= 3 {
		r.strings = &stringIndexStore{segment: ordinal}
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
	r.settle(wire)
	if !wire.Transparent && wire.EffectiveID != nil {
		r.counted++
	}
	if r.sealedSegment && !r.stopped {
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
	return r.foldDecided(wireFrame)
}

func (r *segmentFold) foldDecided(wireFrame frameAt) error {
	listed := wireFrame
	if inner := r.opened.inner[listed.position]; inner != nil {
		listed.frame = inner
	}
	var reasons reasonSet
	r.foldFrame(listed, &reasons)
	r.observeOccurrence(wireFrame)
	if _, opaque := r.out.opaque[listed.position]; !opaque {
		return nil
	}
	return r.finishOpaque(wireFrame, reasons)
}

// observeOccurrence retains an ordinary frame as an occurrence a later string index can
// name (P5-23f), after the frame itself was folded.
func (r *segmentFold) observeOccurrence(wireFrame frameAt) {
	f := wireFrame.frame
	if r.strings == nil || f.Transparent || f.EffectiveID == nil {
		return
	}
	var unit *blobContent
	if n := len(r.out.blobs); n != 0 && r.out.blobs[n-1].position == wireFrame.position {
		unit = r.out.blobs[n-1].content
	}
	r.strings.observe(f.Type, f.typeKnown, unit, wireFrame.position >= r.docDoubt)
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
	if out.firstIneligible < 0 && (stoppedOrdinary || blocksStatePrefix(f, kind)) {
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
		*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, ReasonForbiddenCombination))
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
		// admitted member index gives the fold nothing; its layout is judged after the
		// fold (P8 section 8.3), which keeps it opaque when it is refused.
		if member, resolved := opened.members[position]; resolved && member != nil {
			delete(out.opaque, position)
		}
		if reason, refused := opened.reasons[position]; refused {
			note(reason)
			if reason == OpaqueUnsupportedCritical && !r.stopped {
				r.stopped = true
				r.stoppedAt = position
			}
		}
		return
	case f.stringIndex:
		if hasDecoded && !r.stopped && r.strings != nil && f.EffectiveID != nil {
			index, failure := r.strings.admit(position, *f.EffectiveID, f.Content, decoded, registry > b.registry)
			switch {
			case failure != nil && failure.unknown:
				note(OpaqueUnknownFrameType)
				*findings = append(*findings, b.unknownFrameType(ordinal, position))
			case failure != nil:
				note(OpaqueMalformed)
				*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(failure.reason)))
				if out.firstIneligible < 0 && !f.Transparent {
					out.firstIneligible = position
				}
			default:
				delete(out.opaque, position)
				if index.status == StringIndexContradicts {
					*findings = append(*findings, b.frameFinding(ordinal, position, FindingIndexClaimFailed, ReasonStringIndex))
				}
			}
		}
		return
	case (kind == statePageType || kind == executableType) && min(registry, b.registry) >= 3:
		if hasDecoded && !r.stopped {
			failure := checkP12Frame(kind, f.Content, decoded, uint64(len(decoded)), registry > b.registry)
			switch {
			case failure != nil && failure.unknown:
				note(OpaqueUnknownFrameType)
				*findings = append(*findings, b.unknownFrameType(ordinal, position))
			case failure != nil:
				note(OpaqueMalformed)
				*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(failure.reason)))
			default:
				delete(out.opaque, position)
			}
		}
		return
	case (kind == 19 || kind == 20) && min(registry, b.registry) >= 3:
		if hasDecoded && !r.stopped {
			var reason Reason
			if kind == certificationType {
				reason = checkCertificationFrame(f)
			} else if failure := checkSnapshotFrame(f.Content, decoded); failure != nil {
				reason = failure.reason
			}
			if reason != "" {
				note(OpaqueMalformed)
				*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(reason)))
			} else {
				delete(out.opaque, position)
			}
		}
		return
	case kind > lastRegisteredFrame && f.Malformed != "" && (registry <= b.registry || heldFrameType(kind, b.registry)):
		// The version of the segment does not hold the type, or the envelope has another fault (P2-57).
		note(OpaqueMalformed)
		return
	case kind > lastRegisteredFrame:
		if kind == summaryType && min(registry, b.registry) >= 3 && hasDecoded && !r.stopped {
			// A summary that keeps its grammar has the outcome of a type without a use here.
			failure := checkSummaryPayload(decoded, f.DecodedLength, registry > b.registry)
			if failure != nil && !failure.unknown {
				note(OpaqueMalformed)
				*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(failure.reason)))
				return
			}
		}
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
		cutoff := idBound{}
		if position >= r.lastCommit {
			cutoff = previousCutoff
		}
		out.graph = append(out.graph, graphAt{position, graphFrame, position >= r.docDoubt, cutoff})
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

// checkSnapshotFrame checks the carrier of a snapshot, [role, body] with any item of
// the closed grammar as its body (P10 4.1). The P10 operation judges the evidence.
func checkSnapshotFrame(content, payload []byte) *contentFailure {
	if reason := checkRecord(content); reason != "" {
		return &contentFailure{reason: reason}
	}
	c := newPayloadCursor(payload)
	c.record(2)
	c.uintBetween(1, 3, UnregisteredValue)
	c.closedItem()
	return c.done()
}

// checkCertificationFrame checks the carrier of a certification. An explicit P11
// verification judges the evidence.
func checkCertificationFrame(frame *Frame) Reason {
	if !frame.storedPlain || len(frame.records) != 0 {
		return ForbiddenCombination
	}
	if reason := checkRecord(frame.Content); reason != "" {
		return reason
	}
	bytes := frame.Payload.Decoded
	end, reason := itemEnd(bytes, 0)
	if reason != "" || end != len(bytes) {
		return WrongLength
	}
	if reason := grammar(bytes); reason != "" {
		return reason
	}
	if len(bytes) > 1<<20 {
		return OutOfRange
	}
	fields, reason := array(bytes, 4)
	if reason != "" {
		return reason
	}
	if _, reason := byteValue(fields.next(), -1); reason != "" {
		return reason
	}
	readList := func(raw []byte, minimum, maximum uint64) Reason {
		head, reason := typedHead(raw, 4)
		if reason != "" {
			return reason
		}
		if head.value < minimum || head.value > maximum {
			return OutOfRange
		}
		values := itemValues{remaining: raw[head.end:]}
		for range head.value {
			if _, reason := byteValue(values.next(), -1); reason != "" {
				return reason
			}
		}
		return ""
	}
	if reason := readList(fields.next(), 1, 2); reason != "" {
		return reason
	}
	stamp, reason := option(fields.next())
	if reason != "" {
		return reason
	}
	if stamp != nil {
		if _, reason := byteValue(stamp, -1); reason != "" {
			return reason
		}
	}
	return readList(fields.next(), 0, 16)
}
