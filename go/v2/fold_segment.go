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
	graphFold     *graphContent
}

// frameAt is the item at a position with the frame that the fold reads there: the
// frame of the item, or the inner frame of an opened sealed frame (P8 section 6.7).
type frameAt struct {
	position int
	item     Item
	frame    *Frame
	// inner is true when frame is the inner frame of an opened sealed frame.
	inner bool
}

// kind is the frame type of the envelope, when element 1 is a uint; that of an inner
// frame is its own.
func (b *resultBuild) kindOf(f frameAt) (uint64, bool) {
	if f.inner {
		return f.frame.Type, true
	}
	values := itemValues{remaining: b.wire.data[f.item.Offset:f.item.End][2:]}
	value, reason := uintValue(values.next())
	return value, reason == ""
}

// envelopeHolds reports whether the envelope of the frame passes its grammar: the
// codec constraint is a defect of the payload, not of the envelope.
func envelopeHolds(f *Frame) bool { return f.Malformed == "" || f.Malformed == CodecConstraint }

// payloadRefused reports whether a capacity refused the payload of the frame.
func payloadRefused(f *Frame) bool {
	return f.Payload.State == Unchecked &&
		(f.Payload.Reason == StoredSize || f.Payload.Reason == DecodedSize || f.Payload.Reason == TotalDecoded || f.Payload.Reason == NestingDepth)
}

// rawCritical is the critical flag of a frame whose envelope is judged from its
// bytes: present only when both flags are one-byte booleans.
func (b *resultBuild) rawCritical(item Item) (critical, ok bool) {
	values := itemValues{remaining: b.wire.data[item.Offset:item.End][2:]}
	values.next()
	first, second := values.next(), values.next()
	if len(first) == 1 && len(second) == 1 && (first[0] == 0xf4 || first[0] == 0xf5) && (second[0] == 0xf4 || second[0] == 0xf5) {
		return first[0] == 0xf5, true
	}
	return false, false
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
	return !envelopeHolds(f) || f.Payload.State != Verified || f.Type < 1 || f.Type >= lastRegisteredFrame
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

// segmentFrames lists the frames of a readable segment in position order, as the wire
// walk read them.
func (b *resultBuild) segmentFrames(ordinal int) []frameAt {
	s := b.wire.Segments[ordinal]
	var out []frameAt
	for position, item := range s.Items {
		if item.Frame != nil {
			out = append(out, frameAt{position: position, item: item, frame: item.Frame})
		}
	}
	return out
}

// readSegmentContent folds the frames of segment ordinal in item order. lastCommit is
// the position of the last valid commit, or 0.
func (b *resultBuild) readSegmentContent(ordinal int, formed *formedBudget, lastCommit int, findings *[]contentFinding) (*segmentContent, error) {
	s := &b.wire.Segments[ordinal]
	registry := s.Opener.Registry
	storedLimit := b.capacity.StoredBytesPerFrame
	graph := newGraphContent(formed, registry)
	out := &segmentContent{
		firstIneligible: -1, opaque: make(map[int]struct{}), reasons: make(map[int]OpaqueReason),
		registry: registry, foldedRecords: make(map[int]struct{}), graphFold: graph,
	}
	docDoubt := len(s.Items)
	for position, item := range s.Items {
		if item.Kind == OpaqueItem || item.Kind == DamagedRegion {
			docDoubt = position
			break
		}
	}
	applies := make(map[int]reasonSet)
	stopped, hiddenBefore := false, idBound{}
	stoppedAt := -1
	opened := newSealedOpening()
	s.opening = opened
	table := s.keyTable(b.registry)
	var counted uint64
	// P8-28: a segment that holds a keys or sealed frame has no index frame. The header's
	// canonical is then a finding at position 0; each index frame is a malformed_value of
	// forbidden_combination and is opaque with malformed.
	sealedSegment := b.sealedSegment(*s)
	if sealedSegment && s.Opener.Canonical != 0 {
		*findings = append(*findings, b.frameFinding(ordinal, 0, FindingMalformedValue, ReasonForbiddenCombination))
	}
	// The keys and sealed frame types are codes of registry version 2: a reader of an older
	// version does not know them (P2 section 7).
	sealedKnown := registry >= 2 && b.registry >= 2
	for _, wireFrame := range b.segmentFrames(ordinal) {
		if !b.work.boundary() {
			return nil, b.work.stopped
		}
		frameOrdinal := counted
		wire := wireFrame.frame
		if !wire.Transparent && wire.EffectiveID != nil {
			counted++
		}
		if sealedKnown && !stopped {
			switch wire.Type {
			case keysType:
				previous := len(table.entries)
				table.apply(*s, wireFrame.position)
				opened.applied[wireFrame.position] = len(table.entries) > previous
				for _, issue := range wire.RecipientIssues {
					s.reportSealed(wireFrame.position, Finding{Code: FindingMalformedValue, Reason: reasonCode(issue.Reason)}, true)
				}
			case sealedType:
				outcome := s.openFrame(wireFrame.position, frameOrdinal, table, b.keys.sealing, b.payloads, b.failedOpenings, b.work)
				if b.work.stopped != nil {
					return nil, b.work.stopped
				}
				opened.record(s, wireFrame.position, outcome)
			}
		}
		// An opened sealed frame is folded as its inner frame at its position (P8 section 6.7).
		listed := wireFrame
		if inner := opened.inner[wireFrame.position]; inner != nil {
			listed.frame, listed.inner = inner, true
		}
		position, f := listed.position, listed.frame
		kind, hasKind := b.kindOf(listed)
		holds := envelopeHolds(f)
		if !holds {
			set := applies[position]
			set.add(OpaqueMalformed)
			applies[position] = set
		}
		note := func(reason OpaqueReason) {
			set := applies[position]
			set.add(reason)
			applies[position] = set
		}
		previousCutoff := hiddenBefore
		if f.Link == Broken && !f.Transparent {
			hiddenBefore = graph.next
		}
		stoppedOrdinary := stopped && !f.Transparent && kind != lastRegisteredFrame
		if out.firstIneligible < 0 && (stoppedOrdinary || blocksStatePrefix(f, kind)) {
			out.firstIneligible = position
		}
		decoded, hasDecoded := f.Payload.Decoded, holds && f.Link != Broken && f.Payload.State == Verified
		if hasKind && kind == lastRegisteredFrame {
			if b.futureGeometry(ordinal, position) {
				out.opaque[position] = struct{}{}
				note(OpaqueUnknownFrameType)
				if !stopped && decoded != nil && hasDecoded {
					*findings = append(*findings, b.unknownFrameType(ordinal, position))
				}
			}
			continue
		}
		out.opaque[position] = struct{}{}
		if !hasKind || kind == 0 {
			note(OpaqueMalformed)
			continue
		}
		switch {
		case kind == commitType:
			if hasDecoded && !stopped {
				delete(out.opaque, position)
			}
			continue
		case kind == indexType && sealedSegment:
			*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, ReasonForbiddenCombination))
			note(OpaqueMalformed)
			continue
		case kind == indexType:
			b.indexFrame(ordinal, position, decoded, hasDecoded, registry, stopped, out, note, findings)
			continue
		case sealedKnown && kind == keysType:
			if opened.applied[position] {
				delete(out.opaque, position)
			} else {
				note(OpaqueMalformed)
			}
			continue
		case sealedKnown && kind == sealedType:
			// A sealed frame that did not open stays opaque (P8 sections 7.2 and 3.6). An
			// admitted member index gives the fold nothing; its layout is judged after the
			// fold (P8 section 8.3), which keeps it opaque when it is refused.
			if member, resolved := opened.members[position]; resolved && member != nil {
				delete(out.opaque, position)
			}
			if reason, refused := opened.reasons[position]; refused {
				note(reason)
				if reason == OpaqueUnsupportedCritical && !stopped {
					stopped = true
					stoppedAt = position
				}
			}
			continue
		case (kind == 19 || kind == 20) && min(registry, b.registry) >= 3:
			if hasDecoded && !stopped {
				if reason := checkExtensionFrame(f, kind); reason != "" {
					note(OpaqueMalformed)
					*findings = append(*findings, b.frameFinding(ordinal, position, FindingMalformedValue, reasonCode(reason)))
				} else {
					delete(out.opaque, position)
				}
			}
			continue
		case kind > lastRegisteredFrame:
			critical, known := f.Critical, holds
			if !holds {
				critical, known = b.rawCritical(listed.item)
			}
			switch {
			case registry > 1 && known && critical:
				*findings = append(*findings, b.frameFinding(ordinal, position, FindingUnsupportedCritical, 0))
				note(OpaqueUnsupportedCritical)
				stopped = true
				if stoppedAt < 0 {
					stoppedAt = position
				}
			default:
				note(OpaqueUnknownFrameType)
				if registry > 1 && known && !critical {
					*findings = append(*findings, b.unknownFrameType(ordinal, position))
				}
			}
			continue
		case stopped:
			continue
		}
		if kind <= 5 {
			var content []byte
			if uint64(len(f.Content)) <= storedLimit {
				content = f.Content
			}
			graphFrame := graph.read(kind, content, decoded, hasDecoded)
			if graphFrame.failure != nil {
				stopped = b.recordContentError(graphFrame.failure, ordinal, position, findings)
				note(graphFrame.failure.opaqueReason())
				if stopped && stoppedAt < 0 {
					stoppedAt = position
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
			if position >= lastCommit {
				cutoff = previousCutoff
			}
			out.graph = append(out.graph, graphAt{position, graphFrame, position >= docDoubt, cutoff})
			continue
		}
		if !holds || !hasDecoded {
			continue
		}
		if kind == 6 || kind == 7 {
			entries, failure := decodeRecords(f.Content, decoded, registry, kind == 7)
			if failure == nil {
				cutoff := idBound{}
				if position >= lastCommit {
					cutoff = previousCutoff
				}
				out.records = append(out.records, recordFrame{
					location: recordLocation{ordinal, position}, entries: entries,
					termLimit: graph.next, hiddenBefore: cutoff, inDoubt: position >= docDoubt,
				})
				delete(out.opaque, position)
				out.foldedRecords[position] = struct{}{}
				if kind == suppressType {
					s.foldedSuppressItems = append(s.foldedSuppressItems, position)
				}
				continue
			}
			stopped = b.recordContentError(failure, ordinal, position, findings)
			note(failure.opaqueReason())
			if stopped && stoppedAt < 0 {
				stoppedAt = position
			}
			if out.firstIneligible < 0 && !f.Transparent {
				out.firstIneligible = position
			}
			continue
		}
		content, failure := decodeBlobContent(kind, f.Content, decoded, f.DecodedLength, registry)
		if failure != nil {
			stopped = b.recordContentError(failure, ordinal, position, findings)
			note(failure.opaqueReason())
			if stopped && stoppedAt < 0 {
				stoppedAt = position
			}
			if out.firstIneligible < 0 && !f.Transparent {
				out.firstIneligible = position
			}
			continue
		}
		out.blobs = append(out.blobs, blobFrameAt{position, content})
		delete(out.opaque, position)
	}
	positions := make([]int, 0, len(out.opaque))
	for position := range out.opaque {
		positions = append(positions, position)
	}
	slices.Sort(positions)
	for _, listed := range b.segmentFrames(ordinal) {
		position := listed.position
		if _, opaque := out.opaque[position]; !opaque {
			continue
		}
		f := listed.frame
		found := applies[position]
		if f.Link == Broken && !f.Transparent {
			found.add(OpaqueChainBreak)
		}
		if stoppedAt >= 0 && position > stoppedAt {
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
		if !ok {
			return nil, fmt.Errorf("gts v2: opaque frame at position %d of segment %d has no P2 reason", position, ordinal)
		}
		out.reasons[position] = reason
	}
	return out, nil
}

// unknownFrameType is the finding of a frame type that the registry of the reader
// does not hold.
func (b *resultBuild) unknownFrameType(ordinal, position int) contentFinding {
	return b.frameFinding(ordinal, position, FindingUnknownEnumerationValue, ReasonUnknownFrameType)
}

// checkExtensionFrame checks the ordinary snapshot or certification carrier.
// The selected P10 operation or an explicit P11 verification judges the evidence.
func checkExtensionFrame(frame *Frame, kind uint64) Reason {
	if frame.Critical || frame.Transparent || kind == 20 && (!frame.storedPlain || len(frame.records) != 0) {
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
	if kind == 19 {
		fields, reason := array(bytes, 2)
		if reason != "" {
			return reason
		}
		role, reason := uintValue(fields.next())
		if reason != "" {
			return reason
		}
		if role < 1 || role > 3 {
			return UnregisteredValue
		}
		return ""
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
