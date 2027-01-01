// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// A decoded payload with an item deeper than the nesting limit is refused unless
// its frame has a typed failure that no byte at or after that item decides (P1 6.3a,
// "Shallow findings"). Only the content phase holds what such a finding needs:
// the link that a later witness can heal, the running term count, and the end of
// the fold. The payload check therefore records the refusal, and the content
// phase settles it with the decoders that judge every other payload.

// depthRefusal is the refusal of a payload that the content phase has yet to settle.
type depthRefusal struct {
	// decoded is the payload, and offset that of its first item deeper than the limit.
	// stored is its zstd frame when the read released decoded, which has size bytes.
	decoded, stored []byte
	size            uint64
	offset          int
	// target is the refused frame that a stored reference names. resolved is the
	// payload of the reference, and own its refusal, where the target is not refused
	// in the end.
	target   *Frame
	resolved Payload
	own      *depthRefusal
}

func depthRefused() Payload {
	return Payload{State: Unchecked, Reason: NestingDepth, Count: nestingLimit + 1}
}

// admitDepth gives the state of a verified payload that is a CBOR root, for a reader
// that applies limit, or none when limit is zero.
func (f *Frame) admitDepth(decoded []byte, limit int) Payload {
	if limit > 0 {
		if offset, deep := firstDeepOffset(decoded, limit); deep {
			f.depth = &depthRefusal{decoded: decoded, offset: offset}
			return depthRefused()
		}
	}
	return Payload{State: Verified, Decoded: decoded}
}

// awaitTarget gives a stored reference the refusal of its target until the
// content phase settles the target. resolved is its payload otherwise.
func (f *Frame) awaitTarget(target *Frame, resolved Payload) Payload {
	f.depth = &depthRefusal{target: target, resolved: resolved, own: f.depth}
	f.inherited = true
	return depthRefused()
}

// release drops a payload that can be decoded from the input again.
func (d *depthRefusal) release(f *frameFields) {
	if d.target == nil && f.storage.tag == 2 {
		d.decoded, d.stored, d.size = nil, f.storedPayload, f.DecodedLength
	}
}

// payload is the decoded payload, decoded again where the read released it.
func (d *depthRefusal) payload() []byte {
	if d.stored == nil {
		return d.decoded
	}
	// The payload check decoded and verified the same bytes.
	return decodeZstd(d.stored, d.stored[len(zstdHeader(d.size)):], d.size)
}

// settle decides the refusal of a frame that the content phase reaches, after
// every frame before it. A payload whose refusal does not stand is verified, and
// the content phase then judges the frame as any other.
func (r *segmentFold) settle(f *Frame) {
	refusal := f.depth
	if refusal == nil {
		return
	}
	f.depth = nil
	if refusal.target != nil {
		if refusal.target.Payload.State == Unchecked {
			return
		}
		f.Payload, f.inherited = refusal.resolved, false
		if refusal = refusal.own; refusal == nil {
			return
		}
	}
	if decoded := refusal.payload(); r.failsBefore(f, decoded[:refusal.offset]) {
		f.Payload = Payload{State: Verified, Decoded: decoded}
	}
}

// settleInspected settles each refusal of a segment that a read without a content phase
// walked, once its links are final. The first typed failure of a frame whose refusal
// does not stand becomes its Malformed, so that the frame is not reported as sound.
func (s *Segment) settleInspected(reader uint64) {
	if !slices.ContainsFunc(s.Items, func(item Item) bool { return item.Frame != nil && item.Frame.depth != nil }) {
		return
	}
	newer := s.Opener.Registry > reader
	r := segmentFold{
		build: &resultBuild{registry: reader}, segment: s,
		graph: newGraphContent(&formedBudget{limit: rdfFormedCapacity}, newer),
	}
	retained := make(map[*Frame][]byte)
	if s.Opener.Registry >= 3 {
		// The payloads that decide the state of the fold are a summary, a source index and, in
		// a newer segment, a content frame. They all stand in segments that keep them.
		for _, entry := range s.ordinary {
			retained[entry.frame] = entry.decoded
		}
	}
	for position, item := range s.Items {
		f := item.Frame
		if f == nil {
			continue
		}
		if f.depth != nil {
			r.settle(f)
			if f.Payload.State == Verified {
				f.Malformed = r.inspectedFailure(f, position)
			}
			f.Payload.Decoded = nil
		}
		r.pass(f, retained[f])
		if !f.Transparent && f.EffectiveID != nil {
			r.ordinary++
		}
	}
}

// inspectedFailure is the first typed failure of the frame at position, whose refusal does not
// stand.
func (r *segmentFold) inspectedFailure(f *Frame, position int) Reason {
	switch f.Type {
	case keysType:
		if declared := newSegmentKeyTable(r.graph.newer).declaration(f); declared != nil {
			return declared.reason
		}
		return ""
	case certificationType:
		if failure := checkCertification(r.segment.Items[0], r.segment.Opener, position, f.Payload.Decoded); failure != nil {
			return failure.reason
		}
		return ""
	}
	if failure := r.judgePayload(f, f.Payload.Decoded); failure != nil {
		return failure.reason
	}
	return ""
}

// pass advances the state on which a later refusal depends past a frame: the count of
// the terms defined, the interval that a summary or a source index admits, and the end of
// the fold at a critical value of a newer version.
func (r *segmentFold) pass(f *Frame, decoded []byte) {
	newer := r.graph.newer
	judged := envelopeHolds(f) && f.Link != Broken && f.Payload.State == Verified
	switch {
	case r.stopped || !f.typeKnown || f.Type == 0:
	case (f.Type == summaryType || f.Type == sourceIndexType) && heldFrameType(f.Type, min(r.segment.Opener.Registry, r.build.registry)):
		if judged {
			r.judgeCovering(f, decoded, &r.covered)
		}
	case f.Type > lastRegisteredFrame:
		r.stopped = newer && f.flagsKnown && f.Critical && !heldFrameType(f.Type, r.build.registry)
	case f.Type > packFrameType:
	default:
		if newer && judged {
			failure := r.judgePayload(f, decoded)
			r.stopped = failure != nil && failure.unknown
		}
		if f.Type == termsFrameType && f.contentWithinCapacity {
			r.graph.reserve(f.Content)
		}
	}
}

// failsBefore reports whether the content record of the frame, or prefix, the bytes of
// its payload before the first item too deep, has a typed failure. A value of a newer
// registry version is no failure (P1 2.7), so the refusal stands over it.
func (r *segmentFold) failsBefore(f *Frame, prefix []byte) bool {
	switch {
	case f.Link == Broken || !envelopeHolds(f):
		return false
	case r.stopped && !f.isIndex():
		return false
	}
	switch f.Type {
	case keysType, certificationType:
		// The grammar names every item, none as deep as the limit.
		return true
	}
	failure := r.judgePayload(f, prefix)
	return failure != nil && !failure.unknown && (!failure.payload || !failure.short)
}

// judgePayload returns the first failure of the content record and the payload of
// a frame, or nil for a type that the content phase does not judge.
func (r *segmentFold) judgePayload(f *Frame, payload []byte) *contentFailure {
	registry, reader := r.segment.Opener.Registry, r.build.registry
	newer, kind := registry > reader, f.Type
	var failure *contentFailure
	switch {
	case f.isIndex():
		return checkIndexPayload(payload, registry, reader, f.structural, r.stopped)
	case kind > lastRegisteredFrame && !heldFrameType(kind, min(registry, reader)):
	case kind == snapshotType:
		return checkSnapshot(payload)
	case kind == summaryType || kind == sourceIndexType:
		covered := r.covered
		return r.judgeCovering(f, payload, &covered)
	case kind == executableType:
		return checkExecutable(f.Content, payload, f.DecodedLength, newer)
	case kind == stringIndexType:
		if _, failure = checkStringIndexRecord(f.Content, newer); failure == nil {
			_, failure = checkStringIndexPayload(payload)
		}
	case kind > lastRegisteredFrame:
	case !f.contentWithinCapacity:
	case kind == 1:
		_, failure = decodeTerms(f.Content, payload, r.graph.next, r.graph.budget, newer)
	case rowPayloadSizes[kind] != 0:
		_, failure = decodeRows(kind, f.Content, payload, newer, nil, r.graph.alike)
	case kind == 6 || kind == suppressType:
		_, failure = decodeRecords(f.Content, payload, newer, kind == suppressType)
	default:
		_, failure = decodeBlobContent(kind, f.Content, payload, f.DecodedLength, newer)
	}
	return failure
}

// judgeCovering returns the first failure of a summary or a source index, and admits its
// interval to covered when it has none (P5-23a, P5-23g).
func (r *segmentFold) judgeCovering(f *Frame, payload []byte, covered *coveredIntervals) *contentFailure {
	newer := r.segment.Opener.Registry > r.build.registry
	if f.Type == summaryType {
		_, failure := covered.checkSummary(f.Content, payload, f.DecodedLength, r.ordinary, newer)
		return failure
	}
	_, failure := covered.checkSourceIndex(f.Content, payload, r.ordinary, newer)
	return failure
}

// settleSealed settles the refusal of the inner frame of a sealed frame. One that
// stands is the outcome of the sealed frame (P8 section 7.2, DEPTH). The inner frame keeps its
// type, and an inner terms frame the ids of its runs.
func (r *segmentFold) settleSealed(out sealedFrameOutcome) sealedFrameOutcome {
	if out.frame == nil || out.frame.depth == nil {
		return out
	}
	r.settle(out.frame)
	if out.frame.Payload.State == Unchecked {
		refused := depthRefusedSealed()
		refused.innerType = out.innerType
		if out.frame.Type == 1 {
			refused.terms = out.frame.Content
		}
		return refused
	}
	return out
}

// depthRefusedSealed is the outcome of a sealed frame refused for the depth of
// an item in one of its inner roots.
func depthRefusedSealed() sealedFrameOutcome {
	payload := depthRefused()
	return sealedFrameOutcome{
		reason:  OpaqueExceedsCapacity,
		finding: Finding{Code: FindingExceedsCapacity, Reason: reasonCode(payload.Reason), Count: uintPointer(payload.Count)},
		payload: &payload,
	}
}
