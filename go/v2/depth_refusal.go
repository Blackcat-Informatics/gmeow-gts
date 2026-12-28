// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// A decoded payload with an item deeper than the nesting limit is refused unless
// its frame has a finding that no byte at or after that item decides (P1 6.3a,
// "Shallow findings"). Only the content phase holds what such a finding needs:
// the link that a later witness can heal, the running term count, and the end of
// the fold. The payload check therefore records the refusal, and the content
// phase settles it with the decoders that judge every other payload.

// depthRefusal is the refusal of a payload that the content phase has yet to settle.
type depthRefusal struct {
	// decoded is the payload, and offset that of its first item deeper than the limit.
	decoded []byte
	offset  int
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

// admitDepth gives the state of a verified payload that is a CBOR root.
func (f *Frame) admitDepth(decoded []byte) Payload {
	if offset, deep := firstDeepOffset(decoded, nestingLimit); deep {
		f.depth = &depthRefusal{decoded: decoded, offset: offset}
		return depthRefused()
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
	if r.failsBefore(f, refusal.decoded[:refusal.offset]) {
		f.Payload = Payload{State: Verified, Decoded: refusal.decoded}
	}
}

// failsBefore reports whether a rule that is judged for the frame fails without a
// byte after prefix, the bytes of the payload before its first item too deep.
func (r *segmentFold) failsBefore(f *Frame, prefix []byte) bool {
	switch {
	case f.Link == Broken || !envelopeHolds(f):
		return false
	case f.isIndex() && r.sealedSegment:
		return true // P8-28 forbids the frame, whatever its payload.
	case r.stopped && !f.isIndex():
		return false
	}
	switch f.Type {
	case keysType, certificationType, sourceIndexType:
		// The grammar names every item, none as deep as the limit.
		return true
	}
	failure := r.judgePayload(f, prefix)
	return failure != nil && (!failure.payload || !failure.short && !failure.unknown)
}

// judgePayload returns the first failure of the content record and the payload of
// a frame, or nil for a type that the content phase does not judge.
func (r *segmentFold) judgePayload(f *Frame, payload []byte) *contentFailure {
	registry, reader := r.segment.Opener.Registry, r.build.registry
	newer, kind := registry > reader, f.Type
	var failure *contentFailure
	switch {
	case f.isIndex():
		return checkIndexPayload(payload, registry, reader, f.structural)
	case f.stringIndex:
		if _, failure = checkStringIndexRecord(f.Content); failure == nil {
			_, failure = checkStringIndexPayload(payload)
		}
	case kind > lastRegisteredFrame:
		switch {
		case min(registry, reader) < 3:
		case kind == snapshotType:
			return checkSnapshotFrame(f.Content, payload)
		case kind == executableType:
			return checkP12Frame(kind, f.Content, payload, f.DecodedLength, newer)
		}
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

// settleSealed settles the refusal of the inner frame of a sealed frame. One that
// stands is the outcome of the sealed frame (P8 section 7.2, DEPTH).
func (r *segmentFold) settleSealed(out sealedFrameOutcome) sealedFrameOutcome {
	if out.frame == nil || out.frame.depth == nil {
		return out
	}
	r.settle(out.frame)
	if out.frame.Payload.State == Unchecked {
		return depthRefusedSealed()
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
