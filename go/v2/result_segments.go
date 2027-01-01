// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// segment assembles the segment_result of segment index.
func (b *resultBuild) segment(index int) SegmentResult {
	s := b.wire.Segments[index]
	readable := s.headerOutcome() == openerReadable
	registry, hashAlgorithm, profile := openerHeader(s)
	result := SegmentResult{
		Ordinal:          uint64(index),
		Offset:           uint64(s.Items[0].Offset),
		Length:           uint64(s.End - s.Items[0].Offset),
		Opener:           b.opener(index),
		HeaderIdentifier: s.Opener.ID,
		RegistryVersion:  registry,
		HashAlgorithm:    hashAlgorithm,
		Profile:          profile,
		Canonical:        b.canonical(index),
		ContentDigest:    b.segmentContentDigest(index),
		Publication:      s.publication,
	}
	result.Canonical.Claimed = canonicalClaimed(s)
	auth := b.authenticate(index)
	result.Authenticity, result.AuthenticatedFrames = auth.authenticity, auth.frames
	if !readable {
		// A segment whose opener is not readable has no frame result, no anchored,
		// committed or authenticated frame and no transparent frame (P7 section 1.2).
		result.Findings = mergeFindings(append(b.wireSegmentFindings(index), ownFoldStepped(b.segmentFindings(index))...), nil)
		result.Integrity = b.integrity(index, result)
		return result
	}
	commits := b.commitFindings(index)
	if commits == nil {
		commits = make(map[int][]stepFinding)
	}
	for position, claims := range b.prefixClaimFindings(index) {
		commits[position] = append(commits[position], claims...)
	}
	segmentNotes := b.wireSegmentFindings(index)

	result.Findings = mergeFindings(append(segmentNotes, ownFoldStepped(b.segmentFindings(index))...), nil)
	result.AnchoredFrames = anchoredFrames(s)
	result.CommittedFrames = b.committedFrames(index)
	for position, item := range s.Items {
		if item.Frame == nil {
			continue
		}
		if item.Frame.Transparent {
			result.TransparentFrames = append(result.TransparentFrames, uint64(position))
		}
		result.Frames = append(result.Frames, b.frame(index, position, commits, auth))
	}
	result.Integrity = b.integrity(index, result)
	return result
}

// anchoredFrames is the number of ordinary frames, counted from the first, before
// the first one whose link state is neither linked nor healed (P7 section 1.2). A
// frame with no effective identifier is not counted and does not end the run, and a
// detached frame ends it (a frame is detached only where reading resumes at a parity
// frame after a damaged region whose anchor is not the frame before it).
func anchoredFrames(s Segment) uint64 {
	var count uint64
	for _, item := range s.Items {
		frame := item.Frame
		if frame == nil || frame.Transparent || frame.EffectiveID == nil {
			continue
		}
		if frame.detached || (frame.Link != Linked && frame.Link != Healed) {
			break
		}
		count++
	}
	return count
}

// frame assembles the frame_result of the item at position of segment index.
func (b *resultBuild) frame(index, position int, commits map[int][]stepFinding, auth *segmentAuth) FrameResult {
	item := b.wire.Segments[index].Items[position]
	frame := item.Frame
	result := FrameResult{
		Position:   uint64(position),
		Offset:     uint64(item.Offset),
		Length:     uint64(item.End - item.Offset),
		FrameType:  item.frameType(),
		Link:       linkState(frame.Link),
		Payload:    b.payload(index, position),
		Stored:     storedState(frame.StoredMatches),
		Signatures: b.signatures(index, position, auth),
		Fold:       b.foldState(index, position),
		Rebuilds:   b.rebuilds(index, position),
		Findings:   b.frameFindingList(index, position, commits),

		refusedBeforeContent: frame.refusedBeforeContent(),
	}
	return result
}

// frameFindingList is the list of findings of the frame at position of segment index:
// the findings of the wire checks and those of the content fold. The finding of the
// envelope is the item's malformed_value; a malformed_value of the fold at the position
// stands instead of it.
func (b *resultBuild) frameFindingList(index, position int, commits map[int][]stepFinding) []Finding {
	fold := b.frameFindings(index, position)
	sealed := b.sealedFindings(index, position)
	wire := append(b.wireFrameFindings(index, position), commits[position]...)
	return joinFrameFindings(position, b.registry, b.kindOfFrame(b.wire.Segments[index].Items[position]), wire, sealed, fold)
}

func joinFrameFindings(position int, reader, kind uint64, wire, sealed []stepFinding, fold []Finding) []Finding {
	// The fold states the outcome of a frame type that the reader does not hold, which the
	// step ITEMS decides (R4). Every other finding of these codes is about a value of a
	// content record or of a payload, at CONTENT (R11).
	if kind > lastRegisteredFrame && !heldFrameType(kind, reader) {
		envelope := func(f Finding) bool {
			return f.Code == FindingUnsupportedCritical || f.Code == FindingUnknownEnumerationValue && f.Reason == ReasonUnknownFrameType
		}
		for _, found := range fold {
			if envelope(found) {
				wire = append(wire, stepFinding{found, 4})
			}
		}
		fold = slices.DeleteFunc(slices.Clone(fold), envelope)
	}
	wire = append(wire, sealed...)
	if hasFinding(fold, FindingMalformedValue, position) || slices.ContainsFunc(sealed, func(f stepFinding) bool { return f.Code == FindingMalformedValue }) {
		wire = slices.DeleteFunc(wire, func(f stepFinding) bool { return f.Code == FindingMalformedValue && f.step != sealedFindingStep })
	}
	return mergeFindings(wire, fold)
}

// frameType returns the decoded type when its field is a deterministic uint.
func (item Item) frameType() *uint64 {
	if item.Frame == nil || !item.Frame.typeKnown {
		return nil
	}
	value := item.Frame.Type
	return &value
}

// payload is the payload_state of the frame: that of the wire walk, or that of the
// inner payload of an opened sealed frame (sealedPayload).
func (b *resultBuild) payload(index, position int) PayloadRecord {
	if state, sealed := b.sealedPayload(index, position); sealed {
		return state
	}
	return payloadRecord(b.wire.Segments[index].Items[position].Frame.Payload)
}

func linkState(link Link) LinkState {
	switch link {
	case Linked:
		return LinkStateLinked
	case Healed:
		return LinkStateHealed
	}
	return LinkStateBroken
}

func storedState(matches *bool) *StoredState {
	if matches == nil {
		return nil
	}
	state := StoredStateMismatch
	if *matches {
		state = StoredStateMatches
	}
	return &state
}

// payloadRecord is the payload_state of a payload check (P7 section 1.3). The three
// size reasons of the check are the unchecked reason exceeds_capacity (P2).
func payloadRecord(payload Payload) PayloadRecord {
	switch payload.State {
	case Verified:
		return PayloadRecord{Tag: PayloadTagVerified}
	case Damaged:
		return PayloadRecord{Tag: PayloadTagDamaged}
	}
	if payload.Reason == UnknownCodec {
		return PayloadRecord{Tag: PayloadTagUnchecked, Reason: UncheckedUnknownCodec}
	}
	return PayloadRecord{Tag: PayloadTagUnchecked, Reason: UncheckedExceedsCapacity}
}

// signatureReasonCodes are the codes of the reason enumeration that the signature
// reasons of the verifier name (P2 section 6.2).
var signatureReasonCodes = map[SignatureReason]FindingReason{
	ReasonUnknownAlgorithm:     53,
	ReasonKeyNotHeld:           54,
	ReasonKeyMismatch:          57,
	ReasonValueLength:          58,
	ReasonNonCanonicalScalar:   59,
	ReasonSmallOrderKey:        60,
	ReasonSmallOrderNonce:      61,
	ReasonEquationFailed:       62,
	ReasonCompositeClassical:   63,
	ReasonCompositePostQuantum: 64,
}

// signatures lists the signature_result of each signature of the frame, in list
// order. The status, reason, algorithm and key identifier are the verifier's; the
// coverage and the authenticated flag are those of the authentication of the segment.
func (b *resultBuild) signatures(index, position int, auth *segmentAuth) []SignatureOutcome {
	return signatureOutcomes(b.wire.Segments[index].Items[position].Frame.Signatures, auth.signatures[position])
}

func signatureOutcomes(signatures []SignatureResult, coverage []signatureCoverage) []SignatureOutcome {
	if len(signatures) == 0 {
		return nil
	}
	out := make([]SignatureOutcome, len(signatures))
	for at, signature := range signatures {
		status := SignatureStatusUnverified
		switch signature.Status {
		case SignatureValid:
			status = SignatureStatusValid
		case SignatureInvalid:
			status = SignatureStatusInvalid
		}
		out[at] = SignatureOutcome{
			Status: status, Reason: signatureReasonCodes[signature.Reason],
			Algorithm: signature.Algorithm, KeyID: signature.KeyID,
		}
		if at < len(coverage) {
			out[at].CoverageFirst, out[at].CoverageEnd = coverage[at].first, coverage[at].end
			out[at].Authenticated = coverage[at].authenticated
		}
	}
	return out
}

// canonicalClaimed is the claimed flag of the canonical_result of a segment: a header
// opener that has links and states the canonical head (P7 section 4.6).
func canonicalClaimed(s Segment) bool {
	return s.Items[0].Kind == HeaderItem && s.headerOutcome() == openerReadable && s.Opener.Canonical == 1
}
