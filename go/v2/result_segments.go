// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file assembles the segment_result and frame_result records from the wire
// observations (P7 section 1.2). It ports the assembly of
// python/src/gts/v2/segment_result.py (`segment_results`, `frame_results`) and of
// python/src/gts/v2/file_result.py (`payload_state`). Every field that another
// module of the reader decides is filled by a method of its own file: see the
// STUB comments of result_integrity.go, result_commits.go, result_authentication.go,
// result_canonical.go, result_digest.go, result_fold.go, result_rebuilds.go,
// result_sealed.go, result_findings.go, result_visibility.go and result_leftout.go.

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
	}
	result.Canonical.Claimed = canonicalClaimed(s)
	auth := b.authenticate(index)
	result.Authenticity, result.AuthenticatedFrames = auth.authenticity, auth.frames
	if !readable {
		// A segment whose opener is not readable has no frame result, no anchored,
		// committed or authenticated frame and no transparent frame (P7 section 1.2).
		result.Findings = mergeFindings(b.wireSegmentFindings(index), b.segmentFindings(index))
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
	for _, note := range s.parityNotes {
		if note.Position == nil {
			segmentNotes = append(segmentNotes, note)
		} else {
			commits[int(*note.Position)] = append(commits[int(*note.Position)], note)
		}
	}
	result.Findings = mergeFindings(segmentNotes, b.segmentFindings(index))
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
		FrameType:  b.frameType(item),
		Link:       linkState(frame.Link),
		Payload:    b.payload(index, position),
		Stored:     storedState(frame.StoredMatches),
		Signatures: b.signatures(index, position, auth),
		Fold:       b.foldState(index, position),
		Rebuilds:   b.rebuilds(index, position),
		Findings:   b.frameFindingList(index, position, commits),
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
	// The items step decides the unsupported_critical of a frame whose type the reader
	// does not hold (R4); the fold gives the finding of a value of a newer registry
	// version at CONTENT (P7 section 3.2 and 3.3), so it stands later.
	if b.kindOfFrame(b.wire.Segments[index].Items[position]) > lastRegisteredFrame {
		for _, found := range fold {
			if found.Code == FindingUnsupportedCritical {
				wire = append(wire, stepFinding{found, 4})
			}
		}
		fold = slices.DeleteFunc(slices.Clone(fold), func(f Finding) bool { return f.Code == FindingUnsupportedCritical })
	}
	wire = append(wire, sealed...)
	if hasFinding(fold, FindingMalformedValue, position) || slices.ContainsFunc(sealed, func(f stepFinding) bool { return f.Code == FindingMalformedValue }) {
		wire = slices.DeleteFunc(wire, func(f stepFinding) bool { return f.Code == FindingMalformedValue && f.step != sealedFindingStep })
	}
	return mergeFindings(wire, fold)
}

// frameType is `present(t)` when element 1 of the envelope is a uint in its one
// form and `absent` otherwise (P7 section 1.2). Frame.Type is zero for both a type
// that is ill typed and the value 0, so the element is read again.
func (b *resultBuild) frameType(item Item) *uint64 {
	values := itemValues{remaining: b.wire.data[item.Offset:item.End][2:]}
	if value, reason := uintValue(values.next()); reason == "" {
		return &value
	}
	return nil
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
	frame := b.wire.Segments[index].Items[position].Frame
	if len(frame.Signatures) == 0 {
		return nil
	}
	out := make([]SignatureOutcome, len(frame.Signatures))
	for at, signature := range frame.Signatures {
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
		if coverage := auth.signatures[position]; at < len(coverage) {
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

// detached reports whether the frame at position is detached: reading resumed at a
// parity frame after a damaged region and its predecessor is the anchor of that parity
// frame, not the frame before it (P5 section 7.2).
func (s Segment) detached(position int) bool { return s.Items[position].Frame.detached }
