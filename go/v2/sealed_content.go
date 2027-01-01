// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// sealedMember is an entry of a sealed member index (P8 section 8.3): the digest of a
// unit, the ordinal of its pack and its index in the pack.
type sealedMember struct {
	digest        [32]byte
	packOrdinal   uint64
	memberOrdinal uint64
}

// memberIndex is an opened sealed member index whose content and payload pass P8-43.
type memberIndex struct {
	position int
	ordinal  uint64
	keyIndex uint64
	first    uint64
	entries  []sealedMember
}

// sealedOpening is what the opening of a segment gives to the fold (P8 sections 6.7 and
// 7.2).
type sealedOpening struct {
	// inner is the inner frame of each sealed frame that opened to a frame, keyed by the
	// position of the sealed frame.
	inner map[int]*Frame
	// applied holds the positions of the keys frames that the key table applies.
	applied map[int]bool
	// reasons is the opaque reason of each sealed frame that did not open.
	reasons map[int]OpaqueReason
	// payloads is the payload check of each sealed frame whose opening changed its
	// payload state (P8 section 7.2, steps 6, 7 and 9); a frame not listed keeps its own.
	payloads map[int]Payload
	// innerTypes is the inner type of each resolved sealed frame (P8-62), keyed by position.
	innerTypes map[int]uint64
	// members is each sealed member index that passes P8-43 and P8-62, keyed by position. An
	// index has its layout judged as its frame is folded, and is then removed when it breaks it.
	members map[int]*memberIndex
	// terms is the content of each inner terms frame that is refused for the depth of its
	// payload, keyed by the position of the sealed frame.
	terms map[int][]byte
}

func newSealedOpening() *sealedOpening {
	return &sealedOpening{
		inner: make(map[int]*Frame), applied: make(map[int]bool), reasons: make(map[int]OpaqueReason),
		payloads: make(map[int]Payload), innerTypes: make(map[int]uint64), members: make(map[int]*memberIndex), terms: make(map[int][]byte),
	}
}

// hold keeps what the opening of the sealed frame at position i gives to the fold.
func (o *sealedOpening) hold(i int, out sealedFrameOutcome) {
	if out.innerType != 0 {
		o.innerTypes[i] = out.innerType
	}
	if out.frame != nil {
		o.inner[i] = out.frame
	}
	if out.terms != nil {
		o.terms[i] = out.terms
	}
	if out.member != nil {
		o.members[i] = out.member
	}
	if out.reason != 0 {
		o.reasons[i] = out.reason
	}
	if out.payload != nil {
		o.payloads[i] = *out.payload
	}
}

// record keeps the successful inner frame or the refusal at the outer frame.
func (o *sealedOpening) record(s *Segment, i int, out sealedFrameOutcome) {
	o.hold(i, out)
	if out.finding.Code != 0 {
		s.Items[i].Frame.Findings = append(s.Items[i].Frame.Findings, out.findingAt(s.Items[i], i))
	}
}

// findingAt is the finding of the outcome at the outer frame, which is item at position.
func (out sealedFrameOutcome) findingAt(item Item, position int) Finding {
	found := out.finding
	found.Position = uintPointer(uint64(position))
	switch found.Code {
	case FindingUnknownEnumerationValue, FindingUnsupportedCritical:
		// A finding of a value that the reader does not hold states its position alone (P2
		// section 5.2).
	default:
		found.Offset, found.Length = uintPointer(uint64(item.Offset)), uintPointer(uint64(item.End-item.Offset))
	}
	return found
}

func (s *Segment) reportSealed(i int, f Finding, location bool) {
	item := s.Items[i]
	f.Position = uintPointer(uint64(i))
	if location {
		f.Offset = uintPointer(uint64(item.Offset))
		f.Length = uintPointer(uint64(item.End - item.Offset))
	}
	item.Frame.Findings = append(item.Frame.Findings, f)
}
