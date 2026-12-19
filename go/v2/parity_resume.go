// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// This file is the parity candidate of the resumption scan (P5 section 7.2, step 6):
// where no next item of a segment can be delimited, reading resumes at the first parity
// frame after the damaged region that passes the test of a candidate.

// parityPrefix is the bytes that begin every parity frame: the array of eleven, the item
// kind, the frame type, critical false and transparent true.
var parityPrefix = []byte{0x8b, 0x02, 0x10, 0xf4, 0xf5}

// nextParityPrefix is the first offset at or after from where the bytes of a parity
// envelope begin, or -1.
func nextParityPrefix(data []byte, from int) int {
	if from >= len(data) {
		return -1
	}
	at := bytes.Index(data[from:], parityPrefix)
	if at < 0 {
		return -1
	}
	return from + at
}

// parityEarlier is what condition 6 of P5 section 6.6 keeps of the parity frames read
// in a segment: the first of each, and whether any has a short span. A candidate is
// compared with this and not with each frame.
type parityEarlier struct {
	firsts map[uint64]bool
	short  bool
}

// remember records a parity frame whose link is not broken. A frame whose content
// record is not well typed is not recorded; in a segment of a later registry version,
// a frame whose envelope is as the type states and whose geometry is above 1 is a frame
// of unknown type that condition 6 does not see.
func (e *parityEarlier) remember(frame *Frame, newer bool) {
	content, ok := readParityContent(frame.Content)
	if !ok || (newer && frame.cleanParity && content.geometry > 1) {
		return
	}
	if e.firsts == nil {
		e.firsts = make(map[uint64]bool)
	}
	e.firsts[content.first] = true
	if length := content.end - content.first; content.end > content.first && length < paritySpanOctets {
		e.short = true
	}
}

// admits reports whether a parity frame with this first passes condition 6.
func (e *parityEarlier) admits(first uint64) bool { return !e.short && !e.firsts[first] }

// parityPayloadLength is the length of the deterministic encoding of the parity payload
// of a span of length octets (P5 section 6.5).
func parityPayloadLength(layout parityLayout) uint64 {
	head := func(value int) uint64 { return uint64(len(appendHead(nil, 0, uint64(value)))) }
	digests := uint64(layout.dataShards+layout.parityShards) * 17
	return 1 + head(layout.dataShards) + head(layout.parityShards) + digests +
		head(layout.parityBytes()) + uint64(layout.parityBytes())
}

// testParityCandidate tests the parity candidate at offset by the parts of P5 section
// 7.2, step 6, in order: the envelope, the link with its anchor as predecessor, the
// charge, the payload and the table under the opener of the segment. A candidate that
// passes returns its anchor and has been charged; its frame is not charged again. A
// candidate whose charge is the first that the total refuses returns the refusal.
func (s *Segment) testParityCandidate(data []byte, offset int, budget *payloadBudget) (*Digest, *ResyncRefusal) {
	end, reason := itemEnd(data, offset)
	if reason != "" {
		return nil, nil
	}
	fields := decodeFrame(data[offset:end], s.Opener.Registry, budget.capacity.RegistryVersion, budget.capacity.StoredBytesPerFrame)
	if fields.Type != parityType || !fields.cleanParity || fields.Malformed != "" || fields.StoredID == nil || fields.identity == nil {
		return nil, nil
	}
	content, ok := readParityContent(fields.Content)
	length := content.end - content.first
	if !ok || content.geometry != 1 || content.first%paritySpanOctets != 0 || content.end <= content.first ||
		length > paritySpanOctets || !s.earlier.admits(content.first) {
		return nil, nil
	}
	layout := newParityLayout(int(length))
	expected := parityPayloadLength(layout)
	if uint64(len(fields.storedPayload)) != expected || fields.DecodedLength != expected {
		return nil, nil
	}
	anchor := Digest(content.anchor)
	if id := fields.computeID(anchor); id == nil || *id != *fields.StoredID {
		return nil, nil
	}
	if budget.exhausted || expected > budget.capacity.StoredBytesPerFrame || expected > budget.capacity.DecodedBytesPerFrame {
		return nil, nil
	}
	if reason, count := budget.charge(expected); reason != "" {
		return nil, &ResyncRefusal{Offset: offset, Length: end - offset, Count: count}
	}
	if digest := hash("gts2 payload", fields.storedPayload); !bytes.Equal(digest[:], fields.payloadDigest) {
		return nil, nil
	}
	if _, ok := parityTable(fields.storedPayload, layout, s.Opener.ID, content.table); !ok {
		return nil, nil
	}
	budget.prepaid = &expected
	return &anchor, nil
}
