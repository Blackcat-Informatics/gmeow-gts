// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// This file finds the parity frames at which reading resumes after a damaged region
// (P5 sections 6.4 to 6.6 and 7.2; python/src/gts/v2/parity.py): a frame of geometry 1
// whose content, payload, identifier and table digest all hold, tested in the order of
// its byte offset with the resync openers.

// parityCandidate is a parity frame at which reading resumes.
type parityCandidate struct {
	offset, end int
	anchor      Digest
	frame       Frame
}

// parityRefusal is a parity candidate that the total decoded length refuses.
type parityRefusal struct {
	offset, length int
	count          uint64
}

// parityScanner keeps the parity spans of one segment seen so far and tests the
// occurrences of the parity pattern in a damaged region.
type parityScanner struct {
	data   []byte
	opener Digest
	starts map[uint64]bool
	short  bool
}

func newParityScanner(data []byte, opener Digest) *parityScanner {
	return &parityScanner{data: data, opener: opener, starts: make(map[uint64]bool)}
}

// remember records the span of a parity frame of the segment whose link does not break.
// A geometry that this reader does not know is not recorded when the registry is newer.
func (p *parityScanner) remember(frame *Frame, newer bool) {
	c := cborCursor{data: frame.Content}
	content, ok := readParityContent(&c)
	if !ok || (newer && content.geometry > 1 && frame.Malformed == "") {
		return
	}
	p.starts[content.first] = true
	span := int64(content.end) - int64(content.first)
	p.short = p.short || (span >= 1 && span < paritySpanBytes)
}

// scan tests, in the order of their offsets, the resync openers and the parity
// candidates that start in [start, end); a parity candidate must start at or after
// damaged, the start of the item that failed.
func (p *parityScanner) scan(resync *resyncScanner, budget *payloadBudget, start, damaged, end int) (*Segment, *ResyncRefusal, *parityCandidate, *parityRefusal) {
	if budget.exhausted {
		return nil, nil, nil, nil
	}
	for at := start; at < end; {
		index := bytes.IndexByte(p.data[at:end], 0x8b)
		if index < 0 {
			break
		}
		offset := at + index
		at = offset + 1
		switch {
		case resyncClaimsMarker(p.data[offset:end]):
			if segment, refusal := resync.scan(offset, offset+1, budget); segment != nil || refusal != nil {
				return segment, refusal, nil, nil
			}
		case offset >= damaged && bytes.HasPrefix(p.data[offset:end], parityPattern):
			if candidate, refusal := p.candidate(offset, budget); candidate != nil || refusal != nil {
				return nil, nil, candidate, refusal
			}
		}
	}
	return nil, nil, nil, nil
}

// resyncClaimsMarker reports whether data starts with the bytes that open every resync
// opener: an array of eleven, the item kind 5, the generation 2 and the 16 byte marker.
func resyncClaimsMarker(data []byte) bool {
	return len(data) >= 20 && bytes.HasPrefix(data, []byte{0x8b, 5, 2, 0x50}) && bytes.Equal(data[4:20], resyncMarker[:])
}

// candidate tests the parity occurrence at offset.
func (p *parityScanner) candidate(offset int, budget *payloadBudget) (*parityCandidate, *parityRefusal) {
	c := cborCursor{data: p.data, at: offset + len(parityPattern)}
	content, ok := readParityContent(&c)
	if !ok || content.geometry != 1 || content.first%paritySpanBytes != 0 ||
		content.end <= content.first || content.end-content.first > paritySpanBytes {
		return nil, nil
	}
	if p.short || p.starts[content.first] {
		return nil, nil
	}
	layout := layoutOf(int(content.end - content.first))
	length := c.uint()
	digest := c.bytes(32)
	identityEnd := c.at
	c.record(1)
	if c.uint() != 1 {
		return nil, nil
	}
	payload := c.bytes(layout.payloadLength())
	if c.bad || length != uint64(len(payload)) {
		return nil, nil
	}
	identifier := c.bytes(32)
	c.record(0)
	if c.bad {
		return nil, nil
	}
	if frameID(content.anchor, p.data[offset+2:identityEnd]) != Digest(identifier) {
		return nil, nil
	}
	if length > budget.capacity.StoredBytesPerFrame || length > budget.capacity.DecodedBytesPerFrame {
		return nil, nil
	}
	if reason, count := budget.charge(length); reason != "" {
		return nil, &parityRefusal{offset, c.at - offset, count}
	}
	if got := hash("gts2 payload", payload); !bytes.Equal(got[:], digest) {
		return nil, nil
	}
	if !validTable(payload, layout, p.opener, content.table) {
		return nil, nil
	}
	fields := decodeFrame(p.data[offset:c.at], false, implementedRegistry)
	frame := fields.Frame
	frame.Link, frame.ComputedID, frame.EffectiveID = Linked, frame.StoredID, nil
	frame.Payload = Payload{State: Verified, Decoded: payload}
	frame.contentWithinCapacity = true
	return &parityCandidate{offset: offset, end: c.at, anchor: content.anchor, frame: frame}, nil
}
