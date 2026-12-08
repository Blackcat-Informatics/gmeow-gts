// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"slices"
)

// This file reads one frame by ranges (P7 section 3.9, READING A FRAME and LOCAL
// VERIFICATION OF A FRAME): the head of a frame by walking its CBOR heads, its payload
// and its tail as ranges, and the four checks that verify it locally.

// errNotFrame says that no frame stands at an offset: the item is not an array of 11
// elements in its shortest form, its element 0 is not the uint 2 in its one form or its
// element 1 is not a uint in its one form.
var errNotFrame = errors.New("v2: no frame stands at the offset")

// errNotBytes says that element 8 of a frame is not a bytes item, so that the declared
// length of its payload does not exist.
var errNotBytes = errors.New("v2: element 8 of the frame is not a bytes item")

// rangeFrame is a frame item that the read has walked: where its elements stand.
type rangeFrame struct {
	x, end uint64
	kind   uint64
	// starts holds the offset at which each of the elements 0 to 8 starts.
	starts [9]uint64
	// contentEnd is the end of element 4, the content record.
	contentEnd   uint64
	payloadStart uint64
	payloadLen   uint64
	payloadEnd   uint64
}

// stringsPolicy says whether the walk of a frame reads the content of the string at
// path, a path whose first index is the element of the frame; kind is the frame type.
type stringsPolicy func(path []uint64, kind, at, length uint64) bool

// readAllStrings is the policy of a frame read whole: every string of the head is read.
func readAllStrings([]uint64, uint64, uint64, uint64) bool { return true }

// frameHooks are the judgements that a head walk makes as it passes an element.
type frameHooks struct {
	// typed is called with the frame type once elements 0 and 1 are read.
	typed func(kind uint64) error
	// content is called with the number of bytes of element 4 once it is passed.
	content func(length uint64) error
}

// frameHead walks the head of the frame at x: elements 0 to 7 and the head of element
// 8. Every read is made inside r.bound.
func (r *rangeReader) frameHead(x uint64, strings stringsPolicy, hooks frameHooks) (*rangeFrame, error) {
	f := &rangeFrame{x: x}
	h, err := r.head(x)
	if err != nil {
		return nil, err
	}
	if h.major != 4 || h.indefinite || h.value != 11 || !h.shortest {
		return nil, errNotFrame
	}
	offset := h.end
	for element := range 8 {
		f.starts[element] = offset
		index := uint64(element)
		var policy func([]uint64, uint64, uint64) bool
		if strings != nil {
			policy = func(path []uint64, at, length uint64) bool {
				return strings(append([]uint64{index}, path...), f.kind, at, length)
			}
		}
		end, err := r.walk(offset, policy)
		if err != nil {
			return nil, err
		}
		switch element {
		case 0:
			if end-offset != 1 || r.view(offset, 1)[0] != 2 {
				return nil, errNotFrame
			}
		case 1:
			eh, ok := r.valueAt(offset, end)
			if !ok {
				return nil, errNotFrame
			}
			f.kind = eh
			if hooks.typed != nil {
				if err := hooks.typed(f.kind); err != nil {
					return nil, err
				}
			}
		case 4:
			f.contentEnd = end
			if hooks.content != nil {
				if err := hooks.content(end - offset); err != nil {
					return nil, err
				}
			}
		}
		offset = end
	}
	f.starts[8] = offset
	payload, err := r.head(offset)
	if err != nil {
		return nil, err
	}
	if payload.major != 2 || payload.indefinite {
		return nil, errNotBytes
	}
	f.payloadStart, f.payloadLen = payload.end, payload.value
	if f.payloadLen > r.bound || f.payloadStart > r.bound-f.payloadLen {
		return nil, errBeyond
	}
	f.payloadEnd = f.payloadStart + f.payloadLen
	return f, nil
}

// valueAt is the value of the uint in its one form that the kept bytes [from, to)
// hold.
func (r *rangeReader) valueAt(from, to uint64) (uint64, bool) {
	h, reason := readHead(r.view(from, to-from), 0)
	if reason != "" || h.major != 0 || !h.shortest || uint64(h.end) != to-from {
		return 0, false
	}
	return h.value, true
}

// readWhole reads the rest of the item of a frame whose head has been walked and that
// the offsets item gives the end of: its payload as one range, then its tail as one
// range, and returns the item.
func (r *rangeReader) readTail(f *rangeFrame) error {
	_, err := r.take(f.payloadEnd, f.end-f.payloadEnd)
	return err
}

// item returns the bytes of the frame, all of which have been read.
func (r *rangeReader) item(f *rangeFrame) []byte {
	return r.view(f.x, f.end-f.x)
}

// frameTypeKnown reports whether kind is a frame type of the registry version.
func frameTypeKnown(kind, registry uint64) bool {
	last := uint64(parityType)
	if registry > 1 {
		last = sealedType
	}
	return kind >= 1 && kind <= last
}

// itemBefore reads the item that stands before the frame at item index (READING A
// FRAME, item 1) and makes check 1 of LOCAL VERIFICATION OF A FRAME. It returns the
// predecessor value of the frame, or the reason of the failure; a failed read or a
// refused capacity is the error.
func (p *rangeProc) itemBefore(index int) (Digest, RangeReason, error) {
	var none Digest
	if p.known[index] {
		return p.preds[index], 0, nil
	}
	if index-1 == 0 {
		p.known[index], p.preds[index] = true, p.h0
		return p.h0, 0, nil
	}
	at, x := p.offset(index-1), p.offset(index)
	saved := p.r.bound
	p.r.bound = x
	defer func() { p.r.bound = saved }()
	// The content of no byte or text string is read but the anchor of a parity frame.
	var anchorAt, anchorLength uint64
	policy := func(path []uint64, kind, at, length uint64) bool {
		if kind == parityType && len(path) == 2 && path[0] == 4 && path[1] == 3 {
			anchorAt, anchorLength = at, length
			return true
		}
		return false
	}
	head, err := p.r.frameHead(at, policy, frameHooks{})
	switch {
	case errors.Is(err, errNotBytes):
		return none, RangePayload, nil
	case err != nil:
		return none, 0, p.mapError(err, RangeIdentifier)
	}
	if head.payloadEnd > x {
		return none, RangeIdentifier, nil
	}
	if _, err := p.r.take(head.payloadEnd, x-head.payloadEnd); err != nil {
		return none, 0, p.mapError(err, RangeIdentifier)
	}
	tail := p.r.view(head.payloadEnd, x-head.payloadEnd)
	identifierEnd, reason := itemEnd(tail, 0)
	if reason != "" {
		return none, RangeIdentifier, nil
	}
	if end, reason := itemEnd(tail, identifierEnd); reason != "" || end != len(tail) || tail[identifierEnd]>>5 != 4 {
		return none, RangeIdentifier, nil
	}
	transparent := p.r.view(head.starts[3], head.starts[4]-head.starts[3])
	if len(transparent) != 1 || transparent[0] != 0xf4 && transparent[0] != 0xf5 {
		return none, RangeIdentifier, nil
	}
	var value Digest
	switch {
	case head.kind == parityType && transparent[0] == 0xf5:
		if anchorLength != uint64(len(value)) || !p.contentIsRecord(head, 5) {
			return none, RangeIdentifier, nil
		}
		copy(value[:], p.r.view(anchorAt, anchorLength))
	case transparent[0] == 0xf5:
		return none, RangeIdentifier, nil
	default:
		raw, reason := byteValue(tail[:identifierEnd], len(value))
		if reason != "" {
			return none, RangeIdentifier, nil
		}
		copy(value[:], raw)
	}
	p.known[index], p.preds[index] = true, value
	return value, 0, nil
}

// contentIsRecord reports whether the content record of the frame is an array of
// size elements, from its first head, which the walk has read.
func (p *rangeProc) contentIsRecord(f *rangeFrame, size uint64) bool {
	h, reason := readHead(p.r.view(f.starts[4], min(f.contentEnd-f.starts[4], 9)), 0)
	return reason == "" && h.major == 4 && !h.indefinite && h.value == size
}

// mapError turns the error of a read into the error that ends the answer: a failed
// read and a refused capacity keep their reasons, and bytes that cannot be delimited,
// or an item that declares more than its range holds, give reason.
func (p *rangeProc) mapError(err error, reason RangeReason) error {
	var stop rangeStop
	if errors.As(err, &stop) {
		return stop
	}
	return rangeStop(reason)
}

// headOfEnvelope applies check 2 of LOCAL VERIFICATION to the elements 0 to 7 of the
// frame: it judges them as a whole read judges the envelope fields in their order, on
// a frame whose elements 8 to 10 are well formed.
func (p *rangeProc) headOfEnvelope(f *rangeFrame) bool {
	head := p.r.viewFilled(f.x+1, f.starts[8]-f.x-1)
	item := slices.Concat([]byte{0x8b}, head, []byte{0x40, 0x58, 0x20}, make([]byte, 32), []byte{0x80})
	return decodeFrame(item, p.opener.Registry > 1, p.registry).Malformed == ""
}
