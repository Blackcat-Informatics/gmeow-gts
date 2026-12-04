// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "encoding/binary"

// itemFramer delimits a single CBOR item across arbitrary input chunks. It retains
// only a partial head, the remaining string length, and the open enclosures of P1
// §6.3a. No part of a completed item or a string body is borrowed from a chunk.
type itemFramer struct {
	stack []byte
	depth int
	head  partialHead
	body  uint64
}

// partialHead retains the header bytes spanning two or more chunks. The
// original encoding is available through h.bytes[:decoded.end] on success.
type partialHead struct {
	bytes      [9]byte
	have, need int
}

func (h *partialHead) read(data []byte) (int, head, Reason) {
	if h.have == 0 {
		h.need = 1
		if info := data[0] & 31; info >= 24 && info <= 27 {
			h.need += 1 << (info - 24)
		}
	}
	n := copy(h.bytes[h.have:h.need], data)
	h.have += n
	if h.have != h.need {
		return n, head{}, TornTail
	}
	h.have = 0
	value, reason := readHead(h.bytes[:h.need], 0)
	return n, value, reason
}

// The stack stores each enclosure in at most its original head width, with the
// descriptor last. A map waiting for a value uses major 6 internally. A tag is
// an array of one child. Thus even a chain of one-byte tags uses one byte per tag.
func (w *itemFramer) push(major byte, value uint64, indefinite bool) {
	start := len(w.stack)
	if indefinite {
		w.stack = append(w.stack, major<<5|31)
	} else {
		w.stack = appendHead(w.stack, major, value)
		first := w.stack[start]
		copy(w.stack[start:], w.stack[start+1:])
		w.stack[len(w.stack)-1] = first
	}
	w.depth++
}

// finish accounts for one completed child, cascading through finished parents.
// A definite map counts pairs so the uint64 count can never overflow.
func (w *itemFramer) finish() bool {
	for len(w.stack) != 0 {
		last := len(w.stack) - 1
		first := w.stack[last]
		if first>>5 == 5 {
			w.stack[last] = 6<<5 | first&31
			return false
		}
		if first>>5 == 6 {
			w.stack[last] = 5<<5 | first&31
		}
		info := first & 31
		if info == 31 {
			return false
		}
		if info < 24 {
			if info > 1 {
				w.stack[last]--
				return false
			}
			w.stack = w.stack[:last]
		} else {
			width := 1 << (info - 24)
			count := w.stack[last-width : last]
			// Once the original count reaches zero, release its whole slot.
			// Until then its width stays fixed.
			var word [8]byte
			copy(word[8-width:], count)
			value := binary.BigEndian.Uint64(word[:]) - 1
			if value != 0 {
				binary.BigEndian.PutUint64(word[:], value)
				copy(count, word[8-width:])
				return false
			}
			w.stack = w.stack[:last-width]
		}
		w.depth--
	}
	return true
}

// advance consumes through the first complete item or the byte that establishes
// a failure. TornTail means more bytes can complete the item. A depth refusal
// counts its first over-depth byte even when the rest of that head has not arrived.
func (w *itemFramer) advance(data []byte, depthLimit int) (int, Reason) {
	for at := 0; ; {
		if w.body != 0 {
			n := min(w.body, uint64(len(data)-at))
			at += int(n)
			w.body -= n
			if w.body != 0 {
				return at, TornTail
			}
			if w.finish() {
				return at, ""
			}
		}
		if at == len(data) {
			return at, TornTail
		}
		if w.head.have == 0 {
			first := data[at]
			var parent byte
			if len(w.stack) != 0 {
				parent = w.stack[len(w.stack)-1]
			}
			stringChunk := parent == 0x5f || parent == 0x7f
			brk := first == 0xff && parent&31 == 31 && parent>>5 != 6
			if !brk && depthLimit > 0 {
				depth := w.depth + 1
				if stringChunk {
					depth--
				}
				if depth > depthLimit {
					return at + 1, NestingDepth
				}
			}
			if first == 0xff {
				at++
				if !brk {
					return at, UndelimitableInput
				}
				w.stack = w.stack[:len(w.stack)-1]
				w.depth--
				if w.finish() {
					return at, ""
				}
				continue
			}
			if stringChunk && (first>>5 != parent>>5 || first&31 == 31) {
				return at + 1, UndelimitableInput
			}
		}
		n, h, reason := w.head.read(data[at:])
		at += n
		if reason != "" {
			return at, reason
		}
		switch {
		case h.indefinite:
			w.push(h.major, 0, true)
			continue
		case (h.major == 2 || h.major == 3) && h.value != 0:
			w.body = h.value
			continue
		case (h.major == 4 || h.major == 5) && h.value != 0:
			w.push(h.major, h.value, false)
			continue
		case h.major == 6:
			w.push(4, 1, false)
			continue
		}
		if w.finish() {
			return at, ""
		}
	}
}
