// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// A CBOR boundary is determined independently of the GTS typed grammar.
type head struct {
	major      byte
	value      uint64
	end        int
	indefinite bool
	shortest   bool
}

func readHead(data []byte, offset int) (head, Reason) {
	if offset == len(data) {
		return head{}, TornTail
	}
	first := data[offset]
	info := first & 31
	h := head{major: first >> 5, end: offset + 1}
	switch {
	case info < 24:
		h.value, h.shortest = uint64(info), true
	case info <= 27:
		width := 1 << (info - 24)
		if width > len(data)-h.end {
			return head{}, TornTail
		}
		for _, octet := range data[h.end : h.end+width] {
			h.value = h.value<<8 | uint64(octet)
		}
		h.end += width
		if h.major == 7 && info == 24 && h.value < 32 {
			return head{}, UndelimitableInput
		}
		h.shortest = h.value >= [...]uint64{24, 256, 65536, 1 << 32}[info-24]
	case info == 31 && h.major >= 2 && h.major != 6:
		h.indefinite = true
	default:
		return head{}, UndelimitableInput
	}
	return h, ""
}

// nestingLimit is the greatest depth of an item in any root. The top-level
// items of a root stand at depth 1; arrays, tags and maps enclose.
const nestingLimit = 1024

// itemEnd walks heads iteratively and applies no depth bound.
func itemEnd(data []byte, offset int) (int, Reason) {
	return itemEndWithin(data, offset, 0)
}

// itemEndWithin walks heads iteratively. Map counts track pairs to avoid
// doubling a count that may use the entire uint64 range. With a depthLimit
// above zero, the first item deeper than the limit ends the walk with the
// reason NestingDepth and the offset of its first byte, before any other check
// of that item. The chunks of an indefinite string and the break that closes
// an enclosure are not items of their own.
func itemEndWithin(data []byte, offset, depthLimit int) (int, Reason) {
	var walk itemFramer
	consumed, reason := walk.advance(data[offset:], depthLimit)
	switch reason {
	case "":
		return offset + consumed, ""
	case NestingDepth:
		return offset + consumed - 1, reason
	default:
		return 0, reason
	}
}

// versionKey compares the decoded text with "v" without concatenating chunks.
func versionKey(item []byte) bool {
	h, _ := readHead(item, 0)
	if h.major != 3 {
		return false
	}
	if !h.indefinite {
		return bytes.Equal(item[h.end:], []byte("v"))
	}
	found := false
	for at := h.end; item[at] != 0xff; {
		chunk, _ := readHead(item, at)
		if chunk.value != 0 {
			if found || chunk.value != 1 || item[chunk.end] != 'v' {
				return false
			}
			found = true
		}
		at = chunk.end + int(chunk.value)
	}
	return found
}

func generation(item []byte) (grammar Grammar, version uint64) {
	h, _ := readHead(item, 0)
	if h.major == 4 && (h.indefinite || h.value >= 2) {
		kind, reason := readHead(item, h.end)
		if reason == "" && kind.major == 0 && (kind.value == 1 || kind.value == 5) {
			versionHead, reason := readHead(item, kind.end)
			if reason == "" && versionHead.major == 0 {
				return RecordGrammar, versionHead.value
			}
		}
	}
	if h.major == 6 && h.value == 55799 {
		h, _ = readHead(item, h.end)
	}
	if h.major != 5 {
		return "", 0
	}
	end := len(item)
	if h.indefinite {
		end--
	}
	for at := h.end; at < end; {
		value, _ := itemEnd(item, at)
		if versionKey(item[at:value]) {
			v, _ := readHead(item, value)
			if v.major == 0 {
				return LegacyGrammar, v.value
			}
			return "", 0
		}
		at, _ = itemEnd(item, value)
	}
	return "", 0
}

// firstDeepOffset returns the offset of the first byte of the first item deeper
// than the limit in the CBOR root of a decoded payload, its first item: bytes
// that remain after it are no items of the root and have no depth (P1 6.3a). It
// reports false when the walk meets bytes that are torn or malformed before
// such an item, or none is deeper.
func firstDeepOffset(data []byte, limit int) (int, bool) {
	if len(data) == 0 {
		return 0, false
	}
	end, reason := itemEndWithin(data, 0, limit)
	if reason != NestingDepth {
		return 0, false
	}
	return end, true
}
