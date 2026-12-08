// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
	"slices"
	"unicode/utf8"
)

// This file reads the plaintext of a sealed frame and the payload of a keys frame as
// the reference reader does: one CBOR item decoded without the closed grammar of P1
// (python/src/gts/v2/sealed.py), so that a value that the grammar refuses, such as an
// indefinite array, is a value of its kind here, and the deterministic form is judged
// separately where P8 requires it.

// cborKind is the kind of a decoded item that the sealed-frame judgements tell apart.
type cborKind int

const (
	cborOther cborKind = iota
	cborUint
	cborBytes
	cborArray
)

// kindOfItem classifies the delimited item.
func kindOfItem(item []byte) cborKind {
	h, reason := readHead(item, 0)
	if reason != "" {
		return cborOther
	}
	switch h.major {
	case 0:
		return cborUint
	case 2:
		return cborBytes
	case 4:
		return cborArray
	}
	return cborOther
}

// decodeFirst delimits the first item of data. eof is true when the data ends inside
// the item (the reference decoder's end of input), false for any other failure.
func decodeFirst(data []byte) (end int, eof, ok bool) {
	end, reason := itemEnd(data, 0)
	switch reason {
	case "":
		return end, false, validText(data[:end])
	case TornTail:
		return 0, true, false
	}
	return 0, false, false
}

// validText reports whether every text string of the delimited item is valid UTF-8,
// which the reference decoder requires of a value that it returns.
func validText(item []byte) bool {
	for at := 0; at < len(item); {
		h, _ := readHead(item, at)
		at = h.end
		if (h.major == 2 || h.major == 3) && !h.indefinite {
			body := item[at : at+int(h.value)]
			if h.major == 3 && !utf8.Valid(body) {
				return false
			}
			at += int(h.value)
		}
	}
	return true
}

// arrayElements lists the elements of a delimited array, definite or indefinite.
func arrayElements(item []byte) [][]byte {
	h, _ := readHead(item, 0)
	var out [][]byte
	rest := item[h.end:]
	if h.indefinite {
		for len(rest) > 0 && rest[0] != 0xff {
			end, _ := itemEnd(rest, 0)
			out, rest = append(out, rest[:end]), rest[end:]
		}
		return out
	}
	for range h.value {
		end, _ := itemEnd(rest, 0)
		out, rest = append(out, rest[:end]), rest[end:]
	}
	return out
}

// bytesOf is the octets of a delimited byte string, an indefinite one joined.
func bytesOf(item []byte) []byte {
	h, _ := readHead(item, 0)
	if !h.indefinite {
		return item[h.end:]
	}
	var out []byte
	for at := h.end; item[at] != 0xff; {
		chunk, _ := readHead(item, at)
		out = append(out, item[chunk.end:chunk.end+int(chunk.value)]...)
		at = chunk.end + int(chunk.value)
	}
	return out
}

// uintOf is the value of a delimited item of kind cborUint.
func uintOf(item []byte) uint64 {
	h, _ := readHead(item, 0)
	return h.value
}

// deterministic reports whether the delimited item is its own deterministic encoding:
// every head in its shortest form, no indefinite length, no float that a shorter
// float holds, and the keys of a map in the length-first bytewise order of P1.
func deterministic(item []byte) bool {
	for at := 0; at < len(item); {
		h, _ := readHead(item, at)
		if h.indefinite || (h.major <= 6 && !h.shortest) {
			return false
		}
		if h.major == 7 && !shortestFloat(item[at:h.end]) {
			return false
		}
		at = h.end
		if h.major == 2 || h.major == 3 {
			at += int(h.value)
		}
	}
	return mapsOrdered(item)
}

// shortestFloat reports whether the head of a float is the shortest form that holds
// its value.
func shortestFloat(head []byte) bool {
	switch len(head) {
	case 3:
		bits := uint16(head[1])<<8 | uint16(head[2])
		return bits&0x7c00 != 0x7c00 || bits&0x03ff == 0 || bits == 0x7e00 // the one NaN
	case 9:
		value := math.Float64frombits(uint64(head[1])<<56 | uint64(head[2])<<48 | uint64(head[3])<<40 |
			uint64(head[4])<<32 | uint64(head[5])<<24 | uint64(head[6])<<16 | uint64(head[7])<<8 | uint64(head[8]))
		return !math.IsNaN(value) && float64(float32(value)) != value
	case 5:
		bits := uint32(head[1])<<24 | uint32(head[2])<<16 | uint32(head[3])<<8 | uint32(head[4])
		value := math.Float32frombits(bits)
		return !math.IsNaN(float64(value)) && !halfHolds(value)
	}
	return true
}

// halfHolds reports whether a half-precision float holds the value exactly.
func halfHolds(value float32) bool {
	if value == 0 || math.IsInf(float64(value), 0) {
		return true
	}
	abs := math.Abs(float64(value))
	if abs > 65504 {
		return false
	}
	exponent := math.Ilogb(abs)
	if exponent < -14 {
		// a subnormal half is a multiple of 2^-24
		return math.Mod(abs, math.Ldexp(1, -24)) == 0
	}
	return math.Mod(abs, math.Ldexp(1, exponent-10)) == 0
}

// mapsOrdered reports whether every map of the item has its keys in the deterministic
// order and none repeated.
func mapsOrdered(item []byte) bool {
	ordered := true
	var walk func(at int) int
	walk = func(at int) int {
		h, _ := readHead(item, at)
		at = h.end
		switch h.major {
		case 2, 3:
			return at + int(h.value)
		case 4:
			for range h.value {
				at = walk(at)
			}
		case 5:
			var previous []byte
			for range h.value {
				start := at
				at = walk(at)
				key := item[start:at]
				if previous != nil && (len(previous) > len(key) || (len(previous) == len(key) && bytes.Compare(previous, key) >= 0)) {
					ordered = false
				}
				previous = key
				at = walk(at)
			}
		case 6:
			return walk(at)
		}
		return at
	}
	walk(0)
	return ordered
}

// zeroed reports whether every octet is zero.
func zeroed(data []byte) bool { return !slices.ContainsFunc(data, func(b byte) bool { return b != 0 }) }
