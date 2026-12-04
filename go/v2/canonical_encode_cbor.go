// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file holds the deterministic CBOR writers that the canonical form of P7
// section 4.3 needs beyond appendHead (writer.go): signed integers, arrays of
// unsigned integers and nested records, as python/src/gts/v2 writes them with
// cbor2.dumps.

// encArray encodes a definite array of already encoded items.
func encArray(items ...[]byte) []byte {
	out := appendHead(nil, 4, uint64(len(items)))
	for _, item := range items {
		out = append(out, item...)
	}
	return out
}

// encUint encodes an unsigned integer.
func encUint(value uint64) []byte { return appendHead(nil, 0, value) }

// encText encodes a text string.
func encText(text string) []byte { return appendText(nil, text) }

// encBytes encodes a byte string.
func encBytes(value []byte) []byte { return appendByteString(nil, value) }

// encUints encodes an array of unsigned integers.
func encUints(values []uint64) []byte {
	out := appendHead(nil, 4, uint64(len(values)))
	for _, value := range values {
		out = appendHead(out, 0, value)
	}
	return out
}

// encDeltas encodes the first value of a column and then the signed difference of each
// value to the one before it (python rows.py, `_encode_deltas`).
func encDeltas(values []uint64) []byte {
	out := appendHead(nil, 4, uint64(len(values)))
	var previous uint64
	for index, value := range values {
		switch {
		case index == 0:
			out = appendHead(out, 0, value)
		case value >= previous:
			out = appendHead(out, 0, value-previous)
		default:
			// The integer previous-value is negative: -1-n with n one less than its size.
			out = appendHead(out, 1, previous-value-1)
		}
		previous = value
	}
	return out
}

// encSigned encodes the signed value that negative and magnitude name: magnitude
// when not negative, otherwise -1-magnitude.
func encSigned(negative bool, magnitude uint64) []byte {
	if negative {
		return appendHead(nil, 1, magnitude)
	}
	return appendHead(nil, 0, magnitude)
}

// encInt64 encodes a signed 64-bit integer.
func encInt64(value int64) []byte {
	if value < 0 {
		return appendHead(nil, 1, uint64(-(value + 1)))
	}
	return appendHead(nil, 0, uint64(value))
}
