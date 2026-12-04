// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"unicode/utf8"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/_legacy_cbor.py: the generic CBOR values that the
// conversion reading of P9 (section 3.3) presents, kept without tag coercions, numeric key
// collisions or a depth cap, and their encoding for key comparison and for the identity
// preimage of a first-generation item.

// legacyKind is the kind of a generic value of a first-generation item.
type legacyKind uint8

// The kinds of generic value. lvInvalidText is a text string whose octets are not valid
// UTF-8: the conversion reading refuses to carry it (P9 section 8.2).
const (
	lvNull legacyKind = iota
	lvBool
	lvInt
	lvBytes
	lvText
	lvInvalidText
	lvFloat
	lvSimple
	lvTag
	lvMap
	lvArray
)

// legacyValue is a generic CBOR value. An integer is mag, or -1-mag when neg; a float is
// its binary64 image in num; a simple value and a tag number are num.
type legacyValue struct {
	kind    legacyKind
	flag    bool
	neg     bool
	mag     uint64
	num     uint64
	data    []byte
	items   []legacyValue
	entries []legacyEntry
}

// legacyEntry is a key and a value of a map, in item order.
type legacyEntry struct{ key, value legacyValue }

func legacyText(text string) legacyValue { return legacyValue{kind: lvText, data: []byte(text)} }
func legacyUint(n uint64) legacyValue    { return legacyValue{kind: lvInt, mag: n} }

// isText reports whether the value is the text string text.
func (v legacyValue) isText(text string) bool { return v.kind == lvText && string(v.data) == text }

// isBytes32 reports whether the value is a byte string of 32 octets.
func (v legacyValue) isBytes32() bool { return v.kind == lvBytes && len(v.data) == 32 }

// uint reports the value of a non-negative integer.
func (v legacyValue) uint() (uint64, bool) { return v.mag, v.kind == lvInt && !v.neg }

// fields are the entries of a map whose key is a text string, the last of a repeated key
// standing (python `_fields`); a value that is no map has none.
func (v legacyValue) fields() map[string]legacyValue {
	out := make(map[string]legacyValue, len(v.entries))
	if v.kind != lvMap {
		return out
	}
	for _, entry := range v.entries {
		if entry.key.kind == lvText {
			out[string(entry.key.data)] = entry.value
		}
	}
	return out
}

// extensions are the entries of the map whose key is no text string of fields
// (python `extensions`).
func (v legacyValue) extensions(fields map[string]struct{}) legacyValue {
	out := legacyValue{kind: lvMap}
	for _, entry := range v.entries {
		if _, known := fields[string(entry.key.data)]; entry.key.kind != lvText || !known {
			out.entries = append(out.entries, entry)
		}
	}
	return out
}

// containsInvalidText finds invalid UTF-8 at any depth of a value carried as RDF
// (python `contains_invalid_text`).
func (v legacyValue) containsInvalidText() bool {
	pending := []legacyValue{v}
	for len(pending) != 0 {
		item := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch item.kind {
		case lvInvalidText:
			return true
		case lvTag, lvArray:
			pending = append(pending, item.items...)
		case lvMap:
			for _, entry := range item.entries {
				pending = append(pending, entry.key, entry.value)
			}
		}
	}
	return false
}

// legacyItem is a decoded item with the offsets it spans.
type legacyItem struct {
	offset, end int
	value       legacyValue
}

// wideBits is the binary64 image of a half or single precision float of the given
// additional information and bits; a non-finite value keeps its sign and payload.
func wideBits(additional byte, bits uint64) uint64 {
	if additional == 27 {
		return bits
	}
	fracWidth, expWidth := uint(10), uint(5)
	if additional == 26 {
		fracWidth, expWidth = 23, 8
	}
	exponent := uint64(1)<<expWidth - 1
	if (bits>>fracWidth)&exponent == exponent {
		sign := bits >> (fracWidth + expWidth)
		fraction := bits & (1<<fracWidth - 1)
		return sign<<63 | 0x7ff<<52 | fraction<<(52-fracWidth)
	}
	if additional == 26 {
		return math.Float64bits(float64(math.Float32frombits(uint32(bits))))
	}
	sign := bits >> 15
	exp := int(bits>>10) & 0x1f
	fraction := float64(bits & 0x3ff)
	var magnitude float64
	if exp == 0 {
		magnitude = math.Ldexp(fraction, -24)
	} else {
		magnitude = math.Ldexp(1+fraction/1024, exp-15)
	}
	if sign != 0 {
		magnitude = math.Copysign(magnitude, -1)
	}
	return math.Float64bits(magnitude)
}

// readString reads the string whose head ends at position; length is nil for an
// indefinite one. A text string whose chunks are not each valid UTF-8 is invalid text.
func readString(data []byte, position int, head head, text bool) (legacyValue, int) {
	var chunks [][]byte
	if head.indefinite {
		for data[position] != 0xff {
			chunk, _ := readHead(data, position)
			position = chunk.end + int(chunk.value)
			chunks = append(chunks, data[chunk.end:position])
		}
		position++
	} else {
		chunks = append(chunks, data[position:position+int(head.value)])
		position += int(head.value)
	}
	joined := bytes.Join(chunks, nil)
	if !text {
		return legacyValue{kind: lvBytes, data: joined}, position
	}
	for _, chunk := range chunks {
		if !utf8.Valid(chunk) {
			return legacyValue{kind: lvInvalidText, data: joined}, position
		}
	}
	return legacyValue{kind: lvText, data: joined}, position
}

// legacyGroup is an open array, map or tag during the decoding of an item.
type legacyGroup struct {
	major    byte
	argument uint64
	left     int // -1 for an indefinite group
	children []legacyValue
}

func (g *legacyGroup) finish() legacyValue {
	switch g.major {
	case 4:
		return legacyValue{kind: lvArray, items: g.children}
	case 5:
		out := legacyValue{kind: lvMap, entries: make([]legacyEntry, 0, len(g.children)/2)}
		for i := 0; i+1 < len(g.children); i += 2 {
			out.entries = append(out.entries, legacyEntry{g.children[i], g.children[i+1]})
		}
		return out
	}
	return legacyValue{kind: lvTag, num: g.argument, items: g.children[:1]}
}

// decodeLegacyItem reads one item that spans exactly data[offset:end], a range that
// itemEnd delimited (python `decode_legacy_item`).
func decodeLegacyItem(data []byte, offset, end int) (legacyItem, error) {
	position := offset
	var groups []*legacyGroup
	for position < end {
		additional := data[position] & 31
		h, _ := readHead(data, position)
		position = h.end
		var value legacyValue
		switch h.major {
		case 2, 3:
			value, position = readString(data, position, h, h.major == 3)
		case 4, 5, 6:
			group := &legacyGroup{major: h.major, argument: h.value, left: 1}
			switch {
			case h.major == 6:
			case h.indefinite:
				group.left = -1
			default:
				group.left = int(h.value) * int(h.major-3)
			}
			if group.left != 0 {
				groups = append(groups, group)
				continue
			}
			value = group.finish()
		case 7:
			switch {
			case h.indefinite:
				value = groups[len(groups)-1].finish()
				groups = groups[:len(groups)-1]
			case additional >= 25:
				value = legacyValue{kind: lvFloat, num: wideBits(additional, h.value)}
			case h.value == 20 || h.value == 21:
				value = legacyValue{kind: lvBool, flag: h.value == 21}
			case h.value == 22:
				value = legacyValue{kind: lvNull}
			default:
				value = legacyValue{kind: lvSimple, num: h.value}
			}
		default:
			value = legacyValue{kind: lvInt, mag: h.value, neg: h.major == 1}
		}
		for {
			if len(groups) == 0 {
				return legacyItem{offset, end, value}, nil
			}
			parent := groups[len(groups)-1]
			parent.children = append(parent.children, value)
			if parent.left < 0 {
				break
			}
			parent.left--
			if parent.left != 0 {
				break
			}
			value = parent.finish()
			groups = groups[:len(groups)-1]
		}
	}
	return legacyItem{}, fmt.Errorf("gts v2: delimited CBOR item at offsets %d to %d has no value", offset, end)
}

// floatForm is the way an encoding writes a float: floatKey always as binary64, floatWide
// with the canonical non-finite values and floatShortest as the shortest exact form.
type floatForm uint8

const (
	floatKey floatForm = iota
	floatWide
	floatShortest
)

// halfBits is the half precision image of a binary64 value when it is exact.
func halfBits(bits uint64) (uint16, bool) {
	sign := uint16(bits>>63) << 15
	exp := int(bits>>52&0x7ff) - 1023
	frac := bits & (1<<52 - 1)
	switch {
	case bits<<1 == 0:
		return sign, true
	case exp > 15 || exp < -24:
		return 0, false
	case exp >= -14:
		if frac&(1<<42-1) != 0 {
			return 0, false
		}
		return sign | uint16(exp+15)<<10 | uint16(frac>>42), true
	}
	shift := uint(28 - exp)
	whole := uint64(1)<<52 | frac
	if whole&(1<<shift-1) != 0 {
		return 0, false
	}
	return sign | uint16(whole>>shift), true
}

func encodeFloat(bits uint64, form floatForm) []byte {
	if form != floatKey {
		if bits>>52&0x7ff == 0x7ff {
			switch {
			case bits&(1<<52-1) != 0:
				return []byte{0xf9, 0x7e, 0x00}
			case bits>>63 != 0:
				return []byte{0xf9, 0xfc, 0x00}
			}
			return []byte{0xf9, 0x7c, 0x00}
		}
		if form == floatShortest {
			if half, exact := halfBits(bits); exact {
				return []byte{0xf9, byte(half >> 8), byte(half)}
			}
			if single := float32(math.Float64frombits(bits)); math.Float64bits(float64(single)) == bits {
				u := math.Float32bits(single)
				return []byte{0xfa, byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)}
			}
		}
	}
	return append([]byte{0xfb}, byteBigEndian64(bits)...)
}

func byteBigEndian64(v uint64) []byte {
	return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// encodeLegacy encodes a source value for key comparison (floatKey) or for one identity
// preimage of P9 (floatWide, floatShortest); a map is written with its keys in bytewise
// order of their encodings.
func encodeLegacy(value legacyValue, floats floatForm) []byte {
	switch value.kind {
	case lvNull:
		return []byte{0xf6}
	case lvBool:
		return []byte{0xf4 | boolBit(value.flag)}
	case lvInt:
		if value.neg {
			return appendHead(nil, 1, value.mag)
		}
		return appendHead(nil, 0, value.mag)
	case lvBytes:
		return appendByteString(nil, value.data)
	case lvText, lvInvalidText:
		return append(appendHead(nil, 3, uint64(len(value.data))), value.data...)
	case lvFloat:
		return encodeFloat(value.num, floats)
	case lvSimple:
		if value.num < 24 {
			return []byte{0xe0 | byte(value.num)}
		}
		return []byte{0xf8, byte(value.num)}
	case lvTag:
		return append(appendHead(nil, 6, value.num), encodeLegacy(value.items[0], floats)...)
	case lvArray:
		out := appendHead(nil, 4, uint64(len(value.items)))
		for _, item := range value.items {
			out = append(out, encodeLegacy(item, floats)...)
		}
		return out
	}
	type pair struct{ key, value []byte }
	pairs := make([]pair, len(value.entries))
	for index, entry := range value.entries {
		pairs[index] = pair{encodeLegacy(entry.key, floats), encodeLegacy(entry.value, floats)}
	}
	slices.SortStableFunc(pairs, func(a, b pair) int { return bytes.Compare(a.key, b.key) })
	out := appendHead(nil, 5, uint64(len(pairs)))
	for _, p := range pairs {
		out = append(append(out, p.key...), p.value...)
	}
	return out
}

func boolBit(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// mergeLegacyMaps applies the shallow merge of P9, comparing keys by their encoded bytes:
// the last entry of a key stands and the keys are in ascending order of their encodings.
func mergeLegacyMaps(maps []legacyValue) legacyValue {
	byKey := make(map[string]legacyEntry)
	for _, value := range maps {
		for _, entry := range value.entries {
			byKey[string(encodeLegacy(entry.key, floatKey))] = entry
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := legacyValue{kind: lvMap}
	for _, key := range keys {
		out.entries = append(out.entries, byKey[key])
	}
	return out
}

// sourceIDMatches judges the stored identifier of a first-generation item against both
// item-wide float encodings of P9 (python `source_id_matches`).
func sourceIDMatches(item legacyValue, header bool) bool {
	var stored []legacyValue
	for _, entry := range item.entries {
		if entry.key.isText("id") {
			stored = append(stored, entry.value)
		}
	}
	if len(stored) != 1 || stored[0].kind != lvBytes {
		return false
	}
	content := legacyValue{kind: lvMap}
	for _, entry := range item.entries {
		if entry.key.isText("id") || (!header && entry.key.isText("sig")) {
			continue
		}
		content.entries = append(content.entries, entry)
	}
	for _, form := range []floatForm{floatWide, floatShortest} {
		if digest := blake3.Sum256(encodeLegacy(content, form)); bytes.Equal(digest[:], stored[0].data) {
			return true
		}
	}
	return false
}
