// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math/bits"
	"unicode/utf8"
)

// An encoded field can exceed the capacity and still decide the frame's
// identifier or first envelope violation. These rules consume its bytes in
// order, retaining only counts and the current head or partial UTF-8 rune.
type shapeField uint8

const (
	shapeAny shapeField = iota
	shapeUint
	shapeDigest
	shapeNameAlgorithm
	shapeNameDigest
	shapeRuns
	shapeOption
	shapeOptionTag
	shapeText
	shapeOptionU
	shapeArray0
	shapeArray1
	shapeArray2
	shapeArray3
	shapeArray4
	shapeArray5
	shapeArray6
)

var shapeByType = [...][]shapeField{
	1:  {shapeArray4, shapeUint, shapeRuns, shapeUint, shapeUint},
	2:  {shapeArray2, shapeUint, shapeUint},
	3:  {shapeArray2, shapeUint, shapeUint},
	4:  {shapeArray2, shapeUint, shapeUint},
	5:  {shapeArray1, shapeUint},
	6:  {shapeArray1, shapeUint},
	7:  {shapeArray1, shapeUint},
	8:  {shapeArray1, shapeDigest},
	9:  {shapeArray2, shapeDigest, shapeOption, shapeOptionTag},
	10: {shapeArray4, shapeDigest, shapeUint, shapeOption, shapeOptionTag, shapeUint},
	11: {shapeArray3, shapeDigest, shapeUint, shapeUint},
	12: {shapeArray3, shapeArray2, shapeNameAlgorithm, shapeNameDigest, shapeUint, shapeOption, shapeOptionTag},
	13: {shapeArray2, shapeUint, shapeUint},
	14: {shapeArray2, shapeUint, shapeDigest},
	15: {shapeArray2, shapeUint, shapeDigest},
	16: {shapeArray5, shapeUint, shapeUint, shapeUint, shapeDigest, shapeDigest},
}

// laterShapes are the shapes of the types that a version after the first registers.
var laterShapes = map[uint64][]shapeField{
	keysType:            {shapeArray2, shapeUint, shapeUint},
	sealedType:          {shapeArray3, shapeUint, shapeUint, shapeDigest},
	snapshotType:        {shapeArray0},
	certificationType:   {shapeArray0},
	structuralIndexType: {shapeArray2, shapeUint, shapeDigest},
	summaryType:         {shapeArray2, shapeUint, shapeUint},
	statePageType: {shapeArray6, shapeUint, shapeDigest, shapeArray2, shapeArray2, shapeNameAlgorithm, shapeNameDigest, shapeUint,
		shapeUint, shapeUint, shapeUint},
	executableType: {shapeArray1, shapeUint},
	// The position, option(member), name, length, scheme and law.
	stringIndexType: {shapeArray6, shapeUint, shapeOptionU, shapeOptionTag, shapeArray2, shapeNameAlgorithm, shapeNameDigest,
		shapeUint, shapeUint, shapeUint},
	sourceIndexType: {shapeArray5, shapeUint, shapeUint, shapeUint, shapeUint, shapeUint},
}

type contentShape struct {
	uintOption, optionNumber bool
	fields                   []shapeField
	runs                     uint64
	runAt                    int
	option, nameAlgorithm    uint64
	optionText               bool
	// Up to 2^64 - 1 children of each enclosed generic array may be
	// outstanding. A 64-bit input offset bounds the number of such arrays.
	anyLow, anyHigh uint64
	head            partialHead
	body            uint64
	text            bool
	rune            [utf8.UTFMax]byte
	runeBytes       int
	reason          Reason
}

func shapeOf(kind uint64) contentShape {
	return shapeFor(kind, 1)
}

// shapeFor is the envelope shape of the content record of a frame type for a
// reader of registry version reader, which judges at element 4 the record of every
// type it holds, whatever the segment's version (P1 3.1).
func shapeFor(kind, reader uint64) contentShape {
	if fields := laterShapes[kind]; fields != nil && heldFrameType(kind, reader) {
		return contentShape{fields: fields}
	}
	if kind < uint64(len(shapeByType)) && shapeByType[kind] != nil {
		return contentShape{fields: shapeByType[kind]}
	}
	return contentShape{anyLow: 1}
}

// versionedShape reports whether shapeFor differs for the type from the shape that a
// reader of registry version 1 judges.
func versionedShape(kind, reader uint64) bool {
	return heldFrameType(kind, reader)
}

func (s *contentShape) nextField() (shapeField, bool) {
	switch {
	case s.anyLow != 0 || s.anyHigh != 0:
		var borrow uint64
		s.anyLow, borrow = bits.Sub64(s.anyLow, 1, 0)
		s.anyHigh -= borrow
		return shapeAny, true
	case s.runs != 0:
		run := [...]shapeField{shapeArray2, shapeUint, shapeUint}
		field := run[s.runAt]
		s.runAt++
		if s.runAt == len(run) {
			s.runAt = 0
			s.runs--
		}
		return field, true
	case s.optionText:
		s.optionText = false
		return shapeText, true
	case s.optionNumber:
		s.optionNumber = false
		return shapeUint, true
	case len(s.fields) != 0:
		field := s.fields[0]
		s.fields = s.fields[1:]
		return field, true
	}
	return 0, false
}

func (s *contentShape) token(h head) Reason {
	field, exists := s.nextField()
	if !exists {
		return WrongLength
	}
	if h.major <= 4 && !h.shortest {
		return NotDeterministic
	}
	switch {
	case field >= shapeArray0 && h.major == 4:
		if h.value != uint64(field-shapeArray0) {
			return WrongLength
		}
	case field == shapeUint && h.major == 0:
	case field == shapeNameAlgorithm && h.major == 0:
		s.nameAlgorithm = h.value
	case (field == shapeDigest || field == shapeNameDigest) && h.major == 2:
		if (field == shapeDigest || s.nameAlgorithm == 1) && h.value != 32 {
			return WrongLength
		}
	case field == shapeRuns && h.major == 4:
		s.runs = h.value
	case (field == shapeOption || field == shapeOptionU) && h.major == 4:
		if h.value == 0 {
			return WrongLength
		}
		s.option = h.value
		s.uintOption = field == shapeOptionU
	case field == shapeOptionTag && h.major == 0:
		switch h.value {
		case 1, 2:
			if s.option != h.value {
				return WrongLength
			}
			s.optionText = h.value == 2 && !s.uintOption
			s.optionNumber = h.value == 2 && s.uintOption
		default:
			s.anyLow = s.option - 1
		}
	case field == shapeText && h.major == 3:
	case field == shapeAny:
		switch h.major {
		case 0, 1, 2, 3:
		case 4:
			var carry uint64
			s.anyLow, carry = bits.Add64(s.anyLow, h.value, 0)
			s.anyHigh += carry
		default:
			if s.head.bytes[0] != 0xf4 && s.head.bytes[0] != 0xf5 {
				return WrongType
			}
		}
	default:
		return WrongType
	}
	if h.major == 2 || h.major == 3 {
		s.body = h.value
		s.text = h.major == 3
	}
	return ""
}

func (s *contentShape) validText(data []byte) bool {
	for s.runeBytes != 0 && len(data) != 0 {
		s.rune[s.runeBytes] = data[0]
		s.runeBytes++
		data = data[1:]
		pending := s.rune[:s.runeBytes]
		if utf8.FullRune(pending) {
			if !utf8.Valid(pending) {
				return false
			}
			s.runeBytes = 0
		}
	}
	if utf8.Valid(data) {
		return true
	}
	for len(data) != 0 {
		_, n := utf8.DecodeRune(data)
		if n == 1 && data[0] >= utf8.RuneSelf {
			if utf8.FullRune(data) {
				return false
			}
			s.runeBytes = copy(s.rune[:], data)
			return true
		}
		data = data[n:]
	}
	return true
}

func (s *contentShape) feed(data []byte) {
	for len(data) != 0 && s.reason == "" {
		if s.body != 0 {
			n := int(min(uint64(len(data)), s.body))
			s.body -= uint64(n)
			if s.text && (!s.validText(data[:n]) || s.body == 0 && s.runeBytes != 0) {
				s.reason = WrongType
			}
			data = data[n:]
			continue
		}
		n, h, reason := s.head.read(data)
		data = data[n:]
		if reason == TornTail {
			return
		}
		if reason != "" {
			s.reason = reason
			return
		}
		s.reason = s.token(h)
	}
}

func (s *contentShape) verdict() Reason {
	if s.reason != "" {
		return s.reason
	}
	if s.head.have != 0 || s.body != 0 || len(s.fields) != 0 || s.runs != 0 || s.optionText || s.optionNumber || s.anyLow != 0 || s.anyHigh != 0 {
		return WrongLength
	}
	return ""
}
