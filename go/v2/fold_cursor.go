// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "unicode/utf8"

// contentFailure is the first violation in a content record or a decoded payload of
// the content phase (python/src/gts/v2/_content.py): a malformed value with its wire
// reason, a content code that the registry version of the segment does not hold
// (unknown), or the refusal of the total formed length (formed, with the count that
// the refusal states).
type contentFailure struct {
	reason  Reason
	unknown bool
	formed  bool
	count   uint64
	// payload is set for a failure in the bytes of a payload, and short when it
	// needs a byte past their end.
	payload, short bool
}

// opaqueReason is the opaque reason that a content failure gives its frame (P2).
func (f *contentFailure) opaqueReason() OpaqueReason {
	switch {
	case f.unknown:
		return OpaqueUnsupportedCritical
	case f.formed:
		return OpaqueExceedsCapacity
	}
	return OpaqueMalformed
}

// foldCursor reads the deterministic records of the content phase. It extends the
// cursor of the RDF projection with the signed integers, booleans and options of the
// content records and with the content codes of a registry version above the reader's.
type foldCursor struct {
	rdfCursor
	// unknown is set when the first failure of the cursor is a content code that
	// the reader does not hold in a segment of a registry version above the reader's.
	unknown bool
	// payload is set for a cursor over the bytes of a payload.
	payload bool
}

func newFoldCursor(data []byte) *foldCursor { return &foldCursor{rdfCursor: rdfCursor{data: data}} }

func newPayloadCursor(data []byte) *foldCursor {
	c := newFoldCursor(data)
	c.payload = true
	return c
}

// failure is the failure of the cursor, or nil while it has none.
func (c *foldCursor) failure() *contentFailure {
	if c.reason == "" {
		return nil
	}
	return &contentFailure{reason: c.reason, unknown: c.unknown, payload: c.payload, short: c.short}
}

// contentCode reads a content code in 1..last. A larger value is an unknown content
// code when newer states a registry version above the reader's and an unregistered value otherwise.
func (c *foldCursor) contentCode(last uint64, newer bool) uint64 {
	value := c.uint()
	if c.reason != "" {
		return 0
	}
	switch {
	case value == 0:
		c.reason = UnregisteredValue
	case value > last && newer:
		c.reason, c.unknown = UnregisteredValue, true
	case value > last:
		c.reason = UnregisteredValue
	}
	return value
}

// uintBetween reads a uint in minimum..maximum, with reason for a value outside.
func (c *foldCursor) uintBetween(minimum, maximum uint64, reason Reason) uint64 {
	value := c.uint()
	c.check(value >= minimum && value <= maximum, reason)
	return value
}

// integer reads a uint or a negative integer: the value is -1-magnitude when negative.
func (c *foldCursor) integer() (negative bool, magnitude uint64) {
	h := c.takeHead(0, true)
	return h.major == 1, h.value
}

// boolean reads the simple value true or false in its one byte.
func (c *foldCursor) boolean() bool {
	start := c.pos
	h := c.takeHead(7, false)
	if c.reason == "" && (c.pos != start+1 || (h.value != 20 && h.value != 21)) {
		c.reason = WrongType
	}
	return h.value == 21
}

// option reads option(T): [1] or [2, T], decoding the value with decode for [2, T].
func (c *foldCursor) option(decode func()) bool { return c.versionedOption(false, decode) }

// versionedOption reads option(T) with the tag as a content code of contentCode.
func (c *foldCursor) versionedOption(newer bool, decode func()) bool {
	length := c.list()
	c.check(length > 0, WrongLength)
	tag := c.contentCode(2, newer)
	c.check(length == tag, WrongLength)
	if tag == 2 && c.reason == "" {
		decode()
		return true
	}
	return false
}

// textValue reads a text string that must be UTF-8.
func (c *foldCursor) textValue() string {
	body := c.body(3)
	c.check(utf8.Valid(body), WrongType)
	return string(body)
}

// bytesOf reads a byte string of exactly length bytes.
func (c *foldCursor) bytesOf(length int) []byte {
	body := c.body(2)
	c.check(len(body) == length, WrongLength)
	return body
}

// closedItem reads one item of the closed grammar (P1 1.1) in byte order.
func (c *foldCursor) closedItem() []byte {
	start := c.pos
	for pending := uint64(1); pending > 0 && c.reason == ""; pending-- {
		if c.pos >= len(c.data) {
			c.reason, c.short = WrongLength, true
			break
		}
		switch first := c.data[c.pos]; {
		case first>>5 <= 1:
			c.takeHead(first>>5, false)
		case first>>5 == 2:
			c.body(2)
		case first>>5 == 3:
			c.textValue()
		case first>>5 == 4:
			// More children than bytes end the walk at the end of the bytes.
			pending += min(c.list(), uint64(len(c.data)))
		case first == 0xf4 || first == 0xf5:
			c.pos++
		default:
			c.reason = WrongType
		}
	}
	return c.data[start:c.pos]
}

// done fails with wrong_length when bytes remain, and returns the failure or nil.
func (c *foldCursor) done() *contentFailure {
	c.end()
	return c.failure()
}

// foldColumn reads a list incrementally: the claimed count never causes a large
// reservation before entries parse.
func foldColumn[T any](c *foldCursor, read func() T) []T {
	return rdfColumn(&c.rdfCursor, read)
}
