// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// The bounds of a summary payload and the last codes of registry version 3 (P5 4.5).
const (
	summaryLimit     = 65536
	lastSummaryKind  = 2
	lastSummaryLaw   = 2
	maxMembershipBit = 524288
)

// checkSummary checks a summary at the ordinary position ordinary, admits its interval when the
// whole frame holds (P5-23a) and returns its claims. The interval is a value of the content
// record, so it is judged before the payload (P1 3.1). The payload has size bytes, of which
// payload holds all or the first.
func (v *coveredIntervals) checkSummary(content, payload []byte, size, ordinary uint64, newer bool) (summaryClaims, *contentFailure) {
	record := newFoldCursor(content)
	record.record(2)
	claims := summaryClaims{first: record.uint(), count: record.uint()}
	record.interval(claims.first, claims.count, ordinary)
	record.check(claims.first >= v[0], UnorderedOrRepeated)
	if failure := record.done(); failure != nil {
		return claims, failure
	}
	if size > summaryLimit {
		return claims, &contentFailure{reason: OutOfRange}
	}
	c := newPayloadCursor(payload)
	entries := c.list()
	c.check(entries == 1 || entries == 2, WrongLength)
	for previous := uint64(0); entries > 0 && c.reason == ""; entries-- {
		// The entry is a variant: its kind is read before its length is judged (P1-9).
		length := c.list()
		c.check(length > 0, WrongLength)
		kind := c.contentCode(lastSummaryKind, newer)
		c.check(length == 3, WrongLength)
		c.check(kind > previous, UnorderedOrRepeated)
		previous = kind
		c.contentCode(lastSummaryLaw, newer)
		c.record(4)
		if kind == 1 {
			claims.bounds = c.valueRange(newer)
		} else {
			claims.filter = c.membership()
		}
	}
	if failure := c.done(); failure != nil {
		return claims, failure
	}
	v[0] = claims.first + claims.count
	return claims, nil
}

// valueRange reads the claim of a value_range entry: the endpoints share one kind of bool,
// uint, int and time, which the datatype names, and do not decrease (P5-23a, 1).
func (c *foldCursor) valueRange(newer bool) *rangeClaim {
	claim := &rangeClaim{predicate: c.uint()}
	datatype := c.text()
	low := readTypedValue(c, newer)
	if c.reason == "" {
		c.check(low.kind <= 4 && datatype == xsdNamespace+typedValueDatatypes[low.kind-1], ForbiddenCombination)
	}
	high := readTypedValue(c, newer)
	c.check(high.kind == low.kind, ForbiddenCombination)
	if c.reason == "" {
		c.check(compareTypedValues(low, high) <= 0, OutOfRange)
	}
	claim.low, claim.high = low, high
	return claim
}

// membership reads the claim of a membership entry (P5-23a, 2).
func (c *foldCursor) membership() *filterClaim {
	bits := c.uintBetween(8, maxMembershipBit, OutOfRange)
	c.check(bits%8 == 0, OutOfRange)
	return &filterClaim{hashes: c.uintBetween(1, 8, OutOfRange), seed: c.bytesOf(8), bits: c.bytesOf(int(bits / 8))}
}
