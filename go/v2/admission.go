// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
)

// This file judges the content record and the decoded payload of the frame types of
// registry version 3 that contribute nothing to the fold: snapshot (P10 section 4.1),
// certification (P11 section 1.1), summary (P5 section 4.5) and source_index (P5
// section 4.7). It runs for a linked or healed frame with a verified payload.

const (
	certificationDomain = "gts2 certification"
	certificationLimit  = 1 << 20
	certificationDigest = 64
	minimalHeaderLength = 11
	maxRevocationLists  = 16

	summaryLimit     = 65536
	lastSummaryKind  = 2
	lastSummaryLaw   = 2
	maxMembershipBit = 524288

	lastSourceFamily   = 6
	lastSourceRevision = 1
	sourceKeyBytes     = 32
	typedKeyBytes      = 17
)

// coveredIntervals holds the exclusive end of the last interval that the segment admitted:
// at 0 for its summaries (P5-23a) and at the code of each source_index family (P5-23g).
type coveredIntervals [lastSourceFamily + 1]uint64

// interval checks a covered interval of count ordinary positions from first, which ends no
// later than the ordinary position of its frame.
func (c *foldCursor) interval(first, count, ordinary uint64) {
	c.check(count != 0 && first <= ordinary && count <= ordinary-first, OutOfRange)
}

// closedItem reads one item of the closed grammar of P1 section 1.4.
func (c *foldCursor) closedItem() {
	for open := uint64(1); open > 0 && c.reason == ""; open-- {
		h, reason := readHead(c.data, c.pos)
		switch {
		case reason != "":
			c.reason = WrongLength
		case h.major <= 4 && !h.shortest:
			c.reason = NotDeterministic
		case h.major == 2 || h.major == 3:
			body := c.pos
			if h.major == 3 {
				c.text()
			} else {
				c.body(2)
			}
			if c.reason != "" {
				c.pos = body
			}
		case h.major == 4:
			// Each announced element needs a byte, so a sum that saturates cannot be met.
			open = min(open, math.MaxUint64-h.value) + h.value
			c.pos = h.end
		case h.major <= 1:
			c.pos = h.end
		default:
			c.boolean()
		}
	}
}

// checkSnapshot checks the decoded payload `[role, body]`. A role outside 1 to 3 is an
// unregistered value whatever the registry version of the segment (P10 section 4.1).
func checkSnapshot(payload []byte) *contentFailure {
	c := newFoldCursor(payload)
	c.snapshot()
	return c.done()
}

func (c *foldCursor) snapshot() {
	c.record(2)
	c.uintBetween(1, 3, UnregisteredValue)
	c.closedItem()
}

// snapshotFailure is the first violation of a snapshot payload before the item at cutoff,
// or nil when none precedes it.
func snapshotFailure(decoded []byte, cutoff int) *PayloadFailure {
	c := newFoldCursor(decoded[:cutoff])
	c.snapshot()
	if c.reason == "" || c.pos >= cutoff {
		return nil
	}
	return &PayloadFailure{Reason: c.reason, Offset: c.pos}
}

// checkCertification applies steps 1 to 3 of P11 section 1.1 to the certification at
// position of a segment that opens with opener at the item header. certificationCloses and
// forwardSegmentReader.place apply step 4 to the items after it.
func checkCertification(header Item, opener Opener, position int, payload []byte) *contentFailure {
	if header.Kind != HeaderItem || header.Offset == 0 || header.End-header.Offset != minimalHeaderLength ||
		opener.Registry != 3 || opener.HashAlgorithm != 1 || position != 1 {
		return &contentFailure{reason: ForbiddenCombination}
	}
	if len(payload) > certificationLimit {
		return &contentFailure{reason: OutOfRange}
	}
	c := newFoldCursor(payload)
	c.record(4)
	embedded := c.body(2)
	if c.reason != "" {
		return c.failure()
	}
	policy, failure := certificationStatement(embedded, uint64(header.Offset))
	if failure != nil {
		return failure
	}
	// Policy 1 has one signer role and policy 2 has two (P11 section 2).
	c.check(c.list() == policy, inconsistentCounts)
	for range policy {
		c.body(2)
	}
	stamped := c.option(func() { c.body(2) })
	c.check(stamped == (policy == 2), ForbiddenCombination)
	lists := c.list()
	c.check(lists <= maxRevocationLists, OutOfRange)
	c.check(policy == 2 || lists == 0, inconsistentCounts)
	if c.reason == "" {
		for range lists {
			c.body(2)
		}
	}
	return c.done()
}

// certificationCloses reports whether the items of a segment that opens with an admitted
// certification meet step 4 of P11 section 1.1: the commit after it is the last item.
func certificationCloses(items []Item) bool {
	return len(items) == 3 && items[2].closesCertification()
}

// closesCertification reports whether the item is a plain unsigned commit of count one with an
// empty payload. Its link, its payload check and its claims have findings of their own.
func (item Item) closesCertification() bool {
	f := item.Frame
	return f != nil && f.Type == commitType && f.Malformed == "" && f.storedPlain && f.DecodedLength == 0 &&
		f.signaturesSize == 1 && f.countsOne
}

// commitCountsOne reports whether a commit content record starts with the count one. The
// count stands in the first bytes of the record, whatever a capacity keeps of the rest.
func commitCountsOne(content []byte) bool {
	c := newFoldCursor(content)
	c.record(2)
	return c.uint() == 1 && c.reason == ""
}

// certificationStatement checks the embedded statement of a certification whose segment
// opens at offset, and returns its policy.
func certificationStatement(statement []byte, offset uint64) (uint64, *contentFailure) {
	c := newFoldCursor(statement)
	c.record(10)
	c.check(c.text() == certificationDomain, ForbiddenCombination)
	c.uintBetween(1, 1, OutOfRange)
	policy := c.code(2)
	c.bytesOf(32)
	purpose := len(c.text())
	c.check(purpose >= 1 && purpose <= 255, OutOfRange)
	sequence := c.positive()
	c.check(policy == 2 || sequence == 1, ForbiddenCombination)
	previous := c.option(func() {
		c.record(4)
		start, length := c.uint(), c.uint()
		c.check(length != 0 && start <= offset && length <= offset-start, OutOfRange)
		c.bytesOf(certificationDigest)
		c.bytesOf(certificationDigest)
	})
	c.check(previous == (sequence > 1), ForbiddenCombination)
	c.check(c.uint() == offset, inconsistentCounts)
	c.policyRows(policy)
	c.policyRows(policy)
	return policy, c.done()
}

// policyRows reads the rows `[code, digest]` that the policy requires, which are the codes 1
// to policy in order (P11 section 2).
func (c *foldCursor) policyRows(policy uint64) {
	count, last := c.list(), uint64(0)
	for row := uint64(0); row < count && c.reason == ""; row++ {
		c.record(2)
		code := c.code(2)
		c.check(code > last, UnorderedOrRepeated)
		last = code
		c.bytesOf(certificationDigest)
	}
	c.check(count == policy, inconsistentCounts)
	c.check(last == policy, ForbiddenCombination)
}

// checkSummary checks a summary at the ordinary position ordinary, admits its interval when the
// whole frame holds (P5-23a) and returns its claims.
func (v *coveredIntervals) checkSummary(content, payload []byte, ordinary uint64, newer bool) (summaryClaims, *contentFailure) {
	record := newFoldCursor(content)
	record.record(2)
	claims := summaryClaims{first: record.uint(), count: record.uint()}
	record.interval(claims.first, claims.count, ordinary)
	record.check(claims.first >= v[0], UnorderedOrRepeated)
	if failure := record.done(); failure != nil {
		return claims, failure
	}
	if len(payload) > summaryLimit {
		return claims, &contentFailure{reason: OutOfRange}
	}
	c := newFoldCursor(payload)
	entries := c.list()
	c.check(entries == 1 || entries == 2, WrongLength)
	for previous := uint64(0); entries > 0 && c.reason == ""; entries-- {
		c.record(3)
		kind := c.contentCode(lastSummaryKind, newer)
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
	size := c.uintBetween(8, maxMembershipBit, OutOfRange)
	c.check(size%8 == 0, OutOfRange)
	return &filterClaim{hashes: c.uintBetween(1, 8, OutOfRange), seed: c.bytesOf(8), bits: c.bytesOf(int(size / 8))}
}

// checkSourceIndex checks a source index at the ordinary position ordinary, admits its interval
// for its family when the whole frame holds (P5-23g) and returns that interval.
func (v *coveredIntervals) checkSourceIndex(content, payload []byte, ordinary uint64, newer bool) (sourceClaims, *contentFailure) {
	record := newFoldCursor(content)
	record.record(5)
	family := record.contentCode(lastSourceFamily, newer)
	record.contentCode(lastSourceRevision, newer)
	record.contentCode(lastSummaryLaw, newer)
	first, count := record.uint(), record.uint()
	claim := sourceClaims{family, first, count}
	record.interval(first, count, ordinary)
	if record.reason == "" {
		record.check(first >= v[family], UnorderedOrRepeated)
	}
	if failure := record.done(); failure != nil {
		return claim, failure
	}
	width := sourceKeyBytes
	if family == lastSourceFamily {
		width = typedKeyBytes
	}
	c := newFoldCursor(payload)
	groups := c.list()
	var lastKey []byte
	var lastPosition uint64
	for group := uint64(0); group < groups && c.reason == ""; group++ {
		c.record(5)
		key := c.bytesOf(width)
		position := c.uint()
		c.check(position >= first && position-first < count, OutOfRange)
		order := bytes.Compare(lastKey, key)
		c.check(group == 0 || order < 0 || order == 0 && lastPosition < position, UnorderedOrRepeated)
		lastKey, lastPosition = key, position
		base := c.uint()
		if c.boolean() {
			c.densePostings(base)
		} else {
			c.sparsePostings(base)
		}
	}
	if failure := c.done(); failure != nil {
		return claim, failure
	}
	v[family] = first + count
	return claim, nil
}

// sparsePostings reads the positive differences between the ordinals after base. The list
// stands only while the bitmap of the same ordinals is not shorter (P5-23g).
func (c *foldCursor) sparsePostings(base uint64) {
	count := c.list()
	size, last := shortestHeadSize(count), base
	for step := uint64(0); step < count && c.reason == ""; step++ {
		difference := c.uint()
		c.check(difference != 0, UnorderedOrRepeated)
		c.check(difference <= math.MaxUint64-last, OutOfRange)
		size += shortestHeadSize(difference)
		last += difference
	}
	if c.reason == "" {
		span := (last-base)/8 + 1
		c.check(shortestHeadSize(span)+span >= size, NotDeterministic)
	}
}

// densePostings reads the bitmap of the ordinals from base, which holds its first bit, ends in
// a nonzero byte and is shorter than the list of the same ordinals (P5-23g).
func (c *foldCursor) densePostings(base uint64) {
	bitmap := c.body(2)
	c.check(len(bitmap) != 0 && bitmap[0]&1 != 0 && bitmap[len(bitmap)-1] != 0, NotDeterministic)
	if c.reason != "" {
		return
	}
	var size, last, count uint64
	for at, octet := range bitmap {
		for bit := range uint64(8) {
			if octet&(1<<bit) == 0 {
				continue
			}
			offset := uint64(at)*8 + bit
			if count != 0 {
				size += shortestHeadSize(offset - last)
			}
			last = offset
			count++
		}
	}
	c.check(last <= math.MaxUint64-base, OutOfRange)
	size += shortestHeadSize(count - 1)
	length := uint64(len(bitmap))
	c.check(shortestHeadSize(length)+length < size, NotDeterministic)
}
