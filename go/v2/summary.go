// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// The bounds of a summary payload (P5 4.5).
const (
	summaryPayloadLimit = 65536
	summaryFilterBits   = 524288
	summaryRangeKinds   = 4 // The value kinds from bool to time.
)

// checkSummary judges a summary at its ordinary position: the covered interval, a value of
// the content record, and then the payload (P1 3.1, P5-23a). It returns the end of the
// interval, which the caller records when the summary has no failure.
func (r *segmentFold) checkSummary(f *Frame, payload []byte) (uint64, *contentFailure) {
	c := newFoldCursor(f.Content)
	c.record(2)
	first, count := c.uint(), c.uint()
	c.check(count > 0 && first <= r.ordinary && count <= r.ordinary-first, OutOfRange)
	c.check(first >= r.covered, UnorderedOrRepeated)
	if failure := c.done(); failure != nil {
		return 0, failure
	}
	return first + count, checkSummaryPayload(payload, f.DecodedLength, r.segment.Opener.Registry > r.build.registry)
}

// checkSummaryPayload judges the payload of a summary against its grammar (P5 4.5).
// length is that of the whole payload, of which payload can be a prefix. The claims are
// not judged: this reader derives nothing from a summary.
func checkSummaryPayload(payload []byte, length uint64, newer bool) *contentFailure {
	if length > summaryPayloadLimit {
		return &contentFailure{reason: OutOfRange}
	}
	c := newPayloadCursor(payload)
	entries := c.list()
	c.check(entries >= 1 && entries <= 2, WrongLength)
	previous := uint64(0)
	for entry := uint64(0); entry < entries && c.reason == ""; entry++ {
		// The entry is a variant: its kind is read before its length is judged (P1-9).
		size := c.list()
		c.check(size > 0, WrongLength)
		kind := c.contentCode(2, newer)
		c.check(size == 3, WrongLength)
		c.check(kind > previous, UnorderedOrRepeated)
		previous = kind
		c.contentCode(2, newer)
		c.record(4)
		if kind == 1 {
			c.summaryRange(newer)
		} else {
			c.summaryFilter()
		}
	}
	return c.done()
}

// summaryRange reads a predicate, a datatype and two endpoints of one kind.
func (c *foldCursor) summaryRange(newer bool) {
	c.uint()
	datatype := c.textValue()
	low := readTypedValue(c, newer)
	if c.reason != "" {
		return
	}
	_, stated := low.literal()
	c.check(low.kind <= summaryRangeKinds && stated == datatype, ForbiddenCombination)
	high := readTypedValue(c, newer)
	c.check(high.kind == low.kind, ForbiddenCombination)
	c.check(c.reason != "" || compareTypedValues(low, high) <= 0, OutOfRange)
}

// summaryFilter reads the bit count, the hash count, the seed and the filter.
func (c *foldCursor) summaryFilter() {
	bits := c.uintBetween(8, summaryFilterBits, OutOfRange)
	c.check(bits%8 == 0, OutOfRange)
	c.uintBetween(1, 8, OutOfRange)
	c.bytesOf(8)
	if c.reason == "" {
		c.bytesOf(int(bits / 8))
	}
}
