// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
	"math/big"
	"unicode/utf8"
)

// firstTypedFailure returns the first typed failure of the grammar of a frame
// with a CBOR payload (P1 6.3a, "Shallow findings"), or nil.
//
// The grammar of the frame type runs in byte order over decoded[:cutoff]. A
// cutoff at the payload end judges the whole payload, where missing bytes,
// trailing bytes and the checks between the fields of the payload are failures
// too. A smaller cutoff is the offset of the first item deeper than the
// nesting limit: only a failure decided at an offset before it stands, and a
// read that needs a byte at or after it decides nothing. A failure of the content
// record is decided before any payload byte and always stands; it is reported at
// offset 0. A code the segment's version does not hold is judged by P1 section 2.7
// against the reader's version: in a segment above the reader's it decides
// nothing; otherwise it is forbidden_combination when a later version that the
// reader implements registers it, and unregistered_value when none does. The
// judge reads the frame alone:
// no running term count, no earlier frame and no term identity enter it. It
// has no effect on any state.
func firstTypedFailure(frameType uint64, content, decoded []byte, cutoff int, registryVersion, readerVersion uint64) *PayloadFailure {
	judge := func(data []byte, run func(*cursor)) *cursorStop {
		c := &cursor{data: data, version: registryVersion, reader: readerVersion}
		run(c)
		return c.stop
	}
	// These payloads have walks of their own, after a content record of uints alone.
	fields, walked := map[uint64]uint64{bindingsType: 1, suppressType: 1, snapshotType: 0}[frameType]
	if walked {
		if stop := judge(content, func(p *cursor) {
			p.record(fields)
			for range fields {
				p.uint()
			}
			p.end()
		}); stop != nil {
			return &PayloadFailure{Reason: stop.reason}
		}
	}
	switch frameType {
	case bindingsType:
		return bindingsFailure(decoded, cutoff, registryVersion, readerVersion)
	case suppressType:
		return suppressionFailure(decoded, cutoff, registryVersion, readerVersion)
	case snapshotType:
		return snapshotFailure(decoded, min(cutoff, len(decoded)))
	}
	var payloadGrammar func(*cursor)
	contentGrammar := func(p *cursor) {}
	switch frameType {
	case 1:
		var terms termsContent
		contentGrammar = func(p *cursor) { terms = p.termsContent() }
		payloadGrammar = func(p *cursor) { p.termsPayload(&terms) }
	case 2, 3, 4, 5:
		var count uint64
		contentGrammar = func(p *cursor) { count = p.rowsContent(frameType) }
		payloadGrammar = func(p *cursor) { p.rowsPayload(frameType, count) }
	case 10, 11:
		var declaration entryDeclaration
		contentGrammar = func(p *cursor) { declaration = p.entryContent(frameType) }
		payloadGrammar = func(p *cursor) { p.entryList(&declaration) }
	case 13:
		var pack packContent
		contentGrammar = func(p *cursor) { pack = p.packContent() }
		payloadGrammar = func(p *cursor) { p.packPayload(&pack) }
	case stringIndexType:
		payloadGrammar = func(p *cursor) { p.stringIndexPayload() }
	case indexType, structuralIndexType:
		payloadGrammar = func(p *cursor) { p.indexPayload(frameType == structuralIndexType) }
	default:
		return nil
	}
	// The content record is read once with its own cursor; its values feed the
	// payload grammar, so both run in one pass over their own bytes.
	if stop := judge(content, contentGrammar); stop != nil {
		if stop.unknown {
			return nil
		}
		return &PayloadFailure{Reason: stop.reason}
	}
	complete := cutoff >= len(decoded)
	stop := judge(decoded[:min(cutoff, len(decoded))], payloadGrammar)
	if stop == nil || stop.unknown || (!complete && stop.offset >= cutoff) {
		return nil
	}
	return &PayloadFailure{Reason: stop.reason, Offset: stop.offset}
}

// cursorStop ends a walk: a typed failure at an offset of the bytes it reads,
// or, when unknown is set, a code that the walk cannot judge (P1 section 2.7).
type cursorStop struct {
	reason  Reason
	offset  int
	unknown bool
}

// cursor is a cursor over the deterministic grammar of the P3 records. Every
// read is checked in byte order. The first failure is kept in stop and ends the
// walk: once it is set a read consumes nothing and returns zero, and a loop
// over a declared count ends.
type cursor struct {
	data []byte
	pos  int
	// version is the registry version of the segment that holds the frame.
	version uint64
	// reader is the registry version the reader implements.
	reader uint64
	stop   *cursorStop
}

func (p *cursor) fail(reason Reason, offset int) {
	if p.stop == nil {
		p.stop = &cursorStop{reason: reason, offset: offset}
	}
}

// stopped reports whether the walk has ended.
func (p *cursor) stopped() bool { return p.stop != nil }

// head reads the argument of the head at the cursor, which must have major
// type expected.
func (p *cursor) head(expected byte) uint64 {
	if p.stopped() {
		return 0
	}
	start := p.pos
	h, reason := readHead(p.data, start)
	switch {
	case reason == TornTail && start < len(p.data):
		p.fail(WrongLength, start+1)
	case reason != "":
		p.fail(WrongLength, start)
	case h.major <= 4 && (h.indefinite || !h.shortest):
		p.fail(NotDeterministic, start)
	case h.major == 7 && h.indefinite:
		p.fail(WrongLength, start)
	case h.major != expected || h.indefinite:
		p.fail(WrongType, start)
	}
	if p.stopped() {
		return 0
	}
	p.pos = h.end
	return h.value
}

func (p *cursor) array() uint64 { return p.head(4) }

func (p *cursor) record(length uint64) {
	start := p.pos
	if p.head(4) != length {
		p.fail(WrongLength, start)
	}
}

func (p *cursor) uintIn(minimum, maximum uint64, reason Reason) uint64 {
	start := p.pos
	value := p.head(0)
	if value < minimum || value > maximum {
		p.fail(reason, start)
	}
	return value
}

func (p *cursor) uint() uint64 { return p.head(0) }

// positive reads an unsigned integer of at least 1.
func (p *cursor) positive() uint64 { return p.uintIn(1, math.MaxUint64, OutOfRange) }

// code reads a content code from 1 to last. A larger code is judged by P2
// section 2.7 (see unknownCode).
func (p *cursor) code(last uint64) uint64 { return p.codeSince(last, nil) }

// codeSince reads a content code from 1 to last, where since gives the registry
// version that adds a larger code, or zero when no version registers it.
func (p *cursor) codeSince(last uint64, since func(uint64) uint64) uint64 {
	start := p.pos
	value := p.uintIn(1, math.MaxUint64, UnregisteredValue)
	if value > last && p.stop == nil {
		var introduced uint64
		if since != nil {
			introduced = since(value)
		}
		if reason, decided := unknownCode(p.version, p.reader, introduced); decided {
			p.fail(reason, start)
		} else {
			p.stop = &cursorStop{unknown: true, offset: start}
		}
	}
	return value
}

// unknownCode judges a code above the last code of registry version 1 in a
// segment of registry version segment, for a reader that implements version
// reader (P1 section 2.7). introduced is the version that registers the code, or
// zero when none does. A segment above the reader's version decides nothing: the
// table of P2 section 3.3 handles the value and nothing is malformed for being
// unknown. So does a code that the segment's own version registers, which the
// grammar does not read. Otherwise the value is forbidden_combination when a
// later version that the reader implements registers it, and unregistered_value
// when none does.
func unknownCode(segment, reader, introduced uint64) (reason Reason, decided bool) {
	switch {
	case segment > reader, introduced != 0 && introduced <= segment:
		return "", false
	case introduced != 0 && introduced <= reader:
		return ForbiddenCombination, true
	}
	return UnregisteredValue, true
}

// frameTypeSince gives the registry version that registers a frame type above
// the last of version 1: keys and sealed in version 2 and the extension frames
// in version 3 (P2).
func frameTypeSince(code uint64) uint64 {
	switch code {
	case 17, 18:
		return 2
	case 19, 20, structuralIndexType, 22, statePageType, executableType, stringIndexType, sourceIndexType:
		return 3
	}
	return 0
}

// heldFrameType reports whether a reader of registry version reader holds a frame type above the
// last of version 1.
func heldFrameType(code, reader uint64) bool {
	since := frameTypeSince(code)
	return since != 0 && since <= reader
}

// integer reads an unsigned or negative integer.
func (p *cursor) integer() *big.Int {
	if p.pos < len(p.data) && p.data[p.pos]>>5 == 1 {
		value := new(big.Int).SetUint64(p.head(1))
		return value.Neg(value).Sub(value, big.NewInt(1))
	}
	return new(big.Int).SetUint64(p.head(0))
}

func (p *cursor) boolean() {
	start := p.pos
	value := p.head(7)
	if p.pos != start+1 || (value != 20 && value != 21) {
		p.fail(WrongType, start)
	}
}

// bytes reads a byte string of length bytes, or of any length when length is
// negative.
func (p *cursor) bytes(length int) []byte {
	start := p.pos
	size := p.head(2)
	if length >= 0 && size != uint64(length) {
		p.fail(WrongLength, start)
		return nil
	}
	if size > uint64(len(p.data)-p.pos) {
		p.fail(WrongLength, p.pos)
		return nil
	}
	body := p.data[p.pos : p.pos+int(size)]
	p.pos += int(size)
	return body
}

func (p *cursor) text() {
	start := p.pos
	size := p.head(3)
	if size > uint64(len(p.data)-p.pos) {
		p.fail(WrongLength, p.pos)
		return
	}
	body := p.data[p.pos : p.pos+int(size)]
	if !utf8.Valid(body) {
		p.fail(WrongType, start)
		return
	}
	p.pos += int(size)
}

// option reads an optional field: an array of one element with the code 1, or
// of two with the code 2 and the field.
func (p *cursor) option(read func()) {
	start := p.pos
	length := p.array()
	if length == 0 {
		p.fail(WrongLength, start)
	}
	tag := p.uintIn(1, 2, UnregisteredValue)
	if length != tag {
		p.fail(WrongLength, start)
	}
	if tag == 2 {
		read()
	}
}

// each reads the elements of an array and returns their count.
func (p *cursor) each(read func()) uint64 {
	count := p.array()
	for index := uint64(0); index < count && !p.stopped(); index++ {
		read()
	}
	return count
}

// end fails with wrong_length at the cursor unless it is at the end.
func (p *cursor) end() {
	if p.pos != len(p.data) {
		p.fail(WrongLength, p.pos)
	}
}

// graph reads the graph option of a row run or of an index directory entry.
func (p *cursor) graph() {
	start := p.pos
	size := p.array()
	if size == 0 {
		p.fail(WrongLength, start)
	}
	tag := p.code(2)
	if size != tag {
		p.fail(WrongLength, start)
	}
	if tag == 2 {
		p.uint()
	}
}

// runs reads a list of [value, count] runs whose neighbours differ; read
// returns the value, and the total of the counts is returned.
func (p *cursor) runs(read func() uint64) (total uint64, overflow bool) {
	var previous uint64
	seen := false
	p.each(func() {
		p.record(2)
		at := p.pos
		value := read()
		if seen && previous == value {
			p.fail(NotDeterministic, at)
		}
		previous, seen = value, true
		count := p.positive()
		if total > math.MaxUint64-count {
			overflow = true
		}
		total += count
	})
	return total, overflow
}

// graphRuns is runs for the graph option, where equal graphs have equal bytes.
func (p *cursor) graphRuns() (total uint64, overflow bool) {
	var previous []byte
	p.each(func() {
		p.record(2)
		start := p.pos
		p.graph()
		value := p.data[start:p.pos]
		if previous != nil && bytes.Equal(previous, value) {
			p.fail(NotDeterministic, start)
		}
		previous = value
		count := p.positive()
		if total > math.MaxUint64-count {
			overflow = true
		}
		total += count
	})
	return total, overflow
}

const (
	oldestSecond  = -62135596800
	latestSecond  = 253402300799
	maxNanosecond = 999999999
)

// rowsContent reads the content record of a row frame and returns its count.
func (p *cursor) rowsContent(frameType uint64) uint64 {
	if frameType == 5 {
		p.record(1)
	} else {
		p.record(2)
		p.code(2)
	}
	count := p.positive()
	p.end()
	return count
}

var deltaDomain = new(big.Int).SetUint64(math.MaxUint64)

// deltas reads a column of delta-coded values that stay within minimum and the
// largest unsigned integer, and returns its length.
func (p *cursor) deltas(minimum int64) uint64 {
	value := new(big.Int)
	return p.each(func() {
		at := p.pos
		value.Add(value, p.integer())
		if value.Cmp(big.NewInt(minimum)) < 0 || value.Cmp(deltaDomain) > 0 {
			p.fail(OutOfRange, at)
		}
	})
}

// rowsPayload reads the payload of a row frame (P3 sections 1.4 and 3).
func (p *cursor) rowsPayload(frameType, count uint64) {
	switch frameType {
	case 5:
		p.record(1)
		at := p.pos
		length := p.deltas(0)
		p.end()
		if length != count {
			p.fail(inconsistentCounts, at)
		}
		return
	case 2:
		p.record(4)
	case 3:
		p.record(3)
	default:
		p.record(5)
	}
	graphsAt := p.pos
	graphTotal, graphOverflow := p.graphRuns()
	predicatesAt := p.pos
	var predicateTotal uint64
	var predicateOverflow bool
	if frameType == 2 {
		predicateTotal, predicateOverflow = p.runs(func() uint64 { return p.uint() })
	}
	columns := 2
	if frameType == 4 {
		columns = 4
	}
	lengths := make([]uint64, columns)
	offsets := make([]int, columns)
	for index := range columns {
		offsets[index] = p.pos
		minimum := int64(0)
		if index == 3 {
			minimum = 1
		}
		lengths[index] = p.deltas(minimum)
	}
	p.end()
	if graphOverflow || graphTotal != count {
		p.fail(inconsistentCounts, graphsAt)
	}
	for index, length := range lengths {
		if length != count {
			p.fail(inconsistentCounts, offsets[index])
		}
	}
	if frameType == 2 && (predicateOverflow || predicateTotal != count) {
		p.fail(inconsistentCounts, predicatesAt)
	}
}

// indexPayload reads the payload of an index frame (P5 sections 4.1 and 4.3).
func (p *cursor) indexPayload(structural bool) {
	last := lastIndexType(min(p.reader, p.version))
	p.record(indexArity(structural))
	p.each(func() {
		p.record(2)
		p.codeSince(last, frameTypeSince)
		p.uint()
	})
	p.each(func() {
		p.record(2)
		p.graph()
		p.each(func() {
			p.record(4)
			p.codeSince(last, frameTypeSince)
			p.uint()
			p.uint()
			p.uint()
		})
	})
	if !structural {
		p.record(4)
		p.uint()
		p.uint()
		p.uint()
		p.each(func() {
			p.record(2)
			p.uint()
			p.uint()
		})
	}
	p.bytes(32)
	if !structural {
		p.option(func() { p.bytes(32) })
	}
	p.each(func() {
		p.record(3)
		p.bytes(32)
		p.uint()
		p.uint()
	})
	p.end()
}
