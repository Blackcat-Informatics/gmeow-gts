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
// read that needs a byte at or after it, or a code that a later registry
// version registers, decides nothing. A failure of the content record is
// decided before any payload byte and always stands; it is reported at offset
// 0. The judge reads the frame alone: no running term count, no earlier frame
// and no term identity enter it. It has no effect on any state.
func firstTypedFailure(frameType uint64, content, decoded []byte, cutoff int, registryVersion uint64) *PayloadFailure {
	switch frameType {
	case bindingsType:
		return bindingsFailure(decoded, cutoff)
	case suppressType:
		return suppressionFailure(decoded, cutoff)
	}
	judge := func(data []byte, run func(*probe)) (stop *probeStop) {
		defer func() {
			if recovered := recover(); recovered != nil {
				failure, ok := recovered.(probeStop)
				if !ok {
					panic(recovered)
				}
				stop = &failure
			}
		}()
		run(&probe{data: data, version: registryVersion})
		return nil
	}
	var payloadGrammar func(*probe)
	contentGrammar := func(p *probe) {}
	switch frameType {
	case 1:
		var terms termsContent
		contentGrammar = func(p *probe) { terms = p.termsContent() }
		payloadGrammar = func(p *probe) { p.termsPayload(&terms) }
	case 2, 3, 4, 5:
		var count uint64
		contentGrammar = func(p *probe) { count = p.rowsContent(frameType) }
		payloadGrammar = func(p *probe) { p.rowsPayload(frameType, count) }
	case 10, 11:
		var declaration entryDeclaration
		contentGrammar = func(p *probe) { declaration = p.entryContent(frameType) }
		payloadGrammar = func(p *probe) { p.entryList(&declaration) }
	case 13:
		var pack packContent
		contentGrammar = func(p *probe) { pack = p.packContent() }
		payloadGrammar = func(p *probe) { p.packPayload(&pack) }
	case 15:
		payloadGrammar = func(p *probe) { p.indexPayload() }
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

// probeStop ends a probe: a typed failure at an offset of the bytes it reads,
// or, when unknown is set, a code of a later registry version.
type probeStop struct {
	reason  Reason
	offset  int
	unknown bool
}

// probe is a cursor over the deterministic grammar of the P3 records. Every
// read is checked in byte order and the first failure ends the walk by panic,
// which firstTypedFailure recovers.
type probe struct {
	data    []byte
	pos     int
	version uint64
}

func (p *probe) fail(reason Reason, offset int) {
	panic(probeStop{reason: reason, offset: offset})
}

// head reads the argument of the head at the cursor, which must have major
// type expected.
func (p *probe) head(expected byte) uint64 {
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
	p.pos = h.end
	return h.value
}

func (p *probe) array() uint64 { return p.head(4) }

func (p *probe) record(length uint64) {
	start := p.pos
	if p.head(4) != length {
		p.fail(WrongLength, start)
	}
}

func (p *probe) uintIn(minimum, maximum uint64, reason Reason) uint64 {
	start := p.pos
	value := p.head(0)
	if value < minimum || value > maximum {
		p.fail(reason, start)
	}
	return value
}

func (p *probe) uint() uint64 { return p.head(0) }

// positive reads an unsigned integer of at least 1.
func (p *probe) positive() uint64 { return p.uintIn(1, math.MaxUint64, OutOfRange) }

// code reads a content code from 1 to last. A larger code ends the probe as
// unknown from registry version 2, and is unregistered_value before.
func (p *probe) code(last uint64) uint64 {
	start := p.pos
	value := p.uintIn(1, math.MaxUint64, UnregisteredValue)
	if value > last {
		if p.version > 1 {
			panic(probeStop{unknown: true, offset: start})
		}
		p.fail(UnregisteredValue, start)
	}
	return value
}

// integer reads an unsigned or negative integer.
func (p *probe) integer() *big.Int {
	if p.pos < len(p.data) && p.data[p.pos]>>5 == 1 {
		value := new(big.Int).SetUint64(p.head(1))
		return value.Neg(value).Sub(value, big.NewInt(1))
	}
	return new(big.Int).SetUint64(p.head(0))
}

func (p *probe) boolean() {
	start := p.pos
	value := p.head(7)
	if p.pos != start+1 || (value != 20 && value != 21) {
		p.fail(WrongType, start)
	}
}

// bytes reads a byte string of length bytes, or of any length when length is
// negative.
func (p *probe) bytes(length int) []byte {
	start := p.pos
	size := p.head(2)
	if length >= 0 && size != uint64(length) {
		p.fail(WrongLength, start)
	}
	if size > uint64(len(p.data)-p.pos) {
		p.fail(WrongLength, p.pos)
	}
	body := p.data[p.pos : p.pos+int(size)]
	p.pos += int(size)
	return body
}

func (p *probe) text() {
	start := p.pos
	size := p.head(3)
	if size > uint64(len(p.data)-p.pos) {
		p.fail(WrongLength, p.pos)
	}
	body := p.data[p.pos : p.pos+int(size)]
	if !utf8.Valid(body) {
		p.fail(WrongType, start)
	}
	p.pos += int(size)
}

// option reads an optional field: an array of one element with the code 1, or
// of two with the code 2 and the field.
func (p *probe) option(read func()) {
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
func (p *probe) each(read func()) uint64 {
	count := p.array()
	for range count {
		read()
	}
	return count
}

// end fails with wrong_length at the cursor unless it is at the end.
func (p *probe) end() {
	if p.pos != len(p.data) {
		p.fail(WrongLength, p.pos)
	}
}

// graph reads the graph option of a row run or of an index directory entry.
func (p *probe) graph() {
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
func (p *probe) runs(read func() uint64) (total uint64, overflow bool) {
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
func (p *probe) graphRuns() (total uint64, overflow bool) {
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
func (p *probe) rowsContent(frameType uint64) uint64 {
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
func (p *probe) deltas(minimum int64) uint64 {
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
func (p *probe) rowsPayload(frameType, count uint64) {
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
func (p *probe) indexPayload() {
	p.record(6)
	p.each(func() {
		p.record(2)
		p.code(lastFrameType)
		p.uint()
	})
	p.each(func() {
		p.record(2)
		p.graph()
		p.each(func() {
			p.record(4)
			p.code(lastFrameType)
			p.uint()
			p.uint()
		})
	})
	p.record(4)
	p.uint()
	p.uint()
	p.uint()
	p.each(func() {
		p.record(2)
		p.uint()
		p.uint()
	})
	p.bytes(32)
	p.option(func() { p.bytes(32) })
	p.each(func() {
		p.record(3)
		p.bytes(32)
		p.uint()
		p.uint()
	})
	p.end()
}

// lastFrameType is the last frame type that registry version 1 registers.
const lastFrameType = 16
