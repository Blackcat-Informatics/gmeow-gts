// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math"
	"math/big"
)

// termsContent is the content record of a term frame (P3 section 2): the run
// kinds and counts, and the restart interval of the front coding.
type termsContent struct {
	kinds   []uint64
	counts  []uint64
	restart uint64
}

// termBlock is one block of a term payload as the walk reads it.
type termBlock struct {
	kind   uint64
	offset int
	counts []int
	// The front coding of the text blocks.
	prefixes, lengths []uint64
	suffixes          []byte
	hasFront          bool
	// The forms of the literal blocks.
	forms, indexes []uint64
	datatypes      int
	hasForms       bool
}

var termBlockSizes = [...]uint64{4, 7, 2, 4, 6, 2, 3}

// termsContent reads the content record of a term frame.
func (p *cursor) termsContent() termsContent {
	var content termsContent
	p.record(4)
	base := p.uint()
	start := p.pos
	size := p.array()
	if size == 0 {
		p.fail(OutOfRange, start)
	}
	for index := uint64(0); index < size && !p.stopped(); index++ {
		p.record(2)
		at := p.pos
		kind := p.code(7)
		if n := len(content.kinds); n > 0 && content.kinds[n-1] == kind {
			p.fail(NotDeterministic, at)
		}
		count := p.positive()
		content.kinds = append(content.kinds, kind)
		content.counts = append(content.counts, count)
	}
	if !termIDsFit(base, content.counts) {
		p.fail(OutOfRange, start)
	}
	p.code(2)
	content.restart = p.positive()
	p.end()
	return content
}

// termIDsFit reports whether base plus the counts is at most 2^64.
func termIDsFit(base uint64, counts []uint64) bool {
	sum := new(big.Int).SetUint64(base)
	for _, count := range counts {
		sum.Add(sum, new(big.Int).SetUint64(count))
	}
	limit := new(big.Int).Lsh(new(big.Int).SetUint64(1), 64)
	return sum.Cmp(limit) <= 0
}

func (p *cursor) uints() []uint64 {
	var values []uint64
	p.each(func() { values = append(values, p.uint()) })
	return values
}

func (p *cursor) typedValue() {
	start := p.pos
	size := p.array()
	if size == 0 {
		p.fail(WrongLength, start)
	}
	kind := p.code(5)
	want := uint64(2)
	if kind == 4 {
		want = 3
	}
	if size != want {
		p.fail(WrongLength, start)
	}
	switch kind {
	case 1:
		p.boolean()
	case 2:
		p.uint()
	case 3:
		p.integer()
	case 4:
		at := p.pos
		seconds := p.integer()
		if !seconds.IsInt64() || seconds.Int64() < oldestSecond || seconds.Int64() > latestSecond {
			p.fail(OutOfRange, at)
		}
		p.uintIn(0, maxNanosecond, OutOfRange)
	default:
		p.bytes(-1)
	}
}

func (p *cursor) formsOf(block *termBlock) {
	block.hasForms = true
	p.each(func() { block.forms = append(block.forms, p.code(4)) })
	datatypes := p.array()
	for index := uint64(0); index < datatypes && !p.stopped(); index++ {
		p.uint()
	}
	block.datatypes = int(datatypes)
	p.each(func() { block.indexes = append(block.indexes, p.uint()) })
	block.counts = append(block.counts, len(block.forms))
}

// termBlock reads one block of a term payload.
func (p *cursor) termBlock() termBlock {
	block := termBlock{offset: p.pos}
	size := p.array()
	if size == 0 {
		p.fail(WrongLength, block.offset)
	}
	block.kind = p.code(7)
	if p.stopped() {
		return block
	}
	if size != termBlockSizes[block.kind-1] {
		p.fail(WrongLength, block.offset)
		return block
	}
	switch block.kind {
	case 1, 2:
		block.hasFront = true
		block.prefixes = p.uints()
		block.lengths = p.uints()
		block.suffixes = p.bytes(-1)
		block.counts = []int{len(block.prefixes), len(block.lengths)}
		if block.kind == 2 {
			p.formsOf(&block)
		}
	case 3:
		block.counts = []int{int(p.each(func() { p.bytes(-1) }))}
	case 4:
		for range 3 {
			block.counts = append(block.counts, int(p.each(func() { p.uint() })))
		}
	case 6:
		block.counts = []int{int(p.each(p.typedValue))}
	default:
		digests := int(p.each(func() { p.bytes(32) }))
		lengths := int(p.each(func() { p.uint() }))
		block.counts = []int{digests, lengths}
		if block.kind == 5 {
			p.formsOf(&block)
		}
	}
	return block
}

// termsPayload reads the payload of a term frame and the checks between its
// blocks and the content record (P3 section 2).
func (p *cursor) termsPayload(content *termsContent) {
	p.record(2)
	blocksAt := p.pos
	var blocks []termBlock
	p.each(func() { blocks = append(blocks, p.termBlock()) })
	languagesAt := p.pos
	var languages []string
	p.each(func() {
		start := p.pos
		p.text()
		languages = append(languages, string(p.data[start:p.pos]))
	})
	p.end()
	if p.stopped() {
		return
	}
	if len(blocks) != len(content.kinds) {
		p.fail(inconsistentCounts, blocksAt)
		return
	}
	for index, block := range blocks {
		block.checkCounts(p, content.counts[index])
	}
	for index, block := range blocks {
		if block.kind != content.kinds[index] {
			p.fail(ForbiddenCombination, block.offset)
		}
	}
	for index := range blocks {
		if p.stopped() {
			return
		}
		if blocks[index].hasFront {
			blocks[index].expand(p, content.restart)
		}
	}
	if p.stopped() {
		return
	}
	var used []uint64
	seen := map[uint64]bool{}
	for _, block := range blocks {
		for _, index := range block.indexes {
			if index >= uint64(len(languages)) {
				p.fail(OutOfRange, block.offset)
			}
			if !seen[index] {
				seen[index] = true
				used = append(used, index)
			}
		}
	}
	distinct := map[string]bool{}
	for _, language := range languages {
		distinct[language] = true
	}
	ordered := len(used) == len(languages)
	for position, index := range used {
		ordered = ordered && index == uint64(position)
	}
	if !ordered || len(distinct) != len(languages) {
		p.fail(NotDeterministic, languagesAt)
	}
}

func (b *termBlock) checkCounts(p *cursor, expected uint64) {
	for _, count := range b.counts {
		if uint64(count) != expected {
			p.fail(inconsistentCounts, b.offset)
		}
	}
	if b.hasForms {
		typed := 0
		for _, form := range b.forms {
			if form == 1 {
				typed++
			}
		}
		if b.datatypes != typed || uint64(len(b.indexes)) != expected-uint64(typed) {
			p.fail(inconsistentCounts, b.offset)
		}
	}
}

// expand checks the front coding of a text block against the restart interval.
func (b *termBlock) expand(p *cursor, restart uint64) {
	var total uint64
	for _, length := range b.lengths {
		if total > math.MaxUint64-length {
			p.fail(inconsistentCounts, b.offset)
			return
		}
		total += length
	}
	if total != uint64(len(b.suffixes)) {
		p.fail(inconsistentCounts, b.offset)
		return
	}
	var previous []byte
	start := uint64(0)
	for index := range b.prefixes {
		prefix, length := b.prefixes[index], b.lengths[index]
		if index > 0 && prefix > uint64(len(previous)) {
			p.fail(OutOfRange, b.offset)
			return
		}
		if uint64(index)%restart == 0 {
			if prefix != 0 {
				p.fail(ForbiddenCombination, b.offset)
				return
			}
		} else if prefix < uint64(len(previous)) && length > 0 && previous[prefix] == b.suffixes[start] {
			p.fail(NotDeterministic, b.offset)
			return
		}
		end := start + length
		previous = append(append([]byte(nil), previous[:prefix]...), b.suffixes[start:end]...)
		start = end
	}
}
