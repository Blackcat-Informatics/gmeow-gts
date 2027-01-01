// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math"
	"math/bits"
)

// This file ports python/src/gts/v2/terms.py: the storage records of a terms frame
// (P3 sections 1.5 and 2.1 to 2.5), their checks in byte order, and the formed-byte
// capacity.

// valueRef is a value reference: the digest and the length of a value (P3 section 2.4).
type valueRef struct {
	digest Digest
	length uint64
}

// typedValue is an inline typed value (P3 section 2.3). Kind 1 is a boolean, 2 an
// unsigned integer, 3 an integer (negative: -1-magnitude), 4 a date and time and 5
// octets.
type typedValue struct {
	kind        uint64
	boolean     bool
	negative    bool
	magnitude   uint64
	seconds     int64
	nanoseconds uint64
	octets      []byte
}

// wireTerm is a term as a terms frame writes it. kind is the kind of its block: 1 an
// IRI, 2 a literal with inline text, 3 a blank node, 4 a triple, 5 a literal whose
// text is a value, 6 an inline typed value, 7 a typed value that is a value
// reference. form is 1 for a typed literal and 2 to 4 for a language literal.
type wireTerm struct {
	kind     uint64
	text     []byte
	ref      valueRef
	form     uint64
	datatype uint64
	language string
	triple   [3]uint64
	value    typedValue
}

// decodedTerms is the content of a terms frame after its record and payload checks.
type decodedTerms struct {
	idBase    uint64
	restart   uint64
	canonical bool
	terms     []wireTerm
	// sealed is true for the terms of the inner frame of a sealed frame.
	sealed bool
}

// termRun is a run of terms of one kind.
type termRun struct {
	kind  uint64
	count uint64
}

// formedBudget tracks the front-coded prefixes copied across all terms frames of a
// read (P3 section 2.2, the total formed length).
type formedBudget struct {
	limit   uint64
	used    uint64
	refused bool
	// scope is the budget of the limits of an honoured hostile mark over the terms
	// frames of the scope being read (P7 section 2.1); nil outside such a scope.
	scope *formedBudget
}

// charge adds length to the total of the read and, inside the scope of an honoured
// hostile mark, to the total of its limits, which refuses only by itself. It reports the
// refusal and the count that the refusal states (the attempted total, bounded by the uint
// maximum).
func (b *formedBudget) charge(length uint64) *contentFailure {
	if failure := b.chargeTotal(length); failure != nil || b.scope == nil {
		return failure
	}
	return b.scope.chargeTotal(length)
}

func (b *formedBudget) chargeTotal(length uint64) *contentFailure {
	total, carry := bits.Add64(b.used, length, 0)
	if carry != 0 {
		total = math.MaxUint64
	}
	if b.refused || carry != 0 || total > b.limit {
		b.refused = true
		return &contentFailure{formed: true, count: total}
	}
	b.used = total
	return nil
}

// readTermRuns reads the runs of a terms record (P3 section 2.1). reserve reads them
// for the reservation of identifiers: any kind from 1 is accepted in a segment of a
// registry version above the reader's (P3-5).
func readTermRuns(c *foldCursor, base idBound, newer, reserve bool) []termRun {
	size := c.list()
	c.check(size > 0, OutOfRange)
	var runs []termRun
	var sum uint64
	overflow := false
	for index := uint64(0); index < size && c.reason == ""; index++ {
		c.record(2)
		var kind uint64
		if reserve && newer {
			kind = c.uintBetween(1, math.MaxUint64, UnregisteredValue)
		} else {
			kind = c.contentCode(7, newer)
		}
		if len(runs) > 0 && runs[len(runs)-1].kind == kind {
			c.check(false, NotDeterministic)
		}
		count := c.uintBetween(1, math.MaxUint64, OutOfRange)
		if c.reason != "" {
			break
		}
		runs = append(runs, termRun{kind, count})
		var carry uint64
		sum, carry = bits.Add64(sum, count, 0)
		overflow = overflow || carry != 0
	}
	if c.reason == "" {
		// base + sum must not exceed 2^64: a final bound of exactly 2^64 is allowed.
		if _, fits := base.plus(sum); overflow || !fits {
			c.reason = OutOfRange
		}
	}
	return runs
}

// reservedTermRuns reads the runs of a terms frame for the reservation of its
// identifiers even when other fields fail; a failure gives no runs.
func reservedTermRuns(content []byte, expectedBase idBound, newer bool) []termRun {
	h, reason := readHead(content, 0)
	if reason != "" || h.major != 4 || (!h.indefinite && h.value < 2) {
		return nil
	}
	runsAt, reason := itemEnd(content, h.end)
	if reason != "" {
		return nil
	}
	c := newFoldCursor(content)
	c.pos = runsAt
	runs := readTermRuns(c, expectedBase, newer, true)
	if c.reason != "" {
		return nil
	}
	return runs
}

// termBlockSizes are the array sizes of the block of each kind.
var termBlockSizes = [...]uint64{4, 7, 2, 4, 6, 2, 3}

const (
	oldestSecond  = -62135596800
	latestSecond  = 253402300799
	maxNanosecond = 999999999
)

// foldTermBlock is a block of the payload of a terms frame before its terms are formed.
type foldTermBlock struct {
	kind     uint64
	counts   []uint64
	prefixes []uint64
	lengths  []uint64
	suffixes []byte
	forms    []uint64
	datatype []uint64
	indexes  []uint64
	hasForms bool
	labels   [][]byte
	triples  [3][]uint64
	values   []typedValue
	digests  [][]byte
	refSizes []uint64
	texts    [][]byte
}

func readTypedValue(c *foldCursor, newer bool) typedValue {
	size := c.list()
	c.check(size > 0, WrongLength)
	kind := c.contentCode(5, newer)
	want := uint64(2)
	if kind == 4 {
		want = 3
	}
	c.check(size == want, WrongLength)
	value := typedValue{kind: kind}
	if c.reason != "" {
		return value
	}
	switch kind {
	case 1:
		value.boolean = c.boolean()
	case 2:
		value.magnitude = c.uint()
	case 3:
		value.negative, value.magnitude = c.integer()
	case 4:
		negative, magnitude := c.integer()
		seconds, ok := int64(0), false
		switch {
		case negative && magnitude <= -oldestSecond-1:
			seconds, ok = -1-int64(magnitude), true
		case !negative && magnitude <= latestSecond:
			seconds, ok = int64(magnitude), true
		}
		c.check(ok || c.reason != "", OutOfRange)
		value.seconds = seconds
		value.nanoseconds = c.uintBetween(0, maxNanosecond, OutOfRange)
	default:
		value.octets = c.body(2)
	}
	return value
}

func readTermForms(c *foldCursor, b *foldTermBlock, newer bool) {
	b.hasForms = true
	b.forms = foldColumn(c, func() uint64 { return c.contentCode(4, newer) })
	b.datatype = foldColumn(c, c.uint)
	b.indexes = foldColumn(c, c.uint)
}

func readTermBlock(c *foldCursor, newer bool) foldTermBlock {
	size := c.list()
	c.check(size > 0, WrongLength)
	b := foldTermBlock{kind: c.contentCode(7, newer)}
	if c.reason != "" {
		return b
	}
	c.check(size == termBlockSizes[b.kind-1], WrongLength)
	switch b.kind {
	case 1, 2:
		b.prefixes = foldColumn(c, c.uint)
		b.lengths = foldColumn(c, c.uint)
		b.suffixes = c.body(2)
		b.counts = []uint64{uint64(len(b.prefixes)), uint64(len(b.lengths))}
		if b.kind == 2 {
			readTermForms(c, &b, newer)
			b.counts = append(b.counts, uint64(len(b.forms)))
		}
	case 3:
		b.labels = foldColumn(c, func() []byte { return c.body(2) })
		b.counts = []uint64{uint64(len(b.labels))}
	case 4:
		for i := range b.triples {
			b.triples[i] = foldColumn(c, c.uint)
		}
		b.counts = []uint64{uint64(len(b.triples[0])), uint64(len(b.triples[1])), uint64(len(b.triples[2]))}
	case 6:
		b.values = foldColumn(c, func() typedValue { return readTypedValue(c, newer) })
		b.counts = []uint64{uint64(len(b.values))}
	default:
		b.digests = foldColumn(c, func() []byte { return c.bytesOf(32) })
		b.refSizes = foldColumn(c, c.uint)
		b.counts = []uint64{uint64(len(b.digests)), uint64(len(b.refSizes))}
		if b.kind == 5 {
			readTermForms(c, &b, newer)
			b.counts = append(b.counts, uint64(len(b.forms)))
		}
	}
	return b
}

// checkCounts checks that every column of the block holds expected entries.
func (b *foldTermBlock) checkCounts(expected uint64) Reason {
	for _, count := range b.counts {
		if count != expected {
			return inconsistentCounts
		}
	}
	if b.hasForms {
		typed := uint64(0)
		for _, form := range b.forms {
			if form == 1 {
				typed++
			}
		}
		if uint64(len(b.datatype)) != typed || uint64(len(b.indexes)) != expected-typed {
			return inconsistentCounts
		}
	}
	return ""
}

// expand forms the texts of a front-coded block (P3 section 2.2).
func (b *foldTermBlock) expand(restart uint64) Reason {
	var total uint64
	for _, length := range b.lengths {
		next, carry := bits.Add64(total, length, 0)
		if carry != 0 {
			return inconsistentCounts
		}
		total = next
	}
	if total != uint64(len(b.suffixes)) {
		return inconsistentCounts
	}
	var previous []byte
	start := uint64(0)
	b.texts = make([][]byte, 0, min(len(b.prefixes), rdfDecodeBatch))
	for index, prefix := range b.prefixes {
		length := b.lengths[index]
		if index > 0 && prefix > uint64(len(previous)) {
			return OutOfRange
		}
		if uint64(index)%restart == 0 {
			if prefix != 0 {
				return ForbiddenCombination
			}
		} else if prefix < uint64(len(previous)) && length != 0 && previous[prefix] == b.suffixes[start] {
			return NotDeterministic
		}
		text := make([]byte, 0, prefix+length)
		text = append(text, previous[:prefix]...)
		text = append(text, b.suffixes[start:start+length]...)
		b.texts = append(b.texts, text)
		previous = text
		start += length
	}
	return ""
}

// literals forms the literal terms of a block of kind 2 or 5.
func (b *foldTermBlock) literals(languages []string) []wireTerm {
	out := make([]wireTerm, 0, len(b.forms))
	datatypes, indexes := b.datatype, b.indexes
	for index, form := range b.forms {
		term := wireTerm{kind: b.kind, form: form}
		if b.kind == 2 {
			term.text = b.texts[index]
		} else {
			copy(term.ref.digest[:], b.digests[index])
			term.ref.length = b.refSizes[index]
		}
		if form == 1 {
			term.datatype, datatypes = datatypes[0], datatypes[1:]
		} else {
			term.language, indexes = languages[indexes[0]], indexes[1:]
		}
		out = append(out, term)
	}
	return out
}

// terms forms the terms of a block.
func (b *foldTermBlock) terms(languages []string) []wireTerm {
	switch b.kind {
	case 1:
		out := make([]wireTerm, len(b.texts))
		for i, text := range b.texts {
			out[i] = wireTerm{kind: 1, text: text}
		}
		return out
	case 2, 5:
		return b.literals(languages)
	case 3:
		out := make([]wireTerm, len(b.labels))
		for i, label := range b.labels {
			out[i] = wireTerm{kind: 3, text: label}
		}
		return out
	case 4:
		out := make([]wireTerm, len(b.triples[0]))
		for i := range out {
			out[i] = wireTerm{kind: 4, triple: [3]uint64{b.triples[0][i], b.triples[1][i], b.triples[2][i]}}
		}
		return out
	case 6:
		out := make([]wireTerm, len(b.values))
		for i, value := range b.values {
			out[i] = wireTerm{kind: 6, value: value}
		}
		return out
	}
	out := make([]wireTerm, len(b.digests))
	for i := range out {
		out[i] = wireTerm{kind: 7}
		copy(out[i].ref.digest[:], b.digests[i])
		out[i].ref.length = b.refSizes[i]
	}
	return out
}

// decodeTerms decodes the storage forms of a terms frame after its wire checks
// (P3 sections 2.1 to 2.5). One formed budget is passed across all terms frames of
// the read.
func decodeTerms(content, payload []byte, expectedBase idBound, budget *formedBudget, newer bool) (*decodedTerms, *contentFailure) {
	record := newFoldCursor(content)
	record.record(4)
	base := record.uint()
	record.check(expectedBase.equals(base), inconsistentCounts)
	runs := readTermRuns(record, expectedBase, newer, false)
	canonical := record.contentCode(2, newer) == 1
	restart := record.uintBetween(1, math.MaxUint64, OutOfRange)
	if failure := record.done(); failure != nil {
		return nil, failure
	}

	c := newPayloadCursor(payload)
	c.record(2)
	blocks := foldColumn(c, func() foldTermBlock { return readTermBlock(c, newer) })
	languages := foldColumn(c, c.textValue)
	if failure := c.done(); failure != nil {
		return nil, failure
	}
	if len(blocks) != len(runs) {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	for index := range blocks {
		if reason := blocks[index].checkCounts(runs[index].count); reason != "" {
			return nil, &contentFailure{reason: reason}
		}
	}
	for index := range blocks {
		if blocks[index].kind != runs[index].kind {
			return nil, &contentFailure{reason: ForbiddenCombination}
		}
	}
	var prefixes uint64
	for index := range blocks {
		if blocks[index].kind > 2 {
			continue
		}
		for _, prefix := range blocks[index].prefixes {
			next, carry := bits.Add64(prefixes, prefix, 0)
			if carry != 0 {
				next = math.MaxUint64
			}
			prefixes = next
		}
	}
	if failure := budget.charge(prefixes); failure != nil {
		return nil, failure
	}
	for index := range blocks {
		if blocks[index].kind > 2 {
			continue
		}
		if reason := blocks[index].expand(restart); reason != "" {
			return nil, &contentFailure{reason: reason}
		}
	}
	if reason := checkTermLanguages(blocks, languages); reason != "" {
		return nil, &contentFailure{reason: reason}
	}
	terms := make([]wireTerm, 0)
	for index := range blocks {
		terms = append(terms, blocks[index].terms(languages)...)
	}
	return &decodedTerms{idBase: base, restart: restart, canonical: canonical, terms: terms}, nil
}

// checkTermLanguages checks the language table of a terms payload: each index names
// an entry, the entries are numbered in order of first use, every entry is used and
// no text repeats.
func checkTermLanguages(blocks []foldTermBlock, languages []string) Reason {
	for index := range blocks {
		for _, at := range blocks[index].indexes {
			if at >= uint64(len(languages)) {
				return OutOfRange
			}
		}
	}
	next := uint64(0)
	for index := range blocks {
		for _, at := range blocks[index].indexes {
			if at > next {
				return NotDeterministic
			}
			if at == next {
				next++
			}
		}
	}
	if next != uint64(len(languages)) {
		return NotDeterministic
	}
	seen := make(map[string]struct{}, len(languages))
	for _, text := range languages {
		if _, repeated := seen[text]; repeated {
			return NotDeterministic
		}
		seen[text] = struct{}{}
	}
	return ""
}
