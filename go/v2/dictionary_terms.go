// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"sort"
	"unicode/utf8"
)

// This file ports the dictionary of python/src/gts/v2/dictionary.py: the identifiers
// of one segment and their resolution into a shared term pool (P3 sections 2 and 3).

// termFindings is the set of findings that the resolution of terms or rows gives one
// frame.
type termFindings uint8

// The members of termFindings.
const (
	findIllFormedTerm termFindings = 1 << iota
	findForwardReference
	findPositionConstraint
	findOpaqueTerm
)

// codes lists the finding codes of the set in the order of their names.
func (f termFindings) codes() []FindingCode {
	var out []FindingCode
	for _, member := range [...]struct {
		flag termFindings
		code FindingCode
	}{
		{findForwardReference, FindingForwardReference},
		{findIllFormedTerm, FindingIllFormedTerm},
		{findOpaqueTerm, FindingOpaqueTerm},
		{findPositionConstraint, FindingPositionConstraint},
	} {
		if f&member.flag != 0 {
			out = append(out, member.code)
		}
	}
	return out
}

// valueOctets is the outcome of the declarations of a value before a frame: the
// value is declared and, when rebuilt, its octets.
type valueOctets struct {
	data    []byte
	rebuilt bool
}

// typedEntry is a typed value term of a frame with the identifier it resolved to.
type typedEntry struct {
	ref   int
	value typedValue
}

// termResolution is the outcome of resolving the terms of one frame.
type termResolution struct {
	findings   termFindings
	missing    []valueRef
	orderHolds *bool
	values     []typedEntry
}

// rowResolution is the outcome of resolving the rows of one frame: the resolved
// rows, the findings and the source rows that were accepted.
type rowResolution struct {
	rows     []lineRow
	findings termFindings
	accepted []sourceRow
}

type dictEntry struct {
	arrival     ArrivalStatus
	term        *TermValue
	wire        wireTerm
	resolved    int
	depth       int
	firstSource uint64
	// byReference is true when the term is defined by a value reference or is a triple that
	// holds such a term at any depth (P5-23g).
	byReference bool
	// sealed is true when a sealed frame defines the term or a term that it names.
	sealed bool
}

// idRange is a run of identifiers: the decoded terms of a frame, or an opaque run
// that a frame reserved with its kind.
type idRange struct {
	start, count uint64
	kind         uint64
	// sealed is true for the identifiers that the inner frame of a sealed frame reserved.
	sealed  bool
	entries []dictEntry
}

// orderPart is one element of the order key of a term.
type orderPart struct {
	form     uint8 // 0 unsigned, 1 signed, 2 bytes
	negative bool
	n        uint64
	b        []byte
}

type orderKey []orderPart

func uintPart(n uint64) orderPart { return orderPart{n: n} }

func compareOrderParts(a, b orderPart) int {
	if a.form != b.form {
		return compareUints(uint64(a.form), uint64(b.form))
	}
	switch a.form {
	case 2:
		return bytes.Compare(a.b, b.b)
	case 1:
		switch {
		case a.negative && !b.negative:
			return -1
		case !a.negative && b.negative:
			return 1
		case a.negative:
			return compareUints(b.n, a.n)
		}
	}
	return compareUints(a.n, b.n)
}

func compareOrderKeys(a, b orderKey) int {
	for index := 0; index < len(a) && index < len(b); index++ {
		if c := compareOrderParts(a[index], b[index]); c != 0 {
			return c
		}
	}
	return compareUints(uint64(len(a)), uint64(len(b)))
}

// valueOrderParts is the part of an order key that a typed value gives.
func valueOrderParts(v typedValue) []orderPart {
	switch v.kind {
	case 1:
		if v.boolean {
			return []orderPart{uintPart(1)}
		}
		return []orderPart{uintPart(0)}
	case 2:
		return []orderPart{uintPart(v.magnitude)}
	case 3:
		return []orderPart{{form: 1, negative: v.negative, n: v.magnitude}}
	case 4:
		seconds := orderPart{form: 1, n: uint64(v.seconds)}
		if v.seconds < 0 {
			seconds = orderPart{form: 1, negative: true, n: uint64(-1 - v.seconds)}
		}
		return []orderPart{seconds, uintPart(v.nanoseconds)}
	}
	return []orderPart{{form: 2, b: v.octets}}
}

func bytesPart(b []byte) orderPart { return orderPart{form: 2, b: b} }

// termOrderKey is the order key of a term (P3 section 2.5), or false when the key
// cannot be formed because a datatype is not a known IRI.
func termOrderKey(term wireTerm, datatypeText func(uint64) ([]byte, bool), depth int) (orderKey, bool) {
	switch term.kind {
	case 1:
		return orderKey{uintPart(0), bytesPart(term.text)}, true
	case 3:
		return orderKey{uintPart(5), bytesPart(term.text)}, true
	case 4:
		return orderKey{uintPart(6), uintPart(uint64(depth)), uintPart(term.triple[0]), uintPart(term.triple[1]), uintPart(term.triple[2])}, true
	case 7:
		return orderKey{uintPart(4), bytesPart(term.ref.digest[:]), uintPart(term.ref.length)}, true
	case 6:
		return append(orderKey{uintPart(3), uintPart(term.value.kind)}, valueOrderParts(term.value)...), true
	}
	var formValue []byte
	if term.form == 1 {
		text, ok := datatypeText(term.datatype)
		if !ok {
			return nil, false
		}
		formValue = text
	} else {
		formValue = []byte(term.language)
	}
	suffix := []orderPart{uintPart(term.form), bytesPart(formValue)}
	if term.kind == 5 {
		return append(orderKey{uintPart(2), bytesPart(term.ref.digest[:]), uintPart(term.ref.length)}, suffix...), true
	}
	return append(orderKey{uintPart(1), bytesPart(term.text)}, suffix...), true
}

// termDictionary maintains the identifiers of one segment and resolves them into a
// shared term pool.
type termDictionary struct {
	forward     bool
	pool        *termPool
	segment     int
	next        idBound
	ranges      []idRange
	previous    orderKey
	hasPrevious bool
}

func newTermDictionary(pool *termPool, segment int) *termDictionary {
	return &termDictionary{pool: pool, segment: segment}
}

// find returns the range of identifiers that holds id.
func (d *termDictionary) find(id uint64) *idRange {
	at := sort.Search(len(d.ranges), func(i int) bool { return d.ranges[i].start > id }) - 1
	if at < 0 || id-d.ranges[at].start >= d.ranges[at].count {
		return nil
	}
	return &d.ranges[at]
}

func (d *termDictionary) entry(id uint64) *dictEntry {
	r := d.find(id)
	if r == nil || r.entries == nil {
		return nil
	}
	return &r.entries[id-r.start]
}

// reserve reserves the identifiers of an opaque terms frame from its runs without
// expanding their counts. sealed states that the frame is an inner frame.
func (d *termDictionary) reserve(runs []termRun, sealed bool) {
	for _, run := range runs {
		d.ranges = append(d.ranges, idRange{start: d.next.low, count: run.count, kind: run.kind, sealed: sealed})
		d.next, _ = d.next.plus(run.count)
	}
	d.hasPrevious = false
}

// resolvedID is the identifier in the pool of the term with identifier id, or false.
func (d *termDictionary) resolvedID(id uint64) (int, bool) {
	e := d.entry(id)
	if e == nil || e.resolved < 0 {
		return 0, false
	}
	return e.resolved, true
}

// valueAt resolves id under the dictionary rules at its use: a term is not resolved
// when its segment is in doubt or when it was first defined before hiddenBefore.
func (d *termDictionary) valueAt(id uint64, hiddenBefore idBound, inDoubt bool) (int, bool) {
	e := d.entry(id)
	if e == nil || inDoubt || e.resolved < 0 || hiddenBefore.above(e.firstSource) {
		return 0, false
	}
	return e.resolved, true
}

// blankID finds a readable blank label that this segment defines.
func (d *termDictionary) blankID(label string) (int, bool) {
	return d.pool.lookup(poolTerm{kind: termBlank, text: label, segment: d.segment})
}

// kindAt is the kind of the term with identifier id, or 0 when none is known.
func (d *termDictionary) kindAt(id uint64) uint64 {
	r := d.find(id)
	switch {
	case r == nil:
		return 0
	case r.entries != nil:
		return r.entries[id-r.start].wire.kind
	}
	return r.kind
}

func (d *termDictionary) invalidPosition(id uint64, valid ...uint64) bool {
	kind := d.kindAt(id)
	if kind == 0 || kind > 7 {
		return false
	}
	for _, allowed := range valid {
		if kind == allowed {
			return false
		}
	}
	return true
}

func (d *termDictionary) datatypeText(id uint64) ([]byte, bool) {
	e := d.entry(id)
	if e == nil || e.wire.kind != 1 {
		return nil, false
	}
	return e.wire.text, true
}

// orderKeyOf is the order key and depth of a term; the depth is -1 when a component
// of a triple has none.
func (d *termDictionary) orderKeyOf(term wireTerm) (key orderKey, ok bool, depth int) {
	if term.kind == 4 {
		for _, component := range term.triple {
			e := d.entry(component)
			if e == nil {
				if kind := d.kindAt(component); kind == 0 || kind == 4 || kind > 7 {
					return nil, false, -1
				}
				continue
			}
			if e.depth < 0 {
				return nil, false, -1
			}
			depth = max(depth, e.depth)
		}
		depth++
	}
	key, ok = termOrderKey(term, d.datatypeText, depth)
	return key, ok, depth
}

// termProblem is the problem that stops a term from resolving: a finding, or a value
// reference that is not declared.
type termProblem struct {
	finding termFindings
	missing *valueRef
}

func (d *termDictionary) literal(term wireTerm, id uint64, values map[valueRef]valueOctets) (poolTerm, bool, termProblem) {
	var octets []byte
	have := false
	declared := true
	if term.kind == 5 {
		value, ok := values[term.ref]
		declared = ok
		octets, have = value.data, value.rebuilt
	} else {
		octets, have = term.text, true
	}
	text := ""
	if have {
		if !utf8.Valid(octets) {
			return poolTerm{}, false, termProblem{finding: findIllFormedTerm}
		}
		text = string(octets)
	}
	datatype := ""
	if term.form == 1 {
		switch {
		case term.datatype >= id:
			return poolTerm{}, false, termProblem{finding: findForwardReference}
		case d.invalidPosition(term.datatype, 1):
			return poolTerm{}, false, termProblem{finding: findPositionConstraint}
		}
		resolved, ok := d.resolvedID(term.datatype)
		if !ok {
			return poolTerm{}, false, termProblem{}
		}
		datatype = d.pool.term(resolved).text
	}
	if !have {
		if !declared {
			ref := term.ref
			return poolTerm{}, false, termProblem{missing: &ref}
		}
		return poolTerm{}, false, termProblem{}
	}
	if term.form == 1 {
		return poolTerm{kind: termTypedLiteral, text: text, aux: datatype}, true, termProblem{}
	}
	return poolTerm{kind: termLanguageLiteral, text: text, aux: term.language, direction: uint8(term.form - 2)}, true, termProblem{}
}

func (d *termDictionary) resolve(term wireTerm, id uint64, values map[valueRef]valueOctets) (poolTerm, bool, termProblem) {
	switch term.kind {
	case 1:
		if !utf8.Valid(term.text) {
			return poolTerm{}, false, termProblem{finding: findIllFormedTerm}
		}
		return poolTerm{kind: termIRI, text: string(term.text)}, true, termProblem{}
	case 3:
		return poolTerm{kind: termBlank, text: string(term.text), segment: d.segment}, true, termProblem{}
	case 2, 5:
		return d.literal(term, id, values)
	case 4:
		for _, component := range term.triple {
			if component >= id {
				return poolTerm{}, false, termProblem{finding: findForwardReference}
			}
		}
		if d.invalidPosition(term.triple[0], 1, 3) || d.invalidPosition(term.triple[1], 1) {
			return poolTerm{}, false, termProblem{finding: findPositionConstraint}
		}
		var parts [3]int
		for index, component := range term.triple {
			resolved, ok := d.resolvedID(component)
			if !ok {
				return poolTerm{}, false, termProblem{}
			}
			parts[index] = resolved
		}
		return poolTerm{kind: termTriple, parts: parts}, true, termProblem{}
	case 7:
		value, declared := values[term.ref]
		if !value.rebuilt {
			if !declared {
				ref := term.ref
				return poolTerm{}, false, termProblem{missing: &ref}
			}
			return poolTerm{}, false, termProblem{}
		}
		return referenceLiteral(value.data), true, termProblem{}
	}
	lexical, datatype := term.value.literal()
	return poolTerm{kind: termTypedLiteral, text: lexical, aux: datatype}, true, termProblem{}
}

// add resolves the terms of a frame using the values that were rebuilt before it. A
// value that is present with no octets has candidates and none rebuilt; an absent
// value has no declaration before the frame. inDoubt marks a frame after a damaged
// region or an opaque item, which puts the dictionary of its segment in doubt.
func (d *termDictionary) add(batch *decodedTerms, values map[valueRef]valueOctets, inDoubt bool) termResolution {
	var out termResolution
	missing := make(map[valueRef]struct{})
	last := d.previous
	hasLast := d.hasPrevious
	var lastInFrame orderKey
	hasInFrame := false
	holds := true
	kinds := make(map[int]uint64)
	for _, wire := range batch.terms {
		id := d.next.low
		key, keyOK, depth := d.orderKeyOf(wire)
		term, resolvedOK, problem := d.resolve(wire, id, values)
		switch {
		case problem.missing != nil:
			if _, seen := missing[*problem.missing]; !seen {
				missing[*problem.missing] = struct{}{}
				out.missing = append(out.missing, *problem.missing)
			}
		default:
			out.findings |= problem.finding
		}
		resolved := -1
		if resolvedOK && !inDoubt {
			resolved = d.pool.intern(term)
		}
		if (wire.kind == 6 || wire.kind == 7) && resolved >= 0 {
			value := wire.value
			if wire.kind == 7 {
				value = typedValue{kind: 5, octets: values[wire.ref].data}
			}
			out.values = append(out.values, typedEntry{ref: resolved, value: value})
		}
		if keyOK {
			if hasLast && compareOrderKeys(key, last) <= 0 {
				holds = false
			}
			last, hasLast, lastInFrame, hasInFrame = key, true, key, true
		}
		if batch.canonical && resolved >= 0 && (term.kind == termTypedLiteral || term.kind == termLanguageLiteral) {
			if previous, seen := kinds[resolved]; !seen {
				kinds[resolved] = wire.kind
			} else if previous != wire.kind {
				holds = false
			}
		}
		firstSource := id
		var arrival ArrivalStatus
		var value *TermValue
		if d.forward {
			wire.text = slices.Clone(wire.text)
			wire.value.octets = slices.Clone(wire.value.octets)
			value, arrival = d.streamTerm(id, wire, resolved, problem, inDoubt, values)
		}
		if wire.kind == 4 && (resolved >= 0 || arrival == ArrivalByReference) {
			for _, component := range wire.triple {
				firstSource = min(firstSource, d.entry(component).firstSource)
			}
		}
		entry := dictEntry{wire: wire, resolved: resolved, depth: depth, firstSource: firstSource, arrival: arrival, term: value}
		entry.byReference, entry.sealed = d.dependencies(wire, id)
		entry.sealed = entry.sealed || batch.sealed
		d.appendEntry(id, entry)
		d.next, _ = d.next.plus(1)
	}
	d.previous, d.hasPrevious = nil, false
	if batch.canonical {
		d.previous, d.hasPrevious = lastInFrame, hasInFrame
		out.orderHolds = &holds
	}
	return out
}

// dependencies reports whether the definition of the term id depends on a value reference and
// whether it names a term of a sealed frame.
func (d *termDictionary) dependencies(wire wireTerm, id uint64) (byReference, sealed bool) {
	var named []uint64
	switch {
	case wire.kind == 4:
		named = wire.triple[:]
	case (wire.kind == 2 || wire.kind == 5) && wire.form == 1:
		named = []uint64{wire.datatype}
	}
	byReference = wire.kind == 5 || wire.kind == 7
	for _, component := range named {
		run := d.find(component)
		switch {
		case component >= id || run == nil:
		case run.entries == nil:
			byReference = byReference || run.kind == 5 || run.kind == 7
			sealed = sealed || run.sealed
		default:
			e := &run.entries[component-run.start]
			byReference, sealed = byReference || e.byReference, sealed || e.sealed
		}
	}
	return byReference, sealed
}

// fork is the dictionary for a read of the prefix that journal reverses. appendEntry can grow
// the last range in place, and the pool is shared but for its cursor.
func (d *termDictionary) fork(journal *forwardJournal) *termDictionary {
	copied, pool := *d, *d.pool
	if n := len(d.ranges); n != 0 {
		last := &d.ranges[n-1]
		old := *last
		journal.save(func() { *last = old })
	}
	existing := len(pool.terms)
	journal.save(func() {
		for _, added := range pool.terms[existing:] {
			delete(pool.ids, added)
		}
	})
	copied.pool = &pool
	return &copied
}

func (d *termDictionary) appendEntry(id uint64, entry dictEntry) {
	if n := len(d.ranges); n > 0 && d.ranges[n-1].entries != nil && d.ranges[n-1].start+d.ranges[n-1].count == id &&
		d.ranges[n-1].count > 0 {
		last := &d.ranges[n-1]
		last.entries = append(last.entries, entry)
		last.count++
		return
	}
	d.ranges = append(d.ranges, idRange{start: id, count: 1, entries: []dictEntry{entry}})
}

// resolveRows resolves the rows of a frame after payload validation using the
// dictionary at their frame. Rows after a broken ordinary link can hide the earlier
// identifier prefix (hiddenBefore); the caller applies the exception for frames
// before a valid commit.
func (d *termDictionary) resolveRows(batch *decodedRows, hiddenBefore idBound, inDoubt bool) rowResolution {
	var out rowResolution
	for _, source := range batch.rows {
		row, ok, problem := d.row(source, hiddenBefore, inDoubt)
		if ok {
			out.rows = append(out.rows, row)
			out.accepted = append(out.accepted, source)
		}
		out.findings |= problem
	}
	return out
}

type rowSlot struct {
	id    uint64
	valid []uint64
}

func (d *termDictionary) row(row sourceRow, hiddenBefore idBound, inDoubt bool) (lineRow, bool, termFindings) {
	slots := row.slots()
	named := row.hasGraph || row.kind == rowEmptyGraph
	for _, slot := range slots {
		if !d.next.above(slot.id) {
			return lineRow{}, false, findForwardReference
		}
	}
	ids := make([]int, len(slots))
	for index, slot := range slots {
		value, ok := d.valueAt(slot.id, hiddenBefore, inDoubt)
		if !ok {
			return lineRow{}, false, findOpaqueTerm
		}
		ids[index] = value
	}
	for _, slot := range slots {
		if len(slot.valid) > 0 && d.invalidPosition(slot.id, slot.valid...) {
			return lineRow{}, false, findPositionConstraint
		}
	}
	resolved := lineRow{kind: row.kind, count: row.count}
	if named {
		resolved.graph, resolved.hasGraph = ids[len(ids)-1], true
	}
	switch row.kind {
	case rowQuad, rowAnnotation:
		resolved.a, resolved.b, resolved.c = ids[0], ids[1], ids[2]
	case rowReifierBinding:
		resolved.a, resolved.b = ids[0], ids[1]
	default:
		resolved.a, resolved.hasGraph, resolved.graph = ids[0], false, 0
	}
	return resolved, true, 0
}

func (row sourceRow) slots() []rowSlot {
	var slots []rowSlot
	switch row.kind {
	case rowQuad:
		slots = []rowSlot{{row.a, []uint64{1, 3}}, {row.b, []uint64{1}}, {row.c, nil}}
	case rowReifierBinding:
		slots = []rowSlot{{row.a, []uint64{1, 3}}, {row.b, []uint64{4}}}
	case rowAnnotation:
		slots = []rowSlot{{row.a, []uint64{1, 3}}, {row.b, []uint64{1}}, {row.c, nil}}
	}
	switch {
	case row.kind == rowEmptyGraph:
		slots = append(slots, rowSlot{row.a, []uint64{1, 3}})
	case row.hasGraph:
		slots = append(slots, rowSlot{row.graph, []uint64{1, 3}})
	}

	return slots
}
