// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"cmp"
	"slices"
)

// This file ports python/src/gts/v2/canonical_graph.py and the term and row encoders
// that it uses (terms.py `_encode_terms`, rows.py `encode_rows` with canonical set): the
// canonical dictionary and the canonical row frames of the graph of a P3 fold (P7
// section 4.3, steps 2 to 4; P3 "The canonical dictionary").

const (
	canonicalTermsFrameBytes = 1 << 22
	canonicalRowsPerFrame    = 1 << 20
	canonicalRestartGroup    = 64
	canonicalLiteralRefBytes = 1 << 20
	canonicalValueRefBytes   = 1 << 19
)

// The frame types of the frames that a canonical segment holds, besides the row frames
// (rowKind) and the pack, commit, index and parity frames (packFrameType, commitType,
// indexType, parityType).
const (
	bindingsFrameType     = 6
	suppressFrameType     = 7
	externalBlobFrameType = 12
)

// canonicalRow is a graph row of a canonical frame: the columns in the order of
// python/src/gts/v2/rows.py `_row_parts`: predicate, object and subject of a quad;
// reifier and triple of a reifier binding; reifier, predicate, object and count of an
// annotation; the graph of an empty graph.
type canonicalRow struct {
	kind     rowKind
	hasGraph bool
	graph    uint64
	cols     [4]uint64
}

// columnCount is the number of columns of a row of the kind.
func columnCount(kind rowKind) int {
	switch kind {
	case rowQuad:
		return 3
	case rowReifierBinding:
		return 2
	case rowAnnotation:
		return 4
	}
	return 1
}

// comparisonColumns is the number of columns that order the rows of the kind: an
// annotation count does not order.
func comparisonColumns(kind rowKind) int {
	if kind == rowAnnotation {
		return 3
	}
	return columnCount(kind)
}

// compareCanonicalRows is the order of canonical rows: the frame type, then (python
// `_key`) the graph with no graph first and the columns.
func compareCanonicalRows(a, b canonicalRow) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	if a.kind != rowEmptyGraph {
		if c := cmp.Compare(boolInt(a.hasGraph), boolInt(b.hasGraph)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.graph, b.graph); c != 0 {
			return c
		}
	}
	for column := range comparisonColumns(a.kind) {
		if c := cmp.Compare(a.cols[column], b.cols[column]); c != 0 {
			return c
		}
	}
	return 0
}

// canonicalMember is a chunk or blob member of a pack frame, for the pack claim of the
// index.
type canonicalMember struct {
	kind   packMemberKind
	digest Digest
}

// encodedFrame is a frame of the canonical form: its type, content record and decoded
// payload, with what the claims of its index need from them.
type encodedFrame struct {
	kind    uint64
	content []byte
	payload []byte
	rows    []canonicalRow
	members []canonicalMember
}

// canonicalGraph is the canonical dictionary and rows of a fold.
type canonicalGraph struct {
	termIDs     map[int]uint64
	terms       []wireTerm
	rows        []canonicalRow
	valueOctets [][]byte
}

// blankTerms is the number of blank nodes of the dictionary.
func (g *canonicalGraph) blankTerms() uint64 {
	var count uint64
	for _, term := range g.terms {
		if term.kind == 3 {
			count++
		}
	}
	return count
}

// leafTerms lists the pool terms that a record leaf names (python `_parts` over a body,
// not wire): the term of a leaf, and for a triple that no term names, its components.
func leafTerms(ground []groundTerm, leaf leafRef, add func(int)) {
	if !leaf.ground {
		add(leaf.index)
		return
	}
	term := ground[leaf.index]
	if term.blank {
		return
	}
	leafTerms(ground, term.subject, add)
	add(term.predicate)
	leafTerms(ground, term.object, add)
}

// namedRecordTerms lists the pool terms that the bindings and suppression entries of a
// record fold name.
func namedRecordTerms(records *recordFold, add func(int)) {
	for _, binding := range records.bindings {
		leafTerms(records.ground, binding.term, add)
	}
	for _, entry := range records.suppression {
		for _, term := range entry.terms[:entry.termCount] {
			leafTerms(records.ground, term, add)
		}
		if entry.hasGraph {
			leafTerms(records.ground, entry.graph, add)
		}
	}
}

// typedValueOf maps the pool term of each typed value of the fold to its value.
func typedValueOf(values []typedEntry) map[int]typedValue {
	typed := make(map[int]typedValue, len(values))
	for _, entry := range values {
		typed[entry.ref] = entry.value
	}
	return typed
}

// reachableTerms lists the pool terms that the roots name, with the components of every
// triple among them.
func reachableTerms(pool *termPool, roots []int) map[int]poolTerm {
	terms := make(map[int]poolTerm)
	pending := slices.Clone(roots)
	for len(pending) != 0 {
		ref := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if _, done := terms[ref]; done {
			continue
		}
		term := pool.term(ref)
		terms[ref] = term
		if term.kind == termTriple {
			pending = append(pending, term.parts[0], term.parts[1], term.parts[2])
		}
	}
	return terms
}

// valueReferences keeps the octets that a dictionary names by reference: one value for
// each distinct octet string.
type valueReferences struct {
	byOctets map[string]valueRef
}

func (v *valueReferences) reference(octets []byte) valueRef {
	if found, ok := v.byOctets[string(octets)]; ok {
		return found
	}
	reference := valueRef{digest: hash(unitContext, octets), length: uint64(len(octets))}
	v.byOctets[string(octets)] = reference
	return reference
}

// scalarKey is the order key of a scalar term of the dictionary (python dictionary.py
// `_term_order_key`): the class of its first element, then the elements that follow.
type scalarKey struct {
	class     uint8 // 1 literal, 2 literal reference, 3 typed value, 4 value reference, 5 blank
	text      []byte
	reference valueRef
	form      uint64
	formValue []byte
	value     typedValue
}

// compareTypedValues orders two typed values of one kind: (3, kind, value) of the
// reference, with a date and time as seconds then nanoseconds.
func compareTypedValues(a, b typedValue) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	switch a.kind {
	case 1:
		return cmp.Compare(boolInt(a.boolean), boolInt(b.boolean))
	case 2:
		return cmp.Compare(a.magnitude, b.magnitude)
	case 3:
		switch {
		case a.negative && !b.negative:
			return -1
		case !a.negative && b.negative:
			return 1
		case a.negative:
			// The value -1-magnitude is smaller when its magnitude is larger.
			return cmp.Compare(b.magnitude, a.magnitude)
		}
		return cmp.Compare(a.magnitude, b.magnitude)
	case 4:
		return cmp.Or(cmp.Compare(a.seconds, b.seconds), cmp.Compare(a.nanoseconds, b.nanoseconds))
	}
	return bytes.Compare(a.octets, b.octets)
}

func compareScalarKeys(a, b scalarKey) int {
	if c := cmp.Compare(a.class, b.class); c != 0 {
		return c
	}
	switch a.class {
	case 1:
		return cmp.Or(bytes.Compare(a.text, b.text), cmp.Compare(a.form, b.form), bytes.Compare(a.formValue, b.formValue))
	case 2:
		return cmp.Or(bytes.Compare(a.reference.digest[:], b.reference.digest[:]), cmp.Compare(a.reference.length, b.reference.length),
			cmp.Compare(a.form, b.form), bytes.Compare(a.formValue, b.formValue))
	case 3:
		return compareTypedValues(a.value, b.value)
	case 4:
		return cmp.Or(bytes.Compare(a.reference.digest[:], b.reference.digest[:]), cmp.Compare(a.reference.length, b.reference.length))
	}
	return bytes.Compare(a.text, b.text)
}

// scalarKeyOf is the order key of a scalar wire term; iriText gives the text of an
// identifier of an IRI term.
func scalarKeyOf(term wireTerm, iriText map[uint64][]byte) scalarKey {
	switch term.kind {
	case 3:
		return scalarKey{class: 5, text: term.text}
	case 6:
		return scalarKey{class: 3, value: term.value}
	case 7:
		return scalarKey{class: 4, reference: term.ref}
	}
	key := scalarKey{class: 1, text: term.text, form: term.form}
	if term.kind == 5 {
		key.class, key.reference, key.text = 2, term.ref, nil
	}
	if term.form == 1 {
		key.formValue = iriText[term.datatype]
	} else {
		key.formValue = []byte(term.language)
	}
	return key
}

// newCanonicalGraph builds the canonical dictionary and rows of the fold, naming each
// blank node by its label (python `canonical_graph` with no blank positions).
func newCanonicalGraph(fold *contentFold) *canonicalGraph { return newPositionedGraph(fold, nil) }

// newPositionedGraph is newCanonicalGraph with each blank node named by E(position) of
// its final position in positions, by pool term, as the writer of P7 section 4.3 names
// it (python `canonical_graph` with blank positions). A nil positions keeps the labels.
func newPositionedGraph(fold *contentFold, positions map[int]uint64) *canonicalGraph {
	pool := fold.graph.pool
	typed := typedValueOf(fold.graph.values)
	var roots []int
	for _, row := range fold.graph.lines.lines {
		refs, _ := rowSlots(row)
		roots = append(roots, refs...)
	}
	namedRecordTerms(fold.records, func(ref int) { roots = append(roots, ref) })
	for ref := range typed {
		roots = append(roots, ref)
	}
	terms := reachableTerms(pool, roots)
	refs := make([]int, 0, len(terms))
	for ref := range terms {
		refs = append(refs, ref)
	}
	slices.Sort(refs)

	names := make(map[string]struct{})
	for _, ref := range refs {
		term := terms[ref]
		switch term.kind {
		case termIRI:
			names[term.text] = struct{}{}
		case termTypedLiteral:
			if _, valued := typed[ref]; !valued {
				names[term.aux] = struct{}{}
			}
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	iris := make(map[string]uint64, len(sorted))
	iriText := make(map[uint64][]byte, len(sorted))
	graph := &canonicalGraph{termIDs: make(map[int]uint64)}
	for id, name := range sorted {
		iris[name] = uint64(id)
		iriText[uint64(id)] = []byte(name)
		graph.terms = append(graph.terms, wireTerm{kind: 1, text: []byte(name)})
	}
	for _, ref := range refs {
		if term := terms[ref]; term.kind == termIRI {
			graph.termIDs[ref] = iris[term.text]
		}
	}

	stored := &valueReferences{byOctets: make(map[string]valueRef)}
	type scalar struct {
		key  scalarKey
		ref  int
		term wireTerm
	}
	var scalars []scalar
	for _, ref := range refs {
		term := terms[ref]
		var wire wireTerm
		switch term.kind {
		case termBlank:
			wire = wireTerm{kind: 3, text: []byte(term.text)}
			if positions != nil {
				wire.text = encUint(positions[ref])
			}
		case termTypedLiteral, termLanguageLiteral:
			value, valued := typed[ref]
			wire = literalWireTerm(term, value, valued, iris, stored)
		default:
			continue
		}
		scalars = append(scalars, scalar{scalarKeyOf(wire, iriText), ref, wire})
	}
	slices.SortStableFunc(scalars, func(a, b scalar) int { return compareScalarKeys(a.key, b.key) })
	for _, entry := range scalars {
		graph.termIDs[entry.ref] = uint64(len(graph.terms))
		graph.terms = append(graph.terms, entry.term)
	}

	layers := tripleLayers(terms, refs)
	for _, layer := range layers {
		type placed struct {
			ref  int
			wire wireTerm
		}
		triples := make([]placed, 0, len(layer))
		for _, ref := range layer {
			parts := terms[ref].parts
			triples = append(triples, placed{ref, wireTerm{kind: 4, triple: [3]uint64{
				graph.termIDs[parts[0]], graph.termIDs[parts[1]], graph.termIDs[parts[2]],
			}}})
		}
		slices.SortStableFunc(triples, func(a, b placed) int {
			return slices.Compare(a.wire.triple[:], b.wire.triple[:])
		})
		for _, entry := range triples {
			graph.termIDs[entry.ref] = uint64(len(graph.terms))
			graph.terms = append(graph.terms, entry.wire)
		}
	}

	graph.rows = make([]canonicalRow, 0, len(fold.graph.lines.lines))
	for _, row := range fold.graph.lines.lines {
		graph.rows = append(graph.rows, graph.remap(row))
	}
	slices.SortFunc(graph.rows, compareCanonicalRows)
	octets := make([]string, 0, len(stored.byOctets))
	for data := range stored.byOctets {
		octets = append(octets, data)
	}
	slices.SortFunc(octets, func(a, b string) int {
		first, second := stored.byOctets[a].digest, stored.byOctets[b].digest
		return bytes.Compare(first[:], second[:])
	})
	for _, data := range octets {
		graph.valueOctets = append(graph.valueOctets, []byte(data))
	}
	return graph
}

// literalWireTerm is the wire term that stores a literal of the dictionary (python
// `_literal`): a typed value or a reference to its octets, or the lexical form inline
// or by reference.
func literalWireTerm(term poolTerm, value typedValue, valued bool, iris map[string]uint64, stored *valueReferences) wireTerm {
	if valued {
		if value.kind == 5 && len(value.octets) >= canonicalValueRefBytes {
			return wireTerm{kind: 7, ref: stored.reference(value.octets)}
		}
		return wireTerm{kind: 6, value: value}
	}
	lexical := []byte(term.text)
	wire := wireTerm{kind: 2, text: lexical}
	if len(lexical) >= canonicalLiteralRefBytes {
		wire = wireTerm{kind: 5, ref: stored.reference(lexical)}
	}
	if term.kind == termTypedLiteral {
		wire.form, wire.datatype = 1, iris[term.aux]
	} else {
		wire.form, wire.language = uint64(2+term.direction), term.aux
	}
	return wire
}

// tripleLayers groups the triples of the dictionary by the depth of their nesting: a
// triple is one deeper than the deepest triple among its components. The layers are
// in ascending depth.
func tripleLayers(terms map[int]poolTerm, refs []int) [][]int {
	depths := make(map[int]int)
	var layers [][]int
	for _, ref := range refs {
		if terms[ref].kind != termTriple {
			continue
		}
		// The fold interns every component before the triple that names it.
		depth := 0
		for _, child := range terms[ref].parts {
			depth = max(depth, depths[child])
		}
		depth++
		depths[ref] = depth
		for len(layers) < depth {
			layers = append(layers, nil)
		}
		layers[depth-1] = append(layers[depth-1], ref)
	}
	return layers
}

// remap is the canonical row of a line of the fold under the identifiers of the
// dictionary.
func (g *canonicalGraph) remap(row lineRow) canonicalRow {
	id := func(ref int) uint64 { return g.termIDs[ref] }
	out := canonicalRow{kind: row.kind, hasGraph: row.hasGraph}
	if row.hasGraph {
		out.graph = id(row.graph)
	}
	switch row.kind {
	case rowQuad:
		out.cols = [4]uint64{id(row.b), id(row.c), id(row.a)}
	case rowReifierBinding:
		out.cols = [4]uint64{id(row.a), id(row.b)}
	case rowAnnotation:
		out.cols = [4]uint64{id(row.a), id(row.b), id(row.c), row.count}
	default:
		out.hasGraph, out.graph = false, 0
		out.cols = [4]uint64{id(row.a)}
	}
	return out
}

// frames lists the terms frames and then the row frames of the dictionary, in the
// order that a canonical segment writes them.
func (g *canonicalGraph) frames() []encodedFrame {
	var out []encodedFrame
	first, used := 0, 0
	for index, term := range g.terms {
		weight := 8 + termTextLength(term)
		if index > first && used+weight > canonicalTermsFrameBytes {
			out = append(out, termsFrame(g.terms[first:index], uint64(first)))
			first, used = index, 0
		}
		used += weight
	}
	if first < len(g.terms) {
		out = append(out, termsFrame(g.terms[first:], uint64(first)))
	}
	for start := 0; start < len(g.rows); {
		end := start
		for end < len(g.rows) && g.rows[end].kind == g.rows[start].kind {
			end++
		}
		for batch := start; batch < end; batch += canonicalRowsPerFrame {
			out = append(out, rowsFrame(g.rows[batch:min(batch+canonicalRowsPerFrame, end)]))
		}
		start = end
	}
	return out
}

// termTextLength is the text that a term counts against the budget of a terms frame
// (P7 section 4.2).
func termTextLength(term wireTerm) int {
	switch term.kind {
	case 1, 2, 3:
		return len(term.text)
	case 6:
		return len(valueRecord(term.value))
	}
	return 0
}

// valueRecord is the deterministic encoding of the record of a typed value: its kind
// and its value, a date and time as seconds and nanoseconds.
func valueRecord(value typedValue) []byte {
	size := uint64(2)
	if value.kind == 4 {
		size = 3
	}
	out := appendHead(appendHead(nil, 4, size), 0, value.kind)
	switch value.kind {
	case 1:
		if value.boolean {
			return append(out, 0xf5)
		}
		return append(out, 0xf4)
	case 2:
		return appendHead(out, 0, value.magnitude)
	case 3:
		return append(out, encSigned(value.negative, value.magnitude)...)
	case 4:
		out = append(out, encInt64(value.seconds)...)
		return appendHead(out, 0, value.nanoseconds)
	}
	return appendByteString(out, value.octets)
}

// termsFrame is the canonical terms frame of the terms that start at identifier base.
func termsFrame(terms []wireTerm, base uint64) encodedFrame {
	var runs, blocks [][]byte
	var languages []string
	languageIndex := make(map[string]uint64)
	next := base
	for start := 0; start < len(terms); {
		end := start
		for end < len(terms) && terms[end].kind == terms[start].kind {
			end++
		}
		run := terms[start:end]
		runs = append(runs, encArray(encUint(run[0].kind), encUint(uint64(len(run)))))
		blocks = append(blocks, encodeBlock(run, next, &languages, languageIndex))
		next += uint64(len(run))
		start = end
	}
	texts := make([][]byte, len(languages))
	for index, language := range languages {
		texts[index] = encText(language)
	}
	return encodedFrame{
		kind:    termsFrameType,
		content: encArray(encUint(base), encArray(runs...), encUint(1), encUint(canonicalRestartGroup)),
		payload: encArray(encArray(blocks...), encArray(texts...)),
	}
}

// encodeBlock is the block of a run of terms of one kind (python `_encode_block`).
func encodeBlock(run []wireTerm, base uint64, languages *[]string, languageIndex map[string]uint64) []byte {
	kind := encUint(run[0].kind)
	switch run[0].kind {
	case 1:
		texts := make([][]byte, len(run))
		for index, term := range run {
			texts[index] = term.text
		}
		return encArray(append([][]byte{kind}, frontCoded(texts)...)...)
	case 2, 5:
		var parts [][]byte
		if run[0].kind == 2 {
			texts := make([][]byte, len(run))
			for index, term := range run {
				texts[index] = term.text
			}
			parts = frontCoded(texts)
		} else {
			parts = referenceFields(run)
		}
		parts = append(parts, encodeForms(run, languages, languageIndex)...)
		return encArray(append([][]byte{kind}, parts...)...)
	case 3:
		labels := make([][]byte, len(run))
		for index, term := range run {
			labels[index] = encBytes(term.text)
		}
		return encArray(kind, encArray(labels...))
	case 4:
		columns := make([][]uint64, 3)
		for _, term := range run {
			for column := range columns {
				columns[column] = append(columns[column], term.triple[column])
			}
		}
		return encArray(kind, encUints(columns[0]), encUints(columns[1]), encUints(columns[2]))
	case 6:
		records := make([][]byte, len(run))
		for index, term := range run {
			records[index] = valueRecord(term.value)
		}
		return encArray(kind, encArray(records...))
	}
	return encArray(append([][]byte{kind}, referenceFields(run)...)...)
}

// frontCoded is the prefix lengths, suffix lengths and joined suffixes of texts that
// restart every canonicalRestartGroup texts (python `_encode_front`).
func frontCoded(texts [][]byte) [][]byte {
	prefixes := make([]uint64, len(texts))
	lengths := make([]uint64, len(texts))
	var suffixes []byte
	var previous []byte
	for index, text := range texts {
		prefix := 0
		if index%canonicalRestartGroup != 0 {
			for prefix < len(previous) && prefix < len(text) && previous[prefix] == text[prefix] {
				prefix++
			}
		}
		prefixes[index] = uint64(prefix)
		lengths[index] = uint64(len(text) - prefix)
		suffixes = append(suffixes, text[prefix:]...)
		previous = text
	}
	return [][]byte{encUints(prefixes), encUints(lengths), encBytes(suffixes)}
}

// referenceFields is the digests and the lengths of the value references of a run.
func referenceFields(run []wireTerm) [][]byte {
	digests := make([][]byte, len(run))
	lengths := make([]uint64, len(run))
	for index, term := range run {
		digests[index] = encBytes(term.ref.digest[:])
		lengths[index] = term.ref.length
	}
	return [][]byte{encArray(digests...), encUints(lengths)}
}

// encodeForms is the forms, the datatype identifiers and the language indexes of the
// literals of a run (python `_encode_forms`); a language is numbered in order of first
// use over the whole frame.
func encodeForms(run []wireTerm, languages *[]string, languageIndex map[string]uint64) [][]byte {
	forms := make([]uint64, len(run))
	var datatypes, indexes []uint64
	for index, term := range run {
		forms[index] = term.form
		if term.form == 1 {
			datatypes = append(datatypes, term.datatype)
			continue
		}
		at, known := languageIndex[term.language]
		if !known {
			at = uint64(len(*languages))
			languageIndex[term.language] = at
			*languages = append(*languages, term.language)
		}
		indexes = append(indexes, at)
	}
	return [][]byte{encUints(forms), encUints(datatypes), encUints(indexes)}
}

// rowsFrame is the canonical frame of rows of one kind in canonical order.
func rowsFrame(rows []canonicalRow) encodedFrame {
	kind := rows[0].kind
	frame := encodedFrame{kind: uint64(kind), rows: rows}
	if kind == rowEmptyGraph {
		graphs := make([]uint64, len(rows))
		for index, row := range rows {
			graphs[index] = row.cols[0]
		}
		frame.content = encArray(encUint(uint64(len(rows))))
		frame.payload = encArray(encDeltas(graphs))
		return frame
	}
	var runs [][]byte
	for start := 0; start < len(rows); {
		end := start
		for end < len(rows) && rows[end].hasGraph == rows[start].hasGraph && rows[end].graph == rows[start].graph {
			end++
		}
		option := encArray(encUint(1))
		if rows[start].hasGraph {
			option = encArray(encUint(2), encUint(rows[start].graph))
		}
		runs = append(runs, encArray(option, encUint(uint64(end-start))))
		start = end
	}
	payload := [][]byte{encArray(runs...)}
	columns := columnCount(kind)
	first := 0
	if kind == rowQuad {
		var predicates [][]byte
		for start := 0; start < len(rows); {
			end := start
			for end < len(rows) && rows[end].cols[0] == rows[start].cols[0] {
				end++
			}
			predicates = append(predicates, encArray(encUint(rows[start].cols[0]), encUint(uint64(end-start))))
			start = end
		}
		payload = append(payload, encArray(predicates...))
		first = 1
	}
	for column := first; column < columns; column++ {
		values := make([]uint64, len(rows))
		for index, row := range rows {
			values[index] = row.cols[column]
		}
		payload = append(payload, encDeltas(values))
	}
	frame.content = encArray(encUint(1), encUint(uint64(len(rows))))
	frame.payload = encArray(payload...)
	return frame
}
