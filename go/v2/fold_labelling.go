// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"
	"slices"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

// This file ports python/src/gts/v2/fold_labelling.py, _fold_terms.py and
// _fold_record_lines.py: the size of a fold as read, the weight of the labelled set, the
// lowering of the terms of a fold to the terms of L1 and its labelled set (P3 sections
// 5.1 and 6). It builds the input of L1 and runs no labelling.

const (
	nestedContext = "gts2 nested term"
	rdfNamespace  = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
)

// nestedPayload is the payload of the record line that states a nested term.
var nestedPayload = []byte{0x82, 0x05, 0x84, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01}

// foldedSize counts the contributions of the folded frames before any term or row is
// resolved (P3 section 5.1, THE SIZE OF THE LABELLED SET).
func foldedSize(graphs []segmentGraph, records []recordFrame, declarations int) uint64 {
	size := uint64(declarations)
	triples := make(map[int]map[uint64]uint64)
	for _, graph := range graphs {
		reserved := triples[graph.ordinal]
		if reserved == nil {
			reserved = make(map[uint64]uint64)
			triples[graph.ordinal] = reserved
		}
		for _, event := range graph.frames {
			switch {
			case event.frame.rows != nil:
				size += uint64(len(event.frame.rows.rows))
			case event.frame.terms != nil:
				batch := event.frame.terms
				for offset, term := range batch.terms {
					switch term.kind {
					case 6, 7:
						size++
					case 4:
						reserved[batch.idBase+uint64(offset)] = term.triple[2]
					}
				}
			}
		}
	}
	for _, reserved := range triples {
		for _, object := range reserved {
			if _, nested := reserved[object]; nested {
				size++
			}
		}
	}
	for _, frame := range records {
		size += uint64(len(frame.entries))
		reserved := triples[frame.location.segment]
		for _, entry := range frame.entries {
			for _, leaf := range entry.leaves() {
				// Every node after the root of a leaf is a child of a triple.
				for _, node := range leaf[1:] {
					if node.kind == leafTriple {
						size++
					} else if _, held := reserved[node.id]; node.kind == leafTerm && held {
						size++
					}
				}
			}
		}
	}
	return size
}

// foldTerms weighs the terms that the lines and named record slots of a fold reach and
// lowers them to the terms of L1.
type foldTerms struct {
	pool         *termPool
	weights      map[int]uint64
	order        []int
	nested       map[int]struct{}
	sources      map[int][]byte
	lowered      map[int]int
	components   map[int][3]int
	componentRef []int
	termNodes    map[int]int
	// blankSources and nodeSources are the source identifiers of the blank nodes and
	// of the term nodes, by pool term.
	blankSources map[int][]byte
	nodeSources  map[int][]byte
}

func newFoldTerms(pool *termPool) *foldTerms {
	return &foldTerms{
		pool: pool, weights: make(map[int]uint64), nested: make(map[int]struct{}),
		sources: make(map[int][]byte), lowered: make(map[int]int), components: make(map[int][3]int),
		termNodes: make(map[int]int), blankSources: make(map[int][]byte), nodeSources: make(map[int][]byte),
	}
}

func langStringDatatype(direction uint8) string {
	if direction == 0 {
		return rdfNamespace + "langString"
	}
	return rdfNamespace + "dirLangString"
}

func leafWeight(term poolTerm) uint64 {
	switch term.kind {
	case termBlank:
		return 9
	case termIRI:
		return 9 + uint64(len(term.text))
	case termTypedLiteral:
		return 19 + uint64(len(term.text)) + uint64(len(term.aux))
	}
	weight := 27 + uint64(len(term.text)) + uint64(len(term.aux)) + uint64(len(langStringDatatype(term.direction)))
	if term.direction != 0 {
		weight++
	}
	return weight
}

// weight weighs a term and discovers its nested terms without encoding them.
func (t *foldTerms) weight(ref int) uint64 {
	pending := []int{ref}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		if _, done := t.weights[current]; done {
			pending = pending[:len(pending)-1]
			continue
		}
		term := t.pool.term(current)
		if term.kind != termTriple {
			t.weights[current] = leafWeight(term)
			t.order = append(t.order, current)
			pending = pending[:len(pending)-1]
			continue
		}
		unmeasured := false
		for _, child := range term.parts {
			if _, done := t.weights[child]; !done {
				pending = append(pending, child)
				unmeasured = true
			}
		}
		if unmeasured {
			continue
		}
		weight := uint64(1)
		for _, child := range term.parts {
			if t.pool.term(child).kind == termTriple {
				t.nested[child] = struct{}{}
				weight += 9
			} else {
				weight += t.weights[child]
			}
		}
		t.weights[current] = weight
		t.order = append(t.order, current)
		pending = pending[:len(pending)-1]
	}
	return t.weights[ref]
}

// nestedWeight is the weight of the term nodes and record lines of the nested terms.
func (t *foldTerms) nestedWeight() uint64 {
	var total uint64
	for ref := range t.nested {
		total += 36 + t.weights[ref]
	}
	return total
}

// errTermNode reports two different nested terms with equal digests (P3 section 6.2a).
var errTermNode = errors.New("two nested terms have equal digests")

// lower builds the terms of L1 for every weighed term, each after its components.
func (t *foldTerms) lower() (*labelling.Terms, error) {
	terms := labelling.NewTerms()
	seen := make(map[Digest]struct{})
	for _, ref := range t.order {
		term := t.pool.term(ref)
		var lowered int
		var err error
		switch term.kind {
		case termBlank:
			// The vocabulary scope of a conversion has the segment -1, a negative integer.
			scope := appendHead(nil, 0, uint64(max(term.segment, 0)))
			if term.segment < 0 {
				scope = appendHead(nil, 1, uint64(-1-term.segment))
			}
			source := appendText(append(appendHead(nil, 4, 2), scope...), term.text)
			t.blankSources[ref] = source
			lowered = terms.Blank(source)
		case termIRI:
			lowered = terms.IRI([]byte(term.text))
		case termTypedLiteral:
			lowered, err = terms.Literal(labelling.Literal{Lexical: []byte(term.text), Datatype: []byte(term.aux)})
		case termLanguageLiteral:
			lowered, err = terms.Literal(labelling.Literal{
				Lexical: []byte(term.text), Datatype: []byte(langStringDatatype(term.direction)),
				Language: []byte(term.aux), HasLanguage: true, Direction: labelling.Direction(term.direction),
			})
		case termTriple:
			var children [3]int
			for index, part := range term.parts {
				children[index] = t.component(part)
			}
			lowered, err = terms.Triple(children[0], children[1], children[2])
			if err == nil {
				if _, nested := t.nested[ref]; nested {
					sources := appendHead(nil, 4, 3)
					for _, part := range term.parts {
						source := t.source(part)
						sources = append(appendHead(sources, 2, uint64(len(source))), source...)
					}
					digest := hash(nestedContext, sources)
					if _, collision := seen[digest]; collision {
						return nil, errTermNode
					}
					seen[digest] = struct{}{}
					source := append(appendHead(appendHead(nil, 4, 1), 2, 32), digest[:]...)
					t.nodeSources[ref] = source
					t.termNodes[ref] = terms.Blank(source)
					t.components[ref] = children
					t.componentRef = append(t.componentRef, ref)
				}
			}
		}
		if err != nil {
			return nil, err
		}
		t.lowered[ref] = lowered
	}
	return terms, nil
}

func appendText(data []byte, text string) []byte {
	return append(appendHead(data, 3, uint64(len(text))), text...)
}

func (t *foldTerms) component(ref int) int {
	if t.pool.term(ref).kind == termTriple {
		return t.termNodes[ref]
	}
	return t.lowered[ref]
}

// source is the identifier that a term contributes to the digest of a nested term.
func (t *foldTerms) source(ref int) []byte {
	if cached, ok := t.sources[ref]; ok {
		return cached
	}
	term := t.pool.term(ref)
	var source []byte
	switch term.kind {
	case termTriple:
		source = t.nodeSources[ref]
	case termBlank:
		digest := hash(nestedContext, t.blankSources[ref])
		source = appendHead(appendHead(appendHead(nil, 4, 2), 0, 0), 2, 32)
		source = append(source, digest[:]...)
	default:
		var inner []byte
		switch term.kind {
		case termIRI:
			inner = appendText(appendHead(appendHead(nil, 4, 2), 0, 1), term.text)
		case termTypedLiteral:
			inner = appendText(appendHead(appendText(appendHead(appendHead(nil, 4, 4), 0, 2), term.text), 0, 1), term.aux)
		default:
			inner = appendText(appendHead(appendText(appendHead(appendHead(nil, 4, 4), 0, 2), term.text), 0, uint64(term.direction)+2), term.aux)
		}
		source = append(appendHead(nil, 2, uint64(len(inner))), inner...)
	}
	t.sources[ref] = source
	return source
}

// nestedRecords are the record lines that state the nested terms.
func (t *foldTerms) nestedRecords() []labelling.Line {
	out := make([]labelling.Line, 0, len(t.componentRef))
	for _, ref := range t.componentRef {
		children := t.components[ref]
		out = append(out, labelling.Record(nestedPayload, t.termNodes[ref], children[0], children[1], children[2]))
	}
	return out
}

// The parts of a record body: an array head, an unsigned integer, a text string, a
// byte string and a term slot.
const (
	partHead uint8 = iota + 1
	partUint
	partText
	partBytes
	partSlot
)

type recordPart struct {
	kind  uint8
	value uint64
	data  []byte
	slot  int
}

// recordBody is the flattened body of a record line.
type recordBody struct {
	parts  []recordPart
	ground []groundTerm
}

func (b *recordBody) head(length int) {
	b.parts = append(b.parts, recordPart{kind: partHead, value: uint64(length)})
}
func (b *recordBody) number(v uint64) {
	b.parts = append(b.parts, recordPart{kind: partUint, value: v})
}
func (b *recordBody) text(s string) {
	b.parts = append(b.parts, recordPart{kind: partText, data: []byte(s)})
}
func (b *recordBody) octets(d []byte) {
	b.parts = append(b.parts, recordPart{kind: partBytes, data: d})
}
func (b *recordBody) name(n blobRef) { b.head(2); b.number(n.algorithm); b.octets(n.digest[:]) }
func (b *recordBody) pool(ref int)   { b.parts = append(b.parts, recordPart{kind: partSlot, slot: ref}) }

// slot adds a term slot; a ground term expands to the pair or triple that names it.
func (b *recordBody) slot(ref leafRef) {
	if !ref.ground {
		b.pool(ref.index)
		return
	}
	term := b.ground[ref.index]
	if term.blank {
		b.head(3)
		b.number(2)
		b.octets(term.frame[:])
		b.octets([]byte(term.label))
		return
	}
	b.head(4)
	b.number(3)
	b.slot(term.subject)
	b.pool(term.predicate)
	b.slot(term.object)
}

func (b *recordBody) referent(r referent) {
	b.head(2)
	b.number(uint64(r.kind))
	if r.kind == referentBlob {
		b.name(blobRef{r.algorithm, r.digest})
		return
	}
	b.octets(r.digest[:])
}

func (b *recordBody) binding(term leafRef, r referent) {
	b.head(2)
	b.slot(term)
	b.referent(r)
}

func (b *recordBody) suppression(s resolvedSuppression) {
	b.head(2)
	b.number(2)
	kind := uint64(s.kind)
	switch s.kind {
	case suppressBlob:
		b.head(2)
		b.number(kind)
		b.name(blobRef{s.referent.algorithm, s.referent.digest})
	case suppressBinding:
		b.head(3)
		b.number(kind)
		b.slot(s.terms[0])
		b.referent(s.referent)
	case suppressQuad, suppressReifierBinding, suppressAnnotation:
		b.head(s.termCount + 2)
		b.number(kind)
		for _, term := range s.terms[:s.termCount] {
			b.slot(term)
		}
		if s.hasGraph {
			b.head(2)
			b.number(2)
			b.slot(s.graph)
		} else {
			b.head(1)
			b.number(1)
		}
	default:
		b.head(2)
		b.number(kind)
		b.slot(s.terms[0])
	}
}

// shortestHeadSize is the size of the shortest head that holds value.
func shortestHeadSize(value uint64) uint64 {
	switch {
	case value < 24:
		return 1
	case value < 1<<8:
		return 2
	case value < 1<<16:
		return 3
	case value < 1<<32:
		return 5
	}
	return 9
}

// recordBodies lists the bodies of the record lines of a fold: its bindings, its
// suppression entries, its blob entries and its typed values.
func recordBodies(records *recordFold, blobs *blobSet, values []typedEntry) []recordBody {
	var out []recordBody
	next := func() *recordBody {
		out = append(out, recordBody{ground: records.ground})
		return &out[len(out)-1]
	}
	for _, binding := range records.bindings {
		body := next()
		body.head(2)
		body.number(1)
		body.binding(binding.term, binding.referent)
	}
	for _, entry := range records.suppression {
		next().suppression(entry)
	}
	for _, blob := range blobs.entries {
		body := next()
		state := uint64(2)
		if blob.present() {
			state = 1
		}
		body.head(2)
		body.number(3)
		body.head(4)
		body.number(state)
		body.name(blob.name)
		body.number(blob.length)
		body.head(len(blob.mediaTypes))
		for _, media := range blob.mediaTypes {
			body.text(media)
		}
	}
	for _, value := range values {
		body := next()
		body.head(2)
		body.number(4)
		body.head(2)
		body.number(value.value.kind)
		body.pool(value.ref)
	}
	return out
}

// weight is the weight of the record line of a body: the line tag, the payload byte
// count and the term list count, then each part.
func (b recordBody) weight(terms *foldTerms) uint64 {
	weight := uint64(17)
	for _, part := range b.parts {
		switch part.kind {
		case partSlot:
			weight += 2 + terms.weight(part.slot)
		case partHead, partUint:
			weight += shortestHeadSize(part.value)
		default:
			weight += shortestHeadSize(uint64(len(part.data))) + uint64(len(part.data))
		}
	}
	return weight
}

// line is the record line of a body over the lowered terms.
func (b recordBody) line(terms *foldTerms) labelling.Line {
	var payload []byte
	var refs []int
	for _, part := range b.parts {
		switch part.kind {
		case partSlot:
			payload = append(payload, 0x81, 0x01)
			refs = append(refs, terms.lowered[part.slot])
		case partHead:
			payload = appendHead(payload, 4, part.value)
		case partUint:
			payload = appendHead(payload, 0, part.value)
		case partText:
			payload = appendHead(payload, 3, uint64(len(part.data)))
			payload = append(payload, part.data...)
		default:
			payload = appendHead(payload, 2, uint64(len(part.data)))
			payload = append(payload, part.data...)
		}
	}
	return labelling.Record(payload, refs...)
}

// labellingBudget keeps the size and total weight limits of P3 across the folds of a
// read (python/src/gts/v2/fold_labelling.py, `FoldLabellingBudget`).
type labellingBudget struct {
	labelledLines uint64
	labelledBytes uint64
	usedWeight    uint64
	weightRefused bool
}

// labelledSet is the labelled set of a fold: the input of L1, the source identifier of
// each blank node and term node by pool term, and whether a row or a record that names
// an opaque term was held back (P3 section 6.1).
type labelledSet struct {
	Input        *labelling.Input
	BlankSources map[int][]byte
	NodeSources  map[int][]byte
	Held         bool
}

// admitsSize reports whether the size of a fold is within the capacity of labelled
// lines.
func (l *labellingBudget) admitsSize(size uint64) bool { return size <= l.labelledLines }

// labelledSetOf builds the labelled set of a fold of the given size. When the fold is
// refused it returns the reason: refusal_size, refusal_weight, refusal_term_node or
// refusal_width. A fold that is admitted adds its weight to the total of the read.
func (l *labellingBudget) labelledSetOf(fold *contentFold, size uint64) (*labelledSet, FindingReason, error) {
	if !l.admitsSize(size) {
		return nil, ReasonRefusalSize, nil
	}
	if l.weightRefused {
		return nil, ReasonRefusalWeight, nil
	}
	terms := newFoldTerms(fold.graph.pool)
	bodies := recordBodies(fold.records, fold.blobs, fold.graph.values)
	var weight uint64
	for _, row := range fold.graph.lines.lines {
		refs, header := rowSlots(row)
		weight += header
		for _, ref := range refs {
			weight += terms.weight(ref)
		}
	}
	for _, body := range bodies {
		weight += body.weight(terms)
	}
	weight += terms.nestedWeight()
	if l.usedWeight+weight > l.labelledBytes {
		l.weightRefused = true
		return nil, ReasonRefusalWeight, nil
	}
	l.usedWeight += weight
	lowered, err := terms.lower()
	if errors.Is(err, errTermNode) {
		return nil, ReasonRefusalTermNode, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("gts v2: lower terms for L1: %w", err)
	}
	if fold.graph.lines.widthRefused {
		return nil, ReasonRefusalWidth, nil
	}
	lines := make([]labelling.Line, 0, len(fold.graph.lines.lines)+len(bodies))
	for _, row := range fold.graph.lines.lines {
		lines = append(lines, loweredRow(row, terms))
	}
	seen := make(map[string]struct{}, len(bodies))
	for _, line := range slices.Concat(bodyLines(bodies, terms), terms.nestedRecords()) {
		key := string(line.Payload) + "\x00" + intsKey(line.Terms)
		if _, duplicate := seen[key]; !duplicate {
			seen[key] = struct{}{}
			lines = append(lines, line)
		}
	}
	input, err := labelling.NewInput(lowered, lines)
	if err != nil {
		var refused *labelling.Refused
		if errors.As(err, &refused) && refused.Kind == "width" {
			return nil, ReasonRefusalWidth, nil
		}
		return nil, 0, fmt.Errorf("gts v2: invalid L1 input for fold: %w", err)
	}
	return &labelledSet{
		Input: input, BlankSources: terms.blankSources, NodeSources: terms.nodeSources,
		Held: fold.graph.lines.heldRows || fold.records.held(),
	}, 0, nil
}

func bodyLines(bodies []recordBody, terms *foldTerms) []labelling.Line {
	out := make([]labelling.Line, len(bodies))
	for index, body := range bodies {
		out[index] = body.line(terms)
	}
	return out
}

func intsKey(values []int) string {
	var key []byte
	for _, value := range values {
		key = appendHead(key, 0, uint64(value))
	}
	return string(key)
}

// rowSlots are the pool terms of a line in slot order, the graph last, and the length
// of the header of the line.
func rowSlots(row lineRow) (refs []int, header uint64) {
	switch row.kind {
	case rowQuad:
		refs, header = []int{row.a, row.b, row.c}, 2
	case rowReifierBinding:
		refs, header = []int{row.a, row.b}, 2
	case rowAnnotation:
		refs, header = []int{row.a, row.b, row.c}, 10
	default:
		return []int{row.a}, 1
	}
	if row.hasGraph {
		refs = append(refs, row.graph)
	}
	return refs, header
}

// loweredRow is the line of L1 that a row gives over the lowered terms.
func loweredRow(row lineRow, terms *foldTerms) labelling.Line {
	a, b, c, graph := terms.lowered[row.a], terms.lowered[row.b], terms.lowered[row.c], terms.lowered[row.graph]
	switch row.kind {
	case rowQuad:
		if row.hasGraph {
			return labelling.QuadIn(a, b, c, graph)
		}
		return labelling.Quad(a, b, c)
	case rowReifierBinding:
		if row.hasGraph {
			return labelling.ReifierBindingIn(a, b, graph)
		}
		return labelling.ReifierBinding(a, b)
	case rowAnnotation:
		if row.hasGraph {
			return labelling.AnnotationIn(row.count, a, b, c, graph)
		}
		return labelling.Annotation(row.count, a, b, c)
	}
	return labelling.EmptyGraph(a)
}
