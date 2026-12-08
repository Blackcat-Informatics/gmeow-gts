// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
)

// Refused is an L1 input refusal with its typed reason (L1 3.3, 7.11). Kind is
// "input", "graph" or "width"; the "limit" refusal is a [LimitRefused]. Blank is
// the smallest source identifier of a blank node that names both an empty graph
// and a populated one, for the kind "graph" and the reason "blank".
type Refused struct {
	Kind   string
	Reason string
	Blank  []byte
}

func (e *Refused) Error() string {
	return fmt.Sprintf("labelling refused: %s (%s)", e.Kind, e.Reason)
}

// LineKind is the kind of a typed line (L1 3.2); the value is its tag byte.
type LineKind uint8

// The kinds of line.
const (
	KindQuad           LineKind = 0x40
	KindReifierBinding LineKind = 0x41
	KindAnnotation     LineKind = 0x42
	KindEmptyGraph     LineKind = 0x43
	KindRecord         LineKind = 0x44
)

// Line is one typed line of a fold. Terms holds the term identifiers in slot
// order: subject, predicate and object of a quad; reifier and triple of a
// reifier binding; reifier, predicate and object of an annotation; the graph name
// of an empty graph; the list of a record. Graph is the graph term of a quad,
// reifier binding or annotation when HasGraph is set. Count is the count of an
// annotation and Payload the payload of a record. Build lines with the
// constructors.
type Line struct {
	Kind     LineKind
	Terms    []int
	Graph    int
	HasGraph bool
	Count    uint64
	Payload  []byte
}

// Quad returns a quad line in the default graph.
func Quad(subject, predicate, object int) Line {
	return Line{Kind: KindQuad, Terms: []int{subject, predicate, object}}
}

// QuadIn returns a quad line in a named graph.
func QuadIn(subject, predicate, object, graph int) Line {
	l := Quad(subject, predicate, object)
	l.Graph, l.HasGraph = graph, true
	return l
}

// ReifierBinding returns a reifier-binding line in the default graph.
func ReifierBinding(reifier, triple int) Line {
	return Line{Kind: KindReifierBinding, Terms: []int{reifier, triple}}
}

// ReifierBindingIn returns a reifier-binding line in a named graph.
func ReifierBindingIn(reifier, triple, graph int) Line {
	l := ReifierBinding(reifier, triple)
	l.Graph, l.HasGraph = graph, true
	return l
}

// Annotation returns an annotation line in the default graph. A count of zero is
// refused with the reason "count".
func Annotation(count uint64, reifier, predicate, object int) Line {
	return Line{Kind: KindAnnotation, Terms: []int{reifier, predicate, object}, Count: count}
}

// AnnotationIn returns an annotation line in a named graph.
func AnnotationIn(count uint64, reifier, predicate, object, graph int) Line {
	l := Annotation(count, reifier, predicate, object)
	l.Graph, l.HasGraph = graph, true
	return l
}

// EmptyGraph returns the line that names an empty graph.
func EmptyGraph(graph int) Line {
	return Line{Kind: KindEmptyGraph, Terms: []int{graph}}
}

// Record returns a record line: a payload and a list of terms.
func Record(payload []byte, terms ...int) Line {
	return Line{Kind: KindRecord, Terms: slices.Clone(terms), Payload: payload}
}

// slots is a validated line.
type slots struct {
	kind     LineKind
	terms    []int
	graph    int
	hasGraph bool
	count    uint64
	payload  []byte
	isRecord bool
}

func (s *slots) orderedTerms() []int {
	if !s.hasGraph {
		return s.terms
	}
	out := make([]int, 0, len(s.terms)+1)
	out = append(out, s.terms...)
	return append(out, s.graph)
}

func (s *slots) headerLength() uint64 {
	if s.isRecord {
		return 17 + uint64(len(s.payload))
	}
	n := uint64(1)
	if s.kind == KindAnnotation {
		n += 8
	}
	if s.kind == KindQuad || s.kind == KindReifierBinding || s.kind == KindAnnotation {
		n++
	}
	return n
}

// Input is a validated sequence of L1 lines over an interned term table. It is
// immutable.
type Input struct {
	terms   []term
	lines   []slots
	freeLen []uint64 // length of each line with every leaf free
	freeOcc []uint64 // blank occurrences of each line
}

// Len returns the number of lines.
func (in *Input) Len() int { return len(in.lines) }

func arity(kind LineKind) int {
	switch kind {
	case KindQuad, KindAnnotation:
		return 3
	case KindReifierBinding:
		return 2
	case KindEmptyGraph:
		return 1
	default:
		return -1
	}
}

// NewInput validates the lines without repairing them or choosing positions
// (L1 3.3, 7.11). The refusals, in order of precedence, are: "input" with the
// reasons slot, count, repeated and kind; "graph" with the reason of the term
// kind that names both an empty graph and a populated one; and "width" with the
// reasons occurrences, length and count. The terms must have been interned before
// the call.
func NewInput(terms *Terms, lines []Line) (*Input, error) {
	var (
		kept                               = make([]slots, 0, len(lines))
		seen                               = map[string]struct{}{}
		empty, named                       = map[int]struct{}{}, map[int]struct{}{}
		faultSlot, faultCount, faultRepeat bool
		faultKind, widthLength             bool
		totalLen, totalOcc                 = wv(0), wv(0)
		freeLen, freeOcc                   = make([]uint64, 0, len(lines)), make([]uint64, 0, len(lines))
	)
	for _, line := range lines {
		shape, ok := validSlots(terms, line)
		if !ok {
			switch {
			case line.Kind >= KindQuad && line.Kind <= KindRecord:
				faultSlot = true
			default:
				faultKind = true
			}
			continue
		}
		if shape.kind == KindAnnotation && shape.count < 1 {
			faultCount = true
		}
		key := identityKey(shape)
		if _, dup := seen[key]; dup {
			faultRepeat = true
		}
		seen[key] = struct{}{}
		if shape.kind == KindEmptyGraph {
			empty[shape.terms[0]] = struct{}{}
		} else if shape.hasGraph {
			named[shape.graph] = struct{}{}
		}
		length, occurrences := wv(shape.headerLength()), wv(0)
		for _, ref := range shape.orderedTerms() {
			length = length.add(terms.terms[ref].length)
			occurrences = occurrences.add(terms.terms[ref].blanks)
		}
		if length.add(occurrences.mul(wv(8))).over {
			widthLength = true
		}
		if !occurrences.isZero() {
			totalLen = totalLen.add(length)
		}
		totalOcc = totalOcc.add(occurrences)
		kept = append(kept, shape)
		freeLen = append(freeLen, length.v)
		freeOcc = append(freeOcc, occurrences.v)
	}
	switch {
	case faultSlot:
		return nil, &Refused{Kind: "input", Reason: "slot"}
	case faultCount:
		return nil, &Refused{Kind: "input", Reason: "count"}
	case faultRepeat:
		return nil, &Refused{Kind: "input", Reason: "repeated"}
	case faultKind:
		return nil, &Refused{Kind: "input", Reason: "kind"}
	}
	if err := graphConflict(terms, empty, named); err != nil {
		return nil, err
	}
	switch {
	case totalOcc.over:
		return nil, &Refused{Kind: "width", Reason: "occurrences"}
	case totalLen.over || widthLength:
		return nil, &Refused{Kind: "width", Reason: "length"}
	}
	return &Input{terms: slices.Clone(terms.terms), lines: kept, freeLen: freeLen, freeOcc: freeOcc}, nil
}

func validSlots(terms *Terms, line Line) (slots, bool) {
	shape := slots{
		kind: line.Kind, terms: slices.Clone(line.Terms), graph: line.Graph,
		hasGraph: line.HasGraph, count: line.Count, payload: bytes.Clone(line.Payload),
		isRecord: line.Kind == KindRecord,
	}
	switch {
	case line.Kind < KindQuad || line.Kind > KindRecord:
		return shape, false
	case line.Kind == KindEmptyGraph && line.HasGraph:
		return shape, false
	case line.Kind == KindRecord && line.HasGraph:
		return shape, false
	}
	if want := arity(line.Kind); want >= 0 && len(line.Terms) != want {
		return shape, false
	}
	for _, ref := range shape.orderedTerms() {
		if !terms.has(ref) {
			return shape, false
		}
	}
	switch shape.kind {
	case KindReifierBinding:
		return shape, terms.terms[shape.terms[1]].kind == TermTriple
	case KindRecord:
		return shape, true
	case KindEmptyGraph:
		return shape, true
	}
	return shape, terms.terms[shape.terms[1]].kind == TermIRI
}

func identityKey(s slots) string {
	key := []byte{byte(s.kind)}
	for _, ref := range s.terms {
		key = binary.AppendUvarint(key, uint64(ref))
	}
	if s.hasGraph {
		key = append(key, 1)
		key = binary.AppendUvarint(key, uint64(s.graph))
	} else {
		key = append(key, 0)
	}
	return string(appendField(key, s.payload))
}

func graphConflict(terms *Terms, empty, named map[int]struct{}) error {
	var conflicts []int
	for ref := range empty {
		if _, ok := named[ref]; ok {
			conflicts = append(conflicts, ref)
		}
	}
	slices.Sort(conflicts)
	for _, variant := range []struct {
		kind TermKind
		name string
	}{{TermIRI, "iri"}, {TermLiteral, "literal"}, {TermBlank, "blank"}, {TermTriple, "triple"}} {
		var blank []byte
		found, haveBlank := false, false
		for _, ref := range conflicts {
			t := terms.terms[ref]
			if t.kind != variant.kind {
				continue
			}
			found = true
			if variant.kind == TermBlank && (!haveBlank || bytes.Compare(t.value, blank) < 0) {
				blank, haveBlank = t.value, true
			}
		}
		if found {
			r := &Refused{Kind: "graph", Reason: variant.name}
			if haveBlank {
				r.Blank = append([]byte{}, blank...)
			}
			return r
		}
	}
	return nil
}
