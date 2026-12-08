// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file is what the checks of the profiles that read the content of a fold share:
// the visible dataset of a fold (P3, "The visible dataset and visibility"), indexed by
// subject, predicate and object, and the forms of a literal that the profiles name
// (the text, octets, count, time and truth literals), each decided by the typed values
// of the fold and never by a lexical form.

// statement is a quad of the default graph: the identifiers of its subject, predicate
// and object in the term pool.
type statement struct {
	subject, predicate, object int
}

// datasetView is the visible dataset of a fold: its lines that no suppression hides and
// its bindings that none hides, with the statements of the default graph indexed.
type datasetView struct {
	fold     *contentFold
	pool     *termPool
	values   map[int]typedValue
	lines    []lineRow
	bindings []resolvedBinding

	statements  []statement
	bySubject   map[int][]statement
	byPredicate map[int][]statement
	byObject    map[int][]statement
}

// datasetOf forms the visible dataset of a fold.
func datasetOf(fold *contentFold) *datasetView {
	view := &datasetView{
		fold: fold, pool: fold.graph.pool, values: typedValueOf(fold.graph.values),
		bySubject: make(map[int][]statement), byPredicate: make(map[int][]statement), byObject: make(map[int][]statement),
	}
	for _, line := range fold.graph.lines.lines {
		if _, hidden := fold.records.hiddenLines[line]; hidden {
			continue
		}
		view.lines = append(view.lines, line)
		if line.kind == rowQuad && !line.hasGraph {
			s := statement{line.a, line.b, line.c}
			view.statements = append(view.statements, s)
			view.bySubject[s.subject] = append(view.bySubject[s.subject], s)
			view.byPredicate[s.predicate] = append(view.byPredicate[s.predicate], s)
			view.byObject[s.object] = append(view.byObject[s.object], s)
		}
	}
	for _, binding := range fold.records.bindings {
		if _, hidden := fold.records.hiddenBindings[binding]; !hidden {
			view.bindings = append(view.bindings, binding)
		}
	}
	return view
}

// fileView is the visible dataset of the fold of the file, or nil when the read formed
// no fold of the file.
func (b *resultBuild) fileView() *datasetView {
	if file := b.content().file; file != nil {
		return datasetOf(file)
	}
	return nil
}

// iri is the identifier of the IRI term of the text, or -1 when the fold holds none.
func (v *datasetView) iri(text string) int {
	if id, ok := v.pool.lookup(poolTerm{kind: termIRI, text: text}); ok {
		return id
	}
	return -1
}

// iris are the identifiers of the IRI terms of the vocabulary names that the fold holds,
// each name appended to the namespace; a name the fold does not hold has no entry.
func (v *datasetView) iris(namespace string, names ...string) map[string]int {
	out := make(map[string]int, len(names))
	for _, name := range names {
		if id := v.iri(namespace + name); id >= 0 {
			out[name] = id
		}
	}
	return out
}

// kindOf is the kind of the term.
func (v *datasetView) kindOf(term int) termKind { return v.pool.term(term).kind }

// isNode reports whether the term is an IRI or a blank node.
func (v *datasetView) isNode(term int) bool {
	kind := v.kindOf(term)
	return kind == termIRI || kind == termBlank
}

// typed is the typed value of kind kind that VALUES holds for the term.
func (v *datasetView) typed(term, kind int) (typedValue, bool) {
	value, ok := v.values[term]
	return value, ok && value.kind == uint64(kind)
}

// octets is the octets of the term when it is an octets literal: a typed value of kind
// octets that VALUES holds.
func (v *datasetView) octets(term int) ([]byte, bool) {
	value, ok := v.typed(term, 5)
	return value.octets, ok
}

// isCount reports whether the term is a count literal (a typed value of kind uint).
func (v *datasetView) isCount(term int) bool { _, ok := v.typed(term, 2); return ok }

// isTime reports whether the term is a time literal (a typed value of kind time).
func (v *datasetView) isTime(term int) bool { _, ok := v.typed(term, 4); return ok }

// isTruth reports whether the term is a truth literal (a typed value of kind bool).
func (v *datasetView) isTruth(term int) (value, ok bool) {
	typed, ok := v.typed(term, 1)
	return typed.boolean, ok
}

// isText reports whether the term is a text literal: a typed literal of datatype
// xsd:string, the datatype compared whole.
func (v *datasetView) isText(term int) bool {
	t := v.pool.term(term)
	return t.kind == termTypedLiteral && t.aux == xsdString
}

// objects lists the objects of the statements of the subject with the predicate.
func (v *datasetView) objects(subject, predicate int) []int {
	var out []int
	for _, s := range v.bySubject[subject] {
		if s.predicate == predicate {
			out = append(out, s.object)
		}
	}
	return out
}

// has reports whether the statement (subject, predicate, object) is visible.
func (v *datasetView) has(subject, predicate, object int) bool {
	return slices.Contains(v.objects(subject, predicate), object)
}

// subjectsOf lists the subjects of the statements (x, predicate, object), ascending and
// without repeats.
func (v *datasetView) subjectsOf(predicate, object int) []int {
	var out []int
	for _, s := range v.byPredicate[predicate] {
		if s.object == object {
			out = append(out, s.subject)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// bindingsOf lists the visible bindings whose term is the term.
func (v *datasetView) bindingsOf(term int) []resolvedBinding {
	var out []resolvedBinding
	for _, binding := range v.bindings {
		if !binding.term.ground && binding.term.index == term {
			out = append(out, binding)
		}
	}
	return out
}
