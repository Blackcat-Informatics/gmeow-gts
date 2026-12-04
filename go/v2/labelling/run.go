// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"bytes"
	"slices"
)

// template is the encoding of a line with its blank leaves cut out: static holds
// the bytes between the leaves, cuts the offsets of the leaves in static, and occ
// the node of each leaf.
type template struct {
	static []byte
	cuts   []int
	occ    []int
}

// run holds the state of one labelling: the blank nodes of the input in source
// order, the blank occurrences of each line, the lazily built line templates and
// the path positions of the search. Nodes are numbered by source order, so
// comparing node numbers compares source identifiers.
type run struct {
	in        *Input
	nodes     [][]byte
	nodeOf    map[int]int
	lineOcc   [][]int
	lineNodes [][]int
	tmpl      []*template
	pos       []int64 // path position of a node, -1 when free
	nfixed    int
}

// sourceNodes visits each reachable interned term once. A shared triple may
// represent many occurrences of the same blank node.
func (in *Input) sourceNodes() (ids []int, blankLines int) {
	seen := make(map[int]bool)
	for line := range in.lines {
		if in.freeOcc[line] == 0 {
			continue
		}
		blankLines++
		stack := slices.Clone(in.lines[line].orderedTerms())
		for len(stack) > 0 {
			ref := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			t := &in.terms[ref]
			if t.blanks.isZero() || seen[ref] {
				continue
			}
			seen[ref] = true
			if t.kind == TermBlank {
				ids = append(ids, ref)
			} else {
				stack = append(stack, t.triple[:]...)
			}
		}
	}
	return ids, blankLines
}

// newRun assigns ranks only after the source comparison charge succeeds.
func newRun(in *Input, d debiter) (*run, error) {
	ids, blankLines := in.sourceNodes()
	var rank wide
	for _, ref := range ids {
		rank = rank.add(wv(1 + blocks(uint64(len(in.terms[ref].value)))))
	}
	if err := d.debit(ItemSourceIDRank, wv(rounds(uint64(len(ids)))).mul(rank)); err != nil {
		return nil, err
	}
	slices.SortFunc(ids, func(a, b int) int {
		return bytes.Compare(in.terms[a].value, in.terms[b].value)
	})
	if err := d.debit(ItemSplitInput, wi(len(ids)).add(wi(blankLines))); err != nil {
		return nil, err
	}
	r := &run{in: in, nodeOf: make(map[int]int, len(ids)), nodes: make([][]byte, len(ids)),
		lineOcc: make([][]int, in.Len()), lineNodes: make([][]int, in.Len()),
		tmpl: make([]*template, in.Len()), pos: make([]int64, len(ids))}
	for node, ref := range ids {
		r.nodes[node] = in.terms[ref].value
		r.nodeOf[ref] = node
		r.pos[node] = -1
	}
	return r, nil
}

// topComponents joins lines that reach the same blank-bearing term. Traversing
// a shared subgraph once discovers its component without materializing its
// occurrence labels before that component's START charge.
func (r *run) topComponents() []componentSets {
	owners := make(map[int]int)
	sets := newTwinClasses()
	for line := range r.in.lines {
		if r.in.freeOcc[line] == 0 {
			continue
		}
		stack := slices.Clone(r.in.lines[line].orderedTerms())
		for len(stack) > 0 {
			ref := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			t := &r.in.terms[ref]
			if t.blanks.isZero() {
				continue
			}
			if earlier, ok := owners[ref]; ok {
				sets.join(earlier, line)
				continue
			}
			owners[ref] = line
			if t.kind == TermTriple {
				stack = append(stack, t.triple[:]...)
			}
		}
	}
	ownerByNode := make([]int, len(r.nodes))
	for ref, node := range r.nodeOf {
		ownerByNode[node] = sets.representative(owners[ref])
	}
	var result []componentSets
	byOwner := make(map[int]int)
	for node, owner := range ownerByNode {
		index, ok := byOwner[owner]
		if !ok {
			index = len(result)
			byOwner[owner] = index
			result = append(result, componentSets{})
		}
		result[index].nodes = append(result[index].nodes, node)
	}
	for line, occurrences := range r.in.freeOcc {
		if occurrences > 0 {
			index := byOwner[sets.representative(line)]
			result[index].lines = append(result[index].lines, line)
		}
	}
	return result
}

func (r *run) start(comp componentSets, d debiter) (*incidences, error) {
	var start wide
	for _, line := range comp.lines {
		start = start.add(wv(r.lineBlocks(line)))
	}
	if err := d.debit(ItemStart, start); err != nil {
		return nil, err
	}
	for _, line := range comp.lines {
		occ := r.in.blankTerms(&r.in.lines[line])
		seen := make(map[int]bool)
		for i, ref := range occ {
			node := r.nodeOf[ref]
			occ[i] = node
			if !seen[node] {
				seen[node] = true
				r.lineNodes[line] = append(r.lineNodes[line], node)
			}
		}
		r.lineOcc[line] = occ
	}
	return r.incidencesOf(comp.lines, r.isFixed), nil
}

// blankTerms lists the blank terms of a line, one for each occurrence, in
// preorder: a triple is visited before its subject, predicate and object, in that
// order. Subtrees without a blank node are not entered.
func (in *Input) blankTerms(l *slots) []int {
	var out []int
	stack := reversed(l.orderedTerms())
	for len(stack) > 0 {
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		t := &in.terms[ref]
		if t.blanks.isZero() {
			continue
		}
		switch t.kind {
		case TermBlank:
			out = append(out, ref)
		case TermTriple:
			stack = append(stack, t.triple[2], t.triple[1], t.triple[0])
		}
	}
	return out
}

func reversed(refs []int) []int {
	out := make([]int, len(refs))
	for i, ref := range refs {
		out[len(refs)-1-i] = ref
	}
	return out
}

func appendOctets(dst, value []byte) []byte {
	dst = uint64BE(dst, uint64(len(value)))
	return append(dst, value...)
}

// template returns the cut encoding of a line, building it on first use.
func (r *run) template(line int) *template {
	if t := r.tmpl[line]; t != nil {
		return t
	}
	in := r.in
	l := &in.lines[line]
	t := &template{occ: r.lineOcc[line]}
	static := []byte{byte(l.kind)}
	if l.kind == KindAnnotation {
		static = uint64BE(static, l.count)
	}
	if l.isRecord {
		static = appendOctets(static, l.payload)
		static = uint64BE(static, uint64(len(l.terms)))
	}
	static = in.encodeTerms(static, &t.cuts, l.terms)
	if l.kind == KindQuad || l.kind == KindReifierBinding || l.kind == KindAnnotation {
		if l.hasGraph {
			static = append(static, 0x21)
			static = in.encodeTerms(static, &t.cuts, []int{l.graph})
		} else {
			static = append(static, 0x20)
		}
	}
	t.static = static
	r.tmpl[line] = t
	return t
}

func (in *Input) encodeTerms(dst []byte, cuts *[]int, refs []int) []byte {
	stack := reversed(refs)
	for len(stack) > 0 {
		ref := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		t := &in.terms[ref]
		switch t.kind {
		case TermIRI:
			dst = append(dst, 1)
			dst = appendOctets(dst, t.value)
		case TermLiteral:
			dst = append(dst, 2)
			dst = appendOctets(dst, t.value)
			dst = appendOctets(dst, t.datatype)
			if t.hasLanguage {
				dst = append(dst, 0x21)
				dst = appendOctets(dst, t.language)
			} else {
				dst = append(dst, 0x20)
			}
			switch t.direction {
			case LeftToRight:
				dst = append(dst, 0x21, 0x30)
			case RightToLeft:
				dst = append(dst, 0x21, 0x31)
			default:
				dst = append(dst, 0x20)
			}
		case TermTriple:
			dst = append(dst, 3)
			stack = append(stack, t.triple[2], t.triple[1], t.triple[0])
		case TermBlank:
			*cuts = append(*cuts, len(dst))
		}
	}
	return dst
}

// fixedPos reports the position of a node, or -1 when it is free.
type fixedPos func(node int) int64

func noPositions(int) int64 { return -1 }

// mask appends the encoding of a line to dst, with a free leaf for a node without
// a position and a fixed leaf for a node with one (L1 3.7).
func (r *run) mask(dst []byte, line int, pos fixedPos) []byte {
	t := r.template(line)
	prev := 0
	for k, cut := range t.cuts {
		dst = append(dst, t.static[prev:cut]...)
		prev = cut
		if p := pos(t.occ[k]); p >= 0 {
			dst = append(dst, 5)
			dst = uint64BE(dst, uint64(p))
		} else {
			dst = append(dst, 4)
		}
	}
	return append(dst, t.static[prev:]...)
}

func (r *run) searchPos(node int) int64 { return r.pos[node] }

func (r *run) isFixed(node int) bool { return r.pos[node] >= 0 }

// freeShape returns the length of a line with every leaf free and its number of
// blank occurrences.
func (r *run) freeShape(line int) (length, occurrences uint64) {
	return r.in.freeLen[line], r.in.freeOcc[line]
}

// lineBlocks is the start charge c(l) = 1 + ceil(b(l) / 8) of a line.
func (r *run) lineBlocks(line int) uint64 { return 1 + blocks(r.in.freeLen[line]) }
