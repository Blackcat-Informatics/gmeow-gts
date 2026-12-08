// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"slices"
	"sort"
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
	lineOcc   [][]int
	lineNodes [][]int
	tmpl      []*template
	pos       []int64 // path position of a node, -1 when free
	nfixed    int
}

func newRun(in *Input) *run {
	r := &run{in: in}
	occTerms := make([][]int, len(in.lines))
	used := map[int]struct{}{}
	for i := range in.lines {
		occTerms[i] = in.blankTerms(&in.lines[i])
		for _, ref := range occTerms[i] {
			used[ref] = struct{}{}
		}
	}
	ids := make([]int, 0, len(used))
	for ref := range used {
		ids = append(ids, ref)
	}
	sort.Slice(ids, func(a, b int) bool {
		return string(in.terms[ids[a]].value) < string(in.terms[ids[b]].value)
	})
	nodeOf := make(map[int]int, len(ids))
	r.nodes = make([][]byte, len(ids))
	for node, ref := range ids {
		nodeOf[ref] = node
		r.nodes[node] = in.terms[ref].value
	}
	r.lineOcc = make([][]int, len(in.lines))
	r.lineNodes = make([][]int, len(in.lines))
	for i, refs := range occTerms {
		occ := make([]int, len(refs))
		for k, ref := range refs {
			occ[k] = nodeOf[ref]
		}
		r.lineOcc[i] = occ
		distinct := slices.Clone(occ)
		slices.Sort(distinct)
		r.lineNodes[i] = slices.Compact(distinct)
	}
	r.tmpl = make([]*template, len(in.lines))
	r.pos = make([]int64, len(ids))
	for i := range r.pos {
		r.pos[i] = -1
	}
	return r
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
