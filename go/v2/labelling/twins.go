// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import "slices"

// twinClasses is the union of the transpositions that have passed (L1 7.10): a
// union-find whose representative is the smallest node of the class.
type twinClasses struct {
	parent map[int]int
}

func newTwinClasses() *twinClasses { return &twinClasses{parent: map[int]int{}} }

func (t *twinClasses) representative(node int) int {
	for {
		parent, ok := t.parent[node]
		if !ok {
			return node
		}
		if grand, ok := t.parent[parent]; ok {
			t.parent[node] = grand
		}
		node = parent
	}
}

func (t *twinClasses) join(left, right int) {
	l, r := t.representative(left), t.representative(right)
	if l != r {
		t.parent[max(l, r)] = min(l, r)
	}
}

// twinIndex is an exact line-set index scoped to one top component: it tests
// whether a permutation of the nodes maps the set of lines onto itself.
type twinIndex struct {
	r        *run
	lines    []int
	incident map[int][]int // node -> lines of the component, ascending
	charges  map[int]uint64
	names    map[int]int64
	encoded  map[string]struct{}
}

func newTwinIndex(r *run, lines []int) *twinIndex {
	x := &twinIndex{
		r:        r,
		lines:    lines,
		incident: map[int][]int{},
		charges:  make(map[int]uint64, len(lines)),
		names:    map[int]int64{},
	}
	for _, line := range lines {
		for _, node := range r.lineNodes[line] {
			x.incident[node] = append(x.incident[node], line)
			if _, ok := x.names[node]; !ok {
				x.names[node] = int64(len(x.names))
			}
		}
		x.charges[line] = r.lineBlocks(line)
	}
	for node := range x.incident {
		slices.Sort(x.incident[node])
	}

	return x
}

func union(a, b []int) []int {
	out := make([]int, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case j == len(b) || (i < len(a) && a[i] < b[j]):
			out = append(out, a[i])
			i++
		case i == len(a) || b[j] < a[i]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i++
			j++
		}
	}
	return out
}

func (x *twinIndex) chargeOf(lines []int) wide {
	var total wide
	for _, line := range lines {
		total = total.add(wv(x.charges[line]))
	}
	return total
}

// charge returns the twin units of a test of the pair, before it is made: the
// start charge of every line of the component that holds one of the two nodes.
func (x *twinIndex) charge(left, right int) wide {
	return x.chargeOf(union(x.incident[left], x.incident[right]))
}

// test checks the transposition of two nodes.
func (x *twinIndex) test(left, right int) bool {
	affected := union(x.incident[left], x.incident[right])
	return x.matches(affected, map[int]int{left: right, right: left})
}

// preserves verifies that a permutation of nodes carries the affected lines of
// the component onto lines of the component.
func (x *twinIndex) preserves(moved map[int]int) bool {
	if len(moved) == 0 {
		return true
	}
	images := make(map[int]struct{}, len(moved))
	for node, image := range moved {
		images[image] = struct{}{}
		if _, ok := x.names[node]; !ok {
			return false
		}
	}
	if len(images) != len(moved) {
		return false
	}
	for node := range moved {
		if _, ok := images[node]; !ok {
			return false
		}
	}
	seen := make(map[int]bool)
	var affected []int
	for node := range moved {
		for _, line := range x.incident[node] {
			if !seen[line] {
				seen[line] = true
				affected = append(affected, line)
			}
		}
	}
	return x.matches(affected, moved)
}

func (x *twinIndex) matches(affected []int, moved map[int]int) bool {
	if x.encoded == nil {
		x.encoded = make(map[string]struct{}, len(x.lines))
		own := func(node int) int64 { return x.names[node] }
		var buf []byte
		for _, line := range x.lines {
			buf = x.r.mask(buf[:0], line, own)
			x.encoded[string(buf)] = struct{}{}
		}
	}
	pos := func(node int) int64 {
		if image, ok := moved[node]; ok {
			return x.names[image]
		}
		if p, ok := x.names[node]; ok {
			return p
		}
		return -1
	}
	var buf []byte
	for _, line := range affected {
		buf = x.r.mask(buf[:0], line, pos)
		if _, ok := x.encoded[string(buf)]; !ok {
			return false
		}
	}
	return true
}
