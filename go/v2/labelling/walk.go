// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"fmt"
	"sort"
)

// LimitRefused is the L1 refusal "limit" (L1 8.3 step 6): the walk's running
// total crossed the limit. BrokenBy is the record of 7.7, Source the smallest
// source identifier of the top component whose step holds the charge, Nodes its
// number of blank nodes, and Units the running total after the charge.
type LimitRefused struct {
	BrokenBy []Failure
	Source   []byte
	Nodes    uint64
	Units    uint64
}

func (e *LimitRefused) Error() string {
	return fmt.Sprintf("labelling refused: limit (units %d)", e.Units)
}

// walkBudget is the running total R of the walk and its ceiling max(L, A).
type walkBudget struct {
	ceiling  uint64
	brokenBy []Failure
	units    uint64
	source   int
	nodes    uint64
	r        *run
}

func (b *walkBudget) charge(units wide) error {
	if units.isZero() {
		return nil
	}
	b.units = wv(b.units).add(units).sat()
	if b.units > b.ceiling {
		return &LimitRefused{
			BrokenBy: b.brokenBy,
			Source:   b.r.nodes[b.source],
			Nodes:    b.nodes,
			Units:    b.units,
		}
	}
	return nil
}

type perm map[int]int

type walked struct {
	call *call
	maps []perm
}

// align maps the nodes of one certificate to the other's nodes at equal positions.
func align(first, second *call) perm {
	a, b := first.orderedNodes(), second.orderedNodes()
	out := perm{}
	for i := 0; i < min(len(a), len(b)); i++ {
		if a[i] != b[i] {
			out[a[i]] = b[i]
		}
	}
	return out
}

func carried(nested []*walked) []perm {
	var maps []perm
	for _, item := range nested {
		maps = append(maps, item.maps...)
	}
	for i := 1; i < len(nested); i++ {
		left, right := nested[i-1], nested[i]
		if compareCertificates(left.call, right.call) == 0 {
			exchange := align(left.call, right.call)
			both := make(perm, 2*len(exchange))
			for node, image := range exchange {
				both[node] = image
				both[image] = node
			}
			maps = append(maps, both)
		}
	}
	return maps
}

// componentWalk is the sequential L1 walk of one top component (L1 8.3). With a
// debiter it makes the debits of the schedule of L1 8.6; without one it only
// charges the running total.
type componentWalk struct {
	s      *search
	budget *walkBudget
	d      debiter
	twins  *twinClasses
}

type wStep struct {
	push   wFrame
	done   bool
	result *walked
	err    error
}

type wFrame interface {
	// resume advances a frame: sent is the result of the call or child the frame
	// last asked for (nil when that was stopped).
	resume(sent *walked) wStep
}

func (w *componentWalk) run() (*walked, error) {
	if err := w.budget.charge(w.s.top.startUnits); err != nil {
		return nil, err
	}
	if err := w.budget.charge(w.s.top.refinementUnits); err != nil {
		return nil, err
	}
	stack := []wFrame{w.visit(w.s.top)}
	var sent *walked
	for len(stack) > 0 {
		step := stack[len(stack)-1].resume(sent)
		switch {
		case step.err != nil:
			return nil, step.err
		case step.done:
			stack = stack[:len(stack)-1]
			sent = step.result
		default:
			stack = append(stack, step.push)
			sent = nil
		}
	}
	return sent, nil
}

// visit returns the frame of one call.
func (w *componentWalk) visit(c *refined) wFrame {
	smallest := smallestSource(c)
	if fixed := singletons(c); len(fixed) != 0 {
		return &fixFrame{w: w, component: c, fixed: fixed, smallest: smallest}
	}
	return &branchFrame{w: w, component: c, target: c.nodeCells[0], smallest: smallest}
}

func (w *componentWalk) testTwins(target []int) error {
	first := target[0]
	index := w.s.permutationIndex()
	var units wide
	for _, vertex := range target[1:] {
		if w.twins.representative(first) == w.twins.representative(vertex) {
			continue
		}
		charge := index.charge(first, vertex)
		if w.d != nil {
			if err := w.d.debit(ItemTwinTest, charge); err != nil {
				return err
			}
		}
		units = units.add(charge)
		if index.test(first, vertex) {
			w.twins.join(first, vertex)
		}
	}
	return w.budget.charge(units)
}

func compareFixing(fixed []int, entries []entry, best *call) int {
	if c := compareInt(len(fixed), len(best.fixed)); c != 0 {
		return c
	}
	return compareEntries(entries, best.entries)
}

// fixFrame is the fixing of a call under rules 1 and 2, or of a child under
// rule 3.
type fixFrame struct {
	w               *componentWalk
	component       *refined
	fixed           []int
	smallest        int
	refinementUnits wide
	best            *call
	firstTarget     []int
	started         bool
	awaiting        bool
	entries         []entry
	fixUnits        wide
	remainder       []*refined
	splitUnits      wide
	next            int
	nested          []*walked
}

func (f *fixFrame) resume(sent *walked) wStep {
	w := f.w
	s := w.s
	if !f.started {
		f.started = true
		s.enter(f.fixed)
		var free wide
		if w.d != nil {
			var err error
			if free, err = s.debitFixing(w.d, f.component, f.fixed); err != nil {
				return wStep{err: err}
			}
		}
		f.entries, f.fixUnits = s.entries(f.component, f.fixed)
		var entryUnits wide
		for _, e := range f.entries {
			entryUnits = entryUnits.add(wv(1 + blocks(uint64(len(e.enc)))))
		}
		if f.best != nil && compareFixing(f.fixed, f.entries, f.best) > 0 {
			err := w.budget.charge(f.fixUnits.add(entryUnits))
			s.leave(f.fixed)
			if err != nil {
				return wStep{err: err}
			}
			return wStep{done: true}
		}
		if w.d != nil && !free.isZero() {
			if err := w.d.debit(ItemSplitRemainder, free); err != nil {
				return wStep{err: err}
			}
		}
		f.remainder, f.splitUnits = s.nest(f.component)
		if err := w.budget.charge(f.fixUnits.add(entryUnits).add(f.splitUnits)); err != nil {
			return wStep{err: err}
		}
		if len(f.firstTarget) != 0 {
			if err := w.testTwins(f.firstTarget); err != nil {
				return wStep{err: err}
			}
		}
	} else if f.awaiting {
		f.awaiting = false
		f.nested = append(f.nested, sent)
	}
	if f.next < len(f.remainder) {
		child := f.remainder[f.next]
		f.next++
		f.awaiting = true
		return wStep{push: w.visit(child)}
	}
	var weight wide
	if w.d != nil {
		calls := make([]*call, len(f.nested))
		for i, item := range f.nested {
			calls[i] = item.call
		}
		var err error
		if weight, err = s.debitCompletion(w.d, f.component, f.entries, calls); err != nil {
			return wStep{err: err}
		}
	}
	sortWalked(f.nested)
	calls := make([]*call, len(f.nested))
	for i, item := range f.nested {
		calls[i] = item.call
	}
	result := &walked{
		call: &call{
			fixed: f.fixed, entries: f.entries, nested: calls, smallest: f.smallest,
			refinementUnits: f.refinementUnits, fixUnits: f.fixUnits.add(f.splitUnits), weight: weight,
		},
		maps: carried(f.nested),
	}
	s.leave(f.fixed)
	return wStep{done: true, result: result}
}

// branchFrame is a rule 3 call: it visits the children of its target cell in
// source order.
type branchFrame struct {
	w         *componentWalk
	component *refined
	target    []int
	smallest  int

	started       bool
	free          map[int]struct{}
	targetSet     map[int]struct{}
	witnessLimit  int
	witnesses     []*call
	known         []perm
	orbits        *twinClasses
	best          *walked
	tied          []int
	next          int
	pendingVertex int
	awaiting      bool
}

func (b *branchFrame) resume(sent *walked) wStep {
	w := b.w
	if !b.started {
		b.started = true
		freeCount := 0
		b.free = map[int]struct{}{}
		for _, cell := range b.component.nodeCells {
			for _, node := range cell {
				b.free[node] = struct{}{}
				freeCount++
			}
		}
		b.targetSet = make(map[int]struct{}, len(b.target))
		for _, node := range b.target {
			b.targetSet[node] = struct{}{}
		}
		b.witnessLimit = max((1<<22)/freeCount, 8)
		b.orbits = newTwinClasses()
	} else if b.awaiting {
		b.awaiting = false
		if err := b.completed(b.pendingVertex, sent); err != nil {
			return wStep{err: err}
		}
	}
	for b.next < len(b.target) {
		vertex := b.target[b.next]
		b.next++
		// An orbit representative is always its least source identifier.
		if b.orbits.representative(vertex) != vertex {
			continue
		}
		child, err := w.s.r.individualize(b.component, vertex, w.d)
		if err != nil {
			return wStep{err: err}
		}
		if err := w.budget.charge(child.refinementUnits); err != nil {
			return wStep{err: err}
		}
		var best *call
		if b.best != nil {
			best = b.best.call
		}
		var first []int
		if vertex == b.target[0] {
			first = b.target
		}
		b.pendingVertex = vertex
		b.awaiting = true
		return wStep{push: &fixFrame{
			w: w, component: child, fixed: singletons(child), smallest: b.smallest,
			refinementUnits: child.refinementUnits, best: best, firstTarget: first,
		}}
	}
	// The attaining set is the union of the orbits of the explored attaining
	// children (L1 10.1, Lemma M): every member of the target cell is explored or in
	// the orbit of an explored child, so the count is exact at every size of the call.
	roots := map[int]struct{}{}
	for _, vertex := range b.tied {
		roots[b.orbits.representative(vertex)] = struct{}{}
	}
	var attaining uint64
	for _, vertex := range b.target {
		if _, ok := roots[b.orbits.representative(vertex)]; ok {
			attaining++
		}
	}
	chosen := *b.best.call
	chosen.targetSize = uint64(len(b.target))
	chosen.attaining = attaining
	return wStep{done: true, result: &walked{call: &chosen, maps: b.known}}
}

// completed handles a child that returned: a stopped child has no result.
func (b *branchFrame) completed(vertex int, result *walked) error {
	if result == nil {
		return nil
	}
	w := b.w
	if w.d != nil {
		units := wi(len(b.witnesses)).mul(wv(1).add(result.call.weight.blocksW()))
		if err := w.d.debit(ItemSearchWitnesses, units); err != nil {
			return err
		}
	}
	var previous *call
	for _, witness := range b.witnesses {
		if compareCertificates(witness, result.call) == 0 {
			previous = witness
			break
		}
	}
	if previous != nil {
		if w.d != nil {
			if err := w.d.debit(ItemMapCheck, w.s.lineUnits(b.component)); err != nil {
				return err
			}
		}
		b.addMaps([]perm{align(previous, result.call)})
	} else if len(b.witnesses) < b.witnessLimit {
		b.witnesses = append(b.witnesses, result.call)
	}
	b.addMaps(result.maps)
	b.mergeTwins()
	comparison := -1
	if b.best != nil {
		comparison = compareCertificates(result.call, b.best.call)
	}
	switch {
	case comparison < 0:
		b.best, b.tied = result, []int{vertex}
	case comparison == 0:
		b.tied = append(b.tied, vertex)
	}
	return nil
}

func (b *branchFrame) mergeTwins() {
	representatives := map[int]int{}
	for _, vertex := range b.target {
		root := b.w.twins.representative(vertex)
		first, ok := representatives[root]
		if !ok {
			representatives[root] = vertex
			first = vertex
		}
		b.orbits.join(first, vertex)
	}
}

// addMaps keeps the maps that are automorphisms of the call. A map is checked
// before use and dropped whole when it does not carry the lines onto themselves.
func (b *branchFrame) addMaps(maps []perm) {
	index := b.w.s.permutationIndex()
	for _, moved := range maps {
		inside := true
		for node := range moved {
			if _, ok := b.free[node]; !ok {
				inside = false
				break
			}
		}
		if !inside || !index.preserves(moved) {
			continue
		}
		for node, image := range moved {
			if _, ok := b.targetSet[node]; ok {
				b.orbits.join(node, image)
			}
		}
		b.known = append(b.known, moved)
	}
}

func sortWalked(items []*walked) {
	sort.SliceStable(items, func(i, j int) bool { return compareNested(items[i].call, items[j].call) < 0 })
}
