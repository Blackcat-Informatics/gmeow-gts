// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"container/heap"
	"errors"
	"slices"
	"sort"
)

// A label is the list of occurrence numbers of one node in one line; a key is the
// sorted list of the labels of one vertex towards a splitter (L1 5.2).
type (
	label []int
	key   []label
)

func compareLabel(a, b label) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return compareInt(len(a), len(b))
}

func compareKey(a, b key) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if c := compareLabel(a[i], b[i]); c != 0 {
			return c
		}
	}
	return compareInt(len(a), len(b))
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// edge is one incidence: the vertex at the other end and the label of the node
// occurrences in the line.
type edge struct {
	other int
	label label
}

// incidences holds the free incidences of a set of lines, from each side.
type incidences struct {
	byNode       map[int][]edge // node -> lines
	byLine       map[int][]edge // line -> nodes
	nodeElements map[int]uint64
	lineElements map[int]uint64
}

// incidencesOf numbers the free occurrences of each line in slot and term order
// (L1 4.1). A node with a position is not free.
func (r *run) incidencesOf(lines []int, fixed func(int) bool) *incidences {
	inc := &incidences{byNode: map[int][]edge{}, byLine: make(map[int][]edge, len(lines)),
		nodeElements: map[int]uint64{}, lineElements: make(map[int]uint64, len(lines))}
	for _, line := range lines {
		labels := make(map[int]label, len(r.lineNodes[line]))
		free := 0
		for _, node := range r.lineOcc[line] {
			if !fixed(node) {
				labels[node] = append(labels[node], free)
				free++
			}
		}
		edges := make([]edge, 0, len(labels))
		for _, node := range r.lineNodes[line] {
			lab := labels[node]
			if len(lab) != 0 {
				edges = append(edges, edge{other: node, label: lab})
				inc.nodeElements[node] += uint64(len(lab))
				inc.byNode[node] = append(inc.byNode[node], edge{other: line, label: lab})
			}
		}
		inc.byLine[line] = edges
		inc.lineElements[line] = uint64(free)
	}
	return inc
}

// partition is an ordered partition of vertices: a cell is named by its colour,
// the number of vertices in the cells before it.
type partition struct {
	cells   map[int][]int // members in ascending order
	colours map[int]int
}

func newPartition(groups [][]int) *partition {
	p := &partition{cells: make(map[int][]int, len(groups)), colours: map[int]int{}}
	colour := 0
	for _, group := range groups {
		p.cells[colour] = slices.Clone(group)
		for _, v := range group {
			p.colours[v] = colour
		}
		colour += len(group)
	}
	return p
}

type fragment struct{ colour, size int }

type keyed struct {
	vertex int
	key    key
}

// split divides a cell by the keys of the vertices that have an incidence to the
// splitter (L1 5.3); the vertices without one form the bucket of the empty key.
// keys is in ascending vertex order. It returns no fragment when the cell does not
// split.
func (p *partition) split(colour int, keys []keyed) []fragment {
	source := p.cells[colour]
	order := make([]int, len(keys))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return compareKey(keys[order[a]].key, keys[order[b]].key) < 0
	})
	type group struct {
		key     key
		members []int
	}
	var groups []group
	for _, i := range order {
		if n := len(groups); n > 0 && compareKey(groups[n-1].key, keys[i].key) == 0 {
			groups[n-1].members = append(groups[n-1].members, keys[i].vertex)
		} else {
			groups = append(groups, group{key: keys[i].key, members: []int{keys[i].vertex}})
		}
	}
	if len(groups) == 1 && len(keys) == len(source) {
		return nil
	}
	if len(keys) < len(source) {
		touched := make(map[int]struct{}, len(keys))
		for _, k := range keys {
			touched[k.vertex] = struct{}{}
		}
		var rest []int
		for _, v := range source {
			if _, ok := touched[v]; !ok {
				rest = append(rest, v)
			}
		}
		groups = append([]group{{members: rest}}, groups...)
	}
	original := colour
	fragments := make([]fragment, 0, len(groups))
	for _, g := range groups {
		p.cells[colour] = g.members
		if colour != original {
			for _, v := range g.members {
				p.colours[v] = colour
			}
		}
		fragments = append(fragments, fragment{colour, len(g.members)})
		colour += len(g.members)
	}
	return fragments
}

func (p *partition) ordered() [][]int {
	colours := make([]int, 0, len(p.cells))
	for c := range p.cells {
		colours = append(colours, c)
	}
	slices.Sort(colours)
	out := make([][]int, len(colours))
	for i, c := range colours {
		out[i] = p.cells[c]
	}
	return out
}

type queuePair struct{ side, colour int }

type pairHeap []queuePair

func (h pairHeap) Len() int { return len(h) }
func (h pairHeap) Less(i, j int) bool {
	if h[i].side != h[j].side {
		return h[i].side < h[j].side
	}
	return h[i].colour < h[j].colour
}
func (h pairHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

// Push appends a pair (heap.Interface).
func (h *pairHeap) Push(x any) { *h = append(*h, x.(queuePair)) }

// Pop removes the last pair (heap.Interface).
func (h *pairHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// refined is a stable pair of ordered partitions of one incidence component: the
// node cells and the line cells in colour order, and the units of its start and
// of its refinement.
type refined struct {
	inc                  *incidences
	nodeCells, lineCells [][]int
	startUnits           wide
	refinementUnits      wide
}

func (c *refined) vertexCount() int {
	n := 0
	for _, cell := range c.nodeCells {
		n += len(cell)
	}
	for _, cell := range c.lineCells {
		n += len(cell)
	}
	return n
}

func (c *refined) lines() []int {
	var out []int
	for _, cell := range c.lineCells {
		out = append(out, cell...)
	}
	return out
}

// splitDebits debits the label sort, key allocation and key sort of one SPLIT
// (L1 8.6 item 4). All sizes are logical: a label of m integers is 8 + 8m bytes
// and a key of t labels is 8 + 8t + 8(m_1 + .. + m_t).
func splitDebits(d debiter, labels map[int][]label, cellSize int) error {
	var labelSort, allocation, keySizes wide
	for _, sequence := range labels {
		var labelBlocks, elements uint64
		for _, lab := range sequence {
			labelBlocks += 2 + uint64(len(lab))
			elements += uint64(len(lab))
		}
		labelSort = labelSort.add(wv(rounds(uint64(len(sequence)))).mul(wv(labelBlocks)))
		size := wv(2 + uint64(len(sequence)) + elements)
		allocation = allocation.add(size)
		keySizes = keySizes.add(size)
	}
	bucket := len(labels) < cellSize
	items := uint64(len(labels))
	if bucket {
		allocation = allocation.add(wv(2))
		keySizes = keySizes.add(wv(2))
		items++
	}
	if err := d.debit(ItemLabelSort, labelSort); err != nil {
		return err
	}
	if err := d.debit(ItemAllocationKeys, allocation); err != nil {
		return err
	}
	return d.debit(ItemKeySort, wv(rounds(items)).mul(keySizes))
}

// refiner runs the ordered colour refinement of L1 5.5 over a node partition and
// a line partition.
type refiner struct {
	nodes, lines *partition
	inc          *incidences
	queue        pairHeap
	queued       map[queuePair]struct{}
	d            debiter
}

// refineFrom groups the incidences of the paid splitter by target cell. Only
// references are collected here. The split charges precede constructing and
// ordering the vertices' keys.
func (rf *refiner) refineFrom(vertices []int, from map[int][]edge, target *partition, targetSide int) error {
	touched := map[int]map[int][]label{}
	for _, v := range vertices {
		for _, e := range from[v] {
			colour := target.colours[e.other]
			if len(target.cells[colour]) > 1 {
				m := touched[colour]
				if m == nil {
					m = map[int][]label{}
					touched[colour] = m
				}
				m[e.other] = append(m[e.other], e.label)
			}
		}
	}
	colours := make([]int, 0, len(touched))
	for c := range touched {
		colours = append(colours, c)
	}
	slices.Sort(colours)
	for _, colour := range colours {
		byVertex := touched[colour]
		if rf.d != nil {
			if err := splitDebits(rf.d, byVertex, len(target.cells[colour])); err != nil {
				return err
			}
		}
		members := make([]int, 0, len(byVertex))
		for v := range byVertex {
			members = append(members, v)
		}
		slices.Sort(members)
		keys := make([]keyed, len(members))
		for i, v := range members {
			k := slices.Clone(byVertex[v])
			sort.SliceStable(k, func(a, b int) bool { return compareLabel(k[a], k[b]) < 0 })
			keys[i] = keyed{vertex: v, key: k}
		}
		fragments := target.split(colour, keys)
		if len(fragments) == 0 {
			continue
		}
		omit := -1
		if _, ok := rf.queued[queuePair{targetSide, colour}]; !ok {
			// A tie leaves out the fragment of smallest colour.
			best := fragments[0]
			for _, f := range fragments[1:] {
				if f.size > best.size {
					best = f
				}
			}
			omit = best.colour
		}
		for _, f := range fragments {
			pair := queuePair{targetSide, f.colour}
			if _, ok := rf.queued[pair]; f.colour != omit && !ok {
				rf.queued[pair] = struct{}{}
				heap.Push(&rf.queue, pair)
			}
		}
	}
	return nil
}

func (rf *refiner) run() (wide, error) {
	heap.Init(&rf.queue)
	var total wide
	for rf.queue.Len() > 0 {
		pair := rf.queue[0]
		from, to, edges, counts := rf.nodes, rf.lines, rf.inc.byNode, rf.inc.nodeElements
		if pair.side == 1 {
			from, to, edges, counts = rf.lines, rf.nodes, rf.inc.byLine, rf.inc.lineElements
		}
		vertices := from.cells[pair.colour]
		var units wide
		for _, vertex := range vertices {
			units = units.add(wv(counts[vertex]))
		}
		if rf.d != nil {
			if err := rf.d.debit(ItemRefine, units); err != nil {
				return total, err
			}
		}
		heap.Pop(&rf.queue)
		delete(rf.queued, pair)
		if err := rf.refineFrom(vertices, edges, to, 1-pair.side); err != nil {
			return total, err
		}
		total = total.add(units)
	}
	return total, nil
}

func newRefiner(nodes, lines *partition, inc *incidences, queue []queuePair, d debiter) *refiner {
	rf := &refiner{nodes: nodes, lines: lines, inc: inc, queue: queue, queued: map[queuePair]struct{}{}, d: d}
	for _, pair := range queue {
		rf.queued[pair] = struct{}{}
	}
	return rf
}

// refineComponent applies the L1 fresh start to one top component (L1 5.6): the
// lines are grouped by their all-free encoding, in ascending bytewise order.
func (r *run) refineComponent(nodes, lines []int, inc *incidences, d debiter) (*refined, error) {
	initial := map[string][]int{}
	var start wide
	for _, line := range lines {
		encoded := string(r.mask(nil, line, noPositions))
		initial[encoded] = append(initial[encoded], line)
		start = start.add(wv(1 + blocks(uint64(len(encoded)))))
	}
	encodings := make([]string, 0, len(initial))
	for e := range initial {
		encodings = append(encodings, e)
	}
	slices.Sort(encodings)
	groups := make([][]int, len(encodings))
	for i, e := range encodings {
		groups[i] = initial[e]
	}
	nodePart := newPartition([][]int{nodes})
	linePart := newPartition(groups)
	queue := []queuePair{{0, 0}}
	colours := make([]int, 0, len(linePart.cells))
	for c := range linePart.cells {
		colours = append(colours, c)
	}
	slices.Sort(colours)
	for _, c := range colours {
		queue = append(queue, queuePair{1, c})
	}
	rf := newRefiner(nodePart, linePart, inc, queue, d)
	units, err := rf.run()
	if err != nil {
		return nil, err
	}
	return &refined{inc, nodePart.ordered(), linePart.ordered(), start, units}, nil
}

var errSingleton = errors.New("labelling: individualization requires a non-singleton node cell")

// individualize splits one node from its stable cell and refines the resulting
// partitions (L1 5.8). The path positions of the ancestors are the fixed nodes.
func (r *run) individualize(c *refined, vertex int, d debiter) (*refined, error) {
	nodes := newPartition(c.nodeCells)
	colour := nodes.colours[vertex]
	cell := nodes.cells[colour]
	if len(cell) < 2 {
		return nil, errSingleton
	}
	queued := colour
	if len(cell) == 2 {
		queued = colour + 1
	}
	rest := make([]int, 0, len(cell)-1)
	for _, v := range cell {
		if v != vertex {
			rest = append(rest, v)
		}
	}
	nodes.cells[colour] = []int{vertex}
	nodes.cells[colour+1] = rest
	for _, v := range rest {
		nodes.colours[v] = colour + 1
	}
	lines := newPartition(c.lineCells)
	rf := newRefiner(nodes, lines, c.inc, []queuePair{{0, queued}}, d)
	units, err := rf.run()
	if err != nil {
		return nil, err
	}
	return &refined{c.inc, nodes.ordered(), lines.ordered(), wide{}, units}, nil
}

// componentSets is one incidence component: its nodes and lines in ascending
// order.
type componentSets struct{ nodes, lines []int }

// components discovers the incidence components in ascending order of their
// smallest node (L1 4.2).
func components(inc *incidences) []componentSets {
	order := make([]int, 0, len(inc.byNode))
	for n := range inc.byNode {
		order = append(order, n)
	}
	slices.Sort(order)
	unseen := make(map[int]struct{}, len(order))
	for _, n := range order {
		unseen[n] = struct{}{}
	}
	var out []componentSets
	for _, first := range order {
		if _, ok := unseen[first]; !ok {
			continue
		}
		delete(unseen, first)
		pending := []int{first}
		nodes := []int{first}
		seenLines := map[int]struct{}{}
		var lines []int
		for len(pending) > 0 {
			n := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			for _, e := range inc.byNode[n] {
				if _, ok := seenLines[e.other]; ok {
					continue
				}
				seenLines[e.other] = struct{}{}
				lines = append(lines, e.other)
				for _, ne := range inc.byLine[e.other] {
					if _, ok := unseen[ne.other]; ok {
						delete(unseen, ne.other)
						pending = append(pending, ne.other)
						nodes = append(nodes, ne.other)
					}
				}
			}
		}
		slices.Sort(nodes)
		slices.Sort(lines)
		out = append(out, componentSets{nodes, lines})
	}
	return out
}

// inherit restricts the stable cells of a parent to its remaining free
// components (L1 6.4). The nodes with a position are not free.
func (r *run) inherit(parent *refined) []*refined {
	inc := r.incidencesOf(parent.lines(), r.isFixed)
	nodeOrder := map[int]int{}
	for i, cell := range parent.nodeCells {
		for _, n := range cell {
			nodeOrder[n] = i
		}
	}
	lineOrder := map[int]int{}
	for i, cell := range parent.lineCells {
		for _, l := range cell {
			lineOrder[l] = i
		}
	}
	var out []*refined
	for _, comp := range components(inc) {
		out = append(out, &refined{inc: inc, nodeCells: restrict(comp.nodes, nodeOrder), lineCells: restrict(comp.lines, lineOrder)})
	}
	return out
}

func restrict(vertices []int, order map[int]int) [][]int {
	groups := map[int][]int{}
	for _, v := range vertices {
		groups[order[v]] = append(groups[order[v]], v)
	}
	indices := make([]int, 0, len(groups))
	for i := range groups {
		indices = append(indices, i)
	}
	slices.Sort(indices)
	out := make([][]int, len(indices))
	for i, idx := range indices {
		out[i] = groups[idx]
	}
	return out
}
