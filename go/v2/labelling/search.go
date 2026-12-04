// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"bytes"
	"slices"
	"sort"

	"github.com/zeebo/blake3"
)

const (
	componentContext = "nested-refinement-labelling 1 component"
	lineContext      = "nested-refinement-labelling 1 lines"

	certificateFixedSize = 24
	entryFixedSize       = 8
)

// entry is one entry of a call: the largest path position of the line and its
// encoding with every leaf fixed (L1 6.3).
type entry struct {
	max uint64
	enc []byte
}

func compareEntries(a, b []entry) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i].max != b[i].max {
			if a[i].max < b[i].max {
				return -1
			}
			return 1
		}
		if c := bytes.Compare(a[i].enc, b[i].enc); c != 0 {
			return c
		}
	}
	return compareInt(len(a), len(b))
}

// call is the fixed nodes, certificate and structural data of one call of the
// result path (L1 6.1).
type call struct {
	fixed           []int
	entries         []entry
	nested          []*call
	smallest        int
	refinementUnits wide
	fixUnits        wide
	targetSize      uint64
	attaining       uint64
	weight          wide
}

func comparePrefix(a, b *call) int {
	if c := compareInt(len(a.fixed), len(b.fixed)); c != 0 {
		return c
	}
	return compareEntries(a.entries, b.entries)
}

// compareCertificates orders typed certificates (L1 6.3): the prefix of each call
// in preorder, and a call with fewer nested calls before one with more.
func compareCertificates(left, right *call) int {
	type pairs struct {
		a, b []*call
		i    int
	}
	visit := func(lhs, rhs *call, stack *[]pairs) (int, bool) {
		if lhs == rhs {
			return 0, false
		}
		if lhs == nil {
			return -1, true
		}
		if rhs == nil {
			return 1, true
		}
		if c := comparePrefix(lhs, rhs); c != 0 {
			return c, true
		}
		if len(lhs.nested) != 0 || len(rhs.nested) != 0 {
			*stack = append(*stack, pairs{a: lhs.nested, b: rhs.nested})
		}
		return 0, false
	}
	var stack []pairs
	if c, done := visit(left, right, &stack); done {
		return c
	}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.i >= max(len(top.a), len(top.b)) {
			stack = stack[:len(stack)-1]
			continue
		}
		var lhs, rhs *call
		if top.i < len(top.a) {
			lhs = top.a[top.i]
		}
		if top.i < len(top.b) {
			rhs = top.b[top.i]
		}
		top.i++
		if c, done := visit(lhs, rhs, &stack); done {
			return c
		}
	}
	return 0
}

func compareNested(a, b *call) int {
	if c := compareCertificates(a, b); c != 0 {
		return c
	}
	return compareInt(a.smallest, b.smallest)
}

func sortNested(nested []*call) {
	sort.SliceStable(nested, func(i, j int) bool { return compareNested(nested[i], nested[j]) < 0 })
}

// preorder visits the call and its nested calls in preorder without recursion.
func (c *call) preorder(visit func(*call)) {
	stack := []*call{c}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		visit(x)
		for i := len(x.nested) - 1; i >= 0; i-- {
			stack = append(stack, x.nested[i])
		}
	}
}

func (c *call) orderedNodes() []int {
	var out []int
	c.preorder(func(x *call) { out = append(out, x.fixed...) })
	return out
}

func (c *call) identity() [32]byte {
	h := blake3.NewDeriveKey(componentContext)
	var buf []byte
	c.preorder(func(x *call) {
		buf = uint64BE(buf[:0], uint64(len(x.fixed)))
		buf = uint64BE(buf, uint64(len(x.entries)))
		_, _ = h.Write(buf)
		for _, e := range x.entries {
			buf = uint64BE(buf[:0], e.max)
			_, _ = h.Write(buf)
			_, _ = h.Write(e.enc)
		}
		buf = uint64BE(buf[:0], uint64(len(x.nested)))
		_, _ = h.Write(buf)
	})
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// search is the state of one top component: its stable partition, the lazily
// built twin index and the twin classes of the search-free pass.
type search struct {
	r       *run
	top     *refined
	twins   *twinClasses
	twinIdx *twinIndex
}

func (r *run) newSearch(top *refined) *search {
	return &search{r: r, top: top, twins: newTwinClasses()}
}

func (s *search) permutationIndex() *twinIndex {
	if s.twinIdx == nil {
		s.twinIdx = newTwinIndex(s.r, s.top.lines())
	}
	return s.twinIdx
}

// enter gives the fixed nodes the next path positions; leave takes them away
// again. Positions are kept in the run, so one search at a time is active.
func (s *search) enter(fixed []int) {
	r := s.r
	start := r.nfixed
	for i, node := range fixed {
		r.pos[node] = int64(start + i)
	}
	r.nfixed += len(fixed)
}

func (s *search) leave(fixed []int) {
	for _, node := range fixed {
		s.r.pos[node] = -1
	}
	s.r.nfixed -= len(fixed)
}

func smallestSource(c *refined) int {
	best := -1
	for _, cell := range c.nodeCells {
		if best < 0 || cell[0] < best {
			best = cell[0]
		}
	}
	return best
}

func singletons(c *refined) []int {
	var out []int
	for _, cell := range c.nodeCells {
		if len(cell) == 1 {
			out = append(out, cell[0])
		}
	}
	return out
}

// plan sizes a fixing from the partition alone, before its entries are formed
// (L1 8.1 (c), (d) and 8.6 items 5 and 6), before assigning any position.
type plan struct {
	fixUnits      wide
	entryLengths  []wide
	remainder     wide
	entryUnitsSum wide
}

func (s *search) plan(c *refined, fixed []int) plan {
	r := s.r
	proposed := make(map[int]bool, len(fixed))
	for _, node := range fixed {
		proposed[node] = true
	}
	units := wi(len(fixed))
	var lengths []wide
	for _, cell := range c.lineCells {
		for _, line := range cell {
			complete := true
			for _, node := range r.lineNodes[line] {
				if proposed[node] {
					units = units.add(wv(1))
				} else if r.pos[node] < 0 {
					complete = false
				}
			}
			if complete {
				length, occ := r.freeShape(line)
				lengths = append(lengths, wv(length).add(wv(occ).mul(wv(8))))
				units = units.add(wv(1))
			}
		}
	}
	free := 0
	for _, cell := range c.nodeCells {
		free += len(cell)
	}
	free -= len(fixed)
	lines := 0
	for _, cell := range c.lineCells {
		lines += len(cell)
	}
	lines -= len(lengths)
	var remainder wide
	if free != 0 {
		remainder = wi(free + lines)
	}
	var entryUnits wide
	for _, l := range lengths {
		entryUnits = entryUnits.add(wv(1).add(l.blocksW()))
	}
	return plan{fixUnits: units, entryLengths: lengths, remainder: remainder, entryUnitsSum: entryUnits}
}

// entries forms the entries of a fixing and returns them with the units of the
// fixing (L1 8.1 (c) without the split, and the entries counted once each).
func (s *search) entries(c *refined, fixed []int) ([]entry, wide) {
	r := s.r
	start := int64(r.nfixed - len(fixed))
	units := wi(len(fixed))
	var entries []entry
	for _, cell := range c.lineCells {
		for _, line := range cell {
			complete := true
			var maximum int64
			for _, node := range r.lineNodes[line] {
				p := r.pos[node]
				if p >= start {
					units = units.add(wv(1))
				}
				if p < 0 {
					complete = false
				} else if p > maximum {
					maximum = p
				}
			}
			if complete {
				entries = append(entries, entry{max: uint64(maximum), enc: r.mask(nil, line, r.searchPos)})
				units = units.add(wv(1))
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].max != entries[j].max {
			return entries[i].max < entries[j].max
		}
		return bytes.Compare(entries[i].enc, entries[j].enc) < 0
	})
	return entries, units
}

// nest discovers the nested components of a fixing and the units of the split
// of the remainder: the sum of their sizes less the largest.
func (s *search) nest(c *refined) ([]*refined, wide) {
	remaining := s.r.inherit(c)
	var total, largest uint64
	for _, child := range remaining {
		size := uint64(child.vertexCount())
		total += size
		largest = max(largest, size)
	}
	return remaining, wv(total - largest)
}

// componentCertificate is the minimum certificate of a top component and its
// identity.
type componentCertificate struct {
	identity   [32]byte
	call       *call
	startUnits wide
	refineUnit wide
	dims       ComponentDimensions
	diagnostic []Diagnostic
}

func certifiedComponent(c *call, top *refined, dims ComponentDimensions, diagnostic []Diagnostic) *componentCertificate {
	return &componentCertificate{
		identity:   c.identity(),
		call:       c,
		startUnits: top.startUnits,
		refineUnit: top.refinementUnits,
		dims:       dims,
		diagnostic: diagnostic,
	}
}

// orderComponents orders the top components by identity and then by smallest
// source identifier (L1 7.3).
func orderComponents(components []*componentCertificate) []*componentCertificate {
	out := slices.Clone(components)
	sort.SliceStable(out, func(i, j int) bool {
		if c := bytes.Compare(out[i].identity[:], out[j].identity[:]); c != 0 {
			return c < 0
		}
		return out[i].call.smallest < out[j].call.smallest
	})
	return out
}
