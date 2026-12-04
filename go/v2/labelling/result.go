// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"bytes"
	"math/bits"
	"slices"
	"sort"

	"github.com/zeebo/blake3"
)

// Failure is the record of one failed twin test of the search-free run (L1 7.7).
type Failure struct {
	PathPosition   uint64
	TiedCell       uint64
	ComponentNodes uint64
	ComponentLines uint64
}

func compareFailure(a, b Failure) int {
	for _, pair := range [][2]uint64{
		{a.PathPosition, b.PathPosition}, {a.TiedCell, b.TiedCell},
		{a.ComponentNodes, b.ComponentNodes}, {a.ComponentLines, b.ComponentLines},
	} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Diagnostic is a failure with the smallest source identifier of its top
// component and of the node that was tested against the rest of its cell.
type Diagnostic struct {
	Failure         Failure
	ComponentSource []byte
	CellSource      []byte
}

func compareDiagnostic(a, b Diagnostic) int {
	if c := compareFailure(a.Failure, b.Failure); c != 0 {
		return c
	}
	if c := bytes.Compare(a.ComponentSource, b.ComponentSource); c != 0 {
		return c
	}
	return bytes.Compare(a.CellSource, b.CellSource)
}

// ComponentDimensions are the measures of a top component (L1 7.7) and its
// allowance (L1 7.10).
type ComponentDimensions struct {
	BlankNodes    uint64
	Lines         uint64
	LabelElements uint64
	Incidences    uint64
	LineBytes     uint64
	SingledOut    uint64
	// LargestCell is the size of the largest node cell with two or more nodes;
	// HasLargestCell is false when every cell is a singleton.
	LargestCell    uint64
	HasLargestCell bool
	Allowance      uint64
}

// Unsettled returns the nodes that are not alone in their cell.
func (d ComponentDimensions) Unsettled() uint64 { return d.BlankNodes - d.SingledOut }

// Vertices returns the nodes plus the lines.
func (d ComponentDimensions) Vertices() uint64 { return d.BlankNodes + d.Lines }

// Forest reports whether the plain incidence graph is a forest (a tree).
func (d ComponentDimensions) Forest() bool { return d.Incidences == d.Vertices()-1 }

// FactorKind is the kind of a factor of the group order.
type FactorKind uint8

// The kinds of factor: ATTAIN for the attaining count of a rule 3 call, SYM for
// the multiplicity of equal nested components or equal top components.
const (
	FactorAttain FactorKind = 0
	FactorSym    FactorKind = 1
)

// Factor is one factor record of the group order.
type Factor struct {
	Kind     FactorKind
	Value    uint64
	Exponent uint64
}

// Work is the units (a) to (d) of L1 8.1 along the result path: start, refine, fix
// and entries.
type Work struct {
	Start, Refine, Fix, Entries uint64
}

// ComponentStatistics is the structural record of a top component (L1 7.7).
type ComponentStatistics struct {
	Dimensions     ComponentDimensions
	Calls          [3]uint64 // rule 1, rule 2, rule 3
	ChosenChildren [2]uint64
	TargetSizes    []uint64
	Attaining      []uint64
	Nestings       [][]uint64
	NestingDepth   uint64
	BranchingDepth uint64
	Units          Work
	GroupOrder     []Factor
}

// SizeBucket counts the top components whose number of blank nodes has the given
// floor of the binary logarithm.
type SizeBucket struct {
	Log2  int
	Count uint64
}

// InputStatistics is the structural record of the whole input (L1 7.7). The input
// is guaranteed when BrokenBy is empty.
type InputStatistics struct {
	TopComponents        uint64
	SizeHistogram        []SizeBucket
	SingleNodeComponents uint64
	BlankNodes           uint64
	LabelElements        uint64
	Incidences           uint64
	SingledOut           uint64
	Unsettled            uint64
	BlankBearingLines    uint64
	BlankBearingBytes    uint64
	Calls                [3]uint64
	ChosenChildren       [2]uint64
	Units                Work
	Allowance            uint64
	TopMultiplicities    []uint64
	GroupOrder           []Factor
	BrokenBy             []Failure
}

// Guaranteed reports whether the labelling is in the guaranteed class: the
// search-free run met no failed twin test.
func (s InputStatistics) Guaranteed() bool { return len(s.BrokenBy) == 0 }

// CanonicalNode is the canonical label of one blank node: its position, the
// identity of its top component, its position within the component and the copy
// index of the component among those of equal identity (L1 7.8).
type CanonicalNode struct {
	Source        []byte
	Position      uint64
	Component     [32]byte
	LocalPosition uint64
	CopyIndex     uint64
}

// PositionedSequence is the sorted canonical line encodings and their digest
// (L1 7.6).
type PositionedSequence struct {
	Encodings [][]byte
	Digest    [32]byte
}

// Result is the outcome "labelled" of L1 (L1 7.11).
type Result struct {
	// Labels lists the blank nodes of the lines in ascending position.
	Labels     []CanonicalNode
	Sequence   PositionedSequence
	Components []ComponentStatistics
	Statistics InputStatistics
	Diagnostic []Diagnostic

	index map[string]int
}

// Node returns the canonical label of a blank node by its source identifier.
func (r *Result) Node(source []byte) (CanonicalNode, bool) {
	i, ok := r.index[string(source)]
	if !ok {
		return CanonicalNode{}, false
	}
	return r.Labels[i], true
}

func (r *run) measureComponent(top *refined) ComponentDimensions {
	var nodes, lines, singled uint64
	var largest uint64
	for _, cell := range top.nodeCells {
		nodes += uint64(len(cell))
		if len(cell) == 1 {
			singled++
		} else {
			largest = max(largest, uint64(len(cell)))
		}
	}
	var length, occurrences, incidences, weighted wide
	for _, cell := range top.lineCells {
		for _, line := range cell {
			lines++
			size, count := r.freeShape(line)
			degree := uint64(len(r.lineNodes[line]))
			length = length.add(wv(size))
			occurrences = occurrences.add(wv(count))
			incidences = incidences.add(wv(degree))
			weighted = weighted.add(wv(degree).mul(wv(1 + blocks(size))))
		}
	}
	vertices := nodes + lines
	vbits := wv(uint64(bits.Len64(vertices)))
	allowance := wv(2).mul(top.startUnits).
		add(occurrences).
		add(wv(2).mul(occurrences).mul(vbits)).
		add(incidences).
		add(wv(vertices).mul(vbits)).
		add(wv(4).mul(weighted))
	return ComponentDimensions{
		BlankNodes: nodes, Lines: lines, LabelElements: occurrences.sat(),
		Incidences: incidences.sat(), LineBytes: length.sat(), SingledOut: singled,
		LargestCell: largest, HasLargestCell: largest != 0, Allowance: allowance.sat(),
	}
}

type componentStats struct {
	pub  ComponentStatistics
	work [4]wide
}

func nestings(nested []*call) []uint64 {
	sizes := []uint64{1}
	for i := 1; i < len(nested); i++ {
		if compareCertificates(nested[i-1], nested[i]) == 0 {
			sizes[len(sizes)-1]++
		} else {
			sizes = append(sizes, 1)
		}
	}
	return sizes
}

type factorKey struct {
	kind  FactorKind
	value uint64
}

func factorRecords(factors map[factorKey]uint64) []Factor {
	keys := make([]factorKey, 0, len(factors))
	for k := range factors {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].value < keys[j].value
	})
	out := make([]Factor, len(keys))
	for i, k := range keys {
		out[i] = Factor{k.kind, k.value, factors[k]}
	}
	return out
}

func componentStatistics(c *componentCertificate) componentStats {
	var calls [3]uint64
	var chosen [2]uint64
	var targetSizes, attaining []uint64
	var nest [][]uint64
	factors := map[factorKey]uint64{}
	var nestingDepth, branchingDepth uint64
	var fix, entries wide
	refine := c.refineUnit
	type item struct {
		call            *call
		depth, branches uint64
	}
	stack := []item{{call: c.call}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		cl := it.call
		rule := 0
		if len(cl.nested) != 0 {
			rule = 1
		}
		branches := it.branches
		if cl.targetSize != 0 {
			calls[2]++
			chosen[rule]++
			targetSizes = append(targetSizes, cl.targetSize)
			attaining = append(attaining, cl.attaining)
			branches++
			if cl.attaining > 1 {
				factors[factorKey{FactorAttain, cl.attaining}]++
			}
		} else {
			calls[rule]++
		}
		nestingDepth = max(nestingDepth, it.depth)
		branchingDepth = max(branchingDepth, branches)
		refine = refine.add(cl.refinementUnits)
		fix = fix.add(cl.fixUnits)
		for _, e := range cl.entries {
			entries = entries.add(wv(1 + blocks(uint64(len(e.enc)))))
		}
		if len(cl.nested) != 0 {
			multiplicities := nestings(cl.nested)
			nest = append(nest, multiplicities)
			for _, count := range multiplicities {
				if count > 1 {
					factors[factorKey{FactorSym, count}]++
				}
			}
			for i := len(cl.nested) - 1; i >= 0; i-- {
				stack = append(stack, item{cl.nested[i], it.depth + 1, branches})
			}
		}
	}
	work := [4]wide{c.startUnits, refine, fix, entries}
	return componentStats{
		pub: ComponentStatistics{
			Dimensions: c.dims, Calls: calls, ChosenChildren: chosen,
			TargetSizes: targetSizes, Attaining: attaining, Nestings: nest,
			NestingDepth: nestingDepth, BranchingDepth: branchingDepth,
			Units:      Work{work[0].sat(), work[1].sat(), work[2].sat(), work[3].sat()},
			GroupOrder: factorRecords(factors),
		},
		work: work,
	}
}

// preparedInput is the allowance of the input and the units of its split.
type preparedInput struct {
	splitUnits uint64
	allowance  uint64
}

func prepare(dims []ComponentDimensions) preparedInput {
	var sum, largest uint64
	allowance := wv(0)
	for _, d := range dims {
		v := d.Vertices()
		sum += v
		largest = max(largest, v)
		allowance = allowance.add(wv(d.Allowance))
	}
	split := sum - largest
	return preparedInput{splitUnits: split, allowance: wv(split).add(allowance).sat()}
}

func inputStatistics(p preparedInput, certs []*componentCertificate, comps []componentStats, diagnostic []Diagnostic) (InputStatistics, error) {
	histogram := map[int]uint64{}
	var multiplicities []uint64
	factors := map[factorKey]uint64{}
	for i := 0; i < len(certs); {
		j := i + 1
		for j < len(certs) && certs[j].identity == certs[i].identity {
			j++
		}
		count := uint64(j - i)
		multiplicities = append(multiplicities, count)
		if count > 1 {
			factors[factorKey{FactorSym, count}]++
		}
		for _, f := range comps[i].pub.GroupOrder {
			factors[factorKey{f.Kind, f.Value}] += f.Exponent * count
		}
		i = j
	}
	var work [4]wide
	work[2] = wv(p.splitUnits)
	st := InputStatistics{TopComponents: uint64(len(comps)), Allowance: p.allowance}
	for _, c := range comps {
		d := c.pub.Dimensions
		histogram[bits.Len64(d.BlankNodes)-1]++
		for k := range work {
			work[k] = work[k].add(c.work[k])
		}
		st.BlankNodes += d.BlankNodes
		st.LabelElements += d.LabelElements
		st.Incidences += d.Incidences
		st.SingledOut += d.SingledOut
		st.Unsettled += d.Unsettled()
		st.BlankBearingLines += d.Lines
		st.BlankBearingBytes += d.LineBytes
		for k := range st.Calls {
			st.Calls[k] += c.pub.Calls[k]
		}
		for k := range st.ChosenChildren {
			st.ChosenChildren[k] += c.pub.ChosenChildren[k]
		}
	}
	for _, w := range work {
		if w.over {
			return InputStatistics{}, &Refused{Kind: "width", Reason: "units"}
		}
	}
	st.Units = Work{work[0].v, work[1].v, work[2].v, work[3].v}
	st.SingleNodeComponents = histogram[0]
	keys := make([]int, 0, len(histogram))
	for k := range histogram {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		st.SizeHistogram = append(st.SizeHistogram, SizeBucket{k, histogram[k]})
	}
	st.TopMultiplicities = multiplicities
	st.GroupOrder = factorRecords(factors)
	for _, d := range diagnostic {
		st.BrokenBy = append(st.BrokenBy, d.Failure)
	}
	return st, nil
}

// canonicalMap assigns positions in preorder and ranks the copies within each
// identity (L1 7.8).
func (r *run) canonicalMap(certs []*componentCertificate) []CanonicalNode {
	var nodes []CanonicalNode
	for i := 0; i < len(certs); {
		j := i
		copyIndex := uint64(0)
		for j < len(certs) && certs[j].identity == certs[i].identity {
			for local, node := range certs[j].call.orderedNodes() {
				nodes = append(nodes, CanonicalNode{
					Source: r.nodes[node], Position: uint64(len(nodes)),
					Component: certs[j].identity, LocalPosition: uint64(local), CopyIndex: copyIndex,
				})
			}
			copyIndex++
			j++
		}
		i = j
	}
	return nodes
}

// sequence encodes every line with its blank leaves fixed at their canonical
// positions, sorts the encodings bytewise and hashes them (L1 7.6).
func (r *run) sequence(labels []CanonicalNode) PositionedSequence {
	position := make([]int64, len(r.nodes))
	for i := range position {
		position[i] = -1
	}
	nodeOf := make(map[string]int, len(r.nodes))
	for i, source := range r.nodes {
		nodeOf[string(source)] = i
	}
	for _, l := range labels {
		position[nodeOf[string(l.Source)]] = int64(l.Position)
	}
	pos := func(node int) int64 { return position[node] }
	encodings := make([][]byte, len(r.in.lines))
	for i := range encodings {
		encodings[i] = r.mask(nil, i, pos)
	}
	sort.Slice(encodings, func(a, b int) bool { return bytes.Compare(encodings[a], encodings[b]) < 0 })
	h := blake3.NewDeriveKey(lineContext)
	_, _ = h.Write(uint64BE(nil, uint64(len(encodings))))
	for _, e := range encodings {
		_, _ = h.Write(e)
	}
	var seq PositionedSequence
	seq.Encodings = encodings
	h.Sum(seq.Digest[:0])
	return seq
}

func (r *run) assemble(certs []*componentCertificate, p preparedInput) (*Result, []*componentCertificate, error) {
	certs = orderComponents(certs)
	stats := make([]componentStats, len(certs))
	var diagnostic []Diagnostic
	for i, c := range certs {
		stats[i] = componentStatistics(c)
		diagnostic = append(diagnostic, c.diagnostic...)
	}
	sort.SliceStable(diagnostic, func(i, j int) bool { return compareDiagnostic(diagnostic[i], diagnostic[j]) < 0 })
	totals, err := inputStatistics(p, certs, stats, diagnostic)
	if err != nil {
		return nil, nil, err
	}
	res := &Result{Statistics: totals, Diagnostic: diagnostic}
	for _, s := range stats {
		res.Components = append(res.Components, s.pub)
	}
	return res, certs, nil
}

func (r *run) finish(res *Result, certs []*componentCertificate) {
	res.Labels = r.canonicalMap(certs)
	res.index = make(map[string]int, len(res.Labels))
	for i, l := range res.Labels {
		res.index[string(l.Source)] = i
	}
	res.Sequence = r.sequence(res.Labels)
}
