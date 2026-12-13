// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// LeafValue holds a P3 leaf in preorder. A triple is followed by its subject,
// predicate and object nodes. The holder of a blank is named by its Frame.
type LeafValue []LeafNodeValue

// LeafNodeValue is a term ID, a blank pair, or a triple node.
type LeafNodeValue struct {
	Kind, ID uint64
	Frame    Digest
	Label    string
}

// ReferentValue is a qualified blob name, a frame, or a state.
type ReferentValue struct {
	Kind, Algorithm uint64
	Digest          Digest
}

// BindingValue carries both parts of a bindings entry.
type BindingValue struct {
	Term     LeafValue
	Referent ReferentValue
}

// EntryValue is a P3 suppression entry. Kind selects its applicable fields.
type EntryValue struct {
	Kind    uint64
	Leaves  []LeafValue
	Graph   LeafValue
	Blob    *ReferentValue
	Binding *BindingValue
}

func arrivedLeaf(nodes leaf) LeafValue {
	out := make(LeafValue, len(nodes))
	for i, n := range nodes {
		out[i] = LeafNodeValue{uint64(n.kind), n.id, n.frame, n.label}
	}
	return out
}

func arrivedReferent(r referent) ReferentValue {
	return ReferentValue{uint64(r.kind), r.algorithm, r.digest}
}
func arrivedBinding(b binding) *BindingValue {
	return &BindingValue{arrivedLeaf(b.term), arrivedReferent(b.referent)}
}

func arrivedEntry(e suppressionEntry) *EntryValue {
	v := &EntryValue{Kind: uint64(e.kind)}
	for _, leaf := range e.leaves {
		v.Leaves = append(v.Leaves, arrivedLeaf(leaf))
	}
	if e.hasGraph {
		v.Graph = arrivedLeaf(e.graph)
	}
	switch e.kind {
	case suppressBlob:
		r := arrivedReferent(e.blob)
		v.Blob = &r
	case suppressBinding:
		v.Binding = arrivedBinding(e.binding)
	}
	return v
}

func (g *forwardGraph) records(f recordFrame, template ArrivalItem) ([]ArrivalItem, termFindings) {
	var out []ArrivalItem
	var issues termFindings
	for i, entry := range f.entries {
		item := template
		item.Index = uint64(i)
		leaves := entry.leaves()
		var hasName bool
		for _, nodes := range leaves {
			hasName = hasName || slices.ContainsFunc(nodes, func(n leafNode) bool { return n.kind == leafBlank })
		}
		status, reason := g.entryStatus(f, leaves)
		item.Status = status
		issues |= reason
		if entry.suppression {
			item.Kind, item.Value.Entry = ArrivalEntry, arrivedEntry(entry.entry)
		} else {
			item.Kind, item.Value.Binding = ArrivalBinding, arrivedBinding(entry.binding)
		}
		if status == ArrivalFolded || status == ArrivalByReference {
			if hasName {
				item.Open = append(item.Open, OpenName)
			}
			if !entry.suppression {
				item.Open = append(item.Open, OpenReferent, OpenHiding)
			}
		}
		out = append(out, item)
	}
	return out, issues
}

func (g *forwardGraph) entryStatus(f recordFrame, leaves []leaf) (ArrivalStatus, termFindings) {
	for _, nodes := range leaves {
		for _, n := range nodes {
			if n.kind == leafTerm && !f.termLimit.above(n.id) {
				return ArrivalDropped, findForwardReference
			}
		}
	}
	status := ArrivalFolded
	for _, nodes := range leaves {
		var kinds []uint64
		for i := len(nodes) - 1; i >= 0; i-- {
			n := nodes[i]
			switch n.kind {
			case leafTerm:
				e := g.dictionary.entry(n.id)
				if f.inDoubt || e == nil || e.arrival == ArrivalUnreadable || f.hiddenBefore.above(e.firstSource) {
					return ArrivalHeld, findOpaqueTerm
				}
				if e.arrival == ArrivalByReference {
					status = ArrivalByReference
				}
				kinds = append(kinds, e.wire.kind)
			case leafBlank:
				kinds = append(kinds, 3)
			case leafTriple:
				j := len(kinds) - 1
				if kinds[j] != 1 && kinds[j] != 3 || kinds[j-1] != 1 {
					return ArrivalHeld, findOpaqueTerm
				}
				kinds = append(kinds[:j-2], 4)
			}
		}
	}
	return status, 0
}

func cloneBinding(b *BindingValue) *BindingValue {
	copy := cloneOption(b)
	if copy != nil {
		copy.Term = slices.Clone(copy.Term)
	}
	return copy
}

func cloneEntry(e *EntryValue) *EntryValue {
	copy := cloneOption(e)
	if copy != nil {
		copy.Graph = slices.Clone(e.Graph)
		copy.Leaves = slices.Clone(e.Leaves)
		for i, nodes := range e.Leaves {
			copy.Leaves[i] = slices.Clone(nodes)
		}
		copy.Binding = cloneBinding(e.Binding)
		copy.Blob = cloneOption(e.Blob)
	}
	return copy
}
