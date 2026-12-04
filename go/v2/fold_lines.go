// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"math"
	"slices"
)

// This file ports python/src/gts/v2/lines.py: the union of the resolved graph lines
// and the sum of the annotations (P3 section 5.1).

// lineResult is the visible-before-suppression line set of a fold: the lines in the
// order of compareLineRows, with a set for lookups.
type lineResult struct {
	lines        []lineRow
	set          map[lineRow]struct{}
	heldRows     bool
	widthRefused bool
}

type annotationKey struct {
	reifier, predicate, object int
	graph                      int
	hasGraph                   bool
}

// lineFold accumulates the lines of folded frames resolved in one term pool.
type lineFold struct {
	lines        map[lineRow]struct{}
	empty        map[int]struct{}
	named        map[int]struct{}
	annotations  map[annotationKey]uint64
	widthRefused bool
	heldRows     bool
}

func newLineFold() *lineFold {
	return &lineFold{
		lines:       make(map[lineRow]struct{}),
		empty:       make(map[int]struct{}),
		named:       make(map[int]struct{}),
		annotations: make(map[annotationKey]uint64),
	}
}

// add folds the resolved rows of a frame and remembers a held row from the frame.
func (f *lineFold) add(result *rowResolution) {
	f.heldRows = f.heldRows || result.findings&findOpaqueTerm != 0
	for _, row := range result.rows {
		if row.kind == rowEmptyGraph {
			f.empty[row.a] = struct{}{}
			continue
		}
		if row.hasGraph {
			f.named[row.graph] = struct{}{}
		}
		if row.kind != rowAnnotation {
			f.lines[row] = struct{}{}
			continue
		}
		key := annotationKey{row.a, row.b, row.c, row.graph, row.hasGraph}
		total := f.annotations[key] + row.count
		if total < row.count {
			total = math.MaxUint64
			f.widthRefused = true
		}
		f.annotations[key] = total
	}
}

// compareLineRows is the total order that the fold gives its lines.
func compareLineRows(a, b lineRow) int {
	return cmp.Or(
		cmp.Compare(a.kind, b.kind), cmp.Compare(a.a, b.a), cmp.Compare(a.b, b.b), cmp.Compare(a.c, b.c),
		cmp.Compare(boolInt(a.hasGraph), boolInt(b.hasGraph)), cmp.Compare(a.graph, b.graph), cmp.Compare(a.count, b.count))
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// result forms the lines: the rows, the empty graphs that no row names, and the
// annotations with their summed counts.
func (f *lineFold) result() *lineResult {
	set := make(map[lineRow]struct{}, len(f.lines)+len(f.annotations))
	for row := range f.lines {
		set[row] = struct{}{}
	}
	for graph := range f.empty {
		if _, populated := f.named[graph]; !populated {
			set[lineRow{kind: rowEmptyGraph, a: graph}] = struct{}{}
		}
	}
	for key, count := range f.annotations {
		set[lineRow{kind: rowAnnotation, a: key.reifier, b: key.predicate, c: key.object, graph: key.graph, hasGraph: key.hasGraph, count: count}] = struct{}{}
	}
	lines := make([]lineRow, 0, len(set))
	for row := range set {
		lines = append(lines, row)
	}
	slices.SortFunc(lines, compareLineRows)
	return &lineResult{lines: lines, set: set, heldRows: f.heldRows, widthRefused: f.widthRefused}
}
