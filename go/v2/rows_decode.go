// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math"
	"slices"
)

// This file ports the decoding of python/src/gts/v2/rows.py: the row frames of P3
// sections 1.4 and 3 after their envelope, link and payload checks.

// rowKind is the kind of a graph row; its value is the frame type that carries it.
type rowKind uint8

// The kinds of graph row.
const (
	rowQuad           rowKind = 2
	rowReifierBinding rowKind = 3
	rowAnnotation     rowKind = 4
	rowEmptyGraph     rowKind = 5
)

// rowPayloadSizes are the array sizes of the payload record of each row frame type.
var rowPayloadSizes = map[uint64]uint64{2: 4, 3: 3, 4: 5, 5: 1}

// sourceRow is a graph row as a frame writes it: identifiers of its segment.
// A quad names subject a, predicate b and object c; a reifier binding names the
// reifier a and the triple b; an annotation the reifier a, predicate b and object c
// with its count; an empty graph the graph name a.
type sourceRow struct {
	kind     rowKind
	a, b, c  uint64
	graph    uint64
	hasGraph bool
	count    uint64
}

// lineRow is a resolved row: identifiers of the term pool.
type lineRow struct {
	kind     rowKind
	a, b, c  int
	graph    int
	hasGraph bool
	count    uint64
}

// decodedRows is the content of a row frame after its record and payload checks.
type decodedRows struct {
	frameType uint64
	rows      []sourceRow
	canonical bool
	ordered   bool // the frame declares an order
	holds     *bool
}

func readRowGraph(c *foldCursor, registry uint64) (graph uint64, has bool) {
	size := c.list()
	c.check(size > 0, WrongLength)
	tag := c.contentCode(2, registry)
	c.check(size == tag, WrongLength)
	if tag == 2 && c.reason == "" {
		return c.uint(), true
	}
	return 0, false
}

type rowGraphRun struct {
	graph  uint64
	has    bool
	length uint64
}

// readRowRuns reads a list of runs: each is [value, count] and a value does not
// repeat the value before it.
func readRowRuns[T comparable](c *foldCursor, read func() T) (values []T, counts []uint64) {
	size := c.list()
	for index := uint64(0); index < size && c.reason == ""; index++ {
		c.record(2)
		value := read()
		if len(values) > 0 && values[len(values)-1] == value {
			c.check(false, NotDeterministic)
		}
		count := c.uintBetween(1, math.MaxUint64, OutOfRange)
		if c.reason != "" {
			break
		}
		values = append(values, value)
		counts = append(counts, count)
	}
	return values, counts
}

// readRowDeltas reads a list of integers that are the differences of a running sum
// that stays in minimum..2^64-1.
func readRowDeltas(c *foldCursor, minimum uint64) []uint64 {
	size := c.list()
	values := make([]uint64, 0, min(size, rdfDecodeBatch))
	var value uint64
	for index := uint64(0); index < size && c.reason == ""; index++ {
		negative, magnitude := c.integer()
		if c.reason != "" {
			break
		}
		ok := true
		switch {
		case negative && magnitude < value:
			// value + (-1-magnitude) stays at or above zero.
			value = value - magnitude - 1
		case negative || magnitude > math.MaxUint64-value:
			ok = false
		default:
			value += magnitude
		}
		if !ok || value < minimum {
			c.reason = OutOfRange
			break
		}
		values = append(values, value)
	}
	return values
}

// expandRowRuns repeats each value of the runs by its count.
func expandRunGraphs(graphs []rowGraphRun, total int) []rowGraphRun {
	out := make([]rowGraphRun, 0, total)
	for _, run := range graphs {
		for range run.length {
			out = append(out, run)
		}
	}
	return out
}

// compareRowKeys orders two rows of one frame type by the key of P3 section 3: the
// graph (the default graph before every named graph) and then the columns of the
// frame type, without an annotation count. An empty graph is ordered by its name.
func compareRowKeys(left, right sourceRow) int {
	if left.kind == rowEmptyGraph {
		return compareUints(left.a, right.a)
	}
	switch {
	case !left.hasGraph && right.hasGraph:
		return -1
	case left.hasGraph && !right.hasGraph:
		return 1
	}
	if c := compareUints(left.graph, right.graph); c != 0 && left.hasGraph {
		return c
	}
	var a, b [3]uint64
	switch left.kind {
	case rowQuad:
		a, b = [3]uint64{left.b, left.c, left.a}, [3]uint64{right.b, right.c, right.a}
	case rowReifierBinding:
		a, b = [3]uint64{left.a, left.b}, [3]uint64{right.a, right.b}
	default:
		a, b = [3]uint64{left.a, left.b, left.c}, [3]uint64{right.a, right.b, right.c}
	}
	for index := range a {
		if c := compareUints(a[index], b[index]); c != 0 {
			return c
		}
	}
	return 0
}

func compareUints(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// rowsAscending reports whether the rows are strictly ascending, after earlier.
func rowsAscending(rows []sourceRow, earlier *sourceRow) bool {
	if earlier != nil && compareRowKeys(*earlier, rows[0]) >= 0 {
		return false
	}
	for index := 1; index < len(rows); index++ {
		if compareRowKeys(rows[index-1], rows[index]) >= 0 {
			return false
		}
	}
	return true
}

// writtenAlike is the identity key of a term for the check of repeated annotations:
// whether the term is defined by a folded terms frame, and its key.
type writtenAlike struct {
	defined bool
	key     uint64
}

func distinctAnnotations(rows []sourceRow, alike func(uint64) writtenAlike) bool {
	type annotationKey struct {
		hasGraph                          bool
		graph, reifier, predicate, object writtenAlike
	}
	seen := make(map[annotationKey]struct{})
	for _, row := range rows {
		if row.kind != rowAnnotation {
			continue
		}
		key := annotationKey{hasGraph: row.hasGraph, reifier: alike(row.a), predicate: alike(row.b), object: alike(row.c)}
		if row.hasGraph {
			key.graph = alike(row.graph)
		}
		if _, repeated := seen[key]; repeated {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

// decodeRows checks one row frame after its envelope, link and payload checks.
// previous is the last row of the nearest earlier frame of this type that declared
// canonical order, or nil. alike maps term identifiers to the equality keys for the
// check of repeated annotations.
func decodeRows(frameType uint64, content, payload []byte, registry uint64, previous *sourceRow, alike func(uint64) writtenAlike) (*decodedRows, *contentFailure) {
	record := newFoldCursor(content)
	canonical := false
	if frameType == uint64(rowEmptyGraph) {
		record.record(1)
	} else {
		record.record(2)
		canonical = record.contentCode(2, registry) == 1
	}
	count := record.uintBetween(1, math.MaxUint64, OutOfRange)
	if failure := record.done(); failure != nil {
		return nil, failure
	}

	c := newFoldCursor(payload)
	c.record(rowPayloadSizes[frameType])
	if frameType == uint64(rowEmptyGraph) {
		graphs := readRowDeltas(c, 0)
		if failure := c.done(); failure != nil {
			return nil, failure
		}
		if uint64(len(graphs)) != count {
			return nil, &contentFailure{reason: inconsistentCounts}
		}
		rows := make([]sourceRow, len(graphs))
		for index, graph := range graphs {
			rows[index] = sourceRow{kind: rowEmptyGraph, a: graph}
		}
		return &decodedRows{frameType: frameType, rows: rows}, nil
	}

	var graphRuns []rowGraphRun
	size := c.list()
	for index := uint64(0); index < size && c.reason == ""; index++ {
		c.record(2)
		var run rowGraphRun
		run.graph, run.has = readRowGraph(c, registry)
		if len(graphRuns) > 0 && graphRuns[len(graphRuns)-1].graph == run.graph && graphRuns[len(graphRuns)-1].has == run.has {
			c.check(false, NotDeterministic)
		}
		run.length = c.uintBetween(1, math.MaxUint64, OutOfRange)
		if c.reason == "" {
			graphRuns = append(graphRuns, run)
		}
	}
	var predicates []uint64
	var predicateCounts []uint64
	if frameType == uint64(rowQuad) {
		predicates, predicateCounts = readRowRuns(c, c.uint)
	}
	columnCount := 2
	if frameType == uint64(rowAnnotation) {
		columnCount = 4
	}
	columns := make([][]uint64, 0, columnCount)
	for index := range columnCount {
		minimum := uint64(0)
		if index == 3 {
			minimum = 1
		}
		columns = append(columns, readRowDeltas(c, minimum))
	}
	if failure := c.done(); failure != nil {
		return nil, failure
	}
	if sumExceeds(rowRunLengths(graphRuns), count) {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	for _, column := range columns {
		if uint64(len(column)) != count {
			return nil, &contentFailure{reason: inconsistentCounts}
		}
	}
	if frameType == uint64(rowQuad) && sumExceeds(predicateCounts, count) {
		return nil, &contentFailure{reason: inconsistentCounts}
	}
	scopes := expandRunGraphs(graphRuns, int(count))
	rows := make([]sourceRow, count)
	var perPredicate []uint64
	if frameType == uint64(rowQuad) {
		perPredicate = make([]uint64, 0, count)
		for index, predicate := range predicates {
			for range predicateCounts[index] {
				perPredicate = append(perPredicate, predicate)
			}
		}
	}
	for index := range rows {
		row := sourceRow{kind: rowKind(frameType), graph: scopes[index].graph, hasGraph: scopes[index].has}
		switch rowKind(frameType) {
		case rowQuad:
			// The first column holds the objects and the second the subjects.
			row.a, row.b, row.c = columns[1][index], perPredicate[index], columns[0][index]
		case rowReifierBinding:
			row.a, row.b = columns[0][index], columns[1][index]
		default:
			row.a, row.b, row.c, row.count = columns[0][index], columns[1][index], columns[2][index], columns[3][index]
		}
		rows[index] = row
	}
	if frameType == uint64(rowAnnotation) && !distinctAnnotations(rows, alike) {
		return nil, &contentFailure{reason: UnorderedOrRepeated}
	}
	result := &decodedRows{frameType: frameType, rows: rows, canonical: canonical, ordered: true}
	if canonical {
		holds := rowsAscending(rows, previous)
		result.holds = &holds
	}
	return result, nil
}

func rowRunLengths(runs []rowGraphRun) []uint64 {
	return slices.Collect(func(yield func(uint64) bool) {
		for _, run := range runs {
			if !yield(run.length) {
				return
			}
		}
	})
}

// sumExceeds reports whether the sum of lengths differs from want (the sum is exact
// in 65 bits, so a sum that overflows differs).
func sumExceeds(lengths []uint64, want uint64) bool {
	var total uint64
	for _, length := range lengths {
		next := total + length
		if next < total {
			return true
		}
		total = next
	}
	return total != want
}
