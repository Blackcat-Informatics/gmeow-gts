// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"cmp"
	"slices"
)

// This file ports the writer side of python/src/gts/v2/index_claims.py (`_IndexClaims.add`
// and `payload`): the index frame that the canonical form writes after its commit (P5
// "The index frame"; P7 section 4.3, step 9).

// claimedGraph names a graph of the directory: the default graph or a graph identifier.
type claimedGraph struct {
	named bool
	id    uint64
}

// claimedRange is a run of rows of one graph in the frames of one type.
type claimedRange struct {
	frameType, firstFrame, firstRow, count uint64
}

// claimedMember is a chunk or blob of a pack: its digest, the position of its frame and
// its index in the pack.
type claimedMember struct {
	digest   Digest
	position uint64
	member   uint64
}

// canonicalClaims counts the frames that a canonical writer emits.
type canonicalClaims struct {
	position   uint64
	runs       []canonicalRun
	graphs     map[claimedGraph][]*claimedRange
	lastRange  map[uint64]*claimedRangeAt
	predicates map[uint64]uint64
	members    []claimedMember
}

type canonicalRun struct{ frameType, count uint64 }

// claimedRangeAt is the last range of a frame type with the graph it belongs to.
type claimedRangeAt struct {
	graph claimedGraph
	span  *claimedRange
}

func newCanonicalClaims() *canonicalClaims {
	return &canonicalClaims{
		graphs: make(map[claimedGraph][]*claimedRange), lastRange: make(map[uint64]*claimedRangeAt),
		predicates: make(map[uint64]uint64),
	}
}

// graphOf is the graph that a row belongs to; an empty-graph row names its graph.
func graphOf(row canonicalRow) claimedGraph {
	if row.kind == rowEmptyGraph {
		return claimedGraph{true, row.cols[0]}
	}
	return claimedGraph{row.hasGraph, row.graph}
}

// add counts one frame that the writer emits, in order.
func (c *canonicalClaims) add(frame encodedFrame) {
	var firstRow uint64
	for start := 0; start < len(frame.rows); {
		graph := graphOf(frame.rows[start])
		end := start
		for end < len(frame.rows) && graphOf(frame.rows[end]) == graph {
			end++
		}
		count := uint64(end - start)
		if last := c.lastRange[frame.kind]; last != nil && last.graph == graph {
			last.span.count += count
		} else {
			span := &claimedRange{frame.kind, c.position, firstRow, count}
			c.graphs[graph] = append(c.graphs[graph], span)
			c.lastRange[frame.kind] = &claimedRangeAt{graph, span}
		}
		firstRow += count
		start = end
	}
	for _, row := range frame.rows {
		if row.kind == rowQuad {
			c.predicates[row.cols[0]]++
		}
	}
	for index, member := range frame.members {
		if member.kind == memberChunk || member.kind == memberBlob {
			c.members = append(c.members, claimedMember{member.digest, c.position, uint64(index)})
		}
	}
	if last := len(c.runs) - 1; last >= 0 && c.runs[last].frameType == frame.kind {
		c.runs[last].count++
	} else {
		c.runs = append(c.runs, canonicalRun{frame.kind, 1})
	}
	c.position++
}

// payload is the decoded payload of the index frame: the frame-type runs, the graph
// directory, the statistics, the range root, the content digest option and the pack
// members. The statistics are the counts of lines, records and blank nodes with the
// predicate counts of the writer.
func (c *canonicalClaims) payload(lines, records, blankNodes uint64, root Digest, digest *Digest) []byte {
	runs := make([][]byte, len(c.runs))
	for index, run := range c.runs {
		runs[index] = encArray(encUint(run.frameType), encUint(run.count))
	}
	graphs := make([]claimedGraph, 0, len(c.graphs))
	for graph := range c.graphs {
		graphs = append(graphs, graph)
	}
	slices.SortFunc(graphs, func(a, b claimedGraph) int {
		return cmp.Or(cmp.Compare(boolInt(a.named), boolInt(b.named)), cmp.Compare(a.id, b.id))
	})
	directory := make([][]byte, len(graphs))
	for index, graph := range graphs {
		name := encArray(encUint(1))
		if graph.named {
			name = encArray(encUint(2), encUint(graph.id))
		}
		spans := make([][]byte, len(c.graphs[graph]))
		for at, span := range c.graphs[graph] {
			spans[at] = encArray(encUint(span.frameType), encUint(span.firstFrame), encUint(span.firstRow), encUint(span.count))
		}
		directory[index] = encArray(name, encArray(spans...))
	}
	predicates := make([]uint64, 0, len(c.predicates))
	for predicate := range c.predicates {
		predicates = append(predicates, predicate)
	}
	slices.Sort(predicates)
	counts := make([][]byte, len(predicates))
	for index, predicate := range predicates {
		counts[index] = encArray(encUint(predicate), encUint(c.predicates[predicate]))
	}
	statistics := encArray(encUint(lines), encUint(records), encUint(blankNodes), encArray(counts...))
	option := encArray(encUint(1))
	if digest != nil {
		option = encArray(encUint(2), encBytes(digest[:]))
	}
	members := slices.Clone(c.members)
	slices.SortFunc(members, func(a, b claimedMember) int {
		return cmp.Or(bytes.Compare(a.digest[:], b.digest[:]), cmp.Compare(a.position, b.position), cmp.Compare(a.member, b.member))
	})
	encoded := make([][]byte, len(members))
	for index, member := range members {
		encoded[index] = encArray(encBytes(member.digest[:]), encUint(member.position), encUint(member.member))
	}
	return encArray(encArray(runs...), encArray(directory...), statistics, encBytes(root[:]), option, encArray(encoded...))
}
