// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"fmt"
	"slices"
)

// This file ports the claims an index states about the frames before it
// (python/src/gts/v2/index_claims.py, `_IndexClaims`; P5 sections 4.1 and 4.3): the
// frame-type runs, the graph directory and the pack members, as the reader counts them
// from the frames it has walked.

// indexRun is a run of frames of one type; typed is false for frames whose envelope
// names no type.
type indexRun struct {
	frameType uint64
	typed     bool
	count     uint64
}

// graphKey names a graph in the directory: the default graph or a graph identifier.
type graphKey struct {
	named bool
	id    uint64
}

// graphRange is a range of rows of one frame type that one graph holds.
type graphRange struct {
	graph                                  graphKey
	frameType, firstFrame, firstRow, count uint64
}

// memberEntry is a chunk or blob of a pack: its digest, the position of the pack and
// its index in the pack.
type memberEntry struct {
	digest   Digest
	position uint64
	member   uint64
}

// indexClaims counts the covered frames of a segment.
type indexClaims struct {
	position   uint64
	runs       []indexRun
	graphs     map[graphKey][]*graphRange
	rangeCount uint64
	lastRange  map[uint64]*graphRange
	members    []memberEntry
}

func newIndexClaims() *indexClaims {
	return &indexClaims{graphs: make(map[graphKey][]*graphRange), lastRange: make(map[uint64]*graphRange)}
}

// rowGraph is the graph a row belongs to; an empty-graph row names its graph in a.
func rowGraph(row sourceRow) graphKey {
	if row.kind == rowEmptyGraph {
		return graphKey{true, row.a}
	}
	return graphKey{row.hasGraph, row.graph}
}

// addRows counts the rows of a frame of the type, grouping adjacent rows of one graph.
func (c *indexClaims) addRows(frameType uint64, rows []sourceRow) {
	var firstRow uint64
	for start := 0; start < len(rows); {
		graph := rowGraph(rows[start])
		end := start
		for end < len(rows) && rowGraph(rows[end]) == graph {
			end++
		}
		count := uint64(end - start)
		if last := c.lastRange[frameType]; last != nil && last.graph == graph {
			last.count += count
		} else {
			entry := &graphRange{graph, frameType, c.position, firstRow, count}
			c.graphs[graph] = append(c.graphs[graph], entry)
			c.lastRange[frameType] = entry
			c.rangeCount++
		}
		firstRow += count
		start = end
	}
}

// observeWritten decodes only the fields needed for a structural index.
// Append leaves dictionary validation to the caller.
func (c *indexClaims) observeWritten(kind uint64, content, payload []byte) error {
	var rows []sourceRow
	var members []foldPackMember
	if _, ok := rowPayloadSizes[kind]; ok {
		decoded, failure := decodeRows(kind, content, payload, false, nil, func(id uint64) writtenAlike { return writtenAlike{key: id} })
		if failure != nil {
			return fmt.Errorf("cannot index rows of type %d: %s", kind, failure.reason)
		}
		rows = decoded.rows
	} else if kind == packFrameType {
		decoded, failure := decodeBlobContent(kind, content, payload, uint64(len(payload)), false)
		if failure != nil {
			return fmt.Errorf("cannot index pack: %s", failure.reason)
		}
		members = decoded.pack
	}
	c.observe(&kind, rows, members)
	return nil
}

// observe counts a covered frame and uses its decoded rows or members when held.
func (c *indexClaims) observe(frameType *uint64, rows []sourceRow, members []foldPackMember) {
	if frameType != nil && len(rows) != 0 {
		c.addRows(*frameType, rows)
	}
	for index, member := range members {
		if member.kind == memberChunk || member.kind == memberBlob {
			c.members = append(c.members, memberEntry{member.digest, c.position, uint64(index)})
		}
	}
	run := indexRun{count: 1}
	if frameType != nil {
		run.frameType, run.typed = *frameType, true
	}
	if last := len(c.runs) - 1; last >= 0 && c.runs[last].typed == run.typed && c.runs[last].frameType == run.frameType {
		c.runs[last].count++
	} else {
		c.runs = append(c.runs, run)
	}
	c.position++
}

// directory is the graph directory in its encoding: graphs in ascending order, the
// default graph first, each with its ranges.
func (c *indexClaims) directory() []byte {
	keys := make([]graphKey, 0, len(c.graphs))
	for key := range c.graphs {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b graphKey) int {
		switch {
		case a.named != b.named:
			if !a.named {
				return -1
			}
			return 1
		case a.id < b.id:
			return -1
		case a.id > b.id:
			return 1
		}
		return 0
	})
	out := appendHead(nil, 4, uint64(len(keys)))
	for _, key := range keys {
		out = appendHead(out, 4, 2)
		if key.named {
			out = appendHead(appendHead(appendHead(out, 4, 2), 0, 2), 0, key.id)
		} else {
			out = appendHead(appendHead(out, 4, 1), 0, 1)
		}
		ranges := c.graphs[key]
		out = appendHead(out, 4, uint64(len(ranges)))
		for _, entry := range ranges {
			out = appendHead(out, 4, 4)
			for _, value := range [...]uint64{entry.frameType, entry.firstFrame, entry.firstRow, entry.count} {
				out = appendHead(out, 0, value)
			}
		}
	}
	return out
}

// packMembers is the member list in its encoding: entries in ascending order.
func (c *indexClaims) packMembers() []byte {
	entries := slices.Clone(c.members)
	slices.SortFunc(entries, func(a, b memberEntry) int {
		if order := bytes.Compare(a.digest[:], b.digest[:]); order != 0 {
			return order
		}
		switch {
		case a.position != b.position:
			if a.position < b.position {
				return -1
			}
			return 1
		case a.member < b.member:
			return -1
		case a.member > b.member:
			return 1
		}
		return 0
	})
	out := appendHead(nil, 4, uint64(len(entries)))
	for _, entry := range entries {
		out = appendByteString(appendHead(out, 4, 3), entry.digest[:])
		out = appendHead(appendHead(out, 0, entry.position), 0, entry.member)
	}
	return out
}
