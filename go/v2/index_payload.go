// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// indexPayload holds the claims of an index payload that passed checkIndexPayload
// (python/src/gts/v2/index.py, `IndexPayload`): the frame-type runs, the graph
// directory with its sizes, the range root and the pack members, each as written.
type indexPayload struct {
	runs          []indexRun
	directory     []byte
	directorySize [2]uint64
	root          Digest
	members       []byte
	memberCount   uint64
}

// parseIndexPayload reads the claims of a payload whose grammar checkIndexPayload
// accepted. It returns nil for a payload that does not parse.
func parseIndexPayload(payload []byte) *indexPayload {
	at := 0
	next := func(major byte) (head, bool) {
		h, reason := readHead(payload, at)
		if reason != "" || h.major != major {
			return head{}, false
		}
		at = h.end
		return h, true
	}
	skip := func() bool {
		end, reason := itemEnd(payload, at)
		if reason != "" {
			return false
		}
		at = end
		return true
	}
	out := new(indexPayload)
	h, ok := next(4)
	if !ok || h.value != indexRecord && h.value != structuralRecord {
		return nil
	}
	runs, ok := next(4)
	if !ok {
		return nil
	}
	for range runs.value {
		pair, ok := next(4)
		kind, okKind := next(0)
		count, okCount := next(0)
		if !ok || pair.value != 2 || !okKind || !okCount {
			return nil
		}
		out.runs = append(out.runs, indexRun{kind.value, true, count.value})
	}
	directoryAt := at
	graphs, ok := next(4)
	if !ok {
		return nil
	}
	out.directorySize[0] = graphs.value
	for range graphs.value {
		if pair, ok := next(4); !ok || pair.value != 2 || !skip() {
			return nil
		}
		ranges, ok := next(4)
		if !ok {
			return nil
		}
		out.directorySize[1] += ranges.value
		for range ranges.value {
			if !skip() {
				return nil
			}
		}
	}
	out.directory = payload[directoryAt:at]
	if h.value == indexRecord && !skip() {
		return nil
	}
	root, ok := next(2)
	if !ok || root.value != 32 || at+32 > len(payload) {
		return nil
	}
	copy(out.root[:], payload[at:at+32])
	at += 32
	if h.value == indexRecord && !skip() {
		return nil
	}
	membersAt := at
	members, ok := next(4)
	if !ok {
		return nil
	}
	out.memberCount = members.value
	out.members = payload[membersAt:]
	return out
}

// directoryHolds reports whether the directory claim equals the one the reader counted.
func (p *indexPayload) directoryHolds(c *indexClaims) bool {
	return p.directorySize == [2]uint64{uint64(len(c.graphs)), c.rangeCount} &&
		bytes.Equal(p.directory, c.directory())
}

// runsHold reports whether the frame-type runs equal the ones the reader counted.
func (p *indexPayload) runsHold(c *indexClaims) bool {
	return slices.Equal(p.runs, c.runs)
}

// membersHold reports whether the member claim equals the one the reader counted.
func (p *indexPayload) membersHold(c *indexClaims) bool {
	return p.memberCount == uint64(len(c.members)) && bytes.Equal(p.members, c.packMembers())
}
