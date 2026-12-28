// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "encoding/binary"

// This file ports python/src/gts/v2/graph.py: the validation of the term and row
// frames of a segment in item order, before any value is rebuilt, and the fold of
// the validated frames.

// graphFrame is the contribution of one graph frame: its decoded terms, its decoded
// rows, the reservation of identifiers of an opaque terms frame, or nothing; and the
// content failure that made it opaque.
type graphFrame struct {
	terms          *decodedTerms
	rows           *decodedRows
	reservation    []termRun
	hasReservation bool
	// sealed is true for the inner frame of a sealed frame.
	sealed  bool
	failure *contentFailure
}

// graphContent checks one segment's graph payloads before rebuilding any value.
type graphContent struct {
	projection *forwardJournal
	budget     *formedBudget
	newer      bool
	next       idBound
	byID       map[uint64]uint64
	written    map[string]uint64
	previous   map[uint64]sourceRow
}

func newGraphContent(budget *formedBudget, newer bool) *graphContent {
	return &graphContent{
		budget: budget, newer: newer,
		byID: make(map[uint64]uint64), written: make(map[string]uint64), previous: make(map[uint64]sourceRow),
	}
}

func (g *graphContent) alike(id uint64) writtenAlike {
	key, ok := g.byID[id]
	if !ok {
		return writtenAlike{key: id}
	}
	return writtenAlike{defined: true, key: key}
}

func appendAlike(buf []byte, w writtenAlike) []byte {
	if w.defined {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	return binary.BigEndian.AppendUint64(buf, w.key)
}

func appendLengthPrefixed(buf, data []byte) []byte {
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(data)))
	return append(buf, data...)
}

// writtenKey is the key of a term under which two terms are written alike: equal
// terms of one kind, where a datatype or a component is compared by its own key.
func writtenKey(term wireTerm, alike func(uint64) writtenAlike) string {
	buf := []byte{byte(term.kind)}
	switch term.kind {
	case 1, 3:
		buf = appendLengthPrefixed(buf, term.text)
	case 2, 5:
		if term.kind == 2 {
			buf = appendLengthPrefixed(buf, term.text)
		} else {
			buf = append(buf, term.ref.digest[:]...)
			buf = binary.BigEndian.AppendUint64(buf, term.ref.length)
		}
		buf = append(buf, byte(term.form))
		if term.form == 1 {
			buf = appendAlike(buf, alike(term.datatype))
		} else {
			buf = appendLengthPrefixed(buf, []byte(term.language))
		}
	case 4:
		for _, component := range term.triple {
			buf = appendAlike(buf, alike(component))
		}
	case 6:
		v := term.value
		buf = append(buf, byte(v.kind), flagByte(v.boolean), flagByte(v.negative))
		buf = binary.BigEndian.AppendUint64(buf, v.magnitude)
		buf = binary.BigEndian.AppendUint64(buf, uint64(v.seconds))
		buf = binary.BigEndian.AppendUint64(buf, v.nanoseconds)
		buf = appendLengthPrefixed(buf, v.octets)
	default:
		buf = append(buf, term.ref.digest[:]...)
		buf = binary.BigEndian.AppendUint64(buf, term.ref.length)
	}
	return string(buf)
}

func flagByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func (g *graphContent) reserve(content []byte) graphFrame {
	var runs []termRun
	if content != nil {
		runs = reservedTermRuns(content, g.next, g.newer)
	}
	for _, run := range runs {
		g.next, _ = g.next.plus(run.count)
	}
	return graphFrame{reservation: runs, hasReservation: true}
}

// read processes the nearest graph frame of its type, including an opaque one. content
// is nil when the frame is not read (its stored size exceeds the capacity or it has
// no content) and hasDecoded is false unless the envelope, link and payload pass.
func (g *graphContent) read(frameType uint64, content, decoded []byte, hasDecoded bool) graphFrame {
	previous, hadPrevious := g.previous[frameType]
	delete(g.previous, frameType)
	if content == nil || !hasDecoded {
		if frameType == 1 {
			return g.reserve(content)
		}
		return graphFrame{}
	}
	if frameType != 1 {
		var earlier *sourceRow
		if hadPrevious {
			earlier = &previous
		}
		rows, failure := decodeRows(frameType, content, decoded, g.newer, earlier, g.alike)
		if failure != nil {
			return graphFrame{failure: failure}
		}
		if rows.canonical {
			g.previous[frameType] = rows.rows[len(rows.rows)-1]
		}
		return graphFrame{rows: rows}
	}
	terms, failure := decodeTerms(content, decoded, g.next, g.budget, g.newer)
	if failure != nil {
		frame := g.reserve(content)
		frame.failure = failure
		return frame
	}
	for _, term := range terms.terms {
		key := writtenKey(term, g.alike)
		index, ok := g.written[key]
		if !ok {
			index = uint64(len(g.written))
			if g.projection != nil {
				saveMapEntry(g.projection, g.written, key)
			}
			g.written[key] = index
		}
		if g.projection != nil {
			saveMapEntry(g.projection, g.byID, g.next.low)
		}
		g.byID[g.next.low] = index
		g.next, _ = g.next.plus(1)
	}
	return graphFrame{terms: terms}
}

// graphFold resolves validated terms and rows, applying the dictionary rules of the
// segment.
type graphFold struct {
	dictionary *termDictionary
	lines      *lineFold
}

func newGraphFold(pool *termPool, segment int, lines *lineFold) *graphFold {
	return &graphFold{dictionary: newTermDictionary(pool, segment), lines: lines}
}

// add applies a frame after preparing its preceding value declarations. It returns
// the resolution of a terms frame, that of a row frame, or neither.
func (g *graphFold) add(frame graphFrame, values map[valueRef]valueOctets, inDoubt bool, hiddenBefore idBound) (*termResolution, *rowResolution) {
	switch {
	case frame.hasReservation && frame.terms == nil:
		g.dictionary.reserve(frame.reservation, frame.sealed)
	case frame.terms != nil:
		resolution := g.dictionary.add(frame.terms, values, inDoubt)
		return &resolution, nil
	case frame.rows != nil:
		resolution := g.dictionary.resolveRows(frame.rows, hiddenBefore, inDoubt)
		g.lines.add(&resolution)
		return nil, &resolution
	}
	return nil, nil
}
