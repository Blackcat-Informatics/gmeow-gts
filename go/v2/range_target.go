// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

// This file reads the frames of the target of a read by range (P7 section 3.9, steps
// THE DICTIONARY, THE FRAMES OF THE TARGET, FETCH, SUPPRESSION and ANSWER) and the
// frames themselves as READING A FRAME orders it.

// readCovered reads the covered frame at item whole, in the order of READING A FRAME,
// and verifies it locally. want is the frame type that type_runs names for it.
func (p *rangeProc) readCovered(item int, want uint64) (*rangeFrame, *frameFields, error) {
	pred, reason, err := p.itemBefore(item)
	switch {
	case err != nil:
		return nil, nil, err
	case reason != 0:
		return nil, nil, rangeStop(reason)
	}
	rf, err := p.coveredHead(item, want, readAllStrings)
	if err != nil {
		return nil, nil, err
	}
	if err := p.judgeLengths(rf); err != nil {
		return nil, nil, err
	}
	if _, err := p.r.take(rf.payloadStart, rf.payloadLen); err != nil {
		return nil, nil, p.mapError(err, RangePayload)
	}
	tail := rf.end - rf.payloadEnd
	if tail > 34 && tail-34 > p.r.capacity.StoredBytesPerFrame {
		return nil, nil, stopCapacity
	}
	if err := p.r.readTail(rf); err != nil {
		return nil, nil, p.mapError(err, RangePayload)
	}
	f, err := p.verifyFrame(rf, pred)
	return rf, f, err
}

// coveredHead is step 2 of READING A FRAME: the head of the covered frame at item,
// whose frame type is checked against want, and check 2 on its elements 0 to 7.
func (p *rangeProc) coveredHead(item int, want uint64, strings stringsPolicy) (*rangeFrame, error) {
	x, end := p.offs[item], p.itemEndOf(item)
	saved := p.r.bound
	p.r.bound = end
	defer func() { p.r.bound = saved }()
	hooks := frameHooks{
		typed: func(kind uint64) error {
			switch {
			case !frameTypeKnown(kind, p.registry):
				return rangeStop(RangeFrameType)
			case kind != want:
				return rangeStop(RangePlacement)
			}
			return nil
		},
		content: p.contentLimit(),
	}
	rf, err := p.r.frameHead(x, strings, hooks)
	switch {
	case errors.Is(err, errNotFrame):
		return nil, rangeStop(RangePlacement)
	case err != nil:
		return nil, p.mapError(err, RangePayload)
	}
	rf.end = end
	if !p.headOfEnvelope(rf) {
		return nil, rangeStop(RangePayload)
	}
	return rf, nil
}

// termKindByReference reports whether a term of the dictionary is named by reference.
func (t *targetState) byReference(id uint64) bool {
	e := t.dictionary.entry(id)
	if e == nil {
		return false
	}
	switch e.wire.kind {
	case 5, 7:
		return true
	case 4:
		for _, component := range e.wire.triple {
			if t.byReference(component) {
				return true
			}
		}
	}
	return false
}

// targetState is what the steps that read the target keep.
type targetState struct {
	p          *rangeProc
	dictionary *termDictionary
	pool       *termPool
	graph      *graphContent
	// nextAt lists, for each covered terms frame in ordinary position order, the
	// position and the identifiers reserved once it is read.
	nextAt []nextEntry
	// referenced holds the pool terms that stand for a value named by reference.
	referenced map[int]bool
}

type nextEntry struct {
	position uint64
	next     idBound
}

// idsBefore is the bound of the identifiers that the covered terms frames before the
// frame at position reserve.
func (t *targetState) idsBefore(position uint64) idBound {
	at := sort.Search(len(t.nextAt), func(i int) bool { return t.nextAt[i].position >= position })
	if at == 0 {
		return idBound{}
	}
	return t.nextAt[at-1].next
}

// runStart and runs of one frame type in the order of the covered frames.
func (c *indexClaimsRead) framesOfType(kind uint64) []uint64 {
	var out []uint64
	var start uint64
	for _, run := range c.runs {
		if run.frameType == kind {
			for k := start; k < start+run.count; k++ {
				out = append(out, k)
			}
		}
		start += run.count
	}
	return out
}

// fetchTarget makes the steps THE DICTIONARY to ANSWER.
func (p *rangeProc) fetchTarget() ([]AnswerItem, error) {
	if p.query.Target == TargetUnit {
		return p.fetchUnits()
	}
	return p.fetchGraph()
}

// fetchGraph answers a query for the rows of one graph.
func (p *rangeProc) fetchGraph() ([]AnswerItem, error) {
	t := &targetState{p: p, pool: newTermPool(), referenced: make(map[int]bool)}
	t.dictionary = newTermDictionary(t.pool, 0)
	t.graph = newGraphContent(&formedBudget{limit: p.r.capacity.FormedBytesPerRead}, p.opener.Registry)
	if err := t.readDictionary(); err != nil {
		return nil, err
	}
	kept, err := t.keptEntries()
	if err != nil {
		return nil, err
	}
	rows, err := t.fetchRows(kept)
	if err != nil {
		return nil, err
	}
	return t.applySuppression(rows)
}

// readDictionary is step THE DICTIONARY.
func (t *targetState) readDictionary() error {
	p := t.p
	for _, k := range p.index.framesOfType(1) {
		_, f, err := p.readCovered(p.index.itemOf(k), 1)
		if err != nil {
			return err
		}
		frame := t.graph.read(1, f.Content, f.Payload.Decoded, true)
		if frame.failure != nil {
			if frame.failure.formed {
				return stopCapacity
			}
			return rangeStop(RangePayload)
		}
		values := make(map[valueRef]valueOctets)
		for _, term := range frame.terms.terms {
			if term.kind == 5 || term.kind == 7 {
				values[term.ref] = valueOctets{data: []byte(fmt.Sprintf("%x/%d", term.ref.digest, term.ref.length)), rebuilt: true}
			}
		}
		start := t.dictionary.next.low
		t.dictionary.add(frame.terms, values, false)
		for i, term := range frame.terms.terms {
			if e := t.dictionary.entry(start + uint64(i)); e != nil && e.resolved >= 0 && (term.kind == 5 || term.kind == 7) {
				t.referenced[e.resolved] = true
			}
		}
		t.nextAt = append(t.nextAt, nextEntry{k, t.dictionary.next})
	}
	return nil
}

// keptEntries is the first part of step THE FRAMES OF THE TARGET for a graph: the
// entries of graph_directory that name the target graph.
func (t *targetState) keptEntries() ([]directoryEntry, error) {
	p := t.p
	var named int
	haveNamed := false
	if p.query.Graph != nil {
		named, haveNamed = t.pool.lookup(poolTerm{kind: termIRI, text: *p.query.Graph})
	}
	var kept []directoryEntry
	for _, entry := range p.index.directory {
		switch {
		case p.query.Graph == nil && !entry.named:
			kept = append(kept, entry)
		case p.query.Graph != nil && entry.named && haveNamed:
			if id, ok := t.dictionary.resolvedID(entry.id); ok && id == named {
				kept = append(kept, entry)
			}
		}
	}
	for _, entry := range kept {
		for _, r := range entry.ranges {
			if r.firstFrame >= p.index.frameCount || p.index.typeOf(r.firstFrame) != r.frameType {
				return nil, rangeStop(RangeIndexClaims)
			}
		}
	}
	return kept, nil
}

// answerRow is a row of the answer with what the suppression step needs.
type answerRow struct {
	item   AnswerItem
	line   lineRow
	byRef  bool
	termID []uint64
}

// segmentOfRange is a part of a range that is assigned to a frame.
type segmentOfRange struct {
	firstRow  uint64
	remaining uint64
}

// fetchRows is steps THE FRAMES OF THE TARGET and FETCH for a graph.
func (t *targetState) fetchRows(kept []directoryEntry) ([]answerRow, error) {
	p := t.p
	pending := make(map[uint64][]segmentOfRange)
	for _, entry := range kept {
		for _, r := range entry.ranges {
			pending[r.firstFrame] = append(pending[r.firstFrame], segmentOfRange{r.firstRow, r.rowCount})
			_ = r.frameType
		}
	}
	// The type of the frame at each position is that of its run; a range continues into
	// the next frame of its type.
	var rows []answerRow
	for len(pending) > 0 {
		k := ^uint64(0)
		for position := range pending {
			k = min(k, position)
		}
		segments := pending[k]
		delete(pending, k)
		kind := p.index.typeOf(k)
		item := p.index.itemOf(k)
		_, f, err := p.readCovered(item, kind)
		if err != nil {
			return nil, err
		}
		frame := t.graph.read(kind, f.Content, f.Payload.Decoded, true)
		if frame.failure != nil {
			return nil, rangeStop(RangePayload)
		}
		decoded := frame.rows
		if decoded == nil {
			return nil, rangeStop(RangePayload)
		}
		assigned := make(map[uint64]struct{})
		for _, s := range segments {
			count := uint64(len(decoded.rows))
			if s.firstRow >= count {
				return nil, rangeStop(RangeContradiction)
			}
			taken := min(s.remaining, count-s.firstRow)
			for row := s.firstRow; row < s.firstRow+taken; row++ {
				if _, twice := assigned[row]; twice {
					return nil, rangeStop(RangeContradiction)
				}
				assigned[row] = struct{}{}
			}
			if s.remaining > taken {
				next, ok := t.nextFrameOfType(k, kind)
				if !ok {
					return nil, rangeStop(RangeContradiction)
				}
				pending[next] = append(pending[next], segmentOfRange{0, s.remaining - taken})
			}
		}
		actual := make(map[uint64]struct{})
		for i, row := range decoded.rows {
			if t.inTarget(row) {
				actual[uint64(i)] = struct{}{}
			}
		}
		if len(actual) != len(assigned) {
			return nil, rangeStop(RangeContradiction)
		}
		for row := range actual {
			if _, ok := assigned[row]; !ok {
				return nil, rangeStop(RangeContradiction)
			}
		}
		saved := t.dictionary.next
		t.dictionary.next = t.idsBefore(k)
		for i, source := range decoded.rows {
			if _, ok := actual[uint64(i)]; !ok {
				continue
			}
			line, ok, _ := t.dictionary.row(source, idBound{}, false)
			if !ok {
				continue
			}
			rows = append(rows, answerRow{
				item:  AnswerItem{Position: uint64(item), Index: uint64(i), Value: t.valueOf(line)},
				line:  line,
				byRef: t.rowByReference(source),
			})
			rows[len(rows)-1].item.ByReference = rows[len(rows)-1].byRef
		}
		t.dictionary.next = saved
	}
	slices.SortStableFunc(rows, func(a, b answerRow) int {
		if a.item.Position != b.item.Position {
			return compareUints(a.item.Position, b.item.Position)
		}
		return compareUints(a.item.Index, b.item.Index)
	})
	return rows, nil
}

// nextFrameOfType is the next covered frame after position k whose type is kind.
func (t *targetState) nextFrameOfType(k, kind uint64) (uint64, bool) {
	c := t.p.index
	var start uint64
	for _, run := range c.runs {
		end := start + run.count
		if end > k+1 && run.frameType == kind {
			return max(start, k+1), true
		}
		start = end
	}
	return 0, false
}

// inTarget reports whether the row is a row of the target graph by its own graph.
func (t *targetState) inTarget(row sourceRow) bool {
	graph, named := row.graph, row.hasGraph
	if row.kind == rowEmptyGraph {
		graph, named = row.a, true
	}
	if t.p.query.Graph == nil {
		return !named
	}
	if !named {
		return false
	}
	want, ok := t.pool.lookup(poolTerm{kind: termIRI, text: *t.p.query.Graph})
	if !ok {
		return false
	}
	id, ok := t.dictionary.resolvedID(graph)
	return ok && id == want
}

// rowByReference reports whether the row names a term by reference, directly or inside
// a triple at any depth.
func (t *targetState) rowByReference(row sourceRow) bool {
	ids := []uint64{row.a}
	switch row.kind {
	case rowQuad, rowAnnotation:
		ids = append(ids, row.b, row.c)
	case rowReifierBinding:
		ids = append(ids, row.b)
	}
	if row.hasGraph {
		ids = append(ids, row.graph)
	}
	return slices.ContainsFunc(ids, t.byReference)
}

// applySuppression is step SUPPRESSION and ANSWER.
func (t *targetState) applySuppression(rows []answerRow) ([]AnswerItem, error) {
	p := t.p
	items := make([]AnswerItem, len(rows))
	for i, row := range rows {
		items[i] = row.item
	}
	if !p.query.Suppression {
		return items, nil
	}
	visible, hidden := ItemVisible, ItemHidden
	var frames []recordFrame
	var entries bool
	for _, k := range p.index.framesOfType(7) {
		item := p.index.itemOf(k)
		_, f, err := p.readCovered(item, 7)
		if err != nil {
			return nil, err
		}
		records, failure := decodeRecords(f.Content, f.Payload.Decoded, p.opener.Registry, true)
		if failure != nil {
			return nil, rangeStop(RangePayload)
		}
		frames = append(frames, recordFrame{
			location: recordLocation{0, item}, entries: records, termLimit: t.idsBefore(k + 1),
		})
		entries = entries || len(records) != 0
	}
	if !entries {
		for i := range items {
			items[i].Visibility = &visible
		}
		return items, nil
	}
	lines := make([]lineRow, len(rows))
	for i, row := range rows {
		lines[i] = row.line
	}
	scope := &recordScope{
		dictionaries: map[int]*termDictionary{0: t.dictionary},
		holders:      map[Digest][]int{}, blobs: map[blobRef]struct{}{},
		frames: map[Digest]struct{}{}, states: map[Digest]struct{}{}, commits: map[Digest]struct{}{},
	}
	fold := foldRecords(frames, scope, t.pool, lines, func(Digest) bool { return false }, false)
	if len(fold.suppression) == 0 {
		for i := range items {
			items[i].Visibility = &visible
		}
		return items, nil
	}
	byRef := slices.ContainsFunc(rows, func(r answerRow) bool { return r.byRef })
	for _, entry := range fold.suppression {
		byRef = byRef || t.entryByReference(entry, fold.ground)
	}
	if byRef {
		return nil, rangeStop(RangeValue)
	}
	for i, row := range rows {
		if _, hide := fold.hiddenLines[row.line]; hide {
			items[i].Visibility = &hidden
		} else {
			items[i].Visibility = &visible
		}
	}
	return items, nil
}

// entryByReference reports whether a suppression entry names a term by reference.
func (t *targetState) entryByReference(entry resolvedSuppression, ground []groundTerm) bool {
	leaves := append([]leafRef{}, entry.terms[:entry.termCount]...)
	if entry.hasGraph {
		leaves = append(leaves, entry.graph)
	}
	return slices.ContainsFunc(leaves, func(ref leafRef) bool { return t.leafByReference(ref, ground) })
}

func (t *targetState) leafByReference(ref leafRef, ground []groundTerm) bool {
	if !ref.ground {
		return t.poolByReference(ref.index)
	}
	term := ground[ref.index]
	return !term.blank && (t.leafByReference(term.subject, ground) || t.poolByReference(term.predicate) ||
		t.leafByReference(term.object, ground))
}

// poolByReference reports whether the term of the pool is, or contains, a term by
// reference.
func (t *targetState) poolByReference(id int) bool {
	term := t.pool.term(id)
	switch term.kind {
	case termTriple:
		return slices.ContainsFunc(term.parts[:], t.poolByReference)
	case termTypedLiteral, termLanguageLiteral:
		return t.referenced[id]
	}
	return false
}
