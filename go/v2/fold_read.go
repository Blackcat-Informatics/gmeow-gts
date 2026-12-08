// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"slices"
)

// This file ports the whole-file content read of python/src/gts/v2/content.py
// (`_read_content_raising`, `_fold_graph`): the content of every readable segment in
// file order, the blob fold of each, the graph states a binding can name, and the fold
// of the file.

// statePrefix is the prefix of a run of segments that ends at a valid commit, the
// candidate of a graph state (P3 section 6).
type statePrefix struct {
	firstSegment int
	commit       recordLocation
}

// includes reports whether the frame at position of segment is within the prefix.
func (p statePrefix) includes(segment, position int) bool {
	return p.firstSegment <= segment && segment < p.commit.segment ||
		segment == p.commit.segment && position <= p.commit.position
}

func (p statePrefix) boundary() [2]int { return [2]int{p.commit.segment, p.commit.position} }

// segmentGraph is the graph frames of one segment of a fold.
type segmentGraph struct {
	ordinal int
	frames  []graphAt
}

// graphResult is the fold of the graph frames of a set of segments: the term pool, the
// dictionary of each segment, the union of the lines, the typed values that terms
// resolved and the count of each predicate over the accepted quads.
type graphResult struct {
	pool         *termPool
	dictionaries map[int]*termDictionary
	lines        *lineResult
	values       []typedEntry
	predicates   []predicateCount
}

// predicateCount is the number of accepted quads of a predicate.
type predicateCount struct {
	predicate uint64
	count     uint64
}

// contentFold is a fold of a file, of a segment or of a graph state: the graph, the
// blob set, the records and the declarations of its blobs.
type contentFold struct {
	graph        *graphResult
	blobs        *blobSet
	records      *recordFold
	declarations []blobDeclaration
	// size is the size of the fold as read, and labelled its labelled set; a fold whose
	// labelling is refused has no labelled set and states the reason.
	size     uint64
	labelled *labelledSet
	refusal  FindingReason
	// findings are the findings that belong to an own fold of a segment: those of its
	// graph frames when the segment claims a canonical form, those of the content read
	// of the segment and those of its records.
	findings []contentFinding
}

// graphState is a graph state that a binding names: the identifier of the commit
// frame that ends it, its location, the first segment of its run and its fold.
type graphState struct {
	identifier   Digest
	commit       recordLocation
	firstSegment int
	fold         *contentFold
}

// candidate is a valid commit whose payload verified: a graph state can end there.
type candidate struct {
	position   int
	identifier Digest
}

// contentRead is the content of a read: what the fold of each readable segment and of
// the file gives.
type contentRead struct {
	findings []contentFinding
	// segments holds the content of each segment whose opener is readable.
	segments map[int]*segmentContent
	// blobs holds the blob fold of each such segment.
	blobs map[int]*blobSegment
	// lastCommits holds the position of the last valid commit of each segment that has
	// one.
	lastCommits map[int]int
	// file is the fold of the file, or nil when the read has no segment or stopped at
	// the item limit.
	file *contentFold
	// own holds the own fold of each segment whose labelled set is built: a segment
	// whose size is admitted, or one that claims a canonical form.
	own map[int]*contentFold
	// states are the graph states that a binding named and the file holds.
	states []graphState
	// byPlace indexes the findings by segment and position, made on first use.
	byPlace map[[2]int][]Finding
	// formed, rebuilt and weight are the total formed length, the total rebuilt length
	// and the total labelled weight that the folds of the read used.
	formed, rebuilt, weight uint64
}

// placed indexes the findings by segment (-1 for the file) and position (-1 for none).
func (c *contentRead) placed() map[[2]int][]Finding {
	if c.byPlace == nil {
		c.byPlace = make(map[[2]int][]Finding, len(c.findings))
		for _, found := range c.findings {
			key := [2]int{found.segment, -1}
			if found.Position != nil {
				key[1] = int(*found.Position)
			}
			c.byPlace[key] = append(c.byPlace[key], found.Finding)
		}
	}
	return c.byPlace
}

// describe gives the findings of the content fold what their step of P2 section 5.2
// states beyond the position: the bytes of the item at the position of a malformed
// value, a damaged blob or a refused total, and the frame type that a finding about an unsupported
// or unknown frame type names (python/src/gts/v2/findings.py, `finding_record`).
func (b *resultBuild) describe(findings []contentFinding) {
	for index := range findings {
		found := &findings[index]
		if found.segment < 0 || found.Position == nil {
			continue
		}
		found.describeItem(b.wire.Segments[found.segment].Items[*found.Position])
	}
}

func (found *contentFinding) describeItem(item Item) {
	itemTotal := found.Code == FindingMalformedValue || found.Code == FindingDamagedFrame ||
		found.Code == FindingExceedsCapacity && (found.Reason == ReasonTotalFormed || found.Reason == ReasonTotalRebuilt)
	if itemTotal && found.Offset == nil {
		found.Offset, found.Length = uintPointer(uint64(item.Offset)), uintPointer(uint64(item.End-item.Offset))
	}
	if found.Subject == nil && (found.Code == FindingUnsupportedCritical ||
		found.Code == FindingUnknownEnumerationValue && found.Reason == ReasonUnknownFrameType) {
		if kind := item.frameType(); kind != nil && item.Frame != nil {
			found.Subject = &Subject{Kind: SubjectFrameType, Value: *kind}
		}
	}
}

// scanCommits finds the last valid commit of a segment and the commits that can end a
// graph state (python/src/gts/v2/content.py, `_commits`).
func (b *resultBuild) scanCommits(ordinal int) (last int, candidates []candidate) {
	s := b.wire.Segments[ordinal]
	var prefix prefixRange
	prefix.push(*s.Opener.ID)
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		if frame.Type == commitType && envelopeHolds(frame) && frame.contentWithinCapacity {
			check := prefix.checkCommit(item.Offset, frame.Content)
			if !check.CountMismatch && !check.RootMismatch && frame.Link != Broken {
				last = position
				if frame.Payload.State == Verified {
					candidates = append(candidates, candidate{position, *frame.EffectiveID})
				}
			}
		}
		if frame.EffectiveID != nil {
			prefix.push(*frame.EffectiveID)
		}
	}
	return last, candidates
}

// readContent folds the content of every readable segment, then of the file.
func (b *resultBuild) readContent() error {
	wire := b.wire
	out := &contentRead{
		segments: make(map[int]*segmentContent), blobs: make(map[int]*blobSegment),
		lastCommits: make(map[int]int), own: make(map[int]*contentFold),
	}
	b.content = out
	formed := &formedBudget{limit: b.capacity.FormedBytesPerRead}
	reader := &contentReader{
		build: b, content: out, blobRead: newBlobRead(b.capacity.RebuiltBytesPerRead),
		cache: make(map[valueRef][]byte),
		labelling: &labellingBudget{
			labelledLines: b.capacity.LabelledLines, labelledBytes: b.capacity.LabelledBytesPerRead,
		},
	}
	candidateStates := make(map[Digest][]statePrefix)
	runIsUsable := false
	runStarts := b.runStarts()
	for ordinal, s := range wire.Segments {
		if s.headerOutcome() != openerReadable {
			continue
		}
		findingsAt := len(out.findings)
		last, candidates := b.scanCommits(ordinal)
		if last != 0 {
			out.lastCommits[ordinal] = last
		}
		// An honoured hostile mark of the scope that the segment opens judges its terms
		// frames and declarations against the totals of its limits (P7 section 2.1).
		if s.scope != nil {
			limits := b.inputs.Marks
			formed.scope = &formedBudget{limit: limits.FormedBytesPerRead}
			reader.blobRead.budget.scope = &rebuildBudget{limit: limits.RebuiltBytesPerRead}
		}
		// A read with the access forward does not end the rule after a broken link at a
		// valid commit (P3-117).
		endsBrokenLink := last
		if b.capacity.Access == AccessForward {
			endsBrokenLink = 0
		}
		content, err := b.readSegmentContent(ordinal, formed, endsBrokenLink, &out.findings)
		if err != nil {
			return err
		}
		b.judgeMemberIndexes(ordinal, content, &out.findings)
		out.segments[ordinal] = content
		runStart := runStarts[ordinal]
		switch {
		case runStart == ordinal:
			runIsUsable = true
		case runStart < 0:
			runIsUsable = false
		}
		if runIsUsable {
			for _, c := range candidates {
				if content.firstIneligible >= 0 && c.position >= content.firstIneligible {
					break
				}
				candidateStates[c.identifier] = append(candidateStates[c.identifier],
					statePrefix{runStart, recordLocation{ordinal, c.position}})
			}
			runIsUsable = content.firstIneligible < 0
		}
		opened := b.openedSealed(ordinal)
		sealed := make(map[int]struct{}, len(opened.inner))
		for position := range opened.inner {
			sealed[position] = struct{}{}
		}
		rebuilt := reader.blobRead.foldSegment(ordinal, content.blobs, s.Opener.HashAlgorithm, sealed)
		formed.scope, reader.blobRead.budget.scope = nil, nil
		out.blobs[ordinal] = rebuilt
		for _, note := range rebuilt.findings {
			found := contentFinding{ordinal, Finding{
				Code: note.code, Reason: note.reason, Position: uintPointer(uint64(note.location.position)),
			}}
			if note.hasCount {
				found.Count = uintPointer(note.count)
			}
			out.findings = append(out.findings, found)
		}
		if b.suppressedFold() == 0 {
			if !b.work.boundary() {
				return b.work.stopped
			}
			if err := reader.ownFold(ordinal, findingsAt); err != nil {
				return err
			}
			b.labels.own[ordinal], err = b.labelContent(out.own[ordinal], ordinal, StageOwnFoldLabelling)
			if err != nil {
				return err
			}
		}
	}
	out.formed, out.rebuilt, out.weight = formed.used, reader.blobRead.budget.total, reader.labelling.usedWeight
	if len(wire.Segments) == 0 || b.suppressedFold() != 0 {
		return nil
	}
	if err := reader.foldFile(candidateStates); err != nil {
		return err
	}
	out.formed, out.rebuilt, out.weight = formed.used, reader.blobRead.budget.total, reader.labelling.usedWeight
	return nil
}

// runStarts is the first file ordinal of the run of each segment, or -1 when the run is
// not defined (python/src/gts/v2/lineage.py, `check_lineages`).
func (b *resultBuild) runStarts() []int {
	starts := make([]int, len(b.wire.Segments))
	for ordinal, s := range b.wire.Segments {
		starts[ordinal] = -1
		if s.headerOutcome() != openerReadable {
			continue
		}
		switch {
		case s.Items[0].Kind == ResyncItem || s.Opener.Lineage == nil:
			starts[ordinal] = ordinal
		case b.wire.Lineage(ordinal).Checked:
			starts[ordinal] = starts[ordinal-1]
		}
	}
	return starts
}

// contentReader holds what the folds of one read share: the rebuilds of the blob frames
// and the octets of the values that they rebuilt.
type contentReader struct {
	build    *resultBuild
	content  *contentRead
	blobRead *blobRead
	cache    map[valueRef][]byte
	// labelling keeps the labelled weight of the read across its folds.
	labelling *labellingBudget
}

// valueReference is the value reference of a term, when it has one.
func valueReference(term wireTerm) (valueRef, bool) {
	if term.kind == 5 || term.kind == 7 {
		return term.ref, true
	}
	return valueRef{}, false
}

// valuesAt reads the values that the terms of a frame refer to, as the blob frames
// before the frame declare them: the octets of a rebuilt value, a bare declaration of
// one that is declared and not rebuilt, and the set of values whose rebuild was
// refused.
func (r *contentReader) valuesAt(event graphAt, segment int, state *stateValueScope, own bool) (map[valueRef]valueOctets, map[valueRef]struct{}) {
	values := make(map[valueRef]valueOctets)
	refused := make(map[valueRef]struct{})
	batch := event.frame.terms
	if batch == nil {
		return values, refused
	}
	firstSegment := 0
	if own {
		firstSegment = segment
	}
	seen := make(map[valueRef]struct{})
	for _, term := range batch.terms {
		value, ok := valueReference(term)
		if !ok {
			continue
		}
		if _, done := seen[value]; done {
			continue
		}
		seen[value] = struct{}{}
		selected := r.blobRead.valueBefore(value.digest, value.length, segment, event.position, firstSegment, state)
		if selected.refused {
			refused[value] = struct{}{}
		}
		if r.build.capacity.Access == AccessForward && (selected.rebuilt != nil || selected.declared) {
			// A forward read rebuilds no value: a term whose pair a declaration before its
			// frame provides is named by that pair (P7 section 3.8, by_reference).
			values[value] = valueOctets{data: fmt.Appendf(nil, "%x/%d", value.digest, value.length), rebuilt: true}
			continue
		}
		switch {
		case selected.rebuilt != nil:
			octets, cached := r.cache[value]
			if !cached {
				octets = selected.rebuilt.bytes()
				r.cache[value] = octets
			}
			values[value] = valueOctets{data: octets, rebuilt: true}
		case selected.declared:
			values[value] = valueOctets{}
		}
	}
	return values, refused
}

// foldGraph folds the graph frames of the segments in order. With a prefix it folds
// the graph state that the prefix ends and returns nil when a refused value left a
// term unresolved; with findings it records the findings of the rows and terms; own
// folds one segment under its own term identifiers.
func (r *contentReader) foldGraph(graphs []segmentGraph, findings *[]contentFinding, prefix *statePrefix, own bool) *graphResult {
	pool := newTermPool()
	lines := newLineFold()
	result := &graphResult{pool: pool, dictionaries: make(map[int]*termDictionary)}
	occurrences := make(map[uint64]uint64)
	missing := make(map[valueRef]struct{})
	var state *stateValueScope
	if prefix != nil {
		state = &stateValueScope{
			firstSegment: prefix.firstSegment, commit: prefix.boundary(),
			firstRefused: make(map[valueKey]*blobLocation),
		}
	}
	for _, graph := range graphs {
		segment := graph.ordinal
		fold := newGraphFold(pool, segment, lines)
		if own {
			fold = newGraphFold(pool, 0, lines)
		}
		result.dictionaries[segment] = fold.dictionary
		for _, event := range graph.frames {
			if prefix != nil && !prefix.includes(segment, event.position) {
				break
			}
			values, refused := r.valuesAt(event, segment, state, own)
			terms, rows := fold.add(event.frame, values, event.inDoubt, event.hiddenBefore)

			if terms == nil && rows == nil {
				continue
			}
			found := termFindings(0)
			switch {
			case terms != nil:
				found = terms.findings
			default:
				found = rows.findings
			}
			if prefix == nil && findings != nil {
				for _, code := range found.codes() {
					*findings = append(*findings, r.build.frameFinding(segment, event.position, code, 0))
				}
			}
			if rows != nil {
				for _, row := range rows.accepted {
					if row.kind == rowQuad {
						occurrences[row.b]++
					}
				}
				continue
			}
			result.values = append(result.values, terms.values...)
			if prefix != nil {
				batch := event.frame.terms
				for index, term := range batch.terms {
					value, ok := valueReference(term)
					if _, isRefused := refused[value]; !ok || !isRefused {
						continue
					}
					if _, resolved := fold.dictionary.resolvedID(batch.idBase + uint64(index)); !resolved {
						return nil
					}
				}
				continue
			}
			if findings == nil {
				continue
			}
			if terms.orderHolds != nil && !*terms.orderHolds {
				*findings = append(*findings, r.build.frameFinding(segment, event.position, FindingDeclaredOrderViolated, 0))
			}
			for _, value := range terms.missing {
				if _, done := missing[value]; !done {
					missing[value] = struct{}{}
					*findings = append(*findings, r.build.frameFinding(segment, event.position, FindingMissingDependency, ReasonValue))
				}
			}
		}
	}
	result.lines = lines.result()
	for predicate, count := range occurrences {
		result.predicates = append(result.predicates, predicateCount{predicate, count})
	}
	slices.SortFunc(result.predicates, func(a, b predicateCount) int { return compareUints(a.predicate, b.predicate) })
	return result
}

// recordScope is the scope that the records of a fold refer to, for the segments whose
// dictionaries are given; with a prefix only the frames of the prefix count.
func (r *contentReader) recordScope(dictionaries map[int]*termDictionary, blobs *blobSet, prefix *statePrefix) *recordScope {
	scope := &recordScope{
		dictionaries: dictionaries,
		holders:      make(map[Digest][]int),
		blobs:        make(map[blobRef]struct{}, len(blobs.entries)),
		frames:       make(map[Digest]struct{}),
		states:       make(map[Digest]struct{}),
		commits:      make(map[Digest]struct{}),
	}
	for _, entry := range blobs.entries {
		scope.blobs[entry.name] = struct{}{}
	}
	ordinals := make([]int, 0, len(dictionaries))
	for ordinal := range dictionaries {
		ordinals = append(ordinals, ordinal)
	}
	slices.Sort(ordinals)
	for _, ordinal := range ordinals {
		for position, item := range r.build.wire.Segments[ordinal].Items {
			frame := item.Frame
			if frame == nil {
				continue
			}
			if prefix != nil && !prefix.includes(ordinal, position) {
				break
			}
			if frame.EffectiveID == nil {
				continue
			}
			identifier := *frame.EffectiveID
			scope.frames[identifier] = struct{}{}
			if r.build.kindOfFrame(item) == commitType {
				scope.commits[identifier] = struct{}{}
			}
			if frame.Link != Broken {
				owners := scope.holders[identifier]
				if len(owners) < 2 && (len(owners) == 0 || owners[len(owners)-1] != ordinal) {
					scope.holders[identifier] = append(owners, ordinal)
				}
			}
		}
	}
	return scope
}

// kindOfFrame is the frame type that the envelope of a frame item states, or 0.
func (b *resultBuild) kindOfFrame(item Item) uint64 {
	if value := item.frameType(); value != nil {
		return *value
	}
	return 0
}

// foldFile folds the graph, the blobs and the records of every readable segment.
func (r *contentReader) foldFile(candidateStates map[Digest][]statePrefix) error {
	out := r.content
	ordinals := make([]int, 0, len(out.segments))
	for ordinal := range out.segments {
		ordinals = append(ordinals, ordinal)
	}
	slices.Sort(ordinals)
	graphs := make([]segmentGraph, 0, len(ordinals))
	var declarations []blobDeclaration
	var records []recordFrame
	for _, ordinal := range ordinals {
		graphs = append(graphs, segmentGraph{ordinal, out.segments[ordinal].graph})
		declarations = append(declarations, out.blobs[ordinal].declarations...)
		records = append(records, out.segments[ordinal].records...)
	}
	size := foldedSize(graphs, records, len(declarations))
	admitted := r.labelling.admitsSize(size)
	if !admitted {
		out.findings = append(out.findings, fileFinding(FindingLabellingRefused, ReasonRefusalSize))
	}
	graph := r.foldGraph(graphs, &out.findings, nil, false)
	blobs := makeBlobSet(declarations)
	for _, location := range blobs.lengthConflicts {
		out.findings = append(out.findings, r.build.frameFinding(location.segment, location.position, FindingConflictingDeclaration, 0))
	}
	states := make(map[Digest]*graphState)
	var order []Digest
	resolveState := func(identifier Digest) bool {
		if known, done := states[identifier]; done {
			return known != nil
		}
		for _, prefix := range candidateStates[identifier] {
			if state := r.foldState(identifier, prefix); state != nil {
				states[identifier] = state
				order = append(order, identifier)
				return true
			}
		}
		states[identifier] = nil
		return false
	}
	folded := foldRecords(records, r.recordScope(graph.dictionaries, blobs, nil), graph.pool, graph.lines.lines, resolveState, true)
	for _, note := range folded.findings {
		out.findings = append(out.findings, r.build.frameFinding(note.location.segment, note.location.position, note.code, note.reason))
	}
	out.file = &contentFold{graph: graph, blobs: blobs, records: folded, declarations: declarations, size: size}
	for _, identifier := range order {
		out.states = append(out.states, *states[identifier])
	}
	if admitted {
		return r.label(out.file, -1)
	}
	return nil
}

// foldState folds the graph state that the prefix ends, or returns nil when a refused
// value leaves the state without a term that it needs.
func (r *contentReader) foldState(identifier Digest, prefix statePrefix) *graphState {
	out := r.content
	var graphs []segmentGraph
	var declarations []blobDeclaration
	var records []recordFrame
	for ordinal := prefix.firstSegment; ordinal <= prefix.commit.segment; ordinal++ {
		graphs = append(graphs, segmentGraph{ordinal, out.segments[ordinal].graph})
	}
	graph := r.foldGraph(graphs, nil, &prefix, false)
	if graph == nil {
		return nil
	}
	for ordinal := prefix.firstSegment; ordinal <= prefix.commit.segment; ordinal++ {
		if rebuilt := out.blobs[ordinal]; rebuilt != nil {
			for _, declaration := range rebuilt.declarations {
				if prefix.includes(ordinal, declaration.location.position) {
					declarations = append(declarations, r.blobRead.stateDeclaration(declaration, prefix.boundary()))
				}
			}
		}
		for _, record := range out.segments[ordinal].records {
			if prefix.includes(ordinal, record.location.position) {
				records = append(records, record)
			}
		}
	}
	blobs := makeBlobSet(declarations)
	folded := foldRecords(records, r.recordScope(graph.dictionaries, blobs, &prefix), graph.pool, graph.lines.lines, nil, false)
	return &graphState{
		identifier: identifier, commit: prefix.commit, firstSegment: prefix.firstSegment,
		fold: &contentFold{graph: graph, blobs: blobs, records: folded, declarations: declarations},
	}
}

// fileFinding is a finding of the file with no position.
func fileFinding(code FindingCode, reason FindingReason) contentFinding {
	return contentFinding{-1, Finding{Code: code, Reason: reason}}
}

// label builds the labelled set of a fold whose size is admitted and states the refusal
// of a fold that it refuses, in the findings of segment (-1 for the file).
func (r *contentReader) label(fold *contentFold, segment int) error {
	var err error
	fold.labelled, fold.refusal, err = r.labelling.labelledSetOf(fold, fold.size)
	if fold.refusal != 0 {
		r.content.findings = append(r.content.findings, contentFinding{segment, Finding{
			Code: FindingLabellingRefused, Reason: fold.refusal,
		}})
	}
	return err
}

// ownFold folds the content of segment ordinal alone, as the segment would stand in a
// file of its own, and builds its labelled set (python/src/gts/v2/content.py,
// `_own_labelling`). findingsAt is the number of findings of the content read before
// the segment.
func (r *contentReader) ownFold(ordinal, findingsAt int) error {
	out := r.content
	content, rebuilt := out.segments[ordinal], out.blobs[ordinal]
	claimed := canonicalClaimed(r.build.wire.Segments[ordinal])
	graphs := []segmentGraph{{ordinal, content.graph}}
	size := foldedSize(graphs, content.records, len(rebuilt.declarations))
	admitted := r.labelling.admitsSize(size)
	if !admitted {
		out.findings = append(out.findings, contentFinding{ordinal, Finding{
			Code: FindingLabellingRefused, Reason: ReasonRefusalSize,
		}})
		if !claimed {
			return nil
		}
	}
	var own []contentFinding
	var collect *[]contentFinding
	if claimed {
		collect = &own
	}
	graph := r.foldGraph(graphs, collect, nil, true)
	blobs := makeBlobSet(rebuilt.declarations)
	records := foldRecords(content.records, r.recordScope(graph.dictionaries, blobs, nil), graph.pool, graph.lines.lines, nil, false)
	fold := &contentFold{graph: graph, blobs: blobs, records: records, declarations: rebuilt.declarations, size: size}
	if admitted {
		if err := r.label(fold, ordinal); err != nil {
			return err
		}
	}
	if claimed {
		own = append(own, out.findings[findingsAt:]...)
		for _, note := range records.findings {
			own = append(own, r.build.frameFinding(ordinal, note.location.position, note.code, note.reason))
		}
		fold.findings = own
	}
	out.own[ordinal] = fold
	return nil
}
