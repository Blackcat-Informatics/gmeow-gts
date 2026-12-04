// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/conversion_fold.py: the source fold of a
// first-generation file (P9 section 3.2) and the stops of its reading (P9 section 8).

const (
	sourceContext   = "gts2 source bytes"
	streamDigestIRI = "https://w3id.org/gts/stream#digest"
)

// ConversionReason is the reason of a conversion stop (P9 section 8).
type ConversionReason string

// The reasons of a conversion stop.
const (
	SourceDamaged          ConversionReason = "source_damaged"
	SourceNotDecodable     ConversionReason = "source_not_decodable"
	UnrepresentableTerm    ConversionReason = "unrepresentable_term"
	UnrepresentableFrame   ConversionReason = "unrepresentable_frame"
	SourceNotDeterministic ConversionReason = "source_not_deterministic"
	SourceExceedsCapacity  ConversionReason = "source_exceeds_capacity"
	ContentMismatch        ConversionReason = "content_mismatch"
)

// ConversionStop is the stopped outcome of a conversion: the reason and the byte offset of
// the item that the first stopping rule names (P9 section 8.1).
type ConversionStop struct {
	Reason ConversionReason
	Offset int
}

// stopReason is the conversion reason of an item rule (P9 section 8.2); rule 0 is the
// capacity.
func stopReason(rule int) ConversionReason {
	switch {
	case rule == 0:
		return SourceExceedsCapacity
	case rule <= 6:
		return SourceDamaged
	case rule <= 8:
		return SourceNotDecodable
	case rule <= 11:
		return UnrepresentableTerm
	}
	return UnrepresentableFrame
}

// foldedSource is the source fold of a first-generation file with the facts that the
// proof and the checks of the conversion need.
type foldedSource struct {
	digest     [32]byte
	segments   int
	signatures int
	pool       *termPool
	lines      *lineResult
	records    *recordFold
	blobs      *blobSet
	// declarations are the blob declarations of the fold.
	declarations []blobDeclaration
	values       []typedEntry
	vocabulary   int
	visibility   *sourceVisibility
}

// visibilityStop applies the comparison of the visibility once the candidate digests
// agree (P9 section 5.8).
func (f *foldedSource) visibilityStop() *ConversionStop {
	if f.visibility.agrees(f.lines.lines, f.records, f.vocabulary) {
		return nil
	}
	return &ConversionStop{UnrepresentableTerm, 0}
}

// layoutTrack follows the last footer and the first unannounced inline blob of a
// streamable segment.
type layoutTrack struct {
	headerOffset int
	previous     legacyValue
	announced    map[string]struct{}
	// unannounced is the first inline blob that no frame announced: the ordinal after
	// it and its offset.
	unannounced    [2]int
	hasUnannounced bool
	footerCount    int
	footerOffset   int
	footerValid    bool
	hasFooter      bool
	covered        int
	hasCovered     bool
}

func (l *layoutTrack) observe(item sourceItem, ordinal int, identifier legacyValue, rows []lineRow, pool *termPool) {
	previous := l.previous
	l.previous = identifier
	if !item.idHolds {
		return
	}
	offset := item.boundary.offset
	for _, row := range rows {
		if row.kind != rowQuad {
			continue
		}
		if predicate := pool.term(row.b); predicate.kind != termIRI || predicate.text != streamDigestIRI {
			continue
		}
		switch object := pool.term(row.c); object.kind {
		case termIRI, termTypedLiteral, termLanguageLiteral:
			l.announced[object.text] = struct{}{}
		}
	}
	if item.kind == "blob" && item.payload.kind == lvBytes && !l.hasUnannounced {
		sum := blake3.Sum256(item.payload.data)
		if _, seen := l.announced[digestText(sum[:])]; !seen {
			l.unannounced, l.hasUnannounced = [2]int{ordinal + 1, offset}, true
		}
	}
	if item.kind == "index" && (item.rule == ruleNone || item.rule == ruleIdentity) {
		fields := item.payload.fields()
		count, isCount := fields["count"].uint()
		head := fields["head"]
		if isCount && count < 1<<62 && head.isBytes32() {
			valid := count > 0 && int(count) == ordinal && previous.kind == lvBytes && bytes.Equal(head.data, previous.data)
			l.footerCount, l.footerOffset, l.footerValid, l.hasFooter = int(count), offset, valid, true
			if valid && l.hasUnannounced && l.unannounced[0] <= int(count) {
				l.covered, l.hasCovered = l.unannounced[1], true
			}
		}
	}
}

// failure is the offset at which the layout claim of the segment fails.
func (l *layoutTrack) failure(complete bool) (int, bool) {
	if !complete {
		return l.covered, l.hasCovered
	}
	if !l.hasFooter {
		return l.headerOffset, true
	}
	if l.hasUnannounced && l.unannounced[0] <= l.footerCount {
		return l.unannounced[1], true
	}
	if l.footerValid {
		return 0, false
	}
	return l.footerOffset, true
}

// sourceSegment is the state of the segment that is being read.
type sourceSegment struct {
	ordinal int
	node    int
	rdf     *conversionSegment
	layout  *layoutTrack
	// metadata keeps the keys of the segment's own meta in the order that they first
	// appeared, each with its last value and the offset of the item that gave it.
	metadataKeys   []string
	metadataValues map[string]legacyEntry
	metadataAt     map[string]int
	frameCount     int
}

// headerRule is the item rule that a header meets in the fields that conversion carries.
func headerRule(header legacyValue) int {
	fields := header.fields()
	catalog := fields["cat"]
	text := [2]legacyValue{legacyText("generic"), legacyText("")}
	if value, held := fields["prof"]; held {
		text[0] = value
	}
	if value, held := fields["layout"]; held {
		text[1] = value
	}
	carried := []legacyValue{fields["meta"], header.extensions(headerFieldSet), catalogExtensions(catalog)}
	for _, value := range text {
		if value.kind == lvInvalidText {
			return 9
		}
	}
	for _, value := range carried {
		if value.containsInvalidText() {
			return 9
		}
	}
	for _, value := range text {
		if value.kind != lvText {
			return 14
		}
	}
	return 0
}

// sourceFold folds the items of a source in order.
type sourceFold struct {
	pool         *termPool
	lines        *lineFold
	graph        *conversionGraph
	blobs        *conversionBlobs
	suppression  *conversionSuppression
	segment      *sourceSegment
	segments     int
	signatures   int
	stop         [2]int
	hasStop      bool
	blobOffsets  map[recordLocation]int
	rdfFrameKind map[string]struct{}
}

func newSourceFold() *sourceFold {
	pool := newTermPool()
	blobs := newConversionBlobs()
	return &sourceFold{
		pool: pool, lines: newLineFold(), graph: newConversionGraph(pool), blobs: blobs,
		suppression: newConversionSuppression(blobs), blobOffsets: make(map[recordLocation]int),
		rdfFrameKind: map[string]struct{}{"terms": {}, "quads": {}, "reifies": {}, "annot": {}, "snapshot": {}},
	}
}

// note records the lowest (offset, rule) of the stops of the read.
func (f *sourceFold) note(offset, rule int) {
	if !f.hasStop || offset < f.stop[0] || (offset == f.stop[0] && rule < f.stop[1]) {
		f.stop, f.hasStop = [2]int{offset, rule}, true
	}
}

func (f *sourceFold) finishSegment(complete bool) {
	segment := f.segment
	if segment == nil {
		return
	}
	if segment.layout != nil {
		if offset, failed := segment.layout.failure(complete); failed {
			f.note(offset, 3)
		}
	}
	if !complete {
		return
	}
	for _, key := range segment.metadataKeys {
		if segment.metadataValues[key].value.containsInvalidText() {
			f.note(segment.metadataAt[key], 9)
		}
	}
	if !f.hasStop {
		merged := legacyValue{kind: lvMap}
		for _, key := range segment.metadataKeys {
			merged.entries = append(merged.entries, legacyEntry{legacyText(key), segment.metadataValues[key].value})
		}
		f.graph.addSegmentMetadata(segment.node, merged)
	}
}

func (f *sourceFold) addHeader(item sourceItem) {
	f.finishSegment(true)
	fields := item.envelope.fields()
	offset := item.boundary.offset
	rule := headerRule(item.envelope)
	if item.rule == ruleHeader {
		rule = ruleHeader
	}
	if rule != 0 {
		f.note(offset, rule)
	}
	var layout *layoutTrack
	if fields["layout"].isText("streamable") && item.rule != ruleHeader {
		layout = &layoutTrack{headerOffset: offset, previous: fields["id"], announced: make(map[string]struct{})}
	}
	node := 0
	if rule == 0 {
		node = f.graph.addSegment(f.segments, item.envelope)
	}
	f.segment = &sourceSegment{
		ordinal: f.segments, node: node, layout: layout,
		rdf:            &conversionSegment{pool: f.pool, lines: f.lines, ordinal: f.segments},
		metadataValues: make(map[string]legacyEntry), metadataAt: make(map[string]int),
	}
	f.segments++
}

func (f *sourceFold) metadata(segment *sourceSegment, value legacyValue, offset int) {
	if value.kind != lvMap {
		f.note(offset, 14)
		return
	}
	for _, entry := range value.entries {
		if entry.key.kind != lvText {
			rule := 14
			if entry.key.kind == lvInvalidText {
				rule = 9
			}
			f.note(offset, rule)
			continue
		}
		key := string(entry.key.data)
		if _, seen := segment.metadataValues[key]; !seen {
			segment.metadataKeys = append(segment.metadataKeys, key)
		}
		segment.metadataValues[key] = entry
		segment.metadataAt[key] = offset
	}
}

// holdOnlyDigests registers the digests of an item whose content is not read.
func (f *sourceFold) holdOnlyDigests(item sourceItem, kind string) {
	switch kind {
	case "blob":
		f.blobs.holdDigest(item.envelope.fields()["pub"].fields()["digest"])
	case "snapshot":
		if entries := item.payload.fields()["blobs"]; entries.kind == lvMap {
			for _, entry := range entries.entries {
				f.blobs.holdDigest(entry.key)
			}
		}
	case "suppress":
		f.suppression.holdDigests(item.payload)
	}
}

func (f *sourceFold) addFrame(item sourceItem, segment *sourceSegment, kind string) {
	fields := item.envelope.fields()
	if _, signed := fields["sig"]; signed {
		f.signatures++
	}
	identifier := fields["id"]
	ordinal := segment.frameCount
	segment.frameCount++
	offset := item.boundary.offset
	location := recordLocation{segment.ordinal, ordinal}
	var rows []lineRow
	if !item.idHolds || item.rule == rulePayloadCodec || item.rule == ruleFrameType {
		f.holdOnlyDigests(item, kind)
	} else {
		if kind == "blob" || kind == "snapshot" {
			here := blobLocation{segment: segment.ordinal, position: ordinal}
			f.blobOffsets[location] = offset
			if kind == "blob" {
				f.blobs.addFrame(item.envelope, item.payload, here)
			} else {
				f.blobs.addSnapshot(item.payload, here)
			}
		}
		switch kind {
		case "meta":
			f.metadata(segment, item.payload, offset)
		case "snapshot":
			if meta, held := item.payload.fields()["meta"]; held {
				f.metadata(segment, meta, offset)
			}
		}
		var notes []termNote
		var failure *sourceError
		if _, rdf := f.rdfFrameKind[kind]; rdf {
			var contribution rdfContribution
			contribution, failure = segment.rdf.addFrame(kind, ordinal, item.payload, item.envelope)
			rows, notes = contribution.rows, contribution.notes
		} else if kind == "suppress" {
			failure = f.suppression.addDirective(segment.node, ordinal, segment.rdf, item.payload, item.envelope)
		}
		if failure != nil {
			f.note(offset, failure.rule)
		}
		f.graph.addFrame(segment.node, ordinal, kind, item.envelope, item.payload, notes)
		if f.graph.invalid {
			f.graph.invalid = false
			f.note(offset, 9)
		}
	}
	if identifier.kind == lvBytes {
		f.suppression.addFrame(identifier.data, location, rows)
	}
	if segment.layout != nil {
		segment.layout.observe(item, ordinal, identifier, rows, f.pool)
	}
}

func (f *sourceFold) blobFailure(failure *blobItemError) {
	where := recordLocation{failure.location.segment, failure.location.position}
	f.note(f.blobOffsets[where], failure.rule)
}

func (f *sourceFold) stopped() *ConversionStop {
	return &ConversionStop{stopReason(f.stop[1]), f.stop[0]}
}

// result is the folded source, or the stop of the first rule that the read met.
func (f *sourceFold) result(digest [32]byte, complete bool) (*foldedSource, *ConversionStop) {
	if !complete {
		if failure := f.blobs.stop; failure != nil {
			f.blobFailure(failure)
		}
		return nil, f.stopped()
	}
	binary, failure := f.blobs.project(f.graph)
	if failure != nil {
		f.blobFailure(failure)
		return nil, f.stopped()
	}
	if f.hasStop {
		return nil, f.stopped()
	}
	raw := f.lines.result()
	records := f.suppression.project(f.graph, raw.lines, binary)
	set := make(map[lineRow]struct{}, len(raw.lines)+len(f.graph.rows))
	for _, row := range raw.lines {
		set[row] = struct{}{}
	}
	for row := range f.graph.rows {
		set[row] = struct{}{}
	}
	lines := make([]lineRow, 0, len(set))
	for row := range set {
		lines = append(lines, row)
	}
	slices.SortFunc(lines, compareLineRows)
	values := make([]typedEntry, 0, len(f.graph.values))
	for ref, value := range f.graph.values {
		values = append(values, typedEntry{ref, value})
	}
	slices.SortFunc(values, func(a, b typedEntry) int { return a.ref - b.ref })
	return &foldedSource{
		digest: digest, segments: f.segments, signatures: f.signatures, pool: f.pool,
		lines:   &lineResult{lines: lines, set: set, heldRows: raw.heldRows, widthRefused: raw.widthRefused},
		records: records, blobs: makeBlobSet(binary.declarations), declarations: binary.declarations,
		values: values, vocabulary: f.graph.dataset,
		visibility: f.suppression.visibility(f.graph, raw.lines, binary),
	}, nil
}

func sourceDigest(data []byte) [32]byte {
	var digest [32]byte
	hasher := blake3.NewDeriveKey(sourceContext)
	_, _ = hasher.Write(data)
	hasher.Sum(digest[:0])
	return digest
}

// foldSource compares two source reads before it judges the ordered item observations
// (P9 section 8.3).
func foldSource(read func() []byte, capacity ReadCapacity) (*foldedSource, *ConversionStop, error) {
	first := read()
	digest := sourceDigest(first)
	second := read()
	if digest != sourceDigest(second) {
		return nil, &ConversionStop{SourceNotDeterministic, 0}, nil
	}
	// Equal byte strings have identical boundaries under the same deterministic
	// segmenter. Compare boundaries explicitly only if distinct inputs share a digest.
	if !bytes.Equal(first, second) && !sameSourceLayout(first, second) {
		return nil, &ConversionStop{SourceNotDeterministic, 0}, nil
	}
	fold := newSourceFold()
	complete := true
	err := readSourceItems(second, capacity, func(item sourceItem) {
		offset := item.boundary.offset
		if item.exceedsCapacity {
			fold.note(offset, 0)
			complete = false
			return
		}
		if item.rule != ruleNone {
			fold.note(offset, item.rule)
		}
		if item.header {
			fold.addHeader(item)
		} else if item.hasKind && fold.segment != nil {
			fold.addFrame(item, fold.segment, item.kind)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	fold.finishSegment(complete)
	result, stop := fold.result(digest, complete)
	return result, stop, nil
}

// sameSourceLayout compares the item counts and extents of the two reads without
// retaining a boundary list. A terminal framing error still counts as one item.
func sameSourceLayout(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	for offset := 0; offset < len(first); {
		size := uint64(len(first) - offset)
		left, right := sourceBoundaryAt(first, offset, size), sourceBoundaryAt(second, offset, size)
		if left.end != right.end {
			return false
		}
		offset = left.end
	}
	return true
}
