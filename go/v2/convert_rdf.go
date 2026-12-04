// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file ports python/src/gts/v2/conversion_rdf.py and _conversion_fields.py: the
// mapping of the terms, rows and snapshot dictionaries of a first-generation file to the
// terms and lines of a second-generation fold (P9 sections 5.2 to 5.5).

const (
	xsdString   = "http://www.w3.org/2001/XMLSchema#string"
	rdfSyntaxNS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
)

// sourceError is a P9 item rule that a field of a source item meets (python
// `RdfSourceError`, `SuppressionSourceError` and `BlobSourceError`).
type sourceError struct{ rule int }

func (e *sourceError) Error() string { return "the source meets a P9 item rule" }

// termNote is the keys of a source term that the image does not use, carried beside the
// term (P9 section 5.2).
type termNote struct {
	index, term int
	keys        legacyValue
}

// rdfContribution is what a frame contributes: its rows and the notes of its terms.
type rdfContribution struct {
	rows  []lineRow
	notes []termNote
}

var frameFieldSet = map[string]struct{}{"t": {}, "d": {}, "id": {}, "prev": {}, "x": {}, "sig": {}, "to": {}, "pub": {}}

var payloadFieldSets = map[string]map[string]struct{}{
	"snapshot": {"terms": {}, "quads": {}, "reifies": {}, "annot": {}, "blobs": {}, "meta": {}},
	"index":    {"count": {}, "head": {}, "off": {}, "ti": {}, "dict": {}, "mmr": {}},
}

// frameValue is a named frame field that the image carries as a generic value.
type frameValue struct {
	key   string
	value legacyValue
}

// frameValues returns the P9 frame fields represented by the generic value mapping
// (python `frame_values`).
func frameValues(frameType string, envelope, payload legacyValue) []frameValue {
	var values []frameValue
	for _, entry := range envelope.entries {
		if entry.key.kind != lvText {
			continue
		}
		if key := string(entry.key.data); key == "to" || (key == "pub" && frameType != "blob") {
			values = append(values, frameValue{key, entry.value})
		}
	}
	if extras := envelope.extensions(frameFieldSet); len(extras.entries) != 0 {
		values = append(values, frameValue{"extension", extras})
	}
	if fields, held := payloadFieldSets[frameType]; held && payload.kind == lvMap {
		if extras := payload.extensions(fields); len(extras.entries) != 0 {
			values = append(values, frameValue{"payloadExtension", extras})
		}
	}
	return values
}

// anyInvalidText reports whether a frame value holds invalid UTF-8.
func anyInvalidText(values []frameValue) bool {
	for _, value := range values {
		if value.value.containsInvalidText() {
			return true
		}
	}
	return false
}

// idOf is an integer that a source field states as an identifier: ok is false for a
// field that is no integer, and in is false for a negative integer or one beyond any
// identifier.
func idOf(value legacyValue) (id int, ok, in bool) {
	if value.kind != lvInt {
		return 0, false, false
	}
	if value.neg || value.mag >= 1<<62 {
		return 0, true, false
	}
	return int(value.mag), true, true
}

// termReferences are the identifiers that a source term names (python
// `_term_reference_values`).
func termReferences(fields map[string]legacyValue) []legacyValue {
	kind, isInt := fields["k"].uint()
	if isInt && kind == 1 {
		if datatype, held := fields["dt"]; held {
			return []legacyValue{datatype}
		}
	}
	if triple := fields["tt"]; isInt && kind == 3 && triple.kind == lvArray {
		return triple.items
	}
	return nil
}

func sourceText(value legacyValue) (string, *sourceError) {
	if value.kind != lvText {
		return "", &sourceError{9}
	}
	return string(value.data), nil
}

var termFieldSets = [4]map[string]struct{}{
	{"k": {}, "v": {}},
	{"k": {}, "v": {}, "l": {}, "dt": {}, "dir": {}},
	{"k": {}, "v": {}},
	{"k": {}, "tt": {}},
}

type rowKindName struct {
	name  string
	width int
}

var rowKindNames = [...]rowKindName{{"quads", 3}, {"reifies", 4}, {"annot", 3}}

// blankLabel is the label of a source blank node: its scope and its name, the text of the
// source or the position of an anonymous node (python `_blank_label`).
func blankLabel(value legacyValue, anonymous int, snapshot *int) ([]byte, *sourceError) {
	scope := encArray(encUint(1))
	if snapshot != nil {
		scope = encArray(encUint(2), encUint(uint64(*snapshot)))
	}
	var label []byte
	if value.kind == lvInvalidText {
		label = value.data
	} else {
		text, err := sourceText(value)
		if err != nil {
			return nil, err
		}
		label = []byte(text)
	}
	name := encArray(encUint(1), encUint(uint64(anonymous)))
	if len(label) != 0 {
		name = encArray(encUint(2), encBytes(label))
	}
	return encArray(scope, name), nil
}

// rowGroup is the rows of one kind that a frame carries.
type rowGroup struct {
	kind  int
	value legacyValue
}

// rdfInput is the terms and the row groups of a frame (python `_rows_input`).
func rdfInput(frameType string, payload legacyValue) (terms legacyValue, groups []rowGroup, err *sourceError) {
	switch frameType {
	case "snapshot":
		if payload.kind != lvMap {
			return legacyValue{}, nil, &sourceError{8}
		}
		fields := payload.fields()
		terms = fields["terms"]
		if _, held := fields["terms"]; !held {
			terms = legacyValue{kind: lvArray}
		}
		for index, named := range rowKindNames {
			if group, held := fields[named.name]; held {
				groups = append(groups, rowGroup{index, group})
			}
		}
		return terms, groups, nil
	case "terms":
		return payload, nil, nil
	}
	for index, named := range rowKindNames {
		if named.name == frameType {
			return legacyValue{kind: lvArray}, []rowGroup{{index, payload}}, nil
		}
	}
	return legacyValue{kind: lvArray}, nil, nil
}

// referenceCheck judges the references of a frame before the later rules over any field
// of the same item (python `_reference_check`).
func referenceCheck(terms legacyValue, groups []rowGroup, defined int, snapshot bool) *sourceError {
	shift := defined
	if snapshot {
		shift = 0
	}
	if terms.kind == lvArray {
		for index, term := range terms.items {
			for _, ref := range termReferences(term.fields()) {
				if id, isInt, in := idOf(ref); isInt && (!in || id >= shift+index) {
					return &sourceError{5}
				}
			}
		}
	}
	available := shift
	if snapshot && terms.kind == lvArray {
		available = len(terms.items)
	}
	for _, group := range groups {
		if group.value.kind != lvArray {
			continue
		}
		for _, row := range group.value.items {
			if row.kind != lvArray {
				continue
			}
			for _, ref := range row.items[:min(len(row.items), rowKindNames[group.kind].width+1)] {
				if id, isInt, in := idOf(ref); isInt && (!in || id >= available) {
					return &sourceError{5}
				}
			}
		}
	}
	return nil
}

// conversionSegment resolves the source identifiers of one segment into a common term
// pool and line fold (python `ConversionSegment`).
type conversionSegment struct {
	pool    *termPool
	lines   *lineFold
	ordinal int
	refs    []int
}

// term resolves an identifier that an accepted source frame defined.
func (s *conversionSegment) term(id int) (int, *sourceError) {
	if id < 0 || id >= len(s.refs) {
		return 0, &sourceError{5}
	}
	return s.refs[id], nil
}

func (s *conversionSegment) ref(id int, pending []int) int {
	if existing := len(s.refs); id >= existing {
		return pending[id-existing]
	}
	return s.refs[id]
}

func (s *conversionSegment) literal(fields map[string]legacyValue, base int, pending []int) (poolTerm, *sourceError) {
	lexical, err := sourceText(fields["v"])
	if err != nil {
		return poolTerm{}, err
	}
	datatype := ""
	if reference, held := fields["dt"]; held {
		id, isInt, _ := idOf(reference)
		if !isInt {
			return poolTerm{}, &sourceError{9}
		}
		target := s.pool.term(s.ref(base+id, pending))
		if target.kind != termIRI {
			return poolTerm{}, &sourceError{9}
		}
		datatype = target.text
	}
	language, hasLanguage := fields["l"]
	if !hasLanguage {
		if _, hasDirection := fields["dir"]; hasDirection {
			return poolTerm{}, &sourceError{9}
		}
		if datatype == "" {
			datatype = xsdString
		}
		return poolTerm{kind: termTypedLiteral, text: lexical, aux: datatype}, nil
	}
	tag, err := sourceText(language)
	if err != nil {
		return poolTerm{}, err
	}
	var direction uint8
	if value, held := fields["dir"]; held {
		switch {
		case value.isText("ltr"):
			direction = 1
		case value.isText("rtl"):
			direction = 2
		default:
			return poolTerm{}, &sourceError{9}
		}
	}
	if datatype != "" && datatype != langStringDatatype(direction) {
		return poolTerm{}, &sourceError{9}
	}
	return poolTerm{kind: termLanguageLiteral, text: lexical, aux: tag, direction: direction}, nil
}

func (s *conversionSegment) mapTerm(fields map[string]legacyValue, kind uint64, pending []int, snapshot *int) (poolTerm, *sourceError) {
	base := 0
	if snapshot != nil {
		base = len(s.refs)
	}
	switch kind {
	case 0:
		text, err := sourceText(fields["v"])
		return poolTerm{kind: termIRI, text: text}, err
	case 1:
		return s.literal(fields, base, pending)
	case 2:
		value, held := fields["v"]
		if !held {
			value = legacyText("")
		}
		label, err := blankLabel(value, len(s.refs)+len(pending), snapshot)
		return poolTerm{kind: termBlank, text: string(label), segment: s.ordinal}, err
	}
	triple := fields["tt"]
	if triple.kind != lvArray || len(triple.items) != 3 {
		return poolTerm{}, &sourceError{9}
	}
	var parts [3]int
	for index, item := range triple.items {
		id, isInt, _ := idOf(item)
		if !isInt {
			return poolTerm{}, &sourceError{9}
		}
		parts[index] = s.ref(base+id, pending)
	}
	return poolTerm{kind: termTriple, parts: parts}, nil
}

func (s *conversionSegment) node(ref int) bool {
	kind := s.pool.term(ref).kind
	return kind == termIRI || kind == termBlank
}

func (s *conversionSegment) triplePositions(subject, predicate int) bool {
	return s.node(subject) && s.pool.term(predicate).kind == termIRI
}

// rowPositions judges the positions of a row's terms (python `_row_positions`); a ref of
// -1 is no identifier.
func (s *conversionSegment) rowPositions(kind int, refs []int) *sourceError {
	predicate := 1
	if kind == 1 {
		predicate = 2
	}
	width := rowKindNames[kind].width
	for index, ref := range refs {
		if ref < 0 {
			continue
		}
		if index == predicate && s.pool.term(ref).kind != termIRI {
			return &sourceError{10}
		}
		if (index < predicate || index == width) && !s.node(ref) {
			return &sourceError{10}
		}
	}
	return nil
}

func (s *conversionSegment) mapRow(kind int, refs []int, width int) lineRow {
	graph, hasGraph := 0, len(refs) > width
	if hasGraph {
		graph = refs[len(refs)-1]
	}
	switch kind {
	case 1:
		triple := s.pool.intern(poolTerm{kind: termTriple, parts: [3]int{refs[1], refs[2], refs[3]}})
		return lineRow{kind: rowReifierBinding, a: refs[0], b: triple, graph: graph, hasGraph: hasGraph}
	case 2:
		return lineRow{kind: rowAnnotation, a: refs[0], b: refs[1], c: refs[2], count: 1, graph: graph, hasGraph: hasGraph}
	}
	return lineRow{kind: rowQuad, a: refs[0], b: refs[1], c: refs[2], graph: graph, hasGraph: hasGraph}
}

func (s *conversionSegment) mappedRows(groups []rowGroup, base int, pending []int) ([]lineRow, *sourceError) {
	var rows []lineRow
	malformed := false
	for _, group := range groups {
		width := rowKindNames[group.kind].width
		for _, row := range group.value.items {
			if row.kind != lvArray {
				malformed = true
				continue
			}
			resolved := make([]int, 0, width+1)
			for _, item := range row.items[:min(len(row.items), width+1)] {
				if id, isInt, _ := idOf(item); isInt {
					resolved = append(resolved, s.ref(base+id, pending))
				} else {
					resolved = append(resolved, -1)
				}
			}
			if err := s.rowPositions(group.kind, resolved); err != nil {
				return nil, err
			}
			refs := make([]int, 0, len(resolved))
			for _, ref := range resolved {
				if ref >= 0 {
					refs = append(refs, ref)
				}
			}
			if len(refs) != len(row.items) || (len(refs) != width && len(refs) != width+1) {
				malformed = true
				continue
			}
			rows = append(rows, s.mapRow(group.kind, refs, width))
		}
	}
	if malformed {
		return nil, &sourceError{13}
	}
	return rows, nil
}

// addFrame projects one decoded RDF payload and retains its frame contribution (python
// `ConversionSegment.add_frame`).
func (s *conversionSegment) addFrame(frameType string, ordinal int, payload, envelope legacyValue) (rdfContribution, *sourceError) {
	terms, groups, err := rdfInput(frameType, payload)
	if err != nil {
		return rdfContribution{}, err
	}
	var snapshot *int
	if frameType == "snapshot" {
		snapshot = &ordinal
	}
	if err := referenceCheck(terms, groups, len(s.refs), snapshot != nil); err != nil {
		return rdfContribution{}, err
	}
	for _, group := range groups {
		if group.value.kind != lvArray {
			return rdfContribution{}, &sourceError{8}
		}
	}
	if terms.kind != lvArray {
		return rdfContribution{}, &sourceError{8}
	}
	if blobs, held := payload.fields()["blobs"]; frameType == "snapshot" && held && blobs.kind != lvMap {
		return rdfContribution{}, &sourceError{8}
	}
	if anyInvalidText(frameValues(frameType, envelope, payload)) {
		return rdfContribution{}, &sourceError{9}
	}
	var pending []int
	var notes []termNote
	invalidTriple := false
	for index, raw := range terms.items {
		fields := raw.fields()
		kind, isInt := fields["k"].uint()
		if raw.kind != lvMap || !isInt || kind > 3 {
			return rdfContribution{}, &sourceError{9}
		}
		mapped, err := s.mapTerm(fields, kind, pending, snapshot)
		if err != nil {
			return rdfContribution{}, err
		}
		if mapped.kind == termTriple {
			invalidTriple = invalidTriple || !s.triplePositions(mapped.parts[0], mapped.parts[1])
		}
		ref := s.pool.intern(mapped)
		pending = append(pending, ref)
		keys := raw.extensions(termFieldSets[kind])
		if len(keys.entries) != 0 {
			if keys.containsInvalidText() {
				return rdfContribution{}, &sourceError{9}
			}
			notes = append(notes, termNote{index, ref, keys})
		}
	}
	if invalidTriple {
		return rdfContribution{}, &sourceError{10}
	}
	base := 0
	if snapshot != nil {
		base = len(s.refs)
	}
	rows, err := s.mappedRows(groups, base, pending)
	if err != nil {
		return rdfContribution{}, err
	}
	s.lines.add(&rowResolution{rows: rows})
	s.refs = append(s.refs, pending...)
	return rdfContribution{rows, notes}, nil
}
