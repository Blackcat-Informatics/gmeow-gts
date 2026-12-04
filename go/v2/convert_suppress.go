// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
)

// This file ports python/src/gts/v2/conversion_suppression.py: the suppression
// directives of a first-generation file as the records and the vocabulary of the fold
// (P9 sections 5.7 and 5.8).

var directiveFieldSet = map[string]struct{}{"reason": {}, "by": {}, "targets": {}}

// targetMembers is the member of each kind of target that names what it hides.
var targetMembers = map[string]string{"term": "id", "reifier": "id", "quad": "q", "blob": "digest", "frame": "id"}

// suppressTarget is a target of a directive: a term or reifier of the pool, a line, or a
// digest of a blob or frame.
type suppressTarget struct {
	kind    string
	term    int
	row     lineRow
	digest  blobDigest
	invalid bool
	extra   legacyValue
}

func (t suppressTarget) isTerm() bool { return t.kind == "term" || t.kind == "reifier" }
func (t suppressTarget) isRow() bool  { return t.kind == "quad" }

type suppressDirective struct {
	segment, ordinal int
	reason           string
	hasReason        bool
	author           int
	hasAuthor        bool
	extra            legacyValue
	targets          []suppressTarget
}

func (d suppressDirective) hasMetadata() bool {
	if d.hasReason || d.hasAuthor || len(d.extra.entries) != 0 {
		return true
	}
	return slices.ContainsFunc(d.targets, func(t suppressTarget) bool { return len(t.extra.entries) != 0 })
}

// sourceVisibility is the hiding of the source by value and by declaration occurrence
// (P9 section 5.8).
type sourceVisibility struct {
	hiddenRows map[lineRow]struct{}
	blobs      []visibleBlob
}

type visibleBlob struct {
	image  blobImage
	hidden bool
}

// agrees reports whether the visibility that the records of the fold give is the one
// that the legacy conventions give, outside the vocabulary graph.
func (v *sourceVisibility) agrees(rows []lineRow, records *recordFold, vocabulary int) bool {
	hidden := make(map[lineRow]struct{})
	for row := range records.hiddenLines {
		graph, has := row.graph, row.hasGraph
		if row.kind == rowEmptyGraph {
			graph, has = row.a, true
		}
		if !has || graph != vocabulary {
			hidden[row] = struct{}{}
		}
	}
	if len(hidden) != len(v.hiddenRows) {
		return false
	}
	for row := range hidden {
		if _, same := v.hiddenRows[row]; !same {
			return false
		}
	}
	nodes := make(map[int]bool)
	for _, item := range v.blobs {
		if item.image.hasReference {
			_, hiddenBlob := records.hiddenBlobs[item.image.reference]
			if hiddenBlob != item.hidden {
				return false
			}
		}
		if item.image.hasNode {
			if previous, seen := nodes[item.image.node]; !seen {
				nodes[item.image.node] = item.hidden
			} else if previous != item.hidden {
				return false
			}
		}
	}
	for _, row := range rows {
		if row.kind != rowQuad || !row.hasGraph || row.graph != vocabulary {
			continue
		}
		if expected, named := nodes[row.a]; named {
			_, hiddenRow := records.hiddenLines[row]
			if hiddenRow != expected {
				return false
			}
		}
	}
	return true
}

// resolveTerm resolves the identifier a directive names; a value that is no integer is a
// shape fault (rule 14) and an identifier that no accepted frame defined is the rule that
// the caller states.
func resolveTerm(rdf *conversionSegment, raw legacyValue, errors map[int]struct{}, missing int) (int, bool) {
	id, isInt, in := idOf(raw)
	if !isInt {
		errors[14] = struct{}{}
		return 0, false
	}
	if in {
		if ref, err := rdf.term(id); err == nil {
			return ref, true
		}
	}
	errors[missing] = struct{}{}
	return 0, false
}

// suppressTargetOf judges one target of a directive; the bool reports whether the target
// carries members that the image states as metadata.
func suppressTargetOf(raw legacyValue, rdf *conversionSegment, errors map[int]struct{}) (*suppressTarget, bool) {
	if raw.kind != lvMap {
		errors[14] = struct{}{}
		return nil, false
	}
	fields := raw.fields()
	kindValue := fields["kind"]
	member, known := targetMembers[string(kindValue.data)]
	if kindValue.kind != lvText || !known {
		errors[14] = struct{}{}
		return nil, false
	}
	kind := string(kindValue.data)
	extra := raw.extensions(map[string]struct{}{"kind": {}, member: {}})
	if extra.containsInvalidText() {
		errors[9] = struct{}{}
	}
	return suppressTargetValue(kind, fields[member], extra, rdf, errors), len(extra.entries) != 0
}

func suppressTargetValue(kind string, value, extra legacyValue, rdf *conversionSegment, errors map[int]struct{}) *suppressTarget {
	switch kind {
	case "term", "reifier":
		ref, ok := resolveTerm(rdf, value, errors, 5)
		if !ok {
			return nil
		}
		return &suppressTarget{kind: kind, term: ref, extra: extra}
	case "quad":
		if value.kind != lvArray {
			errors[14] = struct{}{}
			return nil
		}
		resolved := make([]int, 0, 4)
		for _, item := range value.items[:min(len(value.items), 4)] {
			if ref, ok := resolveTerm(rdf, item, errors, 5); ok {
				resolved = append(resolved, ref)
			} else {
				resolved = append(resolved, -1)
			}
		}
		if err := rdf.rowPositions(0, resolved); err != nil {
			errors[10] = struct{}{}
		}
		if len(value.items) != 3 && len(value.items) != 4 {
			errors[14] = struct{}{}
		}
		terms := make([]int, 0, 4)
		for _, ref := range resolved {
			if ref >= 0 {
				terms = append(terms, ref)
			}
		}
		if len(terms) != len(value.items) || (len(terms) != 3 && len(terms) != 4) {
			return nil
		}
		row := lineRow{kind: rowQuad, a: terms[0], b: terms[1], c: terms[2]}
		if len(terms) == 4 {
			row.graph, row.hasGraph = terms[3], true
		}
		return &suppressTarget{kind: kind, row: row, extra: extra}
	}
	switch {
	case value.kind == lvText:
		return &suppressTarget{kind: kind, digest: blobDigest{text: true, value: string(value.data)}, extra: extra}
	case value.kind == lvInvalidText:
		return &suppressTarget{kind: kind, invalid: true, extra: extra}
	case value.isBytes32():
		return &suppressTarget{kind: kind, digest: blobDigest{value: string(value.data)}, extra: extra}
	}
	errors[14] = struct{}{}
	return nil
}

// blobImageEntries are the entries that hide what a blob digest is in the fold.
func blobImageEntries(image blobImage) []resolvedSuppression {
	var out []resolvedSuppression
	if image.hasNode {
		out = append(out, resolvedSuppression{kind: suppressTerm, terms: [3]leafRef{{index: image.node}}, termCount: 1})
	}
	if image.hasReference {
		out = append(out, resolvedSuppression{
			kind:     suppressBlob,
			referent: referent{kind: referentBlob, algorithm: image.reference.algorithm, digest: image.reference.digest}, hasReferent: true,
		})
	}
	return out
}

// frameRows are the rows that a source frame with a verified identifier contributed.
type frameRows struct {
	location recordLocation
	rows     []lineRow
}

// conversionSuppression collects the targets while reading and resolves the digest
// targets over the whole source.
type conversionSuppression struct {
	blobs      *conversionBlobs
	directives []suppressDirective
	frames     map[string][]frameRows
}

func newConversionSuppression(blobs *conversionBlobs) *conversionSuppression {
	return &conversionSuppression{blobs: blobs, frames: make(map[string][]frameRows)}
}

// addFrame remembers the typed contribution of a source frame with a verified identifier.
func (s *conversionSuppression) addFrame(identifier []byte, location recordLocation, rows []lineRow) {
	s.blobs.holdDigest(legacyValue{kind: lvBytes, data: identifier})
	s.frames[string(identifier)] = append(s.frames[string(identifier)], frameRows{location, rows})
}

// holdDigests registers the digest positions of a decoded directive.
func (s *conversionSuppression) holdDigests(payload legacyValue) {
	targets := payload.fields()["targets"]
	if targets.kind != lvArray {
		return
	}
	for _, target := range targets.items {
		if target.kind != lvMap {
			continue
		}
		fields := target.fields()
		switch {
		case fields["kind"].isText("frame"):
			s.blobs.holdDigest(fields["id"])
		case fields["kind"].isText("blob"):
			s.blobs.holdDigest(fields["digest"])
		}
	}
}

// addDirective judges every member of the item and resolves its local term identifiers.
func (s *conversionSuppression) addDirective(segment, ordinal int, rdf *conversionSegment, payload, envelope legacyValue) *sourceError {
	s.holdDigests(payload)
	errors := make(map[int]struct{})
	if anyInvalidText(frameValues("suppress", envelope, payload)) {
		errors[9] = struct{}{}
	}
	lowest := func() int {
		rule := 15
		for found := range errors {
			rule = min(rule, found)
		}
		return rule
	}
	if payload.kind != lvMap {
		if len(errors) != 0 {
			return &sourceError{9}
		}
		return &sourceError{14}
	}
	fields := payload.fields()
	extra := payload.extensions(directiveFieldSet)
	reason, hasReason := fields["reason"]
	if extra.containsInvalidText() || reason.kind == lvInvalidText {
		errors[9] = struct{}{}
	}
	if hasReason && reason.kind != lvText && reason.kind != lvInvalidText {
		errors[14] = struct{}{}
	}
	directive := suppressDirective{segment: segment, ordinal: ordinal, extra: extra}
	if by, held := fields["by"]; held {
		directive.author, directive.hasAuthor = resolveTerm(rdf, by, errors, 14)
	}
	rawTargets, hasTargets := fields["targets"]
	_, hasBy := fields["by"]
	metadata := hasBy || hasReason || len(extra.entries) != 0
	if hasTargets && rawTargets.kind == lvArray {
		for _, raw := range rawTargets.items {
			resolved, carries := suppressTargetOf(raw, rdf, errors)
			metadata = metadata || carries
			if resolved != nil {
				directive.targets = append(directive.targets, *resolved)
			}
		}
	} else {
		errors[14] = struct{}{}
	}
	if reason.kind == lvText {
		directive.reason, directive.hasReason = string(reason.data), true
	}
	if metadata && slices.ContainsFunc(directive.targets, func(t suppressTarget) bool { return t.invalid }) {
		errors[9] = struct{}{}
	}
	if len(errors) != 0 {
		return &sourceError{lowest()}
	}
	s.directives = append(s.directives, directive)
	return nil
}

// entries are the suppression entries that a target gives.
func (s *conversionSuppression) entries(target suppressTarget, blobs *convertedBlobs) []resolvedSuppression {
	switch {
	case target.isTerm():
		kind := suppressTerm
		if target.kind == "reifier" {
			kind = suppressReifier
		}
		return []resolvedSuppression{{kind: kind, terms: [3]leafRef{{index: target.term}}, termCount: 1}}
	case target.isRow():
		entry, _ := exactLineTarget(target.row)
		return []resolvedSuppression{entry}
	case target.invalid:
		return nil
	}
	digest := s.blobs.resolve(target.digest)
	if target.kind == "blob" {
		if image, held := blobs.images[digest]; held {
			return blobImageEntries(image)
		}
		return nil
	}
	if digest.text {
		return nil
	}
	var out []resolvedSuppression
	for _, frame := range s.frames[digest.value] {
		for _, row := range frame.rows {
			if entry, exact := exactLineTarget(row); exact {
				out = append(out, entry)
			}
		}
		for _, occurrence := range blobs.frames[frame.location] {
			out = append(out, blobImageEntries(occurrence.image)...)
		}
	}
	return out
}

// describe states a directive in the vocabulary graph.
func (s *conversionSuppression) describe(directive suppressDirective, graph *conversionGraph) {
	node := graph.blank()
	graph.quad(node, rdfSyntaxNS+"type", graph.iri(conversionNS+"SuppressDirective"))
	graph.quadID(node, graph.iri(conversionNS+"inSegment"), directive.segment)
	graph.quad(node, conversionNS+"frameOrdinal", graph.uintLiteral(uint64(directive.ordinal)))
	if directive.hasReason {
		graph.quad(node, conversionNS+"reason", graph.literal(directive.reason, xsdString))
	}
	if directive.hasAuthor {
		graph.quad(node, conversionNS+"by", directive.author)
	}
	if len(directive.extra.entries) != 0 {
		graph.quad(node, conversionNS+"extension", graph.mapValue(directive.extra))
	}
	for ordinal, target := range directive.targets {
		other := graph.blank()
		graph.quad(node, conversionNS+"target", other)
		graph.quad(other, rdfSyntaxNS+"type", graph.iri(conversionNS+"SuppressTarget"))
		graph.quad(other, conversionNS+"targetOrdinal", graph.uintLiteral(uint64(ordinal)))
		graph.quad(other, conversionNS+"targetKind", graph.literal(target.kind, xsdString))
		s.describeTarget(other, target, graph)
	}
}

func (s *conversionSuppression) describeTarget(node int, target suppressTarget, graph *conversionGraph) {
	switch {
	case target.isTerm():
		graph.quad(node, conversionNS+"targetTerm", target.term)
	case target.isRow():
		triple := graph.pool.intern(poolTerm{kind: termTriple, parts: [3]int{target.row.a, target.row.b, target.row.c}})
		graph.quad(node, conversionNS+"targetTerm", triple)
		if target.row.hasGraph {
			graph.quad(node, conversionNS+"targetGraph", target.row.graph)
		}
	default:
		digest := s.blobs.resolve(target.digest)
		if digest.text {
			graph.quad(node, conversionNS+"digestText", graph.literal(digest.value, xsdString))
		} else {
			graph.quad(node, conversionNS+"targetDigest", graph.typed(typedValue{kind: 5, octets: digest.octets()}))
		}
	}
	if len(target.extra.entries) != 0 {
		graph.quad(node, conversionNS+"extension", graph.mapValue(target.extra))
	}
}

// project states the directives and applies the shared v2 hiding rule. lines are the
// lines of the source before the vocabulary graph is added to them.
func (s *conversionSuppression) project(graph *conversionGraph, lines []lineRow, blobs *convertedBlobs) *recordFold {
	entries := make(map[resolvedSuppression]struct{})
	var ordered []resolvedSuppression
	for _, directive := range s.directives {
		if directive.hasMetadata() {
			s.describe(directive, graph)
		}
		for _, target := range directive.targets {
			for _, entry := range s.entries(target, blobs) {
				if _, seen := entries[entry]; !seen {
					entries[entry] = struct{}{}
					ordered = append(ordered, entry)
				}
			}
		}
	}
	present := make(map[blobRef]struct{}, len(blobs.declarations))
	for _, declaration := range blobs.declarations {
		present[declaration.name] = struct{}{}
	}
	all := append(slices.Clone(lines), graph.sortedRows()...)
	hidden := hiddenBy(entries, all, blobs.bindings, present, graph.pool, nil)
	return &recordFold{
		bindings:       blobs.bindings,
		suppression:    ordered,
		hiddenLines:    hidden.lines,
		hiddenBindings: hidden.bindings,
		hiddenBlobs:    hidden.blobs,
	}
}

// visibility applies the legacy visibility conventions independently of the v2 entries.
func (s *conversionSuppression) visibility(graph *conversionGraph, lines []lineRow, blobs *convertedBlobs) *sourceVisibility {
	terms := make(map[int]struct{})
	reifiers := make(map[int]struct{})
	exact := make(map[lineRow]struct{})
	frames := make(map[recordLocation]struct{})
	digests := make(map[blobDigest]struct{})
	for _, directive := range s.directives {
		for _, target := range directive.targets {
			switch {
			case target.isTerm() && target.kind == "term":
				terms[target.term] = struct{}{}
			case target.isTerm():
				reifiers[target.term] = struct{}{}
			case target.isRow():
				exact[target.row] = struct{}{}
			case target.invalid:
			default:
				digest := s.blobs.resolve(target.digest)
				if target.kind == "blob" {
					digests[digest] = struct{}{}
				} else if !digest.text {
					for _, frame := range s.frames[digest.value] {
						frames[frame.location] = struct{}{}
						for _, row := range frame.rows {
							exact[countless(row)] = struct{}{}
						}
					}
				}
			}
		}
	}
	found := &occurrences{pool: graph.pool, targets: terms, matched: make(map[int]struct{}), cache: make(map[leafRef]bool)}
	hidden := make(map[lineRow]struct{})
	for _, line := range lines {
		slots, _ := lineTargets(line)
		_, byValue := exact[countless(line)]
		_, byReifier := reifiers[line.a]
		byReifier = byReifier && (line.kind == rowAnnotation || line.kind == rowReifierBinding)
		contained := false
		for _, slot := range slots {
			contained = found.contains(slot) || contained
		}
		if byValue || byReifier || contained {
			hidden[line] = struct{}{}
		}
	}
	out := &sourceVisibility{hiddenRows: hidden}
	for _, place := range blobs.order {
		for _, item := range blobs.frames[place] {
			_, inFrame := frames[place]
			_, inDigest := digests[item.digest]
			out.blobs = append(out.blobs, visibleBlob{blobs.images[item.digest], inFrame || inDigest})
		}
	}
	return out
}

func countless(row lineRow) lineRow {
	row.count = 0
	return row
}
