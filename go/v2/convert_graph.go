// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"fmt"
	"slices"
	"strconv"
)

// This file ports python/src/gts/v2/conversion_graph.py: the metadata graph and the typed
// VALUES of P9 conversion (the conversion vocabulary of section 4).

const conversionNS = "https://w3id.org/gts/conversion#"

var headerFieldSet = map[string]struct{}{"gts": {}, "v": {}, "cat": {}, "dct": {}, "id": {}, "prof": {}, "layout": {}, "meta": {}}

var codecFieldSet = map[string]struct{}{"name": {}, "cls": {}, "dct": {}, "p": {}}

// childStatement is a statement that a carried value still owes: its subject, predicate
// and the value of its object.
type childStatement struct {
	subject, predicate int
	value              legacyValue
}

// conversionGraph accumulates the conversion vocabulary quads in a fresh named graph.
type conversionGraph struct {
	pool       *termPool
	rows       map[lineRow]struct{}
	values     map[int]typedValue
	blankCount uint64
	dataset    int
	// invalid is set when a value that holds invalid text was carried; the conversion
	// then stops at the item that carried it.
	invalid bool
}

func newConversionGraph(pool *termPool) *conversionGraph {
	g := &conversionGraph{pool: pool, rows: make(map[lineRow]struct{}), values: make(map[int]typedValue)}
	g.dataset = g.blank()
	g.quad(g.dataset, rdfSyntaxNS+"type", g.iri(conversionNS+"Dataset"))
	return g
}

func (g *conversionGraph) iri(text string) int {
	return g.pool.intern(poolTerm{kind: termIRI, text: text})
}

// blank makes a conversion vocabulary node: source blank scopes are nonnegative, so no
// source term can become one of these nodes.
func (g *conversionGraph) blank() int {
	node := g.pool.intern(poolTerm{kind: termBlank, text: string(encUint(g.blankCount)), segment: -1})
	g.blankCount++
	return node
}

func (g *conversionGraph) quad(subject int, predicate string, object int) {
	g.quadID(subject, g.iri(predicate), object)
}

func (g *conversionGraph) quadID(subject, predicate, object int) {
	g.rows[lineRow{kind: rowQuad, a: subject, b: predicate, c: object, graph: g.dataset, hasGraph: true}] = struct{}{}
}

func (g *conversionGraph) literal(text, datatype string) int {
	return g.pool.intern(poolTerm{kind: termTypedLiteral, text: text, aux: datatype})
}

func (g *conversionGraph) typed(value typedValue) int {
	lexical, datatype := value.literal()
	ref := g.literal(lexical, datatype)
	g.values[ref] = value
	return ref
}

func (g *conversionGraph) uintLiteral(n uint64) int {
	return g.typed(typedValue{kind: 3, magnitude: n})
}

func (g *conversionGraph) listTerm(items []legacyValue, pending *[]childStatement) int {
	node := g.iri(rdfSyntaxNS + "nil")
	for i := len(items) - 1; i >= 0; i-- {
		cell := g.blank()
		g.quad(cell, rdfSyntaxNS+"rest", node)
		*pending = append(*pending, childStatement{cell, g.iri(rdfSyntaxNS + "first"), items[i]})
		node = cell
	}
	return node
}

func (g *conversionGraph) mapTerm(entries []legacyEntry, pending *[]childStatement) int {
	node := g.blank()
	g.quad(node, rdfSyntaxNS+"type", g.iri(conversionNS+"Map"))
	keyPredicate, valuePredicate := g.iri(conversionNS+"key"), g.iri(conversionNS+"value")
	for _, entry := range entries {
		item := g.blank()
		g.quad(node, conversionNS+"entry", item)
		*pending = append(*pending, childStatement{item, keyPredicate, entry.key}, childStatement{item, valuePredicate, entry.value})
	}
	return node
}

func (g *conversionGraph) term(value legacyValue, pending *[]childStatement) int {
	switch value.kind {
	case lvText:
		return g.literal(string(value.data), xsdString)
	case lvBool:
		return g.typed(typedValue{kind: 1, boolean: value.flag})
	case lvInt:
		return g.typed(typedValue{kind: 3, negative: value.neg, magnitude: value.mag})
	case lvBytes:
		return g.typed(typedValue{kind: 5, octets: value.data})
	case lvFloat:
		return g.literal(fmt.Sprintf("%016X", value.num), conversionNS+"Float64")
	case lvNull:
		return g.iri(conversionNS + "Null")
	case lvSimple:
		if value.num == 23 {
			return g.iri(conversionNS + "Undefined")
		}
		return g.literal(strconv.FormatUint(value.num, 10), conversionNS+"Simple")
	case lvInvalidText:
		g.invalid = true
		return g.iri(conversionNS + "Null")
	case lvArray:
		return g.listTerm(value.items, pending)
	case lvMap:
		return g.mapTerm(value.entries, pending)
	}
	node := g.blank()
	g.quad(node, rdfSyntaxNS+"type", g.iri(conversionNS+"Tagged"))
	g.quad(node, conversionNS+"tag", g.uintLiteral(value.num))
	*pending = append(*pending, childStatement{node, g.iri(conversionNS + "content"), value.items[0]})
	return node
}

// mapValue returns the term of a carried source value and adds its P9 statements.
func (g *conversionGraph) mapValue(value legacyValue) int {
	var pending []childStatement
	term := g.term(value, &pending)
	for len(pending) != 0 {
		last := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		g.quadID(last.subject, last.predicate, g.term(last.value, &pending))
	}
	return term
}

// catalogExtensions are the codec fields of the catalogue that the image does not use.
func catalogExtensions(catalog legacyValue) legacyValue {
	found := legacyValue{kind: lvMap}
	for _, entry := range catalog.entries {
		if extras := entry.value.extensions(codecFieldSet); len(extras.entries) != 0 {
			found.entries = append(found.entries, legacyEntry{entry.key, extras})
		}
	}
	return found
}

// addSegment records one source segment and its own header in the conversion graph. The
// header must have the text profile and layout that the conversion reading checked.
func (g *conversionGraph) addSegment(ordinal int, header legacyValue) int {
	fields := make(map[string]legacyValue)
	for _, entry := range header.entries {
		if _, known := headerFieldSet[string(entry.key.data)]; entry.key.kind == lvText && known {
			fields[string(entry.key.data)] = entry.value
		}
	}
	profile := "generic"
	if value, held := fields["prof"]; held {
		profile = string(value.data)
	}
	segment := g.blank()
	g.quad(g.dataset, conversionNS+"segment", segment)
	g.quad(segment, rdfSyntaxNS+"type", g.iri(conversionNS+"Segment"))
	g.quad(segment, conversionNS+"ordinal", g.uintLiteral(uint64(ordinal)))
	g.quad(segment, conversionNS+"profile", g.literal(profile, xsdString))
	if layout, held := fields["layout"]; held {
		g.quad(segment, conversionNS+"layout", g.literal(string(layout.data), xsdString))
	}
	if meta, held := fields["meta"]; held {
		g.quad(segment, conversionNS+"headerMeta", g.mapValue(meta))
	}
	catalog := legacyValue{kind: lvMap}
	if value, held := fields["cat"]; held {
		catalog = catalogExtensions(value)
	}
	for _, carried := range []struct {
		predicate string
		value     legacyValue
	}{{"headerExtension", header.extensions(headerFieldSet)}, {"catalogExtension", catalog}} {
		if len(carried.value.entries) != 0 {
			g.quad(segment, conversionNS+carried.predicate, g.mapValue(carried.value))
		}
	}
	return segment
}

// addSegmentMetadata states the segment metadata after the source fold merges its keys.
func (g *conversionGraph) addSegmentMetadata(segment int, metadata legacyValue) {
	if len(metadata.entries) != 0 {
		g.quad(segment, conversionNS+"segmentMeta", g.mapValue(metadata))
	}
}

// addFrame carries the frame fields that have no image in the source rows or the blob
// set.
func (g *conversionGraph) addFrame(segment, ordinal int, frameType string, envelope, payload legacyValue, notes []termNote) {
	values := frameValues(frameType, envelope, payload)
	if len(values) == 0 && len(notes) == 0 {
		return
	}
	node := g.blank()
	g.quad(node, rdfSyntaxNS+"type", g.iri(conversionNS+"Frame"))
	g.quad(node, conversionNS+"inSegment", segment)
	g.quad(node, conversionNS+"frameOrdinal", g.uintLiteral(uint64(ordinal)))
	g.quad(node, conversionNS+"frameType", g.literal(frameType, xsdString))
	for _, value := range values {
		g.quad(node, conversionNS+value.key, g.mapValue(value.value))
	}
	for _, note := range notes {
		termNode := g.blank()
		g.quad(node, conversionNS+"termNote", termNode)
		g.quad(termNode, rdfSyntaxNS+"type", g.iri(conversionNS+"TermNote"))
		g.quad(termNode, conversionNS+"termIndex", g.uintLiteral(uint64(note.index)))
		g.quad(termNode, conversionNS+"termValue", note.term)
		g.quad(termNode, conversionNS+"termKeys", g.mapValue(note.keys))
	}
}

// blobDigest is the digest of a blob declaration: 32 octets, or the text of a digest that
// no frame of the source names. It is comparable, so it keys the groups of a file.
type blobDigest struct {
	text  bool
	value string
}

// octets are the 32 octets of a digest that is not text.
func (d blobDigest) octets() []byte { return []byte(d.value) }

// addBlob states a blob declaration or an external blob in the conversion graph.
func (g *conversionGraph) addBlob(digest blobDigest, mediaType, representation *string, extras legacyValue, external bool) int {
	node := g.blank()
	kind := "BlobDeclaration"
	if external {
		kind = "ExternalBlob"
	}
	g.quad(node, rdfSyntaxNS+"type", g.iri(conversionNS+kind))
	if digest.text {
		g.quad(node, conversionNS+"digestText", g.literal(digest.value, xsdString))
	} else {
		g.quad(node, conversionNS+"digest", g.typed(typedValue{kind: 5, octets: digest.octets()}))
	}
	if mediaType != nil {
		g.quad(node, conversionNS+"mediaType", g.literal(*mediaType, xsdString))
	}
	if representation != nil {
		g.quad(node, conversionNS+"representation", g.literal(*representation, xsdString))
	}
	if len(extras.entries) != 0 {
		g.quad(node, conversionNS+"pub", g.mapValue(extras))
	}
	return node
}

// sortedRows are the rows of the vocabulary graph in the order of the fold.
func (g *conversionGraph) sortedRows() []lineRow {
	rows := make([]lineRow, 0, len(g.rows))
	for row := range g.rows {
		rows = append(rows, row)
	}
	slices.SortFunc(rows, compareLineRows)
	return rows
}
