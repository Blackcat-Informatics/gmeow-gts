// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"bytes"
	"encoding/binary"
)

// TermKind is the kind of an interned term.
type TermKind uint8

// The kinds of term (L1 3.1).
const (
	TermIRI TermKind = iota + 1
	TermLiteral
	TermBlank
	TermTriple
)

// Direction is the base direction of a literal.
type Direction uint8

// The base directions of a literal. The zero value is no direction.
const (
	NoDirection Direction = iota
	LeftToRight
	RightToLeft
)

// Literal is a typed literal with an optional language tag and base direction.
// HasLanguage separates an absent language from an empty one.
type Literal struct {
	Lexical     []byte
	Datatype    []byte
	Language    []byte
	HasLanguage bool
	Direction   Direction
}

type term struct {
	kind        TermKind
	value       []byte // IRI value, lexical form or blank source identifier
	datatype    []byte
	language    []byte
	hasLanguage bool
	direction   Direction
	triple      [3]int
	length      wide // length of the encoding with every blank leaf free
	blanks      wide // number of blank occurrences
}

// Terms interns the terms of a labelling input. A triple term names components
// that were interned before it. Equal terms have one identifier.
type Terms struct {
	terms []term
	ids   map[string]int
}

// NewTerms returns an empty term table.
func NewTerms() *Terms { return &Terms{ids: map[string]int{}} }

// Len returns the number of interned terms; identifiers are 0 up to Len-1.
func (t *Terms) Len() int { return len(t.terms) }

func appendField(key []byte, field []byte) []byte {
	key = binary.AppendUvarint(key, uint64(len(field)))
	return append(key, field...)
}

func (t *Terms) intern(key string, entry term) int {
	if id, ok := t.ids[key]; ok {
		return id
	}
	id := len(t.terms)
	t.terms = append(t.terms, entry)
	t.ids[key] = id
	return id
}

// IRI interns an IRI term.
func (t *Terms) IRI(value []byte) int {
	key := appendField([]byte{byte(TermIRI)}, value)
	return t.intern(string(key), term{
		kind:   TermIRI,
		value:  bytes.Clone(value),
		length: wv(9 + uint64(len(value))),
	})
}

// Blank interns a blank node by its source identifier.
func (t *Terms) Blank(source []byte) int {
	key := appendField([]byte{byte(TermBlank)}, source)
	return t.intern(string(key), term{
		kind:   TermBlank,
		value:  bytes.Clone(source),
		length: wv(1),
		blanks: wv(1),
	})
}

// Literal interns a literal. An unknown direction is refused with the reason
// "slot" (L1 3.3).
func (t *Terms) Literal(lit Literal) (int, error) {
	if lit.Direction > RightToLeft {
		return 0, &Refused{Kind: "input", Reason: "slot"}
	}
	key := []byte{byte(TermLiteral)}
	key = appendField(key, lit.Lexical)
	key = appendField(key, lit.Datatype)
	if lit.HasLanguage {
		key = append(key, 1)
		key = appendField(key, lit.Language)
	} else {
		key = append(key, 0)
	}
	key = append(key, byte(lit.Direction))
	length := 19 + uint64(len(lit.Lexical)) + uint64(len(lit.Datatype))
	var language []byte
	if lit.HasLanguage {
		length += 8 + uint64(len(lit.Language))
		language = bytes.Clone(lit.Language)
	}
	if lit.Direction != NoDirection {
		length++
	}
	return t.intern(string(key), term{
		kind:        TermLiteral,
		value:       bytes.Clone(lit.Lexical),
		datatype:    bytes.Clone(lit.Datatype),
		language:    language,
		hasLanguage: lit.HasLanguage,
		direction:   lit.Direction,
		length:      wv(length),
	}), nil
}

// Triple interns a triple term over three interned terms. A component that is not
// interned is refused with the reason "slot".
func (t *Terms) Triple(subject, predicate, object int) (int, error) {
	refs := [3]int{subject, predicate, object}
	length, blanks := wv(1), wv(0)
	key := []byte{byte(TermTriple)}
	for _, ref := range refs {
		if !t.has(ref) {
			return 0, &Refused{Kind: "input", Reason: "slot"}
		}
		length = length.add(t.terms[ref].length)
		blanks = blanks.add(t.terms[ref].blanks)
		key = binary.AppendUvarint(key, uint64(ref))
	}
	return t.intern(string(key), term{kind: TermTriple, triple: refs, length: length, blanks: blanks}), nil
}

func (t *Terms) has(ref int) bool { return ref >= 0 && ref < len(t.terms) }

// Kind returns the kind of an interned term.
func (t *Terms) Kind(ref int) TermKind { return t.terms[ref].kind }
