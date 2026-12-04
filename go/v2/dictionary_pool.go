// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math/big"
	"math/bits"
	"strconv"
	"strings"
	"time"
)

// This file ports the term pool of python/src/gts/v2/dictionary.py and the lexical
// form of a typed value (python/src/gts/v2/terms.py, `TypedValue.literal`).

const xsdNamespace = "http://www.w3.org/2001/XMLSchema#"

var typedValueDatatypes = [...]string{"boolean", "nonNegativeInteger", "integer", "dateTime", "hexBinary"}

// idBound is a count of term identifiers, which is at most 2^64: the identifiers of
// a segment are the uint values 0 to 2^64-1, so the next identifier can be 2^64.
type idBound struct {
	low  uint64
	full bool
}

// above reports whether id is below the bound.
func (b idBound) above(id uint64) bool { return b.full || b.low > id }

// equals reports whether the bound is id.
func (b idBound) equals(id uint64) bool { return !b.full && b.low == id }

// plus is the bound count identifiers later; it reports false when that exceeds 2^64.
func (b idBound) plus(count uint64) (idBound, bool) {
	if b.full {
		return b, count == 0
	}
	sum, carry := bits.Add64(b.low, count, 0)
	switch {
	case carry == 0:
		return idBound{low: sum}, true
	case sum == 0:
		return idBound{full: true}, true
	}
	return b, false
}

// literal is the lexical form and datatype of a typed value (P3 section 2.3).
func (v typedValue) literal() (lexical, datatype string) {
	datatype = xsdNamespace + typedValueDatatypes[v.kind-1]
	switch v.kind {
	case 1:
		lexical = "false"
		if v.boolean {
			lexical = "true"
		}
	case 2:
		lexical = strconv.FormatUint(v.magnitude, 10)
	case 3:
		lexical = strconv.FormatUint(v.magnitude, 10)
		if v.negative {
			// The value is -1-magnitude.
			negated := new(big.Int).SetUint64(v.magnitude)
			negated.Add(negated, big.NewInt(1))
			lexical = "-" + negated.String()
		}
	case 4:
		lexical = time.Unix(v.seconds, 0).UTC().Format("2006-01-02T15:04:05")
		if v.nanoseconds != 0 {
			lexical += "." + strings.TrimRight(leftPad(strconv.FormatUint(v.nanoseconds, 10), 9), "0")
		}
		lexical += "Z"
	default:
		const digits = "0123456789ABCDEF"
		out := make([]byte, 0, 2*len(v.octets))
		for _, octet := range v.octets {
			out = append(out, digits[octet>>4], digits[octet&15])
		}
		lexical = string(out)
	}
	return lexical, datatype
}

func leftPad(text string, width int) string {
	if len(text) >= width {
		return text
	}
	return strings.Repeat("0", width-len(text)) + text
}

// termKind is the kind of a resolved term.
type termKind uint8

// The kinds of resolved term.
const (
	termIRI termKind = iota + 1
	termTypedLiteral
	termLanguageLiteral
	termBlank
	termTriple
)

// poolTerm is a resolved term (P3 section 2.6). text is the IRI, the lexical form or
// the blank label; aux the datatype or the language; direction is 0 for none, 1 for
// ltr and 2 for rtl; segment is the segment of a blank node and parts the components
// of a triple. It is comparable, so the pool interns it by value.
type poolTerm struct {
	kind      termKind
	text      string
	aux       string
	direction uint8
	segment   int
	parts     [3]int
}

// termPool interns the resolved terms of a fold by value, so that a triple names its
// components by identifier and no nested value is hashed recursively.
type termPool struct {
	terms []poolTerm
	ids   map[poolTerm]int
}

func newTermPool() *termPool { return &termPool{ids: make(map[poolTerm]int)} }

func (p *termPool) term(id int) poolTerm { return p.terms[id] }

func (p *termPool) lookup(t poolTerm) (int, bool) {
	id, ok := p.ids[t]
	return id, ok
}

func (p *termPool) intern(t poolTerm) int {
	if id, ok := p.ids[t]; ok {
		return id
	}
	id := len(p.terms)
	p.terms = append(p.terms, t)
	p.ids[t] = id
	return id
}

// referenceLiteral is the typed literal that the octets of a value give as a typed
// value of kind 5 (a hexBinary literal).
func referenceLiteral(octets []byte) poolTerm {
	lexical, datatype := typedValue{kind: 5, octets: octets}.literal()
	return poolTerm{kind: termTypedLiteral, text: lexical, aux: datatype}
}
