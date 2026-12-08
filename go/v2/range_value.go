// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/json"
	"strconv"
)

// This file gives an answer item of a row its value: the typed line that the row
// resolves to, with each term in a plain JSON form.

// plainTerm renders the term of the pool as JSON: an IRI as {"iri": text}, a blank node as
// {"blank": label}, a literal as {"literal": lexical, "datatype": iri} or
// {"literal": lexical, "language": tag[, "direction": "ltr"|"rtl"]} and a triple term
// as {"triple": [subject, predicate, object]}.
func plainTerm(pool *termPool, id int) string {
	term := pool.term(id)
	quote := func(text string) string {
		out, _ := json.Marshal(text)
		return string(out)
	}
	switch term.kind {
	case termIRI:
		return `{"iri":` + quote(term.text) + `}`
	case termBlank:
		return `{"blank":` + quote(term.text) + `}`
	case termTypedLiteral:
		return `{"literal":` + quote(term.text) + `,"datatype":` + quote(term.aux) + `}`
	case termLanguageLiteral:
		out := `{"literal":` + quote(term.text) + `,"language":` + quote(term.aux)
		if term.direction != 0 {
			out += `,"direction":` + strconv.Quote([]string{"", "ltr", "rtl"}[term.direction])
		}
		return out + `}`
	default:
		return `{"triple":[` + plainTerm(pool, term.parts[0]) + `,` + plainTerm(pool, term.parts[1]) + `,` + plainTerm(pool, term.parts[2]) + `]}`
	}
}

// valueOf is the value of the row that the line resolves to.
func (t *targetState) valueOf(line lineRow) ItemValue {
	term := func(id int) string { return plainTerm(t.pool, id) }
	graph := func() string {
		if line.hasGraph {
			return term(line.graph)
		}
		return "null"
	}
	switch line.kind {
	case rowQuad:
		return ItemValue{Kind: "quad", Terms: []string{term(line.a), term(line.b), term(line.c), graph()}}
	case rowReifierBinding:
		return ItemValue{Kind: "reifier_binding", Terms: []string{term(line.a), term(line.b), graph()}}
	case rowAnnotation:
		return ItemValue{Kind: "annotation", Terms: []string{term(line.a), term(line.b), term(line.c), graph()}, Count: line.count}
	default:
		return ItemValue{Kind: "empty_graph", Terms: []string{term(line.a)}}
	}
}
