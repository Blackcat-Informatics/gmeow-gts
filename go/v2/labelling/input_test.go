// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"errors"
	"testing"
)

func refusal(t *testing.T, err error) *Refused {
	t.Helper()
	var r *Refused
	if !errors.As(err, &r) {
		t.Fatalf("want a refusal, got %v", err)
	}
	return r
}

// TestInputRefusesARepeatedAnnotationIgnoringTheCount: the identity of a line has
// no count (L1 3.3).
func TestInputRefusesARepeatedAnnotationIgnoringTheCount(t *testing.T) {
	terms := NewTerms()
	iri := terms.IRI([]byte("p"))
	_, err := NewInput(terms, []Line{Annotation(1, iri, iri, iri), Annotation(2, iri, iri, iri)})
	if r := refusal(t, err); r.Kind != "input" || r.Reason != "repeated" {
		t.Fatalf("refused %+v", r)
	}
}

// TestInputRefusalsKeepTheirOrderOfPrecedence: slot before count before repeated
// before kind, and every one of them before a graph conflict.
func TestInputRefusalsKeepTheirOrderOfPrecedence(t *testing.T) {
	terms := NewTerms()
	iri := terms.IRI([]byte("p"))
	blank := terms.Blank([]byte("b"))
	named := QuadIn(iri, iri, iri, blank)
	cases := []struct {
		name   string
		lines  []Line
		reason string
	}{
		{"a predicate that is not an IRI", []Line{Quad(iri, blank, iri), Annotation(0, iri, iri, iri)}, "slot"},
		{"a term that is not interned", []Line{Quad(iri, iri, 99)}, "slot"},
		{"a count below one", []Line{Annotation(0, iri, iri, iri), Quad(iri, iri, iri), Quad(iri, iri, iri)}, "count"},
		{"a repeated line", []Line{Quad(iri, iri, iri), Quad(iri, iri, iri), {Kind: 0x99}}, "repeated"},
		{"an unknown kind", []Line{{Kind: 0x99}, EmptyGraph(blank), named}, "kind"},
	}
	for _, c := range cases {
		_, err := NewInput(terms, c.lines)
		if r := refusal(t, err); r.Kind != "input" || r.Reason != c.reason {
			t.Errorf("%s: refused %+v, want input/%s", c.name, r, c.reason)
		}
	}
}

// TestInputRefusesACarriedEmptyGraphName: a term that names an empty graph and a
// populated one is refused with the kind of the term and, for a blank node, the
// smallest such source identifier (L1 3.3).
func TestInputRefusesACarriedEmptyGraphName(t *testing.T) {
	terms := NewTerms()
	iri := terms.IRI([]byte("p"))
	first, second := terms.Blank([]byte("")), terms.Blank([]byte("b"))
	_, err := NewInput(terms, []Line{
		EmptyGraph(second), EmptyGraph(first), QuadIn(iri, iri, iri, second), QuadIn(iri, iri, iri, first),
	})
	r := refusal(t, err)
	if r.Kind != "graph" || r.Reason != "blank" || r.Blank == nil || len(r.Blank) != 0 {
		t.Fatalf("refused %+v with blank %q, want graph/blank with the empty source", r, r.Blank)
	}
	_, err = NewInput(terms, []Line{EmptyGraph(iri), QuadIn(iri, iri, iri, iri)})
	if r := refusal(t, err); r.Kind != "graph" || r.Reason != "iri" || r.Blank != nil {
		t.Fatalf("refused %+v", r)
	}
}

// TestSharedDeepTermsExceedWidthBeforeExpansion: a triple that shares its
// components 100 deep has 2^100 blank occurrences and is refused without being
// expanded; 59 deep it is accepted, and a ground one is skipped by discovery.
func TestSharedDeepTermsExceedWidthBeforeExpansion(t *testing.T) {
	terms := NewTerms()
	ref := terms.Blank([]byte("b"))
	p := terms.IRI(nil)
	ground := p
	var err error
	for i := 0; i < 100; i++ {
		if ref, err = terms.Triple(ref, p, ref); err != nil {
			t.Fatal(err)
		}
		if ground, err = terms.Triple(ground, p, ground); err != nil {
			t.Fatal(err)
		}
		if i == 58 {
			input, err := NewInput(terms, []Line{Record([]byte("x"), ref), Record([]byte("y"), ref)})
			if err != nil || input.Len() != 2 {
				t.Fatalf("59 levels: %v", err)
			}
			// The two lines have one source node. Three units pay SPLIT-INPUT,
			// then START must stop before any shared occurrence is unfolded.
			meter := &creditMeter{credit: 3}
			if res, err := Label(input, meter); res != nil || err != errExhausted || meter.spent != 3 || meter.calls != 3 {
				t.Fatalf("shared component admission: result %v, error %v, meter %+v", res != nil, err, meter)
			}
			ok, err := NewInput(terms, []Line{Record([]byte("x"), ground), Record([]byte("y"), ground)})
			if err != nil {
				t.Fatal(err)
			}
			if r, err := newRun(ok, discard{}); err != nil || len(r.nodes) != 0 {
				t.Fatal("a ground term has no blank node")
			}
		}
	}
	_, err = NewInput(terms, []Line{Record(nil, ref)})
	if r := refusal(t, err); r.Kind != "width" || r.Reason != "occurrences" {
		t.Fatalf("refused %+v", r)
	}
}

// TestTermsInternEqualTermsOnce: equal terms share one identifier, and a literal
// without a language differs from one with an empty language.
func TestTermsInternEqualTermsOnce(t *testing.T) {
	terms := NewTerms()
	a, b := terms.IRI([]byte("x")), terms.IRI([]byte("x"))
	plain, _ := terms.Literal(Literal{Lexical: []byte("v"), Datatype: []byte("t")})
	empty, _ := terms.Literal(Literal{Lexical: []byte("v"), Datatype: []byte("t"), HasLanguage: true})
	if a != b || plain == empty {
		t.Fatalf("ids %d %d, plain %d, empty language %d", a, b, plain, empty)
	}
	if _, err := terms.Triple(a, b, 7); refusal(t, err).Reason != "slot" {
		t.Fatal("a triple over a term that is not interned must be refused")
	}
	if _, err := terms.Literal(Literal{Direction: 9}); refusal(t, err).Reason != "slot" {
		t.Fatal("an unknown direction must be refused")
	}
}
