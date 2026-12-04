// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The reference file holds labelled inputs written in a neutral description, the
// complete debit sequence of the reference engine for each (zero debits
// included) and its result. The worked examples of L1 section 12 are among them.

type refTerm struct {
	K   string `json:"k"`
	V   string `json:"v"`
	Lex string `json:"lex"`
	DT  string `json:"dt"`
	S   int    `json:"s"`
	P   int    `json:"p"`
	O   int    `json:"o"`
}

type refLine struct {
	K       string `json:"k"`
	T       []int  `json:"t"`
	G       *int   `json:"g"`
	N       uint64 `json:"n"`
	Payload string `json:"payload"`
}

type refInput struct {
	Terms []refTerm `json:"terms"`
	Lines []refLine `json:"lines"`
}

type refCase struct {
	Name         string          `json:"name"`
	Input        refInput        `json:"input"`
	Debits       [][]any         `json:"debits"`
	Result       json.RawMessage `json:"result"`
	LimitedUnits uint64          `json:"limited_units"`
	Allowance    uint64          `json:"allowance"`
}

type refLimit struct {
	Name     string  `json:"name"`
	Limit    uint64  `json:"limit"`
	Refused  bool    `json:"refused"`
	Units    uint64  `json:"units"`
	Source   string  `json:"source"`
	Nodes    uint64  `json:"nodes"`
	BrokenBy [][]int `json:"broken_by"`
}

type refFile struct {
	Cases  []refCase  `json:"cases"`
	Limits []refLimit `json:"limits"`
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (in refInput) build(t testing.TB) *Input {
	t.Helper()
	terms := NewTerms()
	for i, rt := range in.Terms {
		var id int
		var err error
		switch rt.K {
		case "iri":
			id = terms.IRI(mustHex(t, rt.V))
		case "blank":
			id = terms.Blank(mustHex(t, rt.V))
		case "literal":
			id, err = terms.Literal(Literal{Lexical: mustHex(t, rt.Lex), Datatype: mustHex(t, rt.DT)})
		case "triple":
			id, err = terms.Triple(rt.S, rt.P, rt.O)
		default:
			t.Fatalf("unknown term kind %q", rt.K)
		}
		if err != nil || id != i {
			t.Fatalf("term %d: id %d, %v", i, id, err)
		}
	}
	var lines []Line
	for _, rl := range in.Lines {
		var line Line
		switch rl.K {
		case "quad":
			line = Quad(rl.T[0], rl.T[1], rl.T[2])
		case "reifier":
			line = ReifierBinding(rl.T[0], rl.T[1])
		case "annotation":
			line = Annotation(rl.N, rl.T[0], rl.T[1], rl.T[2])
		case "empty":
			line = EmptyGraph(rl.T[0])
		case "record":
			line = Record(mustHex(t, rl.Payload), rl.T...)
		default:
			t.Fatalf("unknown line kind %q", rl.K)
		}
		if rl.G != nil {
			line.Graph, line.HasGraph = *rl.G, true
		}
		lines = append(lines, line)
	}
	input, err := NewInput(terms, lines)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func loadReference(t testing.TB) refFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/reference.json")
	if err != nil {
		t.Fatal(err)
	}
	var f refFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// logMeter keeps every debit it is given, zero debits included.
type logMeter struct{ calls []Entry }

func (m *logMeter) Debit(item string, units uint64) error {
	m.calls = append(m.calls, Entry{item, units})
	return nil
}

func factorsOf(fs []Factor) [][]uint64 {
	out := [][]uint64{}
	for _, f := range fs {
		out = append(out, []uint64{uint64(f.Kind), f.Value, f.Exponent})
	}
	return out
}

func triple(a [3]uint64) []uint64 { return a[:] }

func failuresOf(fs []Failure) [][]uint64 {
	out := [][]uint64{}
	for _, f := range fs {
		out = append(out, []uint64{f.PathPosition, f.TiedCell, f.ComponentNodes, f.ComponentLines})
	}
	return out
}

func nestingsOf(n [][]uint64) [][]uint64 {
	out := [][]uint64{}
	for _, x := range n {
		out = append(out, append([]uint64{}, x...))
	}
	return out
}

func nonNil(x []uint64) []uint64 {
	if x == nil {
		return []uint64{}
	}
	return x
}

// normalise renders a Result in the shape of the reference file.
func normalise(res *Result) map[string]any {
	labels := [][]any{}
	for _, l := range res.Labels {
		labels = append(labels, []any{hex.EncodeToString(l.Source), l.Position, hex.EncodeToString(l.Component[:]), l.LocalPosition, l.CopyIndex})
	}
	encodings := []any{}
	for _, e := range res.Sequence.Encodings {
		encodings = append(encodings, hex.EncodeToString(e))
	}
	comps := []any{}
	for _, c := range res.Components {
		var largest any
		if c.Dimensions.HasLargestCell {
			largest = c.Dimensions.LargestCell
		}
		comps = append(comps, map[string]any{
			"dimensions": map[string]any{
				"blank_nodes": c.Dimensions.BlankNodes, "lines": c.Dimensions.Lines,
				"label_elements": c.Dimensions.LabelElements, "incidences": c.Dimensions.Incidences,
				"line_bytes": c.Dimensions.LineBytes, "singled_out": c.Dimensions.SingledOut,
				"largest_cell": largest, "allowance": c.Dimensions.Allowance,
			},
			"calls": triple(c.Calls), "chosen_children": c.ChosenChildren[:],
			"target_sizes": nonNil(c.TargetSizes), "attaining": nonNil(c.Attaining),
			"nestings": nestingsOf(c.Nestings), "nesting_depth": c.NestingDepth,
			"branching_depth": c.BranchingDepth,
			"units":           []uint64{c.Units.Start, c.Units.Refine, c.Units.Fix, c.Units.Entries},
			"group_order":     factorsOf(c.GroupOrder),
		})
	}
	s := res.Statistics
	hist := [][]uint64{}
	for _, b := range s.SizeHistogram {
		hist = append(hist, []uint64{uint64(b.Log2), b.Count})
	}
	diag := []any{}
	for _, d := range res.Diagnostic {
		diag = append(diag, []any{failuresOf([]Failure{d.Failure})[0], hex.EncodeToString(d.ComponentSource), hex.EncodeToString(d.CellSource)})
	}
	return map[string]any{
		"labels": labels, "digest": hex.EncodeToString(res.Sequence.Digest[:]), "encodings": encodings,
		"components": comps,
		"statistics": map[string]any{
			"top_components": s.TopComponents, "size_histogram": hist,
			"single_node_components": s.SingleNodeComponents, "blank_nodes": s.BlankNodes,
			"label_elements": s.LabelElements, "incidences": s.Incidences, "singled_out": s.SingledOut,
			"unsettled": s.Unsettled, "blank_bearing_lines": s.BlankBearingLines,
			"blank_bearing_bytes": s.BlankBearingBytes, "calls": triple(s.Calls),
			"chosen_children": s.ChosenChildren[:],
			"units":           []uint64{s.Units.Start, s.Units.Refine, s.Units.Fix, s.Units.Entries},
			"allowance":       s.Allowance, "top_multiplicities": nonNil(s.TopMultiplicities),
			"group_order": factorsOf(s.GroupOrder), "broken_by": failuresOf(s.BrokenBy),
		},
		"diagnostic": diag,
	}
}

// roundTrip puts a value through JSON so that its numbers and nils take the form
// of the decoded reference.
func roundTrip(t testing.TB, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func diffPath(a, b any, path string) string {
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			return path
		}
		for k := range av {
			if d := diffPath(av[k], bv[k], path+"."+k); d != "" {
				return d
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return path + " (length)"
		}
		for i := range av {
			if d := diffPath(av[i], bv[i], path+"[]"); d != "" {
				return d
			}
		}
	default:
		if !reflect.DeepEqual(a, b) {
			return path
		}
	}
	return ""
}

// TestLabelMatchesTheReferenceEngine labels each input of the reference file and
// compares the whole debit sequence, in order and with the zero debits, and the
// whole result.
func TestLabelMatchesTheReferenceEngine(t *testing.T) {
	for _, c := range loadReference(t).Cases {
		t.Run(c.Name, func(t *testing.T) {
			input := c.Input.build(t)
			meter := &logMeter{}
			res, err := Label(input, meter)
			if err != nil {
				t.Fatal(err)
			}
			if len(meter.calls) != len(c.Debits) {
				t.Fatalf("%d debits, want %d", len(meter.calls), len(c.Debits))
			}
			for i, d := range c.Debits {
				if meter.calls[i].Item != d[0].(string) || float64(meter.calls[i].Units) != d[1].(float64) {
					t.Fatalf("debit %d is %v, want %v", i, meter.calls[i], d)
				}
			}
			var want any
			if err := json.Unmarshal(c.Result, &want); err != nil {
				t.Fatal(err)
			}
			if d := diffPath(want, roundTrip(t, normalise(res)), "result"); d != "" {
				t.Fatalf("result differs at %s", d)
			}
		})
	}
}
