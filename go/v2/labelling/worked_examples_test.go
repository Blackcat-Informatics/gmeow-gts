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

// The worked examples of L1 section 12: the identity, copy index, record, canonical
// positions, canonical line sequence and digest of each block, extracted from the
// text of the specification. testdata/worked_examples.json holds the values; the
// inputs are those of the same-named cases of testdata/reference.json.

type specComponent struct {
	Nodes    []string       `json:"nodes"`
	Identity string         `json:"identity"`
	Copy     uint64         `json:"copy"`
	Record   map[string]any `json:"record"`
}

type specExample struct {
	Case       string            `json:"case"`
	Components []specComponent   `json:"components"`
	Positions  map[string][]uint `json:"positions"`
	Lines      []string          `json:"lines"`
	Digest     string            `json:"digest"`
	Record     map[string]any    `json:"record"`
}

func TestWorkedExamplesOfSection12(t *testing.T) {
	raw, err := os.ReadFile("testdata/worked_examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples map[string]specExample
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	inputs := map[string]refInput{}
	for _, c := range loadReference(t).Cases {
		inputs[c.Name] = c.Input
	}
	if len(examples) != 15 {
		t.Fatalf("%d examples, want the fifteen of section 12", len(examples))
	}
	for name, ex := range examples {
		t.Run(name, func(t *testing.T) {
			input, ok := inputs[ex.Case]
			if !ok {
				t.Fatalf("no input %q", ex.Case)
			}
			res, err := Label(input.build(t), &Recorder{})
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(res.Sequence.Digest[:]); got != ex.Digest {
				t.Errorf("digest %s, want %s", got, ex.Digest)
			}
			var lines []string
			for _, e := range res.Sequence.Encodings {
				lines = append(lines, hex.EncodeToString(e))
			}
			if !reflect.DeepEqual(lines, ex.Lines) {
				t.Errorf("canonical line sequence %v, want %v", lines, ex.Lines)
			}
			for node, want := range ex.Positions {
				got, ok := res.Node([]byte(node))
				if !ok {
					t.Fatalf("no label for %s", node)
				}
				if got.Position != uint64(want[0]) || got.LocalPosition != uint64(want[2]) ||
					got.CopyIndex != uint64(want[3]) || hex.EncodeToString(got.Component[:]) != ex.Components[want[1]].Identity {
					t.Errorf("%s labelled %+v, want position %d, component %d, local %d, copy %d", node, got, want[0], want[1], want[2], want[3])
				}
			}
			if len(res.Labels) != len(ex.Positions) {
				t.Errorf("%d labels, want %d", len(res.Labels), len(ex.Positions))
			}
			if len(res.Components) != len(ex.Components) {
				t.Fatalf("%d components, want %d", len(res.Components), len(ex.Components))
			}
			norm := roundTrip(t, normalise(res)).(map[string]any)
			for i, c := range ex.Components {
				if c.Record == nil {
					continue
				}
				got := norm["components"].([]any)[i].(map[string]any)
				checkRecord(t, componentView(got), c.Record)
			}
			if ex.Record != nil {
				checkRecord(t, inputView(norm["statistics"].(map[string]any), res.Statistics), ex.Record)
			}
		})
	}
}

// componentView puts the record of a component in the names of the specification.
func componentView(got map[string]any) map[string]any {
	view := map[string]any{}
	for k, v := range got["dimensions"].(map[string]any) {
		view[k] = v
	}
	for k, v := range got {
		if k != "dimensions" {
			view[k] = v
		}
	}
	blank, singled, lines, incidences := view["blank_nodes"].(float64), view["singled_out"].(float64), view["lines"].(float64), view["incidences"].(float64)
	view["unsettled"] = blank - singled
	view["forest"] = incidences == blank+lines-1
	return view
}

func inputView(stats map[string]any, s InputStatistics) map[string]any {
	view := map[string]any{"guaranteed": s.Guaranteed()}
	for k, v := range stats {
		view[k] = v
	}
	return view
}

// checkRecord compares the fields a block prints with the fields of the result.
func checkRecord(t *testing.T, got, want map[string]any) {
	t.Helper()
	for field, w := range want {
		g := got[field]
		// An empty list prints as [] and is decoded either way.
		if reflect.DeepEqual(w, g) || (isEmptyList(w) && isEmptyList(g)) {
			continue
		}
		t.Errorf("record field %s is %v, want %v", field, g, w)
	}
}

func isEmptyList(v any) bool {
	l, ok := v.([]any)
	return ok && len(l) == 0
}
