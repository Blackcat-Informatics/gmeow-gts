// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func readCorpus(name string) ([]byte, error) { return os.ReadFile("../../vectors/v2/" + name) }

// expectHandoff checks the observation of one handoff label against the
// description's result, compared as JSON as the conformance runner compares it.
func expectHandoff(t *testing.T, label string, want map[string]any) {
	t.Helper()
	got, err := ObserveHandoffPair(t.Context(), readCorpus, label)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var observed map[string]any
	if err := json.Unmarshal(encoded, &observed); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(observed, want) {
		t.Errorf("%s: observed %s, want %v", label, encoded, want)
	}
}

// TestHandoffPairMatchesTheVector reproduces the result of FX-113: the source
// is current, the mapping and both candidate banks verify, and selecting the
// source's bank one is reported next to the candidate's bank zero.
func TestHandoffPairMatchesTheVector(t *testing.T) {
	r, err := newHandoffRun(readCorpus)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := r.scenario(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if h.Status != "complete" || !h.Export {
		t.Fatalf("pair: %+v", h)
	}
	expectHandoff(t, "", r.vector.Result)
}

// TestHandoffControlsAreRefused runs each negative control of FX-113 on its own
// copy of the pair. A control that edits a signed release writes it again.
func TestHandoffControlsAreRefused(t *testing.T) {
	r, err := newHandoffRun(readCorpus)
	if err != nil {
		t.Fatal(err)
	}
	for _, control := range r.vector.Controls {
		t.Run(control.Label, func(t *testing.T) { expectHandoff(t, control.Label, control.Result) })
	}
}
