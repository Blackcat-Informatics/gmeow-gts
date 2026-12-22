// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func corpusManifest(t *testing.T) map[string]string {
	t.Helper()
	raw, err := readCorpus("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		digest, name, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		manifest[name] = digest
	}
	return manifest
}

// asJSON normalizes a value to its JSON reading, as the conformance runner compares it.
func asJSON(t *testing.T, value any) any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestStateObservationsMatchTheVectors runs every publication and state
// operation case the Go engine computes and compares its result with the
// description's. A case reported as not observed is skipped, not passed.
func TestStateObservationsMatchTheVectors(t *testing.T) {
	manifest := corpusManifest(t)
	for _, description := range []string{StatePublicationDescription, StateOperationsDescription} {
		raw, err := readCorpus(description)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Cases []struct {
				Label  string
				Result any
			}
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		observed := 0
		for _, c := range doc.Cases {
			var fields map[string]any
			if description == StatePublicationDescription {
				fields, err = ObserveStatePublication(t.Context(), readCorpus, manifest, c.Label)
			} else {
				fields, err = ObserveStateOperation(t.Context(), readCorpus, c.Label)
			}
			if errors.Is(err, ErrNotObserved) {
				continue
			}
			if err != nil {
				t.Errorf("%s %s: %v", description, c.Label, err)
				continue
			}
			observed++
			if got := asJSON(t, fields["result"]); !reflect.DeepEqual(got, c.Result) {
				t.Errorf("%s %s: observed %v, want %v", description, c.Label, got, c.Result)
			}
		}
		if observed == 0 {
			t.Errorf("%s: no case observed", description)
		}
	}
}
