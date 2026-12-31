// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

// Compare the private witness rows directly. This checks the native answer
// for the fixed patterns in the example without relying on a proof suite.
func TestPrivateQueryExample(t *testing.T) {
	var input struct {
		Native string `json:"native_input"`
		SHA256 string `json:"native_sha256"`
		Join   struct {
			L, R     [][2]string
			Withheld [2]string
		} `json:"join_inputs"`
		Cases []struct {
			Name      string
			Private   struct{ Binding []json.RawMessage } `json:"private_input"`
			Statement []json.RawMessage                   `json:"public_statement"`
		}
	}
	if err := json.Unmarshal(exampleBytes(t, "examples/private-query.json"), &input); err != nil {
		t.Fatal(err)
	}
	raw := exampleBytes(t, "examples/"+input.Native)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != input.SHA256 || len(input.Cases) != 7 {
		t.Fatal("unexpected query inputs")
	}
	var native struct {
		Cases []struct {
			Name  string
			Scans map[string]struct {
				Result struct {
					Kind string
					Rows [][]any
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &native); err != nil {
		t.Fatal(err)
	}
	for _, c := range input.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var coverage []string
			var query, want []any
			if err := json.Unmarshal(c.Private.Binding[7], &coverage); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(c.Statement[5], &query); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(c.Statement[6], &want); err != nil {
				t.Fatal(err)
			}
			var got []any
			switch query[0] {
			case "ask":
				if !reflect.DeepEqual(query, []any{"ask", "knows"}) {
					t.Fatal("unexpected ASK")
				}
				for _, scan := range native.Cases {
					if scan.Name != c.Name {
						continue
					}
					result := scan.Scans["knows"].Result
					if len(result.Rows) > 4 {
						t.Fatal("row limit")
					}
					expected := "complete"
					switch result.Kind {
					case "incomplete":
						expected = "prefix"
						got = []any{"incomplete"}
					case "absent", "exact":
						got = []any{"exact", false}
					default:
						t.Fatal("unsupported scan")
					}
					if !reflect.DeepEqual(coverage, []string{"knows", expected}) {
						t.Fatal("certified coverage differs from the ASK scan")
					}
					for _, row := range result.Rows {
						if row[0] == "<urn:ex:alice>" && row[1] == "<urn:ex:knows>" && row[2] != nil && row[3] == nil {
							got = []any{"exact", true}
						}
					}
				}
			case "count":
				project := []any{"project", "?x", []any{"join", "L", "R"}}
				if !reflect.DeepEqual(query[2], project) || (query[1] != "bag" && query[1] != "distinct") {
					t.Fatal("unsupported projection")
				}
				if len(coverage) != 4 || !reflect.DeepEqual(coverage[:3], []string{"L", "complete", "R"}) {
					t.Fatal("unsupported join coverage")
				}
				partial := coverage[3] == "prefix"
				if !partial && coverage[3] != "complete" {
					t.Fatal("unsupported coverage")
				}
				if len(input.Join.L)+len(input.Join.R) > 4 {
					t.Fatal("row limit")
				}
				right := map[string]int{}
				for _, row := range input.Join.R {
					if !partial || row != input.Join.Withheld {
						right[row[0]]++
					}
				}
				seen := map[string]bool{}
				count := 0
				for _, row := range input.Join.L {
					if n := right[row[0]]; n > 0 {
						count += n
						seen[row[0]] = true
					}
				}
				if count > 4 {
					t.Fatal("join limit")
				}
				if query[1] == "distinct" {
					count = len(seen)
				}
				kind := "exact"
				if partial {
					kind = "lower-bound"
				}
				got = []any{kind, float64(count)}
			default:
				t.Fatal("unsupported query")
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}
