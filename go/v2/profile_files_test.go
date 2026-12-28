// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func filesInput(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFilesProfileVectors(t *testing.T) {
	root := "../../vectors/v2/PF-files"
	paths, err := filepath.Glob(filepath.Join(root, "files-*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no PF-files vectors: %v", err)
	}
	for _, path := range paths {
		// Both layout cases require six profiles in the same declaration.
		if filepath.Base(path) == "files-two-layouts.json" {
			continue
		}
		var description struct {
			Cases []struct {
				Input    string `json:"input_file"`
				Read     string `json:"read_result"`
				Capacity struct {
					Lines uint64 `json:"labelled_lines"`
				}
			}
		}
		if err := json.Unmarshal(filesInput(t, path), &description); err != nil {
			t.Fatal(err)
		}
		for _, c := range description.Cases {
			t.Run(c.Input, func(t *testing.T) {
				cap := DefaultReadCapacity()
				cap.LabelledLines = c.Capacity.Lines
				inputs := ReadInputs{Profiles: []ProfileChecks{{ProfileFiles, filesChecks}}}
				switch c.Input {
				case "files-entry-order-refused.bin", "files-entry-order.bin", "files-hide-link-target.bin",
					"files-hide-record-owner.bin", "files-pass-appended.bin", "files-pass.bin":
					if !ReferenceEncoderHeld() {
						t.Skip("the recorded storage check requires zstdref and libzstd 1.5.7")
					}
					inputs.HoldsReferenceEncoder = true
				}
				raw := filesInput(t, filepath.Join(root, c.Input))
				result, _, err := ReadWhole(t.Context(), raw, cap, inputs)
				if err != nil {
					t.Fatal(err)
				}
				if hex.EncodeToString(result.Encode()) != c.Read {
					t.Fatal("whole read differs from the complete recorded PF-files result")
				}
			})
		}
	}
}

func TestSiteReleases(t *testing.T) {
	const root = "../../vectors/v2/examples/"
	var fixture struct {
		Cases []struct {
			Input          string `json:"input_file"`
			Length         int
			SHA256, Commit string
			SegmentKey     [2]string `json:"segment_key"`
			Release        string    `json:"release_iri"`
			Routes         []json.RawMessage
		}
	}
	if err := json.Unmarshal(filesInput(t, root+"sites.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	pub := filesInput(t, root+"../P12/validator.bin")
	id := KeyIdentifier(2, pub)
	expected := []string{"35bd56e347bc62d43af4851cf26b2fdc0f41bf85cdb56e49079e1ffaf0177746", "a1db2e70039e364fb14ecf3621bea5db6cd666b007c32174b320ccc920a7b884"}
	if len(fixture.Cases) != len(expected) {
		t.Fatal("missing release")
	}
	for i, c := range fixture.Cases {
		t.Run(c.Input, func(t *testing.T) {
			raw := filesInput(t, root+c.Input)
			sum := sha256.Sum256(raw)
			if len(raw) > 1<<20 || len(raw) != c.Length || hex.EncodeToString(sum[:]) != c.SHA256 {
				t.Fatal("unadmitted checkpoint")
			}
			var key SegmentKey
			decodeKey(t, c.SegmentKey[0], key.KeyID[:])
			decodeKey(t, c.SegmentKey[1], key.Key[:])
			cap := DefaultReadCapacity()
			cap.RegistryVersion = 3
			cap.LabellingUnits, cap.CryptographicUnits = 1_000_000_000, 1_000_000_000
			inputs := ReadInputs{Profiles: []ProfileChecks{{ProfileFiles, filesChecks}}, HeldKeys: []HeldKey{{KeyID: id, Algorithm: 2, PublicKey: pub}}, TrustedKeys: []Digest{id}, Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}}
			work := newWork(t.Context(), cap)
			result, build, err := readWhole(t.Context(), raw, cap, inputs, &work, availableEncoder())
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(result.Encode())
			if hex.EncodeToString(digest[:]) != expected[i] || work.spent.Labelling != 83290 || work.spent.Cryptographic != 806 {
				t.Fatalf("unexpected site read %x, work %+v", digest, work.spent)
			}
			head := build.wire.Segments[0].Head
			if head == nil || hex.EncodeToString(head[:]) != c.Commit || result.File.End != EndAtAuthenticatedCommit {
				t.Fatal("unauthenticated release")
			}
			fold := build.content.file
			const module = "\x00asm\x01\x00\x00\x00\x00\x02\x01"
			grants := []struct{ role, site, leaf, media, body string }{
				{"public", "a", "index.html", "text/html", "<title>A</title>"},
				{"public", "a", "style.css", "text/css", "body{}"},
				{"public", "b", "index.html", "text/html", "<title>B</title>"},
				{"public", "b", "style.css", "text/css", "body{}"},
				{"editor", "edit", "edit.wasm", "application/wasm", module + []string{"e", "f"}[i]},
				{"administrator", "admin", "admin.wasm", "application/wasm", module + "m"},
			}
			if len(c.Routes) != len(grants) {
				t.Fatal("unexpected route count")
			}
			tree := newFilesTree(fold)
			for j, grant := range grants {
				body := []byte(grant.body)
				unit := hash("gts2 unit", body)
				url := "https://" + grant.site + ".example/" + grant.leaf
				entry := "urn:sites:" + grant.site + "/" + grant.leaf
				pin := []any{[]any{1, hex.EncodeToString(unit[:])}, len(body)}
				route, err := json.Marshal([]any{grant.role, url, entry, grant.media, pin})
				if err != nil {
					t.Fatal(err)
				}
				var declared bytes.Buffer
				if err := json.Compact(&declared, c.Routes[j]); err != nil || !bytes.Equal(declared.Bytes(), route) {
					t.Fatalf("unadmitted route %s", url)
				}
				term, ok := fold.graph.pool.lookup(poolTerm{kind: termIRI, text: entry})
				if !ok {
					t.Fatalf("missing file %s", entry)
				}
				parts, valid := tree.path(term)
				if !valid || len(parts) != 2 || tree.kindName(term) != "RegularFile" || string(tree.values[parts[0]].octets) != grant.site || string(tree.values[parts[1]].octets) != grant.leaf {
					t.Fatalf("invalid path for %s", url)
				}
				mount := tree.iri("urn:sites:mount/" + grant.site)
				rootID := tree.iri("urn:sites:root-" + grant.site)
				rootPath, valid := tree.path(rootID)
				if !valid || len(rootPath) != 1 || rootPath[0] != parts[0] || tree.kindName(rootID) != "Directory" {
					t.Fatalf("wrong root for %s", url)
				}
				client := map[string]string{"public": "T", "editor": "U", "administrator": "V"}[grant.role]
				clientID := tree.iri("urn:sites:" + client)
				entryLeaf := grant.leaf
				files := 1
				if grant.role == "public" {
					entryLeaf = "index.html"
					files = 2
				}
				entryID := tree.iri("urn:sites:" + grant.site + "/" + entryLeaf)
				release := tree.iri(c.Release)
				mounts := tree.out[release][tree.iri("urn:sites:mount")]
				members := tree.out[mount][tree.iri("urn:sites:file")]
				if len(mounts) != 5 || !slices.Contains(mounts, mount) || len(members) != files || !slices.Contains(members, term) {
					t.Fatalf("file outside admitted mount %s", url)
				}
				for property, expected := range map[string]int{"root": rootID, "entry": entryID, "client": clientID} {
					if singleProperty(t, tree, mount, property) != expected {
						t.Fatalf("wrong %s for %s", property, url)
					}
				}
				checkSiteText(t, tree, mount, "origin", grant.site)
				checkSiteText(t, tree, mount, "request", grant.role)
				clientBytes := map[string]string{"T": "static", "U": "browser-edit", "V": "browser-admin"}[client]
				checkSiteAsset(t, fold, tree, clientID, "application/octet-stream", []byte(clientBytes))
				checkSiteAsset(t, fold, tree, term, grant.media, body)
			}
		})
	}
}

func singleProperty(t *testing.T, tree *filesTree, node int, name string) int {
	t.Helper()
	objects := tree.out[node][tree.iri("urn:sites:"+name)]
	if len(objects) != 1 {
		t.Fatalf("expected one %s on term %d", name, node)
	}
	return objects[0]
}

func checkSiteText(t *testing.T, tree *filesTree, node int, name, value string) {
	t.Helper()
	term := tree.pool.term(singleProperty(t, tree, node, name))
	if term.kind != termTypedLiteral || term.aux != xsdString || term.text != value {
		t.Fatalf("wrong %s for term %d", name, node)
	}
}

func checkSiteAsset(t *testing.T, fold *contentFold, tree *filesTree, term int, media string, body []byte) {
	t.Helper()
	checkSiteText(t, tree, term, "media", media)
	unit := hash("gts2 unit", body)
	algorithm := tree.values[singleProperty(t, tree, term, "algorithm")]
	length := tree.values[singleProperty(t, tree, term, "length")]
	digest := tree.values[singleProperty(t, tree, term, "digest")]
	if algorithm.kind != valueUnsigned || algorithm.magnitude != 1 || length.kind != valueUnsigned || length.magnitude != uint64(len(body)) || digest.kind != filesOctets || !bytes.Equal(digest.octets, unit[:]) {
		t.Fatalf("wrong manifest pin for term %d", term)
	}
	ref := blobRef{algorithm: 1, digest: unit}
	if _, hidden := fold.records.hiddenBlobs[ref]; hidden {
		t.Fatal("suppressed blob")
	}
	binding := resolvedBinding{term: leafRef{index: term}, referent: referent{kind: referentBlob, algorithm: 1, digest: unit}}
	_, hidden := fold.records.hiddenBindings[binding]
	if hidden || tree.bindings[term] != 1 || !slices.Contains(fold.records.bindings, binding) {
		t.Fatal("missing or inaccessible binding")
	}
	var matches int
	for _, d := range fold.declarations {
		if d.name == ref {
			reconstructed, ok := d.bytes()
			if !ok || !bytes.Equal(reconstructed, body) {
				t.Fatalf("wrong bytes for term %d", term)
			}
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("term %d resolved %d times", term, matches)
	}
}

// TestSiteRefusalCheckpoint reads the refused release as a second reader: the
// checkpoint is admitted by length and digest and authenticates to the recorded
// commit under its own signer. Refusing the release stays in the application.
func TestSiteRefusalCheckpoint(t *testing.T) {
	const root = "../../vectors/v2/examples/"
	var fixture struct {
		Refusals []struct {
			Input      string `json:"input_file"`
			Length     int
			SHA256     string
			Commit     string
			SegmentKey [2]string `json:"segment_key"`
			PublicKey  string    `json:"public_key"`
		}
	}
	if err := json.Unmarshal(filesInput(t, root+"sites.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Refusals) == 0 {
		t.Fatal("missing refused release")
	}
	for _, c := range fixture.Refusals {
		t.Run(c.Input, func(t *testing.T) {
			raw := filesInput(t, root+c.Input)
			sum := sha256.Sum256(raw)
			if len(raw) != c.Length || hex.EncodeToString(sum[:]) != c.SHA256 {
				t.Fatal("unadmitted checkpoint")
			}
			pub, err := hex.DecodeString(c.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			var key SegmentKey
			decodeKey(t, c.SegmentKey[0], key.KeyID[:])
			decodeKey(t, c.SegmentKey[1], key.Key[:])
			id := KeyIdentifier(2, pub)
			cap := DefaultReadCapacity()
			cap.RegistryVersion = 3
			cap.LabellingUnits, cap.CryptographicUnits = 1_000_000_000, 1_000_000_000
			inputs := ReadInputs{Profiles: []ProfileChecks{{ProfileFiles, filesChecks}}, HeldKeys: []HeldKey{{KeyID: id, Algorithm: 2, PublicKey: pub}}, TrustedKeys: []Digest{id}, Sealing: SealingInput{SegmentKeys: []SegmentKey{key}}}
			work := newWork(t.Context(), cap)
			result, build, err := readWhole(t.Context(), raw, cap, inputs, &work, availableEncoder())
			if err != nil {
				t.Fatal(err)
			}
			head := build.wire.Segments[0].Head
			if head == nil || hex.EncodeToString(head[:]) != c.Commit || result.File.End != EndAtAuthenticatedCommit {
				t.Fatal("refused release does not authenticate to its recorded commit")
			}
		})
	}
}
