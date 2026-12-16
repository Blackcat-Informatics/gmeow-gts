// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type exampleRead struct {
	Hash          string `json:"read_sha256"`
	Labelling     uint64
	Cryptographic uint64
}

func exampleBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", path))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 1<<20 {
		t.Fatal("example exceeds the application limit")
	}
	return data
}

func exampleSegmentKey(t *testing.T, pair [2]string) SegmentKey {
	t.Helper()
	var k SegmentKey
	decodeKey(t, pair[0], k.KeyID[:])
	decodeKey(t, pair[1], k.Key[:])
	return k
}

// Use the production whole read to compare both the complete P7 record and
// its companion P4 bytes. A digest of the record alone does not cover those bytes.
func readExample(t *testing.T, data []byte, keys SealingInput, commit string, want exampleRead) []blobDeclaration {
	t.Helper()
	public := exampleBytes(t, "P12/validator.bin")
	id := KeyIdentifier(2, public)
	inputs := ReadInputs{HeldKeys: []HeldKey{{KeyID: id, Algorithm: 2, PublicKey: public}}, TrustedKeys: []Digest{id}, Sealing: keys}
	cap := DefaultReadCapacity()
	cap.RegistryVersion = 3
	cap.LabellingUnits, cap.CryptographicUnits = 1_000_000_000, 1_000_000_000
	ctx := context.Background()
	work := newWork(ctx, cap)
	result, build, err := readWhole(ctx, data, cap, inputs, &work, availableEncoder())
	if err != nil {
		t.Fatal(err)
	}
	if result.File.End != EndAtAuthenticatedCommit || len(result.File.Segments) != 1 {
		t.Fatal("release is not authenticated")
	}
	head := build.wire.Segments[0].Head
	if head == nil || hex.EncodeToString(head[:]) != commit {
		t.Fatal("wrong commit")
	}
	got := sha256.Sum256(result.Encode())
	if hex.EncodeToString(got[:]) != want.Hash || work.spent.Labelling != want.Labelling || work.spent.Cryptographic != want.Cryptographic {
		t.Fatalf("P7 record or work mismatch, record SHA-256 %x, work %+v", got, work.spent)
	}
	return build.content.file.declarations
}

func TestSealedHolderExample(t *testing.T) {
	var fixture struct {
		Input          string `json:"input_file"`
		Length         int
		SHA256, Commit string
		Key            [2]string `json:"external_segment_key"`
		Members        []struct {
			Member int
			Length int
			SHA256 string
			Pin    []json.RawMessage
		} `json:"private_comparisons"`
		Cases []struct {
			View        string
			Observation exampleRead
		}
	}
	if err := json.Unmarshal(exampleBytes(t, "examples/holder.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	data := exampleBytes(t, "examples/"+fixture.Input)
	digest := sha256.Sum256(data)
	if len(data) != fixture.Length || hex.EncodeToString(digest[:]) != fixture.SHA256 || len(fixture.Members) != 2 {
		t.Fatal("wrong holder input")
	}
	reads := map[string]exampleRead{}
	for _, c := range fixture.Cases {
		reads[c.View] = c.Observation
	}
	if len(readExample(t, data, SealingInput{}, fixture.Commit, reads["no-key"])) != 0 {
		t.Fatal("keyless read exposed a member")
	}
	keys := SealingInput{SegmentKeys: []SegmentKey{exampleSegmentKey(t, fixture.Key)}}
	members := readExample(t, data, keys, fixture.Commit, reads["holder"])
	if len(members) != 2 {
		t.Fatal("missing holder member")
	}
	for i, d := range members {
		expected := fixture.Members[i]
		raw, ok := d.bytes()
		if !ok || d.state != blobComplete || d.location != (blobLocation{position: 2, hasMember: true, member: i}) || expected.Member != i {
			t.Fatalf("invalid member %d", i)
		}
		sum := sha256.Sum256(raw)
		unit := hash("gts2 unit", raw)
		if len(raw) != expected.Length || hex.EncodeToString(sum[:]) != expected.SHA256 || d.name.digest != unit || d.name.algorithm != 1 {
			t.Fatalf("wrong reconstructed member %d", i)
		}
		pin, err := json.Marshal([]any{[]any{1, hex.EncodeToString(unit[:])}, len(raw)})
		if err != nil {
			t.Fatal(err)
		}
		actual, err := json.Marshal(expected.Pin)
		if err != nil || !bytes.Equal(pin, actual) {
			t.Fatalf("wrong P4 pin for member %d", i)
		}
	}
}
