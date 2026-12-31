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
	Hash          string
	Labelling     uint64
	Cryptographic uint64
}

// exampleReads holds the regression values of the complete reads: the SHA-256 of the
// encoded P7 record and the two work charges. The key is the vector file, its view or
// path and, for custody, the key input. The Python table states the same values.
var exampleReads = map[string]exampleRead{
	"holder.json/holder":                   {"c528271bf6855aee3893b6794d75571c315d5b7da05ebaf585c5773c070363ca", 72, 893},
	"holder.json/no-key":                   {"7915f42645c290cae88ff4acabb176ef941aa287f3429dfc72e67f38f76f76c8", 0, 640},
	"custody.json/predecessor/b_only":      {"7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389", 72, 715},
	"custody.json/predecessor/both":        {"c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60", 216, 810},
	"custody.json/original/b_only":         {"7b83ca57c6fc1a657b13f1109f3bb8daf0ca99a24a87afe1bf7eee03590de08f", 72, 783},
	"custody.json/original/both":           {"6a82071166a25aec7bc4e7bad0e90261423ce1bb514278397d33c69494816bc3", 216, 878},
	"custody-controls.json/wrap/b_only":    {"588714faf258535bde52c052a53cce0ebb7a143f1427283bdde5b5fa46367b36", 72, 715},
	"custody-controls.json/wrap/both":      {"79a3aa7340bf357807ac9b52b0fb7581f890ca41a56a07435c688a10aefaeb0d", 216, 896},
	"custody-controls.json/shared/b_only":  {"7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389", 72, 715},
	"custody-controls.json/shared/both":    {"c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60", 216, 810},
	"custody-controls.json/derived/b_only": {"7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389", 72, 715},
	"custody-controls.json/derived/both":   {"c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60", 216, 810},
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
func readExample(t *testing.T, data []byte, keys SealingInput, commit, name string) []blobDeclaration {
	t.Helper()
	want, ok := exampleReads[name]
	if !ok {
		t.Fatalf("no expected read for %s", name)
	}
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
	}
	if err := json.Unmarshal(exampleBytes(t, "examples/holder.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	data := exampleBytes(t, "examples/"+fixture.Input)
	digest := sha256.Sum256(data)
	if len(data) != fixture.Length || hex.EncodeToString(digest[:]) != fixture.SHA256 || len(fixture.Members) != 2 {
		t.Fatal("wrong holder input")
	}
	if len(readExample(t, data, SealingInput{}, fixture.Commit, "holder.json/no-key")) != 0 {
		t.Fatal("keyless read exposed a member")
	}
	keys := SealingInput{SegmentKeys: []SegmentKey{exampleSegmentKey(t, fixture.Key)}}
	members := readExample(t, data, keys, fixture.Commit, "holder.json/holder")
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
