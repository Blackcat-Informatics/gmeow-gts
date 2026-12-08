// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// corpusDirectory is the shared conformance corpus, relative to this package.
const corpusDirectory = "../../vectors/v2"

// corpusCase is one case of a description of vectors/v2: its keys as written.
type corpusCase map[string]json.RawMessage

// corpusEntry is one description file of vectors/v2 and its cases. Part is the
// first directory below the corpus root, the directory that the files of the
// case are resolved against (vectors/v2/README.md).
type corpusEntry struct {
	Part  string
	Path  string
	Name  string
	Cases []corpusCase
}

// id names a case as Part/entry:label, the form that GTS_CORPUS_FILTER matches.
func (e corpusEntry) id(c corpusCase) string {
	return e.Part + "/" + e.Name + ":" + c.text("label")
}

// text is the string value of key, or empty when it is absent or not a string.
func (c corpusCase) text(key string) string {
	var value string
	if raw, ok := c[key]; ok && json.Unmarshal(raw, &value) == nil {
		return value
	}
	return ""
}

// has reports whether the case has key with a value other than null.
func (c corpusCase) has(key string) bool {
	raw, ok := c[key]
	return ok && string(raw) != "null"
}

// hexBytes is the bytes of the hexadecimal string at key.
func (c corpusCase) hexBytes(key string) ([]byte, error) {
	return hex.DecodeString(c.text(key))
}

// decode reads the value at key into target.
func (c corpusCase) decode(key string, target any) error {
	return json.Unmarshal(c[key], target)
}

// corpusFS is the corpus as a file system, so that every read is relative to its
// root.
func corpusFS(t testing.TB) fs.FS {
	t.Helper()
	if _, err := os.Stat(corpusDirectory); err != nil {
		t.Fatalf("the conformance corpus is not at %s: %v", corpusDirectory, err)
	}
	return os.DirFS(corpusDirectory)
}

// loadCorpus reads every description of the corpus except the proposals, in path
// order. A description whose cases are not a list of objects (the snapshot suite
// of P10 states its cases as lists) holds no case of this form and is skipped.
func loadCorpus(t testing.TB) []corpusEntry {
	t.Helper()
	root := corpusFS(t)
	var entries []corpusEntry
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name == "proposals" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		text, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		cases, entryName, ok := parseDescription(text)
		if !ok {
			return nil
		}
		part, _, _ := strings.Cut(name, "/")
		entries = append(entries, corpusEntry{Part: part, Path: name, Name: entryName, Cases: cases})
		return nil
	})
	if err != nil {
		t.Fatalf("walking the corpus: %v", err)
	}
	return entries
}

// parseDescription reads the name and the cases of a description. It reports false
// for a description whose cases are not a list of objects.
func parseDescription(text []byte) (cases []corpusCase, name string, ok bool) {
	var file struct {
		Name  string          `json:"name"`
		Cases json.RawMessage `json:"cases"`
	}
	if json.Unmarshal(text, &file) != nil || json.Unmarshal(file.Cases, &cases) != nil {
		return nil, "", false
	}
	return cases, file.Name, true
}

// readCorpusFile reads a file that a case names, resolved against the part
// directory of its entry. A file that the corpus stores as a Zstandard frame
// (PACKED.md, name.zst) is expanded. A file that the corpus does not hold and that
// ABSENT.md lists gives errAbsentInput.
func readCorpusFile(t testing.TB, entry corpusEntry, name string) ([]byte, error) {
	t.Helper()
	root := corpusFS(t)
	full := path.Join(entry.Part, name)
	data, err := fs.ReadFile(root, full)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return data, err
	}
	packed, zerr := fs.ReadFile(root, full+".zst")
	if zerr != nil {
		if absentInputs(t)[full] {
			return nil, errAbsentInput
		}
		return nil, err
	}
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(1<<30), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	return decoder.DecodeAll(packed, nil)
}

// errAbsentInput says that an input is one of the files of ABSENT.md, which are
// distributed in a release archive and not in the corpus directory.
var errAbsentInput = errors.New("input listed in ABSENT.md and not present")

var absentList map[string]bool

// absentInputs is the set of corpus paths that ABSENT.md lists.
func absentInputs(t testing.TB) map[string]bool {
	t.Helper()
	if absentList != nil {
		return absentList
	}
	text, err := fs.ReadFile(corpusFS(t), "ABSENT.md")
	if err != nil {
		t.Fatalf("reading ABSENT.md: %v", err)
	}
	absentList = make(map[string]bool)
	for line := range strings.SplitSeq(string(text), "\n") {
		if rest, ok := strings.CutPrefix(line, "| `"); ok {
			name, _, _ := strings.Cut(rest, "`")
			absentList[name] = true
		}
	}
	return absentList
}
