// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Command observeoperations runs the P10, P11 and P12 operation jobs of the v2 suite through
// the Go engine.
//
// usage: observeoperations PLAN_JSONL VECTORS_V2 [EXPANDED_CORPUS]
//
// PLAN_JSONL holds the jobs `scripts/check_v2_conformance.py --list` writes. VECTORS_V2 is the
// checkout's vectors/v2 directory; EXPANDED_CORPUS is the archive extraction directory that
// holds the inputs the checkout does not. Every file read is checked against the digest
// vectors/v2/SHA256SUMS lists for it.
//
// Standard output receives one observation per computed job as JSON Lines: the job's `id`,
// `suite_sha256` and `input_sha256` and the value of each field the job compares. A job the
// engine cannot compute writes no observation; standard error lists it as `not run` with the
// reason, and the engine matrix reports it as not run.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	v2 "go.blackcatinformatics.ca/gts/v2"
)

// job is one line of the conformance plan.
type job struct {
	ID          string   `json:"id"`
	SuiteSHA256 string   `json:"suite_sha256"`
	InputSHA256 string   `json:"input_sha256"`
	Fields      []string `json:"fields"`
}

// notComputed marks a job the Go engine has no function for. It is reported, not failed.
type notComputed string

func (n notComputed) Error() string { return string(n) }

// corpus reads vectors/v2 files from the checkout or the expanded archive, by manifest digest.
type corpus struct {
	root, inputs string
	digests      map[string]string
}

func openCorpus(root, inputs string) (*corpus, error) {
	//nolint:gosec // the caller names the corpus directory to read.
	raw, err := os.ReadFile(filepath.Join(root, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	c := &corpus{root: root, inputs: inputs, digests: map[string]string{}}
	for line := range strings.Lines(string(raw)) {
		digest, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if !ok || len(digest) != 64 || name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || slices.Contains(strings.Split(name, "/"), "..") {
			return nil, fmt.Errorf("SHA256SUMS: invalid entry %q", line)
		}
		if _, repeated := c.digests[name]; repeated {
			return nil, fmt.Errorf("SHA256SUMS: repeated entry %q", name)
		}
		c.digests[name] = digest
	}
	return c, nil
}

// read returns the bytes of a listed corpus file after checking its digest.
func (c *corpus) read(name string) ([]byte, error) {
	want, listed := c.digests[name]
	if !listed {
		return nil, fmt.Errorf("%s: not listed in SHA256SUMS", name)
	}
	// The name is a SHA256SUMS entry, checked at load to be relative and free of "..".
	data, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(name))) //nolint:gosec // see above.
	if errors.Is(err, os.ErrNotExist) && c.inputs != "" {
		data, err = os.ReadFile(filepath.Join(c.inputs, "vectors", "v2", filepath.FromSlash(name))) //nolint:gosec // see above.
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: missing input, supply the expanded corpus directory", name)
	}
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("%s: checksum mismatch", name)
	}
	return data, nil
}

// observer computes the compared fields of one job of a description.
type observer func(ctx context.Context, c *corpus, j job, fragment string) (map[string]any, error)

// observers maps each description path the Go engine handles to its observer.
var observers = map[string]observer{
	"P12/working-state-handoff/pair.json": observeHandoff,
	v2.SnapshotLocatorDescription:         observeSnapshotLocator,
	v2.StatePublicationDescription:        observeStatePublication,
	v2.StateOperationsDescription:         observeStateOperation,
}

func run(ctx context.Context, plan io.Reader, c *corpus, out io.Writer) error {
	scanner := bufio.NewScanner(plan)
	scanner.Buffer(make([]byte, 1<<20), 1<<26)
	encoder := json.NewEncoder(out)
	for scanner.Scan() {
		var j job
		if err := json.Unmarshal(scanner.Bytes(), &j); err != nil {
			return fmt.Errorf("plan: %w", err)
		}
		name, fragment, _ := strings.Cut(j.ID, "#")
		part, _, _ := strings.Cut(name, "/")
		if part != "P10" && part != "P11" && part != "P12" {
			continue
		}
		observe, handled := observers[name]
		if !handled {
			fmt.Fprintf(os.Stderr, "not run: %s: no Go observer for this description\n", j.ID)
			continue
		}
		fields, err := observe(ctx, c, j, fragment)
		var skipped notComputed
		if errors.As(err, &skipped) || errors.Is(err, v2.ErrNotObserved) {
			fmt.Fprintf(os.Stderr, "not run: %s: %v\n", j.ID, err)
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", j.ID, err)
		}
		got := make([]string, 0, len(fields))
		for k := range fields {
			got = append(got, k)
		}
		slices.Sort(got)
		if want := slices.Sorted(slices.Values(j.Fields)); !slices.Equal(got, want) {
			return fmt.Errorf("%s: observed fields %v differ from the job's fields %v", j.ID, got, want)
		}
		row := map[string]any{"id": j.ID, "suite_sha256": j.SuiteSHA256, "input_sha256": j.InputSHA256}
		for k, v := range fields {
			row[k] = v
		}
		if err := encoder.Encode(row); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// execute runs the command and returns its first failure.
func execute(args []string) (err error) {
	inputs := ""
	if len(args) == 3 {
		inputs = args[2]
	}
	c, err := openCorpus(args[1], inputs)
	if err != nil {
		return err
	}
	//nolint:gosec // the caller names the plan to read.
	plan, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, plan.Close()) }()
	out := bufio.NewWriter(os.Stdout)
	return errors.Join(run(context.Background(), plan, c, out), out.Flush())
}

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: observeoperations PLAN_JSONL VECTORS_V2 [EXPANDED_CORPUS]")
		os.Exit(2)
	}
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "observeoperations:", err)
		os.Exit(1)
	}
}
