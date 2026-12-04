// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"encoding/hex"
	"errors"
	"reflect"
	"sync"
	"testing"
)

// TestLimitedUnitsDependOnTheSourceOrder reproduces L1 8.3: the directed 4-cycle
// a -> b -> c -> d -> a has the limited units 154 and the isomorphic
// a -> c -> b -> d -> a has 202, and COMPL(3, 5) has 3,506 and 4,539 under the
// relabelling of seed 5, whose allowance is 2,608 (13.1). The unlimited run gives
// the result of the metered run.
func TestLimitedUnitsDependOnTheSourceOrder(t *testing.T) {
	for _, c := range loadReference(t).Cases {
		if c.LimitedUnits == 0 {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			input := c.Input.build(t)
			res, units, err := LabelLimited(input, MaxUnits)
			if err != nil {
				t.Fatal(err)
			}
			if units != c.LimitedUnits || res.Statistics.Allowance != c.Allowance {
				t.Fatalf("limited units %d and allowance %d, want %d and %d", units, res.Statistics.Allowance, c.LimitedUnits, c.Allowance)
			}
			metered, err := Label(input, &Recorder{})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normalise(res), normalise(metered)) {
				t.Fatal("the limited walk and the metered run label differently")
			}
		})
	}
	totals := map[string]uint64{"cycle4-abcd": 154, "cycle4-acbd": 202, "compl-3-5": 3506, "compl-3-5-renamed": 4539, "ring5-bidirectional": 640}
	for name, want := range totals {
		if got := referenceCase(t, name).LimitedUnits; got != want {
			t.Errorf("%s: reference limited units %d, want %d", name, got, want)
		}
	}
	if got := referenceCase(t, "compl-3-5").Allowance; got != 2608 {
		t.Errorf("COMPL(3, 5) allowance %d, want 2608", got)
	}
}

// TestLimitRefusalAtTheFirstChargeAboveTheLimit: the walk ends at the first charge
// after which R exceeds max(L, A), with the failure records, the source and node
// count of the top component and the value of R after the charge (L1 8.3 step 6).
func TestLimitRefusalAtTheFirstChargeAboveTheLimit(t *testing.T) {
	for _, l := range loadReference(t).Limits {
		input := referenceCase(t, l.Name).Input.build(t)
		res, units, err := LabelLimited(input, l.Limit)
		if !l.Refused {
			if err != nil || res == nil || units == 0 {
				t.Errorf("%s at %d: %v", l.Name, l.Limit, err)
			}
			continue
		}
		var refused *LimitRefused
		if !errors.As(err, &refused) || res != nil {
			t.Errorf("%s at %d: want a limit refusal, got %v", l.Name, l.Limit, err)
			continue
		}
		var broken [][]int
		for _, f := range refused.BrokenBy {
			broken = append(broken, []int{int(f.PathPosition), int(f.TiedCell), int(f.ComponentNodes), int(f.ComponentLines)})
		}
		if refused.Units != l.Units || hex.EncodeToString(refused.Source) != l.Source || refused.Nodes != l.Nodes || !reflect.DeepEqual(broken, l.BrokenBy) {
			t.Errorf("%s at %d: %+v, want units %d source %s nodes %d broken by %v", l.Name, l.Limit, refused, l.Units, l.Source, l.Nodes, l.BrokenBy)
		}
	}
}

// TestLabelDoesNotDependOnSchedulingOrMapOrder labels one input many times, some of
// them at once, and gets one ledger and one result.
func TestLabelDoesNotDependOnSchedulingOrMapOrder(t *testing.T) {
	input := referenceCase(t, "petersen").Input.build(t)
	first := &logMeter{}
	res, err := Label(input, first)
	if err != nil {
		t.Fatal(err)
	}
	want := normalise(res)
	var wg sync.WaitGroup
	failures := make(chan string, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m := &logMeter{}
			got, err := Label(input, m)
			if err != nil || !reflect.DeepEqual(m.calls, first.calls) || !reflect.DeepEqual(normalise(got), want) {
				failures <- "a concurrent run differs"
			}
		}()
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
}

// TestIsomorphicInputsShareTheCanonicalSequence: the canonical line sequence does
// not depend on the order of the lines or on the source identifiers (L1 section 9,
// property 1).
func TestIsomorphicInputsShareTheCanonicalSequence(t *testing.T) {
	digest := func(name string) string {
		res, err := Label(referenceCase(t, name).Input.build(t), &Recorder{})
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(res.Sequence.Digest[:])
	}
	for _, pair := range [][2]string{
		{"two-triangles", "two-triangles-shuffled"},
		{"g1-g2", "g1-g2-z"},
		{"g1-g2", "g1-g2-m"},
		{"compl-3-5", "compl-3-5-renamed"},
		{"cycle4-abcd", "cycle4-acbd"},
	} {
		if digest(pair[0]) != digest(pair[1]) {
			t.Errorf("%s and %s are isomorphic but their digests differ", pair[0], pair[1])
		}
	}
}
