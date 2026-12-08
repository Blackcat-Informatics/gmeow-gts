// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"errors"
	"math"
	"reflect"
	"testing"
)

var errExhausted = errors.New("credit exhausted")

// creditMeter is a meter with a credit: a debit that the credit cannot cover fails
// with errExhausted and leaves the credit as it was.
type creditMeter struct {
	credit uint64
	spent  uint64
	calls  int
}

func (m *creditMeter) Debit(_ string, units uint64) error {
	m.calls++
	if units > m.credit-m.spent {
		return errExhausted
	}
	m.spent += units
	return nil
}

func referenceCase(t testing.TB, name string) refCase {
	t.Helper()
	for _, c := range loadReference(t).Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no case %q", name)
	return refCase{}
}

// TestOneQuadLedger reproduces the ledger of L1 8.6, EXAMPLE, ONE QUAD, and of the
// corpus entry read/budget/one-quad: the first run debits 49 units for the walk
// and 6 for the canonical line sequence, 55 in all.
func TestOneQuadLedger(t *testing.T) {
	input := referenceCase(t, "one-quad").Input.build(t)
	rec := &Recorder{}
	if _, err := Label(input, rec); err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{ItemSplitInput, 2}, {ItemStart, 5},
		{ItemRefine, 1}, {ItemRefine, 1}, {ItemFixSum, 9}, {ItemCertificate, 10},
		{ItemRefine, 1}, {ItemRefine, 1}, {ItemFixSum, 9}, {ItemCertificate, 10},
		{ItemCanonicalLineSequence, 6},
	}
	if !reflect.DeepEqual(rec.Entries(), want) {
		t.Fatalf("ledger %v, want %v", rec.Entries(), want)
	}
	var walk, total uint64
	for _, e := range rec.Entries() {
		total += e.Units
		if e.Item != ItemCanonicalLineSequence {
			walk += e.Units
		}
	}
	if walk != 49 || total != 55 {
		t.Fatalf("walk %d and total %d units, want 49 and 55", walk, total)
	}
}

// TestMeterStopsAtTheExactDebit gives the meter a credit one unit short at each
// debit that carries units: Label returns the meter's own error and no result,
// makes no debit after the failed one, and has debited exactly the units before it.
func TestMeterStopsAtTheExactDebit(t *testing.T) {
	for _, name := range []string{"one-quad", "two-triangles", "all-statement-kinds"} {
		t.Run(name, func(t *testing.T) {
			input := referenceCase(t, name).Input.build(t)
			full := &logMeter{}
			if _, err := Label(input, full); err != nil {
				t.Fatal(err)
			}
			var before uint64
			for i, e := range full.calls {
				if e.Units == 0 {
					continue
				}
				m := &creditMeter{credit: before + e.Units - 1}
				res, err := Label(input, m)
				if err != errExhausted {
					t.Fatalf("credit short at debit %d (%s): error %v", i, e.Item, err)
				}
				if res != nil {
					t.Fatalf("credit short at debit %d: a result came back", i)
				}
				if m.spent != before || m.calls != i+1 {
					t.Fatalf("credit short at debit %d: spent %d in %d calls, want %d in %d", i, m.spent, m.calls, before, i+1)
				}
				before += e.Units
			}
			m := &creditMeter{credit: before}
			if _, err := Label(input, m); err != nil || m.spent != before {
				t.Fatalf("the whole credit: %v, spent %d of %d", err, m.spent, before)
			}
		})
	}
}

// TestCreditZeroCompletesOnlyAnInputWithoutDebits: an input with no line has no
// debit, and a nonempty ground input pays CANONICAL-LINE-SEQUENCE (L1 8.6).
func TestCreditZeroCompletesOnlyAnInputWithoutDebits(t *testing.T) {
	if _, err := Label(referenceCase(t, "empty").Input.build(t), &creditMeter{}); err != nil {
		t.Fatalf("the empty input: %v", err)
	}
	m := &creditMeter{}
	_, err := Label(referenceCase(t, "ground-only").Input.build(t), m)
	if err != errExhausted {
		t.Fatalf("a ground quad: %v", err)
	}
}

// TestSortChargeOfTheSpecification is the sort example of L1 8.6: five keys of
// logical sizes 8, 24, 40, 40 and 88 cost R(5) * 30 = 90.
func TestSortChargeOfTheSpecification(t *testing.T) {
	got, ok := SortCharge([]uint64{8, 24, 40, 40, 88})
	if !ok || got != 90 {
		t.Fatalf("SortCharge = %d, %v; want 90", got, ok)
	}
	for items, want := range map[uint64]uint64{0: 0, 1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 8: 3, 9: 4} {
		if got := Rounds(items); got != want {
			t.Errorf("Rounds(%d) = %d, want %d", items, got, want)
		}
	}
	if Blocks(0) != 0 || Blocks(1) != 1 || Blocks(8) != 1 || Blocks(9) != 2 || Blocks(math.MaxUint64) != 1<<61 {
		t.Error("Blocks does not round up to 8-byte blocks")
	}
}

// TestSortChargeReportsOverflow: a charge above 2^64-1 is a failed debit.
func TestSortChargeReportsOverflow(t *testing.T) {
	sizes := make([]uint64, 8)
	for i := range sizes {
		sizes[i] = math.MaxUint64
	}
	if _, ok := SortCharge(sizes); ok {
		t.Fatal("a charge of 3 * 2^64 was reported as representable")
	}
	if _, ok := SortCharge(sizes[:1]); !ok {
		t.Fatal("a sort of one item costs nothing")
	}
}

// TestOverflowingChargeFailsTheDebitWithoutReachingTheMeter: the internal debit
// of a charge above 2^64-1 returns an OverflowError and never calls the meter.
func TestOverflowingChargeFailsTheDebitWithoutReachingTheMeter(t *testing.T) {
	m := &logMeter{}
	d := meterDebiter{m}
	big := wv(math.MaxUint64).add(wv(1))
	err := d.debit(ItemKeySort, wv(2).mul(big))
	var overflow *OverflowError
	if !errors.As(err, &overflow) || overflow.Item != ItemKeySort || len(m.calls) != 0 {
		t.Fatalf("overflowing debit: %v, %d calls", err, len(m.calls))
	}
	if !wv(0).mul(big).isZero() || wv(math.MaxUint64).add(wv(0)).over {
		t.Fatal("a zero factor must give zero and the largest charge must still fit")
	}
}

// TestRecorderReplaysItsEntriesInOrder: a cached run is debited again, in order,
// without its zero debits; a failing meter stops the replay.
func TestRecorderReplaysItsEntriesInOrder(t *testing.T) {
	rec := &Recorder{}
	for _, e := range []Entry{{"a", 3}, {"b", 0}, {"c", 4}, {"d", 5}} {
		if err := rec.Debit(e.Item, e.Units); err != nil {
			t.Fatal(err)
		}
	}
	want := []Entry{{"a", 3}, {"c", 4}, {"d", 5}}
	if !reflect.DeepEqual(rec.Entries(), want) {
		t.Fatalf("recorded %v, want %v", rec.Entries(), want)
	}
	into := &logMeter{}
	if err := rec.Replay(into); err != nil || !reflect.DeepEqual(into.calls, want) {
		t.Fatalf("replay: %v, %v", err, into.calls)
	}
	short := &creditMeter{credit: 6}
	if err := Replay(short, rec.Entries()); err != errExhausted || short.spent != 3 || short.calls != 2 {
		t.Fatalf("a short replay: %v, spent %d in %d calls", err, short.spent, short.calls)
	}
}
