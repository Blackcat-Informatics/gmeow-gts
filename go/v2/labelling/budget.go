// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import "fmt"

// Meter receives the labelling debits of L1 8.6. Each debit is made before the
// operation it measures. A non-nil error stops the labelling at once: [Label]
// returns it unchanged and does no further work. A debit of zero units may be
// made; the meter must not fail it (a charge of zero never fails) but may use it
// as an observation point for a caller signal.
type Meter interface {
	Debit(item string, units uint64) error
}

// The item names of the debits of L1 8.6, in the order of the schedule.
const (
	ItemSourceIDRank          = "source_id_rank"
	ItemSplitInput            = "split_input"
	ItemStart                 = "start"
	ItemRefine                = "refine"
	ItemLabelSort             = "label_sort"
	ItemAllocationKeys        = "allocation_keys"
	ItemKeySort               = "key_sort"
	ItemFixSum                = "fix_sum"
	ItemSortEntries           = "sort_entries"
	ItemSplitRemainder        = "split_remainder"
	ItemTwinTest              = "twin_test"
	ItemCertificate           = "certificate"
	ItemSortChildren          = "sort_children"
	ItemSearchWitnesses       = "search_witnesses"
	ItemMapCheck              = "map_check"
	ItemComponentOrder        = "component_order"
	ItemCanonicalLineSequence = "canonical_line_sequence"
)

// Entry is one recorded debit.
type Entry struct {
	Item  string
	Units uint64
}

// Recorder is a Meter without any credit: it keeps every non-zero debit so that
// it can be replayed into another meter (a cached run is debited again, in
// order, whenever its fold is read again).
type Recorder struct {
	entries []Entry
}

// Debit keeps the debit when it is not zero. It never fails.
func (r *Recorder) Debit(item string, units uint64) error {
	if units != 0 {
		r.entries = append(r.entries, Entry{item, units})
	}
	return nil
}

// Entries returns the recorded debits in the order they were made. The slice is
// shared with the recorder.
func (r *Recorder) Entries() []Entry { return r.entries }

// Replay debits the recorded entries into meter, in order.
func (r *Recorder) Replay(meter Meter) error { return Replay(meter, r.entries) }

// Replay debits the entries of an earlier run of the same input into meter, in
// order, and returns the first error of the meter unchanged.
func Replay(meter Meter, entries []Entry) error {
	for _, e := range entries {
		if err := meter.Debit(e.Item, e.Units); err != nil {
			return err
		}
	}
	return nil
}

// OverflowError reports a charge above 2^64-1. Such a charge fails its debit
// whatever the credit is (L1 8.6: a charge is a non-negative integer, and no
// credit holds more than 2^64-1); the caller treats it as a failed debit of the
// labelling credit. The debits made before it have succeeded.
type OverflowError struct {
	Item string
}

func (e *OverflowError) Error() string {
	return fmt.Sprintf("labelling charge %q exceeds 2^64-1", e.Item)
}

// debiter is the internal meter: it takes charges that may exceed 64 bits.
type debiter interface {
	debit(item string, units wide) error
}

type meterDebiter struct{ meter Meter }

func (m meterDebiter) debit(item string, units wide) error {
	if units.over {
		return &OverflowError{Item: item}
	}
	return m.meter.Debit(item, units.v)
}

// tee forwards each debit and keeps the non-zero ones, so that a pass can be
// repeated.
type tee struct {
	into    debiter
	entries []Entry
}

func (t *tee) debit(item string, units wide) error {
	if err := t.into.debit(item, units); err != nil {
		return err
	}
	if !units.isZero() {
		t.entries = append(t.entries, Entry{item, units.v})
	}
	return nil
}

// discard is the meter of an unmetered pass.
type discard struct{}

func (discard) debit(string, wide) error { return nil }
