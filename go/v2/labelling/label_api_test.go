// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling_test

import (
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

type credit struct {
	remaining uint64
	ledger    []labelling.Entry
	stop      error
}

func (c *credit) Debit(item string, units uint64) error {
	if units > c.remaining {
		return c.stop
	}
	c.remaining -= units
	c.ledger = append(c.ledger, labelling.Entry{Item: item, Units: units})
	return nil
}

func TestOneQuadLedger(t *testing.T) {
	terms := labelling.NewTerms()
	line := labelling.Quad(terms.Blank([]byte("a")), terms.IRI([]byte("urn:p")), terms.IRI([]byte("urn:o")))
	input, err := labelling.NewInput(terms, []labelling.Line{line})
	if err != nil {
		t.Fatal(err)
	}
	meter := &credit{remaining: 55, stop: errors.New("insufficient credit")}
	result, err := labelling.Label(input, meter)
	if err != nil {
		t.Fatal(err)
	}
	want := []labelling.Entry{
		{Item: labelling.ItemSourceIDRank}, {Item: labelling.ItemSplitInput, Units: 2}, {Item: labelling.ItemStart, Units: 5},
		{Item: labelling.ItemRefine, Units: 1}, {Item: labelling.ItemRefine, Units: 1}, {Item: labelling.ItemFixSum, Units: 9},
		{Item: labelling.ItemSortEntries}, {Item: labelling.ItemCertificate, Units: 10},
		{Item: labelling.ItemRefine, Units: 1}, {Item: labelling.ItemRefine, Units: 1}, {Item: labelling.ItemFixSum, Units: 9},
		{Item: labelling.ItemSortEntries}, {Item: labelling.ItemCertificate, Units: 10},
		{Item: labelling.ItemComponentOrder}, {Item: labelling.ItemCanonicalLineSequence, Units: 6},
	}
	if meter.remaining != 0 || !slices.Equal(meter.ledger, want) {
		t.Fatalf("one-quad ledger: %v", meter.ledger)
	}
	if got := hex.EncodeToString(result.Sequence.Digest[:]); got != "b9d7d34d8c7c32a1a3cea4cc400acb8e8e8d61ea0ddca454219ebff500f66ac4" {
		t.Fatalf("one-quad canonical digest %s", got)
	}
	const lineHex = "4005000000000000000001000000000000000575726e3a7001000000000000000575726e3a6f20"
	if got := result.Sequence.Encodings; len(got) != 1 || hex.EncodeToString(got[0]) != lineHex {
		t.Fatalf("one-quad canonical encodings %x", got)
	}
	meter.remaining, meter.ledger = 54, nil
	if result, err = labelling.Label(input, meter); result != nil || err != meter.stop || !slices.Equal(meter.ledger, want[:len(want)-1]) {
		t.Fatalf("one unit short: result present %v, error %v, ledger %v", result != nil, err, meter.ledger)
	}
}
