// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import "slices"

// lineUnits returns the start charges of the lines of a call (L1 8.1 (a)): the
// cost of one map check.
func (s *search) lineUnits(c *refined) wide {
	var total wide
	for _, cell := range c.lineCells {
		for _, line := range cell {
			total = total.add(wv(s.r.lineBlocks(line)))
		}
	}
	return total
}

// debitFixing debits the FIX-SUM and the entry sort of a fixing (L1 8.6 item 5)
// and returns the size of the free remainder for the debit of item 6, which the
// caller makes only when it goes on to discover the nested components. The call
// must stand between enter and leave of the fixed nodes.
func (s *search) debitFixing(d debiter, c *refined, fixed []int) (wide, error) {
	p := s.plan(c, fixed)
	if err := d.debit(ItemFixSum, p.fixUnits.add(p.entryUnitsSum)); err != nil {
		return wide{}, err
	}
	var acc sortAcc
	for _, length := range p.entryLengths {
		acc.add(wv(entryFixedSize).add(length))
	}
	if err := d.debit(ItemSortEntries, acc.charge()); err != nil {
		return wide{}, err
	}
	return p.remainder, nil
}

// debitCompletion debits the completion of a call or of a child and returns its
// certificate size: the sort of the nested certificates (item 9), the check of
// each exchange map of consecutive equal nested certificates (item 11) and the
// certificate itself (item 8).
func (s *search) debitCompletion(d debiter, c *refined, entries []entry, nested []*call) (wide, error) {
	if len(nested) >= 2 {
		var acc sortAcc
		for _, n := range nested {
			acc.add(wv(entryFixedSize).add(n.weight))
		}
		if err := d.debit(ItemSortChildren, acc.charge()); err != nil {
			return wide{}, err
		}
		ordered := slices.Clone(nested)
		sortNested(ordered)
		equal := 0
		for i := 1; i < len(ordered); i++ {
			if compareCertificates(ordered[i-1], ordered[i]) == 0 {
				equal++
			}
		}
		if equal != 0 {
			if err := d.debit(ItemMapCheck, wi(equal).mul(s.lineUnits(c))); err != nil {
				return wide{}, err
			}
		}
	}
	weight := wv(certificateFixedSize)
	for _, e := range entries {
		weight = weight.add(wv(entryFixedSize + uint64(len(e.enc))))
	}
	for _, n := range nested {
		weight = weight.add(n.weight)
	}
	if err := d.debit(ItemCertificate, wv(1).add(weight.blocksW())); err != nil {
		return wide{}, err
	}
	return weight, nil
}
