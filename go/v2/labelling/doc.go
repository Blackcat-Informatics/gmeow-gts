// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Package labelling computes the L1 canonical labelling of the blank nodes of
// a GTS v2 fold, together with the work budget meter of L1 section 8.6.
//
// An [Input] is a validated sequence of typed lines over interned terms
// (L1 section 3). [Label] runs the metered labelling: it makes every debit of
// the schedule of L1 8.6, in order, through a [Meter], and returns either the
// [Result] or the first error of the meter, unchanged, with no further work. The
// debit sequence, the item names and the units are those of the reference
// engine; the label, the digest and the statistics do not depend on scheduling
// or on map iteration order.
//
// [LabelLimited] runs the unmetered walk of L1 8.3 against a work limit and
// reports the limited units. [SortCharge], [Blocks] and [Rounds] are the
// helpers of the sort bound of L1 8.6.
//
// An Input is immutable after construction and may be labelled by several
// goroutines at once; a Meter is used by one Label call at a time.
package labelling
