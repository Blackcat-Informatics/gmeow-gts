<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — A non-critical summary frame for value ranges and term membership

**Decision status** — `accepted` for generation 2. [P2 §9b](../v2/P2.md) assigns the frame,
entry kinds, coverage laws and finding reasons. [P5 §4.5](../v2/P5.md) defines its grammar,
scope, comparison, disclosure constraints and cost. [P7 §3.9a](../v2/P7.md) defines selection.

A holder can reuse a checked summary on repeated filtered scans of an immutable segment.
The closing indexes identify graphs and units. They cannot rule out a timestamp interval
or a term. Adding fields would break their fixed arity. A profile cannot add a frame.
An independent ordinary frame lets earlier readers continue folding after reporting
an unknown noncritical type. Existing files and packages require no conversion.

An untrusted writer can lie, arrange costly overlapping claims, disclose term membership
or try to reuse a valid signature with different data. A signature authenticates the claim.
Comparison establishes its agreement with the covered rows. Exclusion requires both.
An unsigned entry can guide order only. Disjoint coverage bounds comparison work.
A public filter permits dictionary guesses even with a random seed. Sealed content stays
outside the summary. The frame introduces no new signature algorithm or labelling pass.

The [summary cases](../../vectors/v2/P5/segment-summary.json) cover the two comparisons,
older readers, unverified and false claims, bounds and authenticated selection. Independent
engines qualify admission and comparison before enabling selection, then exchange
writer output and compare plans under the same trust inputs. These are requirements for
implementation claims. The registry remains open until specification publication.
