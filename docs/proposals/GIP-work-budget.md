<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Complete work budget for generation 2 reads

**Decision status** — `proposed`. Change class: core (reader requirements of L1 and P7, the converter of P9 and their conformance
corpus).

## Summary

A generation 2 read has one complete work budget. Every operation whose attacker-controlled cost can dominate the read
is charged to that budget, and a reader that exhausts it returns a typed capacity result. Exhaustion and caller
cancellation are results of the read, distinct from success and from a partial success.

## Motivation

`labelling_units` is not a bound on total labelling work. L1 exempts the `guaranteed` class from limit refusal, leaves
comparison units unlimited and charges neither key sorting, entry sorting nor bookkeeping. An engine that stops for time,
memory or a caller signal produces no L1 outcome. P7 has no capacity for the number or the weighted cost of signature
verifications, sealed-frame openings or other cryptographic operations.

A service can therefore admit an input under its declared capacities and still perform far more CPU, allocation or
cryptographic work than the caller's limit appears to permit. The minimum-capacity claim includes 64 GiB of decoded
bytes per read and 128 GiB of rebuilt, formed or labelled weight, so the exposure is largest at that claim.

## Non-goals

- Changing the deterministic label of an input. The label must not depend on engine scheduling or on the implementation.
- Changing the grammar of any frame or item.
- Converting existing files. Existing files need no conversion.

## Normative change

**Complete charge.** Every operation in the following list is charged to the budget of its read, in units defined in L1 or
P7:

- each comparison made while sorting or searching labelled entries;
- each key and entry sort and each bookkeeping step of the labelling walk;
- each allocation whose size depends on input bytes;
- each certificate construction;
- each signature verification and each sealed-frame opening.

**Budget exhaustion.** A reader that reaches a budget limit stops the operation and reports the typed result `limit` for the
resource that was exhausted. The reader MUST NOT report a partial labelling as if it were complete.

**Caller cancellation.** A caller signal ends the read with the typed result `cancelled`. This result is distinct from
`limit` and from every successful or partial outcome.

**Guaranteed inputs.** A `guaranteed` input remains free of search, but it is still subject to the caller's hard resource
ceiling. The guarantee removes the need for search. It does not exempt the input from the budget.

**Converter.** The converter of P9 uses the same explicit budget as a reader. It does not use an effectively unlimited L1
limit.

**Determinism.** The charge for an input is a function of its bytes and of the budget only. An engine that stops at a
different point under a different schedule still reports the same typed result for the same input and budget.

## Compatibility

- Existing files need no conversion.
- Some reads that could previously complete under an unlimited labelling cost may acquire a typed `limit` result. Those
  reads are the ones that exceed the complete budget.
- L1, P7, P9 and their conformance vectors change together.

## Conformance vectors

- Zero budget: a guaranteed graph and a non-guaranteed graph each yield `limit`, not a partial labelling.
- Boundary budget: the exact budget that a graph needs succeeds, and one unit less yields `limit`.
- Repeated signatures: a segment with many signatures reaches the signature budget before the labelling budget when the
  signature count is the dominant cost.
- Sealed frames: a segment with many sealed-frame openings reaches the cryptographic budget.
- Cancellation: a caller signal at each stage yields `cancelled` with no labelling result.
- Minimum-capacity claim: the claim is reviewed against the worst-case work that its limits permit.

## Affected engines and implementation plan

All six reference engines implement the charge and exercise the boundary vectors. The engines agree on every result,
and no engine reports a partial labelling as complete. The implementation lands as a normal pull request after acceptance
of this GIP, and that pull request links this document.

## Security and privacy considerations

The complete budget bounds attacker-controlled CPU, allocation and cryptographic work. The result records the exhausted
resource class only, not input content.

## Migration and milestone

A reader that predates this GIP keeps its previous behaviour until it adopts the revision. Files are unchanged.

## Alternatives considered

- **Bounding only labelling units.** Rejected. The exempt classes, comparisons and sorting still allow unbounded work.
- **Per-engine limits.** Rejected. Different engines would give different results for the same input, which breaks
  conformance.
