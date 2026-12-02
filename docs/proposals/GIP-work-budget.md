<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Complete work budget for generation 2 reads

**Decision status** — `proposed`. Change class: core (reader requirements of L1 and P7, the converter of P9, the cryptographic
processing of P8 and their conformance corpus).

## Summary

A generation 2 read has one complete work budget, made of two credits. Every operation whose attacker-controlled cost can
dominate the read is charged to one of them before the operation starts, and a reader whose credit cannot cover the next
charge returns the typed refusal `budget`. Exhaustion and caller cancellation are results of the read, distinct from success
and from a partial success.

## Motivation

`labelling_units` is not a bound on total labelling work. L1 exempts the `guaranteed` class from limit refusal, leaves
comparison units unlimited and charges neither key sorting, entry sorting nor bookkeeping. An engine that stops for time,
memory or a caller signal produces no L1 outcome. P7 has no capacity for the number or the weighted cost of signature
verifications, sealed-frame openings or recipient unwrap attempts.

A service can therefore admit an input under its declared capacities and still perform far more CPU, allocation or
cryptographic work than the caller's limit appears to permit. The minimum-capacity claim includes 64 GiB of decoded
bytes per read and 128 GiB of rebuilt, formed or labelled weight, so the exposure is largest at that claim.

## Non-goals

- Changing the deterministic label of an input. The label must not depend on engine scheduling or on the implementation.
- Changing the grammar of any frame or item.
- Converting existing files. Existing files need no conversion.
- Charging time, memory or the machine's instructions. Charges are abstract units defined by this text, so that no
  measurement of an engine enters a result.

## Normative change

**Credits.** A generation 2 read has two credits, both declared in its capacity record (P7, "The capacity"), each an unsigned
64-bit integer:

- the LABELLING credit, `labelling_units`, which bounds the labelling charges below;
- the CRYPTOGRAPHIC credit, `cryptographic_units`, a new field of the capacity record, which bounds the cryptographic charges
  below.

A unit is an abstract count fixed by this section and by L1 (8.1). No time, byte count or instruction count of an engine is a
unit. Every charge is a non-negative integer. A charge of one class is debited only from the credit of that class.

**Labelling charges.** The following are debited from the labelling credit:

1. the units (a), (b), (c), (d) and (f) of L1 8.1, each charged as the walk performs the operation to which it belongs. The
   units (e) of L1 8.1 are not debited (see item 2);
2. SORT: a sort of `k` items is charged `k · bitlen(k) · (1 + ceil(e / 8))` units, where `bitlen(k)` is the number of binary
   digits of `k`, `e` is the largest encoded length in bytes among the items as L1 8.1(d) counts them, and the charge is `0`
   when `k` is `0` or `1`. This charge is debited for every sort the walk performs, whatever algorithm the engine uses;
3. SEARCH: a lookup in an ordered set of `k` items is charged `bitlen(k) · (1 + ceil(e / 8))` units, with `e` the largest
   encoded length among the items of that set;
4. CERTIFICATE: each certificate constructed is charged `1 + ceil(b / 8)` units, `b` its encoded length in bytes;
5. ALLOCATION: each encoded value that the walk holds in working storage and whose length depends on input bytes is charged
   `1 + ceil(b / 8)` units, `b` its encoded length in bytes, once, when it is formed. Entries formed are charged by L1 8.1(d)
   and are not charged again by this item. The charge depends on the encoding, not on the number of storage objects or on the
   allocator: an arena and individually allocated records charge identically.

The comparison count, radix passes, byte operations and bookkeeping of an engine's own algorithm play no part in these
charges. A comparison sort and a radix sort of the same keys therefore debit the same units, and an engine MAY use any
algorithm whose result equals the one the charges describe.

**Cryptographic charges.** The following are debited from the cryptographic credit. Each is charged whether its operation
succeeds or fails, and before the operation starts:

- each UNWRAP attempt of P8 (9.4, step 1), for each admitted recipient entry for which the reader holds a recipient key, in the
  order of entries of P8 9.3, charged `U(s, n)`, `s` the suite of the entry and `n` the length in bytes of its wrapped key;
- each SIGNATURE VERIFICATION performed by the read, charged `V(s, n)`, `s` the signature suite and `n` the length in bytes of
  the preimage that the verification hashes;
- each SEALED-FRAME OPENING, charged `O(s, n)`, `s` the cipher of the frame and `n` the length in bytes of its sealed ciphertext.

Each function has the form `base(s, op) + per_byte(s, op) · ceil(n / 8)`. The constants are defined per suite and operation by
a table that P8 carries and that the change adopting this GIP fixes. A suite absent from the table is an input refusal of the
capacity check, decided before any unwrap or opening of that suite.

**Key inputs and access mode.** The charges of a read are a function of exactly these inputs: the file bytes; the capacity,
with both credits and its `access` (P7); and the set of recipient key identifiers the reader holds, each with its suite (P8).
Seeds and other key material are not inputs to any charge. Two readers that hold different recipient keys for the same bytes
and capacity may therefore debit different cryptographic charges and reach different results; each is deterministic for its
own key set. The access mode does not change any charge. It determines when a charge is debited, because a charge waits for
the bytes it measures to be present, and it never changes the order of the debits.

**Debit order and refusal.** The read holds one remaining value for each credit, initially the credit. Debits are made in this
order:

1. The canonical order of the read: the stages of P7 and P8 in the order those documents state, and within the labelling of a
   stage the order of L1 8.3. Each charge is debited immediately before the operation it charges begins.
2. Within one operation, labelling charges are debited in the order of items 1 to 5 above, and cryptographic charges follow in
   the order of P8 9.4 and of P8's frame processing.
3. A debit of `c` units against a remaining value `r` succeeds when `c ≤ r`, and then `r` becomes `r − c`. The arithmetic is
   checked: a charge, or a running sum of charges of one credit, above `2^64 − 1` is a failed debit, because no credit can hold
   it.
4. A failed debit stops the read before its operation starts. No part of that operation runs. The read reports the refusal
   `budget` (P7, "Refusals of the read") with the resource of the failed credit (`labelling` or `cryptographic`) and the stage
   of the operation.
5. The exact credit succeeds. A read whose total charge of a class equals that class's credit completes, and a total one unit
   above it fails at the debit whose charge first carries the running sum above the credit. Charges of zero never fail.

An engine MAY compute the same first failing debit without executing every operation, from the charge totals of each stage and
the canonical prefix sums, provided the refusal, its resource and its stage are the ones that the debit order gives.

**Caller cancellation.** The caller's signal is an external event, and the read observes it at two kinds of observation points:
immediately before each debit, and at each stage boundary of the canonical order. A read that observes the signal stops at that
point with the typed result `cancelled`, and no debit at or after that point is made. A refusal `budget` is reported only when no
signal was observed at or before the observation point of its failed debit. A signal observed at the point of a failed debit
therefore gives `cancelled`. The determinism statement below excludes cancellation: for a given observation point the result is
the same for every engine, but the point at which a caller's signal is observed depends on the caller's timing. This result is
distinct from `budget` and from every successful or partial outcome.

**Guaranteed inputs.** A `guaranteed` input remains free of search and is subject to both credits. The guarantee removes the
need for search. It does not exempt the input from the budget. The refusal `budget` is a result of the read. It is not a
labelling outcome of L1, so it may stop a guaranteed input, and L1-3 is read accordingly. A reader runs the labelling walk of L1
with a limit `L` of `2^64 − 1` and enforces its credits through this section. L1's refusal `limit` is therefore never produced
by a read. That refusal keeps its meaning and its requirement of a non-empty `broken_by` for an engine that declares its own `L`.

**Refusal `budget` and partial information.** The refusal `budget` carries exactly two fields: `resource` (`labelling` `0`,
`cryptographic` `1`) and `stage` (the number of the stage in the canonical order of P7 or P9). It carries no labelling
result, no digest, no canonical map, no guarantee and no `broken_by`, and it does not wait for the search-free run of L1 (8.3).
For a read with access `whole` it is the only result of the read after the capacity check. For a read with access `forward` or
`sparse`, the observations the read has already reported stay as they were reported, when each of their charges was debited
before the stop; a sparse answer already returned is one of them. Every final claim is unavailable: the labelling result, the
content digest, the canonical map, the guarantee, the fold, the compaction and any read success. The read reports none of them,
and it reports no partial labelling as complete.

**Converter.** The converter of P9 debits the same two credits, in the same order, for every labelling, compaction and read it
performs, and it refuses with `budget` in place of the converter's `limit` and `refusal_limit`. It does not use an effectively
unlimited L1 limit as its budget.

**Determinism.** Given the file bytes, the capacity (both credits and `access`) and the set of held recipient key identifiers,
and with no caller signal observed, every engine computes the same debits in the same order and the same first failing debit,
and so reports the same result. The result does not depend on the algorithm, data structures, allocator, parallelism or memory
layout of the engine. An engine that stops at a different operation under a different schedule still reports the same `budget`
refusal with the same resource and stage for the same input and credits.

## Compatibility

- Existing files need no conversion. Files are unchanged.
- The capacity record gains `cryptographic_units`. The capacity record is part of the result of a read, not part of a file, so
  its grammar changes with this GIP and the file grammar does not.
- `labelling_units` keeps its name, and its meaning becomes the complete labelling charge of this section. P7's statement that a
  read keeps no total of limited units is replaced: a read keeps the remaining value of each credit.
- Some reads that could previously complete under an unlimited labelling cost may acquire the refusal `budget`. Those reads are
  the ones whose charges exceed a credit.
- L1 (L1-3 and the walk's limit), P7 (capacity, refusals and the reader's limit), P8 (the cryptographic constants table) and P9
  (the converter), and their conformance vectors, change together.

## Conformance vectors

Every vector states the credits it is run under, the total charge of each class that its input requires, and, for a credit one
unit short, the resource and stage of the refusal. The vectors are defined by the changes that adopt this GIP; this text states
what they must establish.

- Zero credit: a guaranteed graph and a non-guaranteed graph each yield `budget` with resource `labelling` at the first debit
  that carries a non-zero charge, and neither yields a partial labelling.
- Exact fit and one unit short: for each graph, the labelling credit equal to its total labelling charge succeeds with the
  labelled result, and the credit one unit less yields `budget`, resource `labelling`, at the stage of the first debit that
  exceeds it. The same holds for the cryptographic credit.
- Two paths: every exact-fit and one-unit-short vector is computed on a reference path that performs every debit and on an
  optimized path that may use any faster algorithm. Both paths MUST report the same totals and the same refused stage. The
  optimized path is valid only when it reproduces the figures of the schedule, not when it reproduces the result alone.
- Algorithm invariance: a comparison sort and a radix sort of the same keys, and an arena and an individually allocated
  representation of the same entries, debit identical totals and give identical results.
- Repeated signatures: a segment with many signatures reaches the cryptographic credit before the labelling credit when the
  verification charges are the dominant cost.
- Sealed frames: a segment with many sealed-frame openings reaches the cryptographic credit.
- Held keys: the same file read with two different held recipient key sets gives the totals that the schedule gives for each
  set, and failed unwraps are included in the totals.
- Cancellation: a caller signal at each observation point yields `cancelled` with no labelling result; a signal observed at the
  point of a failed debit yields `cancelled`; a failed debit with no signal observed at or before its point yields `budget`.
- Forward and sparse reads: an early `budget` refusal keeps the observations whose charges were debited before the stop and
  reports every final claim as unavailable.
- Minimum-capacity claim: the claim is reviewed against the worst-case charge that its credits permit, by the schedule of this
  section and not by a measurement of an engine.

## Affected engines and implementation plan

All six reference engines implement the charge schedule, the debit order and the refusal `budget`, and exercise the vectors above.
The engines agree on every result, on every debit total and on every refused stage, and no engine reports a partial labelling
as complete. The implementation lands as a normal pull request after acceptance of this GIP, and that pull request links this
document.

## Security and privacy considerations

The complete budget bounds attacker-controlled CPU, allocation and cryptographic work, with the charges defined in units rather
than measured. The refusal records the exhausted resource class and the stage only, not input content and not key material.
A caller's cancellation is not a property of the input, and the result it produces carries no content either.

## Migration and milestone

A reader that predates this GIP keeps its previous behaviour until it adopts the revision. Files are unchanged.

## Alternatives considered

- **Bounding only labelling units.** Rejected. The exempt classes, comparisons and sorting still allow unbounded work.
- **Per-engine limits.** Rejected. Different engines would give different results for the same input, which breaks
  conformance.
- **Measured costs (time, instructions or allocator calls).** Rejected. Their values depend on the engine and the machine, so
  two engines cannot compute the same refusal.
- **Charging the comparisons of each engine's own sort.** Rejected. A comparison sort and a radix sort of the same keys would
  debit different totals for the same input.
