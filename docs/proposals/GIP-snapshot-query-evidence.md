<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Evidence for compound snapshot queries

**Decision status** — proposed. This companion to the [queryable snapshot proposal](GIP-queryable-snapshots.md) states when a
result composed from several snapshot scans is exact, what it can still assert when a scan is incomplete, and which scans
decide each assertion. It defines no query syntax, plan or join algorithm. Those belong to engines.

The requirements below take the label `QE-n`. On adoption they move into the part that holds the snapshot query.

## 1. Inputs

A compound query is evaluated over PRIMITIVE SCANS. A scan is one served pattern and its typed result: `exact`, `absent`,
`incomplete`, `unsupported` or `failed`. These laws take each scan result as given. They assume that the reader produced it
by the snapshot query procedure of the base proposal, over a snapshot that is CERTIFIED for the scan's binding (QS-6 of the base
proposal). A pin of a layout is not enough: each layout a scan reads needs its own trusted derivation for that binding and its
own manifest. The laws therefore assume the checks of that procedure: block identity, structure, fences and counts. They add
no check of their own to a block.

A scan result is COMPLETE when it is `exact` or `absent`. It is PARTIAL when it is `incomplete`. The rows of a partial result
are verified matches. They are not every match.

THE BINDING of a scan is the source state name with its hash algorithm, the projection law, the variant, the audience and
the dataset digest. The snapshot identity is not part of it. Two snapshots of one projected dataset with different layouts
have one binding, and their scans compose when each is certified for that binding.

**QE-1.** A reader MUST evaluate a compound query only over scans of one binding. When the scans of a query have different
bindings, the result is `unsupported` with the reason `binding`, and no row is reported.

Blank-node labels make this necessary. A label is the position of a node in the labelling of the projected dataset, so two
scans name one node with one label only when they share the dataset digest.

## 2. Solutions and multiplicity

A row of a scan is a quad of the projected dataset. Matching it against the scan's pattern gives one SOLUTION: a mapping
from the pattern's variables to the row's terms. A variable that occurs twice in a pattern matches only rows whose two
components are equal.

Rows form a set: a quad occurs at most once. Solutions form a bag. Two distinct rows can give one projected binding. Each
such row is a distinct WITNESS of that binding, and the binding has one solution per witness. A join of two solutions
gives one solution for each compatible pair, so its multiplicity is the product of witness counts.

THE GRAPH SCOPE of a pattern is the fourth slot. A bound default graph matches only rows in the default graph. A bound named
graph matches only rows in that graph. A graph variable ranges over named graphs only: a row in the default graph gives no
solution to a pattern whose graph slot is a variable, because no term names the default graph.

TERM EQUALITY. Two solutions are compatible when they map every shared variable to equal terms. Terms are equal exactly
when they are the same snapshot term, compared as the base proposal compares terms: bytewise, by tag and key. A typed
literal is not equal to another lexical form of the same value, and a language text is compared byte for byte. A reader
MUST NOT apply value equality, case folding or datatype promotion when it composes scans.

A blank node in a row of a layout is a local dictionary rank of that layout. Before a reader compares terms of scans of different
layouts, it establishes the canonical term that each rank names. Equality is decided on canonical terms. A reader MAY compare
local ranks numerically only after it has established that the two layouts share one canonical ranking of those terms. The row
identity and the proof of a cross-layout row agree: a row is identified by its canonical terms, and its proof names the scans
that supplied it whatever their layouts.

**QE-2.** A reader MUST derive solutions from rows by the matching of this section, MUST keep one solution per witness, MUST
decide term equality on canonical terms, and MUST NOT compare local ranks of different layouts unless their canonical ranking is
established.

PROOF OF A SOLUTION. Each observed solution carries a PROOF: the set of scans whose verified rows together make the solution a
match. A scan row proves its own solution. A join proves a merged solution by the union of the proofs of its two rows, so one
compatible pair of verified rows from both scans is a derivation, and a compound witness is not in general one scan. A bind join
or EXISTS keeps a solution by the union of the outer proof and the inner proof. A NOT EXISTS keeps a solution by the outer proof
and the inner absence proof, a complete scan with no solution. A projection keeps the proof of each kept solution. A proof
suffices when a verifier can check each scan it names, and it is what an existence answer reports.

## 3. Composition

PROPAGATION. The evaluation order of the fixtures is a fixture policy only: a join reads its left operand first, and an outer scan is read
before each inner scan. A production planner MAY read the scans in any order, interleave them or reuse an equivalent
substitution. The laws of this section hold for the scans a planner reads: its result and its proofs follow the same rules, and
a consulted failure propagates whatever the order. A scan that an operation reads is CONSULTED. When a consulted scan is `failed` or
`unsupported`, the operation stops and reports that kind, naming the scan. A scan that is not consulted cannot fail the
operation. A reader reports only failures it observes, and it does not read a scan that a deciding result of an earlier
operand makes unnecessary.

SHORT-CIRCUIT. A reader MAY stop reading once a deciding result is known: an exact empty operand of a join, an exact empty
outer side of a bind join, or a verified witness that answers an existence test. Stopping reads no further rows and makes no
further request for the scans it does not read.

Each operator gives a result of one of three kinds: `exact`, with every solution; `incomplete`, with OBSERVED solutions;
or one of the propagated kinds above. An `exact` result names the DECIDING scans: the evidence a verifier needs to accept
that result. An `incomplete` result names the consulted scans, its transcript.

### 3.1 Join

The join of `A` and `B` holds the merge of every compatible pair.

- When the left side is `exact` with no solution, the join is `exact` with no solution. That side alone decides it, even
  when the other side is partial, and the right side is not read. When only the right side is `exact` with no solution,
  the left side is read first and the result is `exact` with no solution, decided by the right side.
- When both sides are `exact`, the join is `exact`, decided by both. It can be empty: an EMPTY EXACT JOIN.
- Otherwise the join is `incomplete`. Its observed solutions are the join of the observed solutions of the sides.

### 3.2 Correlated scans

A CORRELATED operator runs an inner pattern once for each outer solution `μ`. Each run substitutes `μ` into the inner
pattern's shared variables. A substitution places a term unchanged. Each run is a primitive scan of its own, with its own
result and its own evidence.

- BIND JOIN. The result holds `μ ∪ ν` for each outer solution `μ` and each solution `ν` of its inner scan. It is `exact`
  when the outer side and every inner scan are complete. When the outer side is `exact` with no solution, it is `exact`
  with no solution, decided by the outer side alone. Otherwise it is `incomplete`.
- EXISTS. An outer solution is KEPT when its inner scan has a solution, whether that scan is complete or partial. One verified
  witness suffices. It is DROPPED when its inner scan is complete with no solution. Otherwise it is UNDECIDED.
- NOT EXISTS. An outer solution is KEPT when its inner scan is complete with no solution. It is DROPPED when its inner scan has a
  solution, whether complete or partial. Otherwise it is UNDECIDED.

An `EXISTS` or `NOT EXISTS` result is `exact` exactly when the outer side is `exact` and no outer solution is undecided. It
then holds the kept solutions. Otherwise it is `incomplete`: the observed solutions are the kept ones, and the undecided
outer solutions are listed apart. A negation can drop or keep a solution only from evidence about that solution. A
partial outer side can hide further outer solutions, so the result is then `incomplete` even when every inner scan is
complete.

### 3.3 Existence of a solution

A boolean question asks whether an expression has a solution.

- When the expression has an observed solution, the answer is `exact` true. One verified witness proves a positive answer,
  so a partial scan that holds a witness decides it, and the reader need not read further rows or unrelated scans. The
  deciding scan is the one that supplied the witness.
- When the expression is `exact` with no solution, the answer is `exact` false.
- Otherwise the answer is `incomplete` and gives no value.

A false answer is therefore never given from a partial result.

### 3.4 Projection and counts

A projection keeps the named variables of each solution and keeps every solution, so it preserves multiplicity. A
`DISTINCT` projection keeps one solution per distinct mapping.

A count of an `exact` expression is `exact`: the number of its solutions, or of its distinct mappings under `DISTINCT`. An
`exact` expression with no solution has the exact count zero. A count of an `incomplete` expression is `incomplete`. It
carries a LOWER BOUND, the count of the observed solutions, and no upper bound. A withheld continuation therefore prevents
an exact count, while the verified rows still bound it from below.

**QE-3.** A reader MUST compose scans by the laws of section 3. It MUST NOT report `exact` for a join, a negation, an
existence test or a count whose law requires complete scans it does not have.

**QE-4.** A reader MUST report a count of an `incomplete` expression as `incomplete` with its lower bound. It MUST NOT
report that bound as the count.

## 4. Claims

CLAIM QE-C1 (soundness of observed solutions). Every solution that an `incomplete` result observes is a solution of the
exact result. Every count bound is at most the exact count. Every operator of section 3 is monotone in the rows of its
scans, except at negation, which drops or keeps an outer solution only when its inner scan decides it.

CLAIM QE-C2 (exactness). A result reported `exact` equals the result of the same operators over the exact scans of the
binding. The two kinds of assertion have different proofs, and a reader reports `exact` for each under its own condition:

- A POSITIVE assertion (a solution exists, or a mapping is kept by EXISTS) is proved by one verified solution and its proof.
  Its proof names the scans that supplied the solution and no other scan, so partial scans can prove it.
- A NEGATIVE assertion (no solution exists, a mapping is dropped by EXISTS, a mapping is kept by NOT EXISTS, or a set or count
  is exact) is proved only by the operator's completeness proof, which never rests on a partial scan having no solution.

A compound witness is a DERIVATION, not necessarily one scan: a positive assertion is proved by the proof of a verified solution
(PROOF OF A SOLUTION), which may name several scans. A negative assertion is proved by the operator's own completeness proof: a
complete scan with no solution, or every scan the operator relies on complete. An exact outer set, filter or count can be proved
with a partial inner positive witness, because the operator's completeness proof does not need the inner scan to be complete. A
nested negative witness carries its inner absence proof.

The claim follows from QE-C1 for positive assertions, from the proof of each solution, and from the operator's completeness proof
for negative ones.

CLAIM QE-C3 (one dataset). Every scan of an evaluated compound query answers for one projected dataset, under QE-1.

## 5. Vectors

The proposal vectors are in [`vectors/v2/proposals/snapshot-query-evidence/`](../../vectors/v2/proposals/snapshot-query-evidence/INDEX.md).
Each case gives its primitive scans with their results, a compound query and the expected typed result, including the
scans that decide it.
