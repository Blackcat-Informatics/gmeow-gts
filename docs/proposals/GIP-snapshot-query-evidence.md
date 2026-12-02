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
by the snapshot query procedure against a pinned or certified snapshot. They therefore assume the checks of that procedure:
block identity, structure, fences and counts. They add no check of their own to a block.

A scan result is COMPLETE when it is `exact` or `absent`. It is PARTIAL when it is `incomplete`. The rows of a partial result
are verified matches. They are not every match.

THE BINDING of a scan is the source state name with its hash algorithm, the projection law, the variant, the audience and
the dataset digest. The snapshot identity is not part of it. Two snapshots of one projected dataset with different layouts
have one binding, and their scans compose.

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

**QE-2.** A reader MUST derive solutions from rows by the matching of this section, MUST keep one solution per witness, and
MUST compare terms by snapshot term equality.

## 3. Composition

Before any law below, a query that holds a `failed` scan is `failed` and names the first such scan. A query that holds an
`unsupported` scan is `unsupported` and names the first such scan. A verification failure is never hidden by a scan that
decides the result on its own.

Each operator gives a result of one of three kinds: `exact`, with every solution; `incomplete`, with OBSERVED solutions;
or one of the propagated kinds above. A result also names the scans that DECIDE it: the evidence a verifier needs to accept
that result.

### 3.1 Join

The join of `A` and `B` holds the merge of every compatible pair.

- When either side is `exact` with no solution, the join is `exact` with no solution. That side alone decides it, even
  when the other side is partial.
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

- When the expression has an observed solution, the answer is `exact` true, decided by the scans of the expression. A
  partial scan that holds a witness answers it.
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
binding. Each law reports `exact` only when every scan it relies on is complete, or when a complete scan with no solution
decides the result alone.

CLAIM QE-C3 (one dataset). Every scan of an evaluated compound query answers for one projected dataset, under QE-1.

## 5. Vectors

The proposal vectors are in [`vectors/v2/proposals/snapshot-query-evidence/`](../../vectors/v2/proposals/snapshot-query-evidence/INDEX.md).
Each case gives its primitive scans with their results, a compound query and the expected typed result, including the
scans that decide it.
