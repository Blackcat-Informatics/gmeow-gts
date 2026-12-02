<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Scoped snapshot descriptors and optional index descriptors

Decision status is `proposed`. This proposal defines optional descriptors that accompany a native snapshot. A descriptor
may accelerate a query or describe a snapshot for discovery. It never changes a core scan, and it never supplies an exact
answer by itself.

The requirements below take the label `QM-n`. On adoption they move into the part that holds snapshot metadata, with its own
labels.

## 1. Terms

- A **core scan** is a pattern scan over the families 0 to 5 of the native layout (`GIP-queryable-snapshots-native.md`, section
  1). A core scan needs no descriptor.
- A **descriptor** is an optional, separately addressed record that names one descriptor kind, its revision, its binding, the
  query classes it serves, its coverage law and a located payload.
- A **binding** is the tuple that identifies the snapshot the descriptor describes: the source state digest, the projection
  root, the variant, the audience and the manifest digest of the native layout.
- A **candidate set** is the set of rows, or of row identifiers, that a descriptor proposes for a query. It is advisory unless
  its coverage law certifies exclusion.

## 2. Wire shapes

The shapes below are logical. Their deterministic encoding under P1 is fixed when the byte vectors are generated, and no byte
encoding is claimed here.

```text
binding    = [source: digest, projection_root: digest, variant: uint, audience: uint, manifest: digest]
descriptor = [kind: uint, revision: uint, requirement: uint, binding: binding,
              serves: list(uint), coverage: uint, payload: located]
card       = [binding: binding, descriptors: list(descriptor)]
```

Kind codes: `1` label and prefix lookup, `2` full-text postings, `3` schema and planner statistics, `4` progressive graph
summary, `5` additional index family. A kind code above `5` is an additional index family only when a registered extension
defines it.

Requirement codes: `1` required, `2` advisory. Any other value is malformed.

Coverage codes: `1` certified exclusion, `2` candidate only, `3` estimate only, `4` certified bound on a count.

Query class codes served by a descriptor: `1` pattern scan, `2` label lookup, `3` text search, `4` count, `5` graph summary.

`located` is the four-field reference of the native layout, section 1. The payload is `E([kind, body])` under the descriptor's
revision.

## 3. Requirements

**QM-1.** A reader MUST evaluate a core scan from the native layout alone. A descriptor, its absence, or its failure MUST NOT
change the result of a core scan whose families it can read.

**QM-2.** A reader MUST bind each descriptor to the snapshot it describes before using it. A descriptor whose binding differs
in any field from the manifest of the snapshot is rejected with the finding `binding`. It is a stale or foreign descriptor, and
it is never used, including for a descriptor that names another revision of the same snapshot.

**QM-3.** A reader MUST treat a descriptor of an unknown kind or revision as follows. An advisory descriptor is ignored with the
finding `unknown`. A required descriptor is unsupported only for the query classes that its `serves` list names; the core scans
of other classes remain available.

**QM-4.** A reader MUST NOT let a candidate set exclude a row unless the descriptor's coverage law is certified exclusion and
the descriptor is accepted under QM-2. Candidates from a candidate-only descriptor, and estimates from an estimate-only
descriptor, MUST be verified against the core scan before they contribute a row, and they MUST NOT remove a row that the core
scan returns.

**QM-5.** A reader MUST NOT report `exact` or `absent` from a descriptor's content alone. A count under a certified bound is
reported with its bounds, and it is `incomplete` unless the core scan decides it.

**QM-6.** A reader MUST fall back to the core scan when a descriptor fails verification: a digest that does not match its
payload, a payload that does not parse, or a binding that does not hold. The fallback result is the core result. The finding
names the descriptor and its kind.

**QM-7.** A descriptor that discovery supplies, for example through a release card, is advisory input. A reader MUST verify
its binding under QM-2 before it lists the descriptor, and a card that describes another snapshot MUST be ignored with the
finding `binding`. A card grants no authority to a descriptor.

**QM-C1 (exact results are accelerator-invariant).** For every query and every set of accepted descriptors, the result with
those descriptors and the result with all of them disabled are equal whenever both are `exact`. An accelerator MUST NOT change
an exact row set, an exact count or an exact `absent`.

**QM-C2 (no exact answer from partial evidence).** When the core scan is incomplete, the result of a query is `incomplete` for
every accelerator, and the candidates of an accelerator do not change that status.

## 4. Vectors

`vectors/v2/proposals/snapshot-descriptors/cases.json` holds logical cases. Each case gives a binding, a set of descriptors with
their acceptance inputs, a query, the core scan result, and the expected outcome, rows, the descriptors used and the findings.
`python/tests/test_snapshot_descriptors.py` evaluates each case against these requirements. Byte vectors are not part of this
proposal.
