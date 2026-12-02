<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Immutable shard sets for native queryable snapshots

**Decision status** — `accepted`. A set publication binds independently queryable member publications to one global partition and blank-node mapping. [P10 §9](../v2/P10.md#9-immutable-shard-sets)

## Worked exchange

The [two-member corpus](../../vectors/v2/P10/snapshot-shards/cases.json) publishes the source and both members as GTS. A single subject and predicate span the partition boundary. The shared blank occupies canonical position zero in the set and the left member, and position one in the right member. The join has two distinct solutions that project to the same binding. Withholding the right member leaves one observed row in the split scan. Restricting that scan to another nonempty named graph produces a verified absence with both members and an incomplete result with zero rows if the right member is withheld. The rehashed incorrect blank mapping disagrees with the source even though its physical frames verify. Withholding the other member cannot turn that mapping into a verified partial row. The shared-blank lookup returns both occurrences using their different local positions, and the object-ordered scan compares translated global keys. The gap and overlap cases fail at the authenticated partition page before either member is read. The stale substitution is a well-formed, independently published GTS object with a different identity.
