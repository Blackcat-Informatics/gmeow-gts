<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Registry proposal for snapshot frames and the publication locator

Decision status is proposed. This core registry GIP accompanies the [publication GIP](GIP-snapshot-publication.md)
and the [base GIP](GIP-queryable-snapshots.md). P2 section 9a governs final allocation. Only the labels have standing
before adoption. Fixtures use the next candidate codes after the P8 assignments.

| Table | Label | Candidate | Meaning |
|---|---|---:|---|
| `frame_type` | `snapshot` | 19 | Ordinary frame, `critical=false`, `transparent=false`, P1 content `[]` |
| `item_kind` | `snapshot_locator` | 6 | Closing item for the dedicated snapshot publication segment |

For a reader claiming the new closed registry, validate P1 payload storage, links and signatures for the new ordinary
frame. Its role is the first element of its decoded payload as defined by the publication and authority specifications.
The frame participates in P5 ranges, advances the chain and contributes no RDF statements or P4 declarations.
The P3 fold ignores the derived snapshot contents. A committed earlier source state remains independently named.
Give a snapshot locator its own item class. Its complete deterministic encoding is the three octets
`82 06 1b` plus an eight-byte unsigned big-endian distance, including leading zeroes when needed. P1's forced-width
exception applies only to the distance fields of the two registered locators. The existing `82 03 1b` locator continues
to target the last index. Never reinterpret it as a publication hint.

In the new registry, require the snapshot locator at the end of a dedicated publication segment in the grammar
specified by the publication GIP. It excludes offsets and the index locator there. A recognized item outside that
shape is malformed. A locator carries no hash and asserts no state, signer or authority. A whole/forward reader
validates the distance against its observed opener, independent of sparse EOF recognition.

A writer using either new label uses a header declaring the registry version containing it, tentatively registry 3.
Older P2-aware readers apply the existing higher-registry rules. They report the unsupported registry version, check
the unknown noncritical frame's wire envelope, payload and effective link where possible, and continue after the
opaque contribution. An older reader cannot resolve a P3 source state through a prefix containing the unknown
ordinary frame solely because its following P5 commit holds. It classifies the new closing item as opaque with an
unknown-item-kind finding. Its existing fold completeness and end findings reflect those opaque items. An older P7
range reader can report unknown header. An earlier source commit in its own supported segment remains identifiable.

Acceptance requires coordinated normative edits to P1 item placement, classification, forced-width exceptions and
frame content, P2 registries, P3 semantics and conformance material. The [discovery vectors](../../vectors/v2/proposals/snapshot-publication/discovery.json)
exercise registry components together. The [governance process](../GTS-GOVERNANCE.md) controls voting, registry closure
and released claims. The candidate codes do not allocate an experimental range or change an existing frame's shape.
