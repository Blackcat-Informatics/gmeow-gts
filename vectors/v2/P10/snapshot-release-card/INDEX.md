<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Release-scoped RDF cards

The [publication](release-card.gts) offers two historical public states. Each describes the same operation
in the same named graph. Across releases its version, module, graph scope and requested capability change.
The RDF properties and IRIs in this example belong to the application. The selected source's P3 binding
names the module, and its P4 external declaration supplies the length and media type.
[Discovering operations at a selected release](../../../../docs/v2/GUIDE-applications.md#discovering-operations-at-a-selected-release)

The [cases](cases.json) supply an independently pinned publication, state selectors, half-open byte
ranges for each metadata and module segment, and bounds for the P10 reader. For each state, reconstruct
the visible P3 RDF projection from its committed metadata segment. Check the selected manifest's
dataset digest, dictionary, graph inventory and four quad orders against that projection. Resolve
the card's module IRI in the same source and check its blob name, media type and length.
The reference transcript records one metadata read and nine P10 reads per state. Other readers may
combine or cache ranges. Discovery of **both** states must finish before a read overlaps either module
carrier. Only then fetch and verify each selected blob. The modules are inert test bytes.

The caller supplies the vocabulary, selectors, range mapping and publication pin. Local reconstruction
establishes derivation. These cases exercise historical selection and asset integrity without a release
checkpoint, signature grant or execution permission.

## Reproduction

The [fixture producer](release_card.rs) uses the public Rust writer from
[PurRDF revision dc80d235](https://github.com/Blackcat-Informatics/purrdf/tree/dc80d23516fa76870db44a473ce9d982dbe5988d).
In a checkout of that revision, place the producer at `crates/gts/examples/release_card.rs`.
Run `cargo run --locked --quiet -p purrdf-gts --example release_card > release-card.gts`.
Compare the result with the distributed file. Its length is 7,881 bytes and its SHA-256 digest is
`7bf7e6bda69f05f06077cd5eb840dda51784eb8e5cac816630cd566fb8b33f44`.

From the GTS Python development environment, run `pytest tests/test_snapshot_release_card.py`.
The [reference check](../../../../python/tests/test_snapshot_release_card.py) verifies the shipped bytes
using only the supplied GTS inputs and enforces the range boundary before each discovery read.
