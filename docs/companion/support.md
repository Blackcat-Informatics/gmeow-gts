<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Implementation evidence

Use the source documentation at the **same revision** as the specification. Released
packages and their interoperability results have a different scope. A command name
can remain the same while its generation support changes.

## Where to begin

The table identifies documented starting points. It is intentionally narrower than a
matrix of conformance claims. A missing example means that this page makes no assertion
about that feature. Verify the exact package and host before choosing an integration.

| Engine | Documented v2 entry points | Boundary to check |
|---|---|---|
| [Rust](../../rust/README.md) | [RDF imports](../capabilities/rust-import.md), [sparse reads](../capabilities/v2-sparse-read.md), [work budget](../capabilities/v2-read-work-budget.md) | Match the source capability and feature configuration to the deployed build. |
| [Python](../../python/README.md) | Wire and content reads, extraction preflight, certification and conversion | The extraction plan does not itself exchange directories. |
| [Go](../../go/README.md) | N-Quads import, whole and forward reader APIs, conversion | Check the library key inputs separately from CLI options. |
| [TypeScript](../../ts/README.md) | RDF import, fold, envelope verification and Node.js signature verification | Check host and cryptographic provider availability. |
| [Smalltalk](../../smalltalk/README.md) | Item inspection, commit verification, explicit trust and RDF projection | Distinguish visible output from the whole projection. |
| [Kotlin](../../kotlin/README.md) | Typed read results, stops and ordered nested results | Check the documented registry limit and all seven shared allowances before claiming revised bundle behavior. |

[Command availability](../CLI-COMMANDS.md) inventories verbs. The [roster](../documentation-roster.json)
distinguishes independent engines from derived wrappers. Counting two bindings to one
engine as two independent implementations overstates the evidence.

## A bounded interoperability report

For the seven [bundle capacity examples](../../vectors/v2/PF-bundle/INDEX.md) with
corrected child capacities, the Kotlin reference profile comparison at revision
`d2f278cc3df3d40a0b0d78a4b3a802fe1c3e6b08` matches zero of seven nested records.
The first difference is byte 64 in each. The five byte and item allowances decrease.
The labelling and cryptographic credits also need to carry across the traversal.

To repeat the comparison, select case zero of the following PF-bundle entries. Compare
the encoded `nested_results` field, including every child's recorded capacity.

| Group | Entry names |
|---|---|
| Traversal | `bundle-read-order`, `bundle-nested-damaged-untrusted-unopened` |
| Shared limits | `bundle-shared-allowance`, `bundle-shared-formed`, `bundle-shared-items`, `bundle-shared-labelled` |
| Signature work | `bundle-signed-file-whole` |

The result concerns that build and those records only. Re-evaluate at each release.
The [conformance handbook](../GTS-CONFORMANCE.md) works through the first debit.
Use [record forms](records.md) for a release matrix. Identify the tested artifact,
access, registry, profile check numbers, operation revision, independent peer and
failed or unrun cases before labeling any cell verified.
