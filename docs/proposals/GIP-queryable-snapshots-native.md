<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Native indexes for queryable snapshots

**Decision status** — `accepted`. The native manifest authenticates the term dictionary, graph inventory and ordered quad indexes. Its mandatory and optional permutations have the same row-set semantics. [P10 §8](../v2/P10.md#8-native-index-layout)

The `tiny-inline` and `tiny-located` fixtures represent the same selected source and include the same
explicitly empty graph. Its verified inventory entry proves the named graph exists. Its zero quad
count decides a quad scan bound to that graph without accessing
a quad family. Withholding the inline manifest or the separate inventory leaf respectively prevents
that conclusion. The corpus uses deliberately small pages and fanout to exercise cross-page boundaries.
Writers may use larger pages, coalesced reads or P1 compressed storage according to resource limits.

The [worked fixture](../../vectors/v2/P10/snapshot-native-layout/cases.json) records the input
state and projection, term-ID bijection, counts, rows and withheld continuation. Its
[generator](../../python/scripts/gen_native_snapshot_vectors.py) reconstructs it from the projected source.
Each artifact starts with its registry version 3 header and ends with the role 2 manifest. This layout
fixture supplies the native prefix to the publication and discovery fixtures. An alternate fixture
replaces a row in the object-leading order and rebuilds every affected digest.
Its authenticated pages pass local checks, but that order disagrees with the named source and fails certification.
The full-width integer cases exercise decoding and checked extent arithmetic independently of allocating an object
of that length. Resolving a term ID still requires a corresponding entry in a certified dictionary.

## 6. Fixed-graph access costs

The [six-order fixture](../../vectors/v2/P10/snapshot-native-layout/graph-scoped.bin) uses the four required orders plus GPOS and GOSP on the same projected dataset as the seven-order fixture. Both the graph-predicate and graph-object equality intervals cross leaf boundaries. The [worked cases](../../vectors/v2/P10/snapshot-native-layout/cases.json) record their exact rows and the retained rows when a deciding leaf is withheld.

Run `python python/scripts/measure_snapshot_graph_orders.py` in the repository's Python environment to reproduce the larger comparison. It constructs a P3 source of 32,768 distinct quads, equally divided between two named graphs. Each graph has a frequent predicate and object. The selected two-slot intersections have zero or one row. The uncompressed native layouts use 256 rows per leaf and at most 16 children per directory. Each lookup starts with a trusted manifest location and bound ranks, reads the manifest and every deciding frame once per visit, and compares its result with a direct scan of that source. Discovery, initial certification, term lookup and network latency are outside these measurements. The reported path uses the fewest transferred bytes among the measured orders starting in a bound slot. [Measurement program](../../python/scripts/measure_snapshot_graph_orders.py)

| Available orders | Layout bytes | GP, zero rows | GP, one row | GO, zero rows | GO, one row |
| --- | ---: | ---: | ---: | ---: | ---: |
| Four required | 2,004,266 | 70 / 109,067 | 72 / 111,502 | 70 / 125,190 | 70 / 125,189 |
| Four plus GPOS and GOSP | 2,404,876 | 4 / 3,409 | 6 / 5,786 | 4 / 3,664 | 4 / 3,664 |
| Four plus SOPG, PSOG and OPSG | 2,752,112 | 70 / 109,211 | 72 / 111,646 | 70 / 109,015 | 72 / 111,840 |
| All nine | 3,152,722 | 4 / 3,553 | 6 / 5,930 | 4 / 3,808 | 4 / 3,808 |

Each query cell gives physical requests and requested bytes. The four-order and seven-order layouts examine 16,384 to 16,640 leaf rows per query. With GPOS and GOSP the queries examine 256 to 512 rows. All four layouts produce the same answers.

To isolate construction cost, run the measurement program with `--layout four` and `--layout six` in separate processes. Both construct the same 32,768-quad workload. The reported `build_seconds` times only the call that builds the layout from the prepared terms and rows. Peak resident memory covers the entire process, including source reconstruction, sorting, encoding, and the query comparisons.

| Orders | Layout build (s) | Peak process RSS (KiB) | Encoded layout (bytes) |
| --- | ---: | ---: | ---: |
| Four required | 0.157 | 140,600 | 2,004,266 |
| Four plus GPOS and GOSP | 0.262 | 141,468 | 2,404,876 |

These observations use CPython 3.13.12 on x86-64 Linux, one process per layout, with peak RSS from the kernel's child resource usage. The shared projected dataset digest is `52ee2981858fee6aaaf01d7b83c5bb6c6677f98c89b04b75e936aa244c968291`. Each scan reproduces the zero or one row obtained directly from the source.
