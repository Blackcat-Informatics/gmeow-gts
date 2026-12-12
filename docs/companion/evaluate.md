<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Choosing a format

Start with the decision the recipient has to make. A research lab that already publishes
a public graph through a query endpoint might need only a periodic RDF export.
A lab sending the graph, microscope images, corrections and evidence to an offline
archive has a harder problem. Can the archive identify which image a statement
references and which revision was signed after the packaging changes?

GTS gives the archive a vocabulary for those questions. The cost is implementing
deterministic encoding, multiple kinds of identity, resource limits and explicit
verification outcomes. Simpler exchanges can avoid that cost.

## Alternatives by task

Use these selection criteria alongside measurements on representative workloads. Some formats can travel
inside another. For example, a GTS blob can preserve the original ZIP of a deposit.

| Primary need | Consider first | When GTS adds value |
|---|---|---|
| Human editing and ordinary RDF tool interchange | [Turtle](https://www.w3.org/TR/turtle/) for a graph, [TriG](https://www.w3.org/TR/trig/) for a dataset | Attach exact source documents, retain revision evidence and preserve richer fold records. |
| Line-oriented batch loading | [N-Quads](https://www.w3.org/TR/n-quads/) | Retain empty named graphs, term-to-blob bindings and the suppression record. |
| Compact publication and lookup of a static RDF graph | [HDT](https://www.w3.org/submissions/HDT/) | Bind a selected projection to an appendable history and verify evidence for a particular query. |
| Streaming RDF through a messaging system | [Jelly](https://jelly-rdf.github.io/) | Keep an independently recoverable artifact with durable commit boundaries and binary assets. |
| Describe a research object and its contributors | [RO-Crate](https://www.researchobject.org/ro-crate/) | Carry those descriptions with verifiable attachment bytes. Preserve the original crate when consumers require its layout. |
| Transfer a directory with fixity manifests | [BagIt](https://www.rfc-editor.org/rfc/rfc8493) | Express relationships, successive graph states and scoped signatures in the deposit. |
| Distribute files with widely available unpackers | [ZIP](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) | Retain typed relationships and distinguish valid archive names from safe host extraction. |
| Exchange blocks addressed by CID | [CAR](https://ipld.io/specs/transport/car/) | Preserve RDF semantics and verification procedures across changes to physical packaging. Keep CID mappings explicit. |

## An evaluation in one afternoon

1. Select a small real dataset, one named graph with no rows, one attachment and a correction.
   Write down what a recipient must recover and which facts may be public.
2. Keep the existing exchange as a control. Compare projected quads, empty graph inventory,
   attachment lengths and qualified names, history and evidence independently.
3. Withhold a key, truncate the last item and change the admitted head in separate trials.
   Ask the receiving application to explain what it can still rely on.
4. Measure archive size, temporary space, peak memory, transfer bytes, requests and verification
   time on the same hosts. Include key processing and failed reads. Use the
   [measurement plan](../v2/GUIDE-adoption.md) before publishing numbers.
5. Choose the simplest exchange meeting the recorded requirements. A need for concurrent
   transactions across machines, a key service or a query planner calls for additional infrastructure.

## Questions that change the decision

**Can I keep my RDF store?** Yes. Project into the store and keep the original file and
a mapping from the import to its selected state. See [round trips](rdf.md).

**Do I need an executable runtime?** Inspecting a descriptor never dispatches it.
A host can decline execution while preserving its containing release.

**Can a public file contain private material?** Yes, with careful separation.
Test the complete keyless view, including names, catalogues and lengths. See
[security and trust](../GTS-SECURITY-POLICY.md).

**Does a newer registry imply a newer package?** Package versions, format generations,
registry versions and operation revisions advance independently. Check [implementation evidence](support.md).

**Can I preserve a signed file by compacting it?** Keep the source for its evidence.
A compact copy can preserve content while changing identifiers, signature coverage and certified bytes.
