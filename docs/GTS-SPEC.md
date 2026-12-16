<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 specification

Graph Transport Substrate (GTS) carries graph statements and content-addressed binary data in an appendable sequence of
CBOR items. A reader folds the items into graph content and reports what it could verify, recover or read only in part.
The format defines a projection of the fold into quads and empty named graphs, and a canonical representation of the fold.

**Document version:** 2.0

**Status:** In review. [Implementer Draft 1](https://github.com/Blackcat-Informatics/gmeow-gts/releases/tag/spec-v2-draft-1)
identifies the published review snapshot. Cite a commit when reviewing revisions to that snapshot.
The [registry closure proposal](proposals/GIP-registry-closure.md) covers the version 3 claim.
Publication of this text invites independent implementations. Changes follow the [GTS proposal process](./GTS-GOVERNANCE.md).

For a guided first read, open [GTS in 15 minutes](companion/start.md) or the
[adoption companion](companion/README.md). Its [handbook](GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md),
[trust guidance](GTS-SECURITY-POLICY.md) and [comparison procedure](GTS-CONFORMANCE.md)
are informative.

For a reader's introduction to content identity, partial reads, recovery, privacy and migration,
see [what changes in v2](../DIFFERENCES_IN_v2.md).

A forward reader skips the recovery scan when deciding a complete lost item requires more than one kept-prefix length
of subsequent input. This bounds the bytes needed for replay. A whole reader can reread the file. [P1 §6.7](v2/P1.md) · [P7 §3.8](v2/P7.md)

Publication of generation 2 closes registry version 3 under [P2 §9](v2/P2.md#9-registry-version-2-and-profiles).
The review text and its examples grant no conformance claim before publication.
A version 3 claim covers all three versions under [P7 §5](v2/P7.md#5-conformance).

Registry version 3 adds [same-segment payload references](v2/P1.md#31a-same-segment-payload-references)
and [segment summaries](v2/P5.md#45-segment-summaries). References preserve identity under a fixed opener.
Filtered scans require both a checked claim and authenticated coverage for exclusion.
[P7 §3.9](v2/P7.md) limits range targets to graphs and units. [P2 §9b](v2/P2.md) keeps zstd dictionary-free.

Start with P1 for the wire grammar, P7 §5 for the claims an implementation can make and P7-10 for how to compare two
readers. For RDF interoperability, P3 §10a defines the projection, the information it loses, and the conditions for writing
it in an RDF syntax. Report a discrepancy with the document version or commit, the part and requirement or section, and,
where possible, the smallest input and the two outcomes. [GTS issue tracker](https://github.com/Blackcat-Informatics/gmeow-gts/issues)

Registry 3 readers discover and verify optional [string indexes](v2/P5.md#46-unit-substring-indexes)
over clear P4 units. [Substring selection](v2/P7.md#39b-unit-substring-selection)
can exclude a unit without reading its body again. It requires verified coverage,
a trusted signature and a negative probe. Check matches across unit boundaries separately.

Registry 3 also requires all six [source index families](v2/P5.md#47-source-indexes).
Use [source selection](v2/P7.md#39c-source-occurrence-selection) to find
candidate records in a fold. [Paged snapshot descriptors](v2/P10.md#87-paged-query-descriptors)
cover the projected dataset under a separate capability claim.

P7 records separate labelling and cryptographic credits in the eleven-field read capacity.
Zero credit admits zero-cost work. A positive debit exceeding the remaining credit stops the
read before the operation. A forward reader verifies a pending signature against the stored identifier and charges a second
verification if healing changes the signed subject. When a complete prefix recovers a segment, the reader pays for eligible key resolution and opening before its signature checks.
A later recovery decision can remove the segment while its charges remain spent. Repeated observations reuse the same operations. P11 bounds certification and archival renewal separately.

Ordinary v2 signatures require the ML-DSA-65 and Ed25519 composite. P11 adds optional
certification of an exact byte prefix. An archival renewal checks fresh revocation evidence
for the preceding signers and timestamp authority and can advance an independent checkpoint.

[P12](v2/P12.md) defines in-place changes to clear or encrypted working state.
Fixed slots reserve space for padding and authentication. Revision 2 writes
only changed pages and publishes a complete selection after durable verification.
Recovery-only retries never execute the guest. An executable descriptor is inert until an authorized
invocation. A signed observation identifies the frozen image, purpose,
audience, scope and policy independently of later updates.
The [working state proposal](proposals/GIP-working-state-evidence.md)
specifies page proofs, reuse of verified state, transaction receipts
and lifecycle rules in [P12 §9](v2/P12.md#9-evidence-for-revision-2-working-state).
It preserves the revision 2 layout and both existing digests.

Both closing indexes are forbidden in segments containing keys or sealed frames.
A structural index has three unverified forward claims. Bundle reads share all
seven cumulative allowances. A generic certification read checks the carrier
grammar. Explicit verification checks the evidence. An unverifiable exchange
rollback leaves extraction indeterminate and preserves both trees.

The specification consists of the following twenty normative documents.

| document | title |
|---|---|
| [P1](v2/P1.md) | Model and wire |
| [P2](v2/P2.md) | Registry |
| [P3](v2/P3.md) | RDF content |
| [P4](v2/P4.md) | Blobs |
| [P5](v2/P5.md) | Durability |
| [P6](v2/P6.md) | Signatures |
| [P7](v2/P7.md) | Canonical form and reading |
| [P8](v2/P8.md) | Sealing |
| [P9](v2/P9.md) | Conversion from the first generation |
| [P10](v2/P10.md) | Queryable snapshots |
| [P11](v2/P11.md) | Exact-byte certification and archival renewal |
| [P12](v2/P12.md) | Working state, executable descriptions and frozen observations |
| [PF-dist](v2/PF-dist.md) | Profile `dist` |
| [PF-evidence](v2/PF-evidence.md) | Profile `evidence` |
| [PF-stream](v2/PF-stream.md) | Profile `stream` |
| [PF-bundle](v2/PF-bundle.md) | Profile `bundle` |
| [PF-files](v2/PF-files.md) | Profile `files` |
| [PF-container](v2/PF-container.md) | Profile `container` |
| [PF-rollset](v2/PF-rollset.md) | Profile `rollset` |
| [L1](v2/L1.md) | Canonical labelling of blank nodes, cited by `P3` |

A profile adds checks to a core file, and sometimes a vocabulary and constants. It is not a second format, and it is not a
route for every fold. The profile `dist` is defined for the folds whose canonical file stays within its two size ceilings; a
fold outside them has no distribution file and is carried as a core file. The profile `evidence` shows that a trusted key
signed every commit; it does not show which key signed when the commit was written.

## Informative documents

The [multi-site example](v2/GUIDE-applications.md#511-two-sites-and-two-isolated-browser-applications)
maps one admitted release to isolated origins. The [draft handoff case](proposals/GIP-working-state-handoff.md)
checks two working files against an independent source head.

The twenty documents define the format, registries, worked examples and claims.
The [application examples](../vectors/v2/examples/INDEX.md) cover isolated sites, sealed
credentials, loss of key access and private query evidence. The [working-file pair](../vectors/v2/proposals/working-state-handoff/INDEX.md)
illustrates a proposed handoff under P12. The companion and the guides below explain their use. The normative documents govern any discrepancy.

| document | holds |
|---|---|
| [GUIDE-applications](v2/GUIDE-applications.md) | what an application checks before it relies on a file, and the contracts and patterns of use |
| [GUIDE-migration](v2/GUIDE-migration.md) | the map from the features, commands and helpers of the first generation |
| [GUIDE-adoption](v2/GUIDE-adoption.md) | the measurements, the evidence and the order of work that adoption needs |
| [FIXTURES](v2/FIXTURES.md) | the fixture catalogue: the inputs, the reads and the expected typed results |

Proofs, rationale and measurements are kept outside the twenty documents. Each such record names the document, the
requirement or claim it supports and the commit of the text it was made against, as `GUIDE-adoption.md` states.

The [corpus instructions](../vectors/v2/README.md) describe the read inputs, the expected outcomes, their provenance
and how to obtain the large fixtures.
