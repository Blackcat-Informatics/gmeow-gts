<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 specification

Graph Transport Substrate (GTS) stores graph statements and binary objects in an appendable
sequence of CBOR items. A reader combines the frames into a **fold**, the content it can
reconstruct under the supplied limits and keys. It also reports what it verified, recovered
or left out. An application can use that report to decide which claims the bytes support.

**Document version:** 2.0

**Status:** Final specification for implementation. Registry 3 is closed. Use the twenty
normative parts below and the [corpus](../vectors/v2/README.md) at the same commit.
Changes follow the [GTS proposal process](GTS-GOVERNANCE.md).

The [published draft](https://github.com/Blackcat-Informatics/gmeow-gts/releases/tag/spec-v2-draft-1)
identifies an earlier snapshot. A signed release identifies the exact text and corpus
for qualification. No implementation qualifies by the status of the text alone.

## Read a 125-byte file

Open the [minimal file](../vectors/v2/P7/read__minimal.bin) beside
[the worked read](v2/P7.md#71-a-minimal-valid-file-one-header-and-one-commit)
and its [expected result](../vectors/v2/P7/read__minimal.json).

1. Read the first 11 bytes as `[1, 2, 3, 1, [1], [1], [1]]`. This header
   selects generation 2 and registry 3. Hash it unchanged under P1 §4.2.
2. Read the 114-byte commit at offset 11. Its count is zero because no ordinary
   frame precedes it. Its range root still has one leaf, the header identifier.
3. Check the link, empty payload and commit. The valid commit itself counts, so
   `committed_frames` is 1. The fold is empty and `left_out` is 0.
4. Check who signed. The signature list is empty. The file ends at
   `at_valid_commit` and its authenticity is `unauthenticated`. An application
   requiring an authenticated checkpoint cannot accept it on that evidence.

For a guided first read, see [GTS in 15 minutes](companion/start.md) and
[what changes in v2](../DIFFERENCES_IN_v2.md). The [adoption companion](companion/README.md)
links the [implementer handbook](GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md),
[trust guidance](GTS-SECURITY-POLICY.md) and [comparison procedure](GTS-CONFORMANCE.md).

## Choose the right version and claim

| Question | Where to look |
|---|---|
| Which text governs the comparison? | Document version 2.0 covers P1–P12 and the seven profiles. L1 has its own version 1. Pin the specification commit. |
| Which reader opens these bytes? | P1 identifies the format generation. P9 defines delegation and conversion for first-generation data. |
| Which values can this segment use? | Every new opener declares registry 3 under P2-15. Check each segment separately, including the rule for elected [payload references](v2/P1.md#31a-same-segment-payload-references). |
| What does the reader implement? | [P7 §5](v2/P7.md#5-conformance) records generation support, registry 3, profile checks, capacity, canonical writing and reference encoder availability. Only registry 3 qualifies. Any other positive declaration is foreign under P2 §7. Identify the published specification revision and corpus alongside the claim. |
| Which operations have separate evidence? | P7 §§5.2–5.3 distinguish snapshot and working state assertions. P11 defines verification of an exact prefix and archival renewal. |

[P2 §9a](v2/P2.md#9a-allocation-the-record-withdrawal-and-retirement) requires each accepted change to
update the registry 3 tables and log together. The change takes effect when that revision is published.
The [registry decision](proposals/GIP-registry-closure.md) identifies the assignments
and the qualification required for publication. A profile adds checks independently of
the registry. Readers report the checks they perform under the selected access.

## Compare reads and interpret evidence

Start with [P7-10](v2/P7.md#2-capacity). Match the bytes, implementation claims and inputs,
including key access, trust, marks and all eleven capacity fields. The labelling and
cryptographic credits are independent. Zero credit permits zero-cost work. A debit above
the remaining credit stops the read before that operation.

- **Whole** reads can revisit the input. Compare the result and the content delivered
  alongside it. Check coverage before comparing content digests. For RDF exchange,
  P3 §10a defines the projection to quads and empty named graphs and identifies what it loses.
- **Forward** reads report stream points and ordered arrivals. [P7 §3.8](v2/P7.md#38-reading-as-a-stream)
  bounds recovery replay. A healed identifier can require a second signature verification.
  Recovery can discard a segment while its charges remain spent.
- **Sparse** requests target a graph or a unit under P7 §3.9. Missing evidence can
  leave an answer unknown. A [segment summary](v2/P5.md#45-segment-summaries) needs
  checked claims and authenticated coverage before it can exclude a range.

Registry 3 writers may omit [string indexes](v2/P5.md#46-unit-substring-indexes)
and [source indexes](v2/P5.md#47-source-indexes). Readers claiming that version implement
[substring selection](v2/P7.md#39b-unit-substring-selection) and all six families of
[source selection](v2/P7.md#39c-source-occurrence-selection). A negative probe can
exclude a covered clear unit only after verification and authentication. Check joins
between units separately. [Paged query descriptors](v2/P10.md#87-paged-query-descriptors)
serve the projected dataset under a separate claim.

## Check what an identifier protects

| Evidence | What the application can establish |
|---|---|
| P1 frame identifier and P5 commit | The links and the committed ordinary prefix. A transparent frame has its own identifier and lies outside the range root. An authenticated checkpoint also has the requirements of P7 §8. |
| P3 content digest | Equality of folds when both reads cover their content and both digests are present. RDF projection can discard distinctions. |
| P6 signature | The composite ML-DSA-65 and Ed25519 signature can verify under a held key. Authentication also requires trust and coverage. |
| P8 opening | An authorized reader can inspect the admitted plaintext. Opening a sealed snapshot alone grants no authority over its derivation, disclosure or freshness. |
| P11 certification | Explicit verification checks an exact byte prefix, including transparent frames within it. Renewal checks revocation evidence and can advance an independent checkpoint. |
| P12 observation | The signed statement binds a frozen image to purpose, audience, scope and policy. Establishing currency also needs an independent trusted head. |

[P12](v2/P12.md) defines in-place changes to clear or encrypted working state.
Revision 2 writes changed pages and publishes their complete selection after durable
verification. Reading a descriptor never runs code. A recovery-only retry never runs
the guest. The [working state decision](proposals/GIP-working-state-evidence.md)
covers [page proofs, verified reuse and transaction receipts](v2/P12.md#9-evidence-for-revision-2-working-state)
within the revision 2 layout.

## Normative documents

The twenty parts below define the format. Read P1, P2 and P7 together, then follow the parts for the content and operations you use.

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
| [L1](v2/L1.md) | Canonical labelling of blank nodes, cited by `P3` |
| [PF-dist](v2/PF-dist.md) | Profile `dist` |
| [PF-evidence](v2/PF-evidence.md) | Profile `evidence` |
| [PF-stream](v2/PF-stream.md) | Profile `stream` |
| [PF-bundle](v2/PF-bundle.md) | Profile `bundle` |
| [PF-files](v2/PF-files.md) | Profile `files` |
| [PF-container](v2/PF-container.md) | Profile `container` |
| [PF-rollset](v2/PF-rollset.md) | Profile `rollset` |

A profile adds checks to a core file, and sometimes a vocabulary and constants. It is not a second format, and it is not a
route for every fold. The profile `dist` is defined for the folds whose canonical file stays within its two size ceilings; a
fold outside them has no distribution file and is carried as a core file. In a segment that passes `evidence` checks 4 through 6,
a trusted key signed each commit whose signature list is well formed, and each such commit covers the
frames before it. These checks establish neither which key signed a commit when it was written nor
whether a signature once written remains in the file.

## Informative documents

The [multi-site example](v2/GUIDE-applications.md#511-two-sites-and-two-isolated-browser-applications)
maps one admitted release to isolated origins. The [handoff procedure](v2/P12.md#10-checkpoint-and-handoff)
checks two working files against an independent source head.

The [application examples](../vectors/v2/examples/INDEX.md) cover isolated sites, sealed
credentials, loss of key access and private query evidence. The [working-file pair](../vectors/v2/P12/working-state-handoff/INDEX.md)
illustrates a verified handoff under P12. The companion and the guides below explain their use. The normative documents govern any discrepancy.

| document | holds |
|---|---|
| [GUIDE-applications](v2/GUIDE-applications.md) | what an application checks before it relies on a file, and the contracts and patterns of use |
| [GUIDE-migration](v2/GUIDE-migration.md) | the map from the features, commands and helpers of the first generation |
| [GUIDE-adoption](v2/GUIDE-adoption.md) | the measurements, the evidence and the order of work that adoption needs |
| [FIXTURES](v2/FIXTURES.md) | the fixture catalogue: the inputs, the reads and the expected typed results |

Proofs, rationale and measurements are kept outside the twenty documents. Each such record names the document, the
requirement or claim it supports and the commit of the text it was made against, as `GUIDE-adoption.md` states.

Report a discrepancy in the [GTS issue tracker](https://github.com/Blackcat-Informatics/gmeow-gts/issues).
Include the revision, requirement or section, smallest reproducing input, reader claims,
read inputs and both outcomes.

The [corpus instructions](../vectors/v2/README.md) describe the read inputs, the expected outcomes, their provenance
and how to obtain the large fixtures.
