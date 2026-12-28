<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Standards, design choices and preservation

Use the [standards review entry](../../ietf/README.md) for the scope of the GTS review.
The crosswalk identifies relevant specifications. It makes no certification or
standards-body endorsement claim.

## Crosswalk

| External work | Role in GTS | Boundary |
|---|---|---|
| [CBOR, RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) | Item encoding in [P1](../v2/P1.md) | General CBOR decoders may accept representations outside the deterministic grammar. |
| [RDF Concepts](https://www.w3.org/TR/rdf11-concepts/) and [RDF 1.2 Concepts](https://www.w3.org/TR/rdf12-concepts/) | Dataset concepts and triple terms in [P3](../v2/P3.md) | Check target capabilities and empty named graphs. The GTS fold carries additional records. |
| [Zstandard, RFC 8878](https://www.rfc-editor.org/rfc/rfc8878) | Stored payloads and canonical byte comparisons | Pin the P7 reference encoder when claiming exact reproduction. |
| [Ed25519, RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) and [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) | [P6](../v2/P6.md) composite signatures | Both components, exact subject and key rules apply. |
| [HKDF, RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) and [AES-GCM-SIV, RFC 8452](https://www.rfc-editor.org/rfc/rfc8452) | [P12](../v2/P12.md) private slots | The associated data, salt, commitment, padding and usage limits belong to the slot contract. |
| [CMS, RFC 5652](https://www.rfc-editor.org/rfc/rfc5652), [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) and [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) | [P11](../v2/P11.md) certification and archival time | Policy 2 requires both roles and independent time evidence. |
| [HTTP, RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) | Host transport for byte ranges | A validator pins a representation. Trust and completeness need their own evidence. |
| [WebAssembly Core 1](https://www.w3.org/TR/wasm-core-1/) and [Lua 5.4](https://www.lua.org/manual/5.4/) | P12 operation semantics | Apply the admitted subset, host grants and meter. |

## Why these boundaries exist

**A frame identity omits storage choices.** When the identity record and predecessor
stay fixed, changing a permissible storage encoding can preserve the identifier.
Physical locations and whole-file byte evidence can still change. An archive retains
exact originals alongside convenient access copies.

**A structural close omits fold claims.** A writer can record physical access data
without a labelling run. Readers still check what the index claims. Its directory can
leak private information, so it shares the sealing restriction of the full index.

**A working decision selects pages.** A small edit can avoid rewriting untouched
pages. Recovery still verifies the complete selected image. This trades reserved
space and verification work for bounded mutation.

**Freshness requires an external reference.** Two copies of a signed historical
file can be bit-for-bit identical after a new release. Neither can identify the
new release by inspecting its own bytes.

## Preserve an independently usable deposit

1. Retain immutable source bytes, size, digest, object version, acquisition evidence,
   admitted trust inputs and any conversion proof. Store private key access and
   recovery policy separately from public metadata.
2. Keep the specification commit, matching corpus manifest, provider and encoder
   versions, registry, profile checks and operation revisions. Retain access to
   externally declared objects and instructions for rebuilding the environment.
3. On ingest verify the selected source extent. For P11 compare each carrier's
   predecessor, hashes, role grants, revocation material and time evidence against
   the retained checkpoint. Advance it only after successful verification.
4. On restoration verify the original before producing access copies. Renew archival
   evidence while the required keys and infrastructure evidence remain available.
   Retain prior carriers and the old checkpoint until the replacement is verified.
5. For a new generation use [the migration guide](../v2/GUIDE-migration.md).
   Verify content equivalence and document all projection loss. Keep the original
   whenever original signature, certification or forensic evidence matters.

## Compatibility and licensing questions

**Can a published code change meaning?** Its meaning for readers is permanent.
A published revision of registry 3 can restrict writing or reliance.
Use [P2](../v2/P2.md) for assignments and withdrawal and [governance](../GTS-GOVERNANCE.md)
for proposals and releases. A library version alone cannot determine file compatibility.

**Can I redistribute a test kit?** Inspect each file's SPDX header and
[REUSE annotations](../../REUSE.toml). [Licensing](../../LICENSING.md) gives the
choices for eligible specifications, vectors and implementations. Preserve notices,
including those of third-party material. Other documents can carry different grants.

**Does implementing the format license every dependency or the project name?**
Review provider licenses, patent terms and trademark rules separately. The repository's
terms describe the material they cover. Seek legal advice for a particular distribution.
