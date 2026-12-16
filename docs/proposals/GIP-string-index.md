<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Core substring search over clear units

**Decision status** — `proposed` for generation 2, registry version 3, before
[publication](GIP-registry-closure.md). This core change covers frame grammar,
reader requirements and conformance. The registry assigns the numeric values.

## Purpose and alternatives

After selecting attachments by metadata, a reader can rule out a literal byte
sequence inside a verified unit without fetching its body again. RDF term membership
and projected literal tokens cannot answer this question. A sidecar can cache
the evidence locally. A profile cannot add a core frame. Changing a closing index
would change its arity and delay discovery until close. No tokenizer, media parser,
archive traversal or new RDF statement belongs in the format.

## Contract and compatibility

- [P1 §3.2](../v2/P1.md) and [P2 §9b](../v2/P2.md#9b-registry-version-3) define the
  ordinary `string_index` frame, `string_index_scheme` and the `string_index` reason.
  Writers may omit it. P2-58 lets an earlier reader continue with an opaque frame.
- [P4 §1.1](../v2/P4.md#11-unit-occurrences-for-substring-search) binds one occurrence.
  [P5 §4.6](../v2/P5.md#46-unit-substring-indexes) specifies `binary_fuse16_w11`,
  combining [Binary Fuse](https://arxiv.org/abs/2201.01174) membership with
  [winnowing](https://sschleimer.warwick.ac.uk/Maths/winnowing.pdf).
- [P7 §3.9b](../v2/P7.md#39b-unit-substring-selection) requires discovery, comparison
  and probing from every reader claiming version 3. Preserve existing graph and
  unit answers. The separate plan uses `summary_law` and retained read evidence.
  Exact search and checking joins remain necessary outside a verified exclusion.

Existing files, canonical fixtures, profiles and signature preimages need no
conversion. Adding the frame changes the ordinary chain. Recompute the affected
commitments and signatures. Expose additive selection interfaces and identify the
specification and corpus revisions with each implementation claim.

## Safety and qualification

An attacker can omit keys, substitute a target, replay evidence or request excessive
storage. Reject unsafe dimensions before allocation and duplicate coverage before
source work. A signed false filter still fails comparison. Charge the original read,
bound verification linearly in decoded bytes and limit each request as P7 specifies.
Guesses can disclose sensitive fragments. Apply [P8](../v2/P8.md) even when the
source can be decrypted. Withhold exclusion whenever the evidence is insufficient.

Compare the [shared cases](../../vectors/v2/P5/INDEX.md) across Rust, Python, Go,
TypeScript, Kotlin and Smalltalk. Check findings, plans and fetched bytes against
exhaustive scans, including the successful zero-body exclusion and cross-unit joins.
Before publication, qualify the sole assigned scheme, `binary_fuse16_w11`, through the [filter comparison](GIP-query-acceleration.md#filter-comparison-before-publication).
Report the break-even query count against omission and the results for
short hexadecimal literals. [P7 §3.9d](../v2/P7.md#39d-collection-and-boundary-selection)
requires ordered batch decisions equivalent to individual probes. Test
the [collection and join alternatives](GIP-query-acceleration.md#searching-many-occurrences)
against this interface. It adds no storage tag. Applications choose page
sizes and storage policy.
