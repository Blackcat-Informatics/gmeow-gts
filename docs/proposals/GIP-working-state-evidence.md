<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Page proofs, incremental verification and decision receipts

**Decision status** — proposed for generation 2 review under
[governance](../GTS-GOVERNANCE.md). This change covers P12 working
operations and their claims. [P12 §9](../v2/P12.md#9-evidence-for-revision-2-working-state)
contains the proposed contract. P12-7 also clarifies which directory
survives an interrupted second edit.

## Decision

A verifier may need one field before it can afford a full recovery.
A writer may need to publish a one-bit change in a large image. A relying
party may need to distinguish requests that produced the same frozen state.
Use the existing authenticated decision for the first two operations and
a directly signed immutable receipt for the third. Require explicit
authority for the decision, its currency and disclosure. Extend the
[handoff procedure](GIP-working-state-handoff.md) to cover growth and
storage fencing without appending to a writable file.

The revision 2 directory already commits to every selected frame in order.
At 4096 pages the full directory takes 131584 bytes. A compact proof exposes
at most two BLAKE3 chunks and sixteen chaining values. The receiver needs
no prior tree cache. Generating that proof can require all selected identifiers.
Reusing tree nodes for updates preserves both P4 digests. Keeping a complete
tree in the file would add a third set of mutable records to order, protect
and recover without improving these identities. Keep both the proof and the
receipt outside the slots. Retain the full recovery path on storage without
continuous integrity evidence.

## Compatibility and security

No new registry value, header, profile, slot revision, signature preimage,
package requirement or conversion is needed. Revision 1 remains readable
under its own rules. Earlier readers see an ordinary receipt blob and
obtain no new verification authority. Generic P7 reads remain unchanged.
Neither a P5 commit over the opener nor a P10 snapshot authenticates a
mutable selection. Replacing even an inactive slot changes the file's
strong validator. Never reuse P7 search evidence across that change.

Treat sibling values, adjacent identifiers, receipts and cache hits as
potential disclosures. A dishonest prover may supply the wrong coordinate,
an obsolete version, a truncated tree or an excessive list. A stale writer
may survive a lease change. A valid old key may expose discarded data.
The bounds, failure outcomes and authority checks in §9 apply before
returning data or using a retained verification. Require cryptographic
review of the tree construction, signature scope and key lifecycle before
acceptance. No alternate suite or downgrade is allocated.

## Qualification

Use the [static examples](../../vectors/v2/proposals/working-state-evidence/INDEX.md)
for the same clear and private comparisons in Rust, Python, Go, TypeScript,
Kotlin and Smalltalk. Report each supported operation independently.
Compare against full P12 recovery and whole-message BLAKE3, including
unaligned pages, the last short chunk, power-of-two boundaries, zero
changes and interruptions. Require two independent results under P12-17
before publishing an operation claim. Qualify storage guarantees separately
on every claimed host. Measure cold proof generation, retrieval and checking,
retained bytes, cache invalidation and full recovery costs. A host lacking
durable fencing can still verify immutable evidence.
