<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# GTS v2 security and trust handbook

Start by writing the decision the application will make. Displaying visible rows,
publishing a directory, authorizing an operation and accepting a historical receipt
need different evidence. Keep the admission policy outside the artifact.
[Specification](GTS-SPEC.md) · [Private disclosure](../SECURITY.md)

## Threat model

Assume the sender can choose all file bytes. A range server can omit, replace or mix
replies. A valid signer can act outside a grant. A local copy can be stale. A runtime
can request effects the caller did not authorize. Availability, trusted time, secure
key custody and a current head all need evidence or services outside the file.

| Decision | Independent input | Check | If missing |
|---|---|---|---|
| Accept an exact delivery | Expected extent and authenticated checkpoint | [P7 §8](v2/P7.md#8-secure-acceptance-of-an-authenticated-checkpoint) | Hold the delivery for review. |
| Attribute content | Held keys, trusted identities and required coverage | [P6](v2/P6.md) and committed boundaries | Keep readable, verified and authenticated states separate. |
| Reveal private content | Admitted recipient context and opening key | [P8](v2/P8.md) envelope, commitment, authentication and inner grammar | Preserve opacity. Do not disclose derived names or lengths from plaintext. |
| Accept an empty query | Admitted snapshot, derivation and complete deciding evidence | [P10 §§7–10](v2/P10.md) | Withhold the negative assertion. |
| Establish historical existence | Admitted roles, time and revocation inputs | [P11](v2/P11.md) archival chain | Record the claimed instant separately. |
| Run a guest | Exact release, descriptor, code, actor, audience, limits and grants | [P12 §§5–6](v2/P12.md) | Keep the description inert. |
| Replace a tree | Pinned destination and replacement authority | [PF-files §7](v2/PF-files.md) | Preserve both trees if the outcome is uncertain. |

## Verify a signature in layers

1. Delimit the envelope, check the predecessor and decoded payload, and identify the
   exact frame and opener. A verified signature over an identifier cannot repair a missing payload.
2. Derive the P6 key identifier and subject with the registered contexts and exact encodings.
   Use the [subject fixtures](../vectors/v2/P6/INDEX.md) to isolate key, subject and message errors.
3. Check both Ed25519 and ML-DSA-65 under the specified composite verification order.
   Retain the distinction between a missing key, a failed signature and a key with no trust grant.
4. Compute coverage and evaluate authority for this action. A signature on the last commit
   does not itself establish the signer's authority to approve a receipt, extract files or run code.
5. Require fresh production entropy for hedged signing. Keep deterministic test material isolated.
   The verification record alone cannot identify the signing mode.

## Plan a private release

Build the public view first. Examine the graph names, terms, public bindings, profile rows,
external URLs, selectors, sizes and changes visible between versions. Include caches and logs
in this review. A public reference to a rare document may disclose its identity even if its
contents are sealed. Test with no keys, the intended keys and an unrelated recipient.

For a segment containing `keys` or `sealed`, omit both clear closing indexes and any
index locator. Use protected member lookup for sealed packs. Validate private snapshot
discovery under P8 §§6.8–6.10. Keep recipient-specific results in separate caches.
A newly introduced key can prevent access to a future release. It cannot retract an earlier disclosure.

P8 uses its own padding and key schedule. Registry 2 pins the pre-standard X-Wing revision
identified in [P2 §9a](v2/P2.md). Pin that revision when checking providers. A similarly
named algorithm is insufficient evidence of byte compatibility.

## Protect mutable data

The private P12 slot has a fixed extent, a fresh salt on each write and separate
authentication. Keys and usage counters live outside rollbackable storage. Require an
independent witness for currency. Access patterns, slot geometry and timing can remain visible.
A clear slot's digest can detect damage but a party able to rewrite it can recompute the digest.
See [private page lifecycle](companion/state.md) for reservation, exhaustion and migration.

## Keep a safe diagnostic record

Record the phase, finding or stop, resource, stage, affected position, policy revision
and a permitted public identifier. Restrict detailed evidence to the same audience as
the source. Exclude secret keys, raw opening inputs, protected selectors and plaintext.
For suspected vulnerabilities preserve the exact source privately and follow the
[reporting instructions](../SECURITY.md).
