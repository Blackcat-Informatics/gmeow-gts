<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP addendum for snapshot derivation and release checkpoints

**Decision status** — `accepted`. Derivation grants authorize certification of a selected scope and layout. A distinct grant authorizes the selection of a state for a release. Both assertions use the existing P6 signature subject. [P10 §10](../v2/P10.md#10-derivation-and-release-checkpoints)

## Security and interoperability

The threat model includes untrusted publishers, blob stores and distributors, mixed representations, rehashed
false trees, missing blocks, compromised certifiers and stale release feeds. Check each key's role and scope.
When an authorized issuer equivocates, observing incompatible checkpoints for the selected release exposes the
conflict. Withholding one of those records or withholding a newer release may hide equivocation. Trust in the source
of the current release and in the authorized issuer is necessary. No clear statement of this revision grants access
to encrypted content. Both records reveal their public state and history; the derivation record also reveals
representation identity and projected quad count.

Checking one authority frame requires one bounded envelope check, one P1 payload hash, one link check and
at most one P6 signature verification. For a batch of
at most `N` checkpoints, the verifier checks at most `N` carriers and retains at most `N` pairs of release and
state or conflict. A caller may index its trusted grants by exact scope. No signature requires reading the
source or scanning all snapshot pages. Local reconstruction incurs the existing QS-6 and P7 limits.

The assertions use one role of the native snapshot frame and the existing P6 preimage. The [portable cases](../../vectors/v2/P10/snapshot-authority/INDEX.md)
supply Ed25519 public keys, exact statement bytes, P6 subject messages and complete signed segments.
They exercise local construction on the public visible fixture and identify the appended segment.
Independent engines can implement the same record checks using their P1 and P6 procedures and their own QS-6
construction. Recipient assertions require the P8 extension and the audience's source visibility.
