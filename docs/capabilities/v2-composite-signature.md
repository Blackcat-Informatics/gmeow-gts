---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-composite-signature
title: "Version 2 composite signature verification"
description: "Verifies the composite signature of a version 2 frame by both of its halves, the classical half first."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::signature::composite_strict
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid
    - gmeow_gts::test_crate::v2_wire_reader::retired_signature_code_is_malformed_even_in_a_newer_registry
    - gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half
    - gmeow_gts::test_crate::v2_wire_reader::the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key
    - gmeow_gts::test_crate::v2_wire_reader::algorithm_and_held_key_steps_come_before_the_lengths
    - gmeow_gts::test_crate::v2_frame::signature_order_includes_only_the_first_3373_value_octets
  examples:
    - gmeow_gts::v2::reader::read_wire_with_keys
depends:
  - cap:v2-wire-reader
---

# Version 2 composite signature verification

## Purpose

A composite signature joins a post-quantum half and a classical half over one subject. A verifier accepts the composite only when both halves hold for the key that the signature names, so a half taken from another signature cannot make a composite valid.

## Contract

**Ordinary signatures require the composite algorithm.** A correctly signed frame with the matching held composite key verifies.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid -->

Signature code 1 is malformed even in a segment that declares a newer registry.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::retired_signature_code_is_malformed_even_in_a_newer_registry -->

**Halves are bound to one key and one subject.** The halves of two valid composite signatures over one subject, once swapped, do not verify. The classical half refuses the composite first, so the signature is invalid with the reason `composite_classical_failed`. An unswapped composite of the same key and subject is valid.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

**Classical half first.** The classical half over the representative of the subject is judged before the post-quantum half. A composite whose two halves both fail is `composite_classical_failed`, and so is a composite whose classical half fails for any reason the strict classical check names.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

**The composite key is held whole.** A held entry that carries the Ed25519 half of the composite public key under that half's own identifier does not hold the composite key, so the composite key identifier of the signature has no held key. The composite signature is then unverified with the reason `key_not_held`, and no half is judged.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key -->

## Usage

Pass the input and the held keys to `gmeow_gts::v2::reader::read_wire_with_keys`. The reader verifies each signature of each eligible frame against the held keys and reports the status and the reason of each in the signature results of the frame.

## Examples

Two signers sign one subject. The post-quantum half of the first signer joined to the classical half of the second signer is invalid under the key of the first signer, with the classical reason, while the first signer's own two halves are valid.

**Signature records are ordered by their first 3373 value octets.** A difference at octet 3373 decides the order of two records of one signer. Records whose values agree over the first 3373 octets have equal order keys, so a frame that holds them is malformed as `unordered_or_repeated`, whatever follows octet 3373.
<!-- raf:tested-by gmeow_gts::test_crate::v2_frame::signature_order_includes_only_the_first_3373_value_octets -->

**Algorithm and key decisions precede length checks.** Steps 1 to 3 of P6 6.2 run before the lengths are checked: an unknown algorithm is unverified, an absent key is `key_not_held`, and a held key that is inconsistent with its identifier is `key_mismatch`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::algorithm_and_held_key_steps_come_before_the_lengths -->

## Constraints

- A composite value is the post-quantum half followed by the classical half, and both halves are checked over one representative of the subject.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

## Explanation

Checking the classical half first and requiring both halves keeps the composite as strong as the stronger of its two algorithms, and keeps a splice of two valid signatures from verifying.

## Verification

A vector test reads the `composite-halves` vectors, in which the halves of two valid composites over one subject are swapped, and checks the invalid status and the classical reason. A vector test reads a composite signature with only the Ed25519 half of its key held and checks the unverified status and the `key_not_held` reason. A frame test reads the `sig-order-prefix` vectors at octets 3373 and 3374, and a vector test reads the algorithm and key cases with their lengths.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_frame::signature_order_includes_only_the_first_3373_value_octets` | test | [Examples](#examples) |
| `gmeow_gts::test_crate::v2_wire_reader::algorithm_and_held_key_steps_come_before_the_lengths` | test | [Examples](#examples) |
| `gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::retired_signature_code_is_malformed_even_in_a_newer_registry` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key` | test | [Contract](#contract) |
| `gmeow_gts::v2::reader::read_wire_with_keys` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
