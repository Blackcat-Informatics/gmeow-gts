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
    - gmeow_gts::v2::reader::read_wire_with_work
    - gmeow_gts::v2::reader::read_wire_with_trust
    - gmeow_gts::v2::reader::Authenticity
    - gmeow_gts::v2::reader::SignatureStage
    - gmeow_gts::v2::reader::WireWorkStop
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::frames_without_a_subject_or_in_grammar_carry_no_signature_result
    - gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid
    - gmeow_gts::test_crate::v2_wire_reader::wire_authenticity_matches_signed_and_unsigned_prefixes
    - gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification
    - gmeow_gts::test_crate::v2_wire_reader::a_known_registry_rejects_a_mixed_list_before_verification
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

A composite signature joins a post-quantum half and a classical half over one subject. A verifier accepts it only when both halves verify for the named composite key and that subject.

## Contract

**Cryptographic credit bounds verification.** The wire reader admits trusted identifiers and then held keys before generation dispatch. It charges each offered entry and the ordering of each list, including repeated entries. It derives each distinct composite key identifier once. After framing, the reader charges each eligible signature before constructing its subject. Exhaustion returns the failed stage. Observing cancellation returns the cancellation variant. Either stop replaces all wire observations.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification -->

A valid signature covers its carrier's unbroken run when the carrier link holds. A trusted signature authenticates that run when its carrier satisfies P6 section 7.2. A trusted signature on a valid commit also authenticates earlier frames whose own links hold, across a broken or detached link. The segment's authenticity and authenticated frame count exclude index frames.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::wire_authenticity_matches_signed_and_unsigned_prefixes -->

**Ordinary signatures require the composite algorithm.** A correctly signed frame with the matching held composite key verifies.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid -->

A transparent frame, a frame without a signature subject and a frame with a signature list outside the grammar each yield no signature results. Use the reader declaration recorded in the case when judging the list under [P6 §§1 and 6.2](../v2/P6.md).
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::frames_without_a_subject_or_in_grammar_carry_no_signature_result -->

In registry 3, an unassigned algorithm invalidates the entire signature list before verification. Under a foreign declaration, an algorithm above the highest assigned code gives `unverified` with reason `unknown_signature_algorithm`. The reader verifies the other eligible records in that list.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_known_registry_rejects_a_mixed_list_before_verification -->

Signature code 1 is malformed under every declaration.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::retired_signature_code_is_malformed_even_in_a_newer_registry -->

**Halves are bound to one key and one subject.** Substituting the Ed25519 half from a signature made with a different key or over a different subject gives `composite_classical_failed`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

**Classical half first.** The classical half over the representative of the subject is judged before the post-quantum half. A composite whose two halves both fail is `composite_classical_failed`, and so is a composite whose classical half fails for any reason the strict classical check names.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

**The composite key is held whole.** A held entry that carries the Ed25519 half of the composite public key under that half's own identifier does not hold the composite key, so the composite key identifier of the signature has no held key. The composite signature is then unverified with the reason `key_not_held`, and no half is judged.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key -->

## Usage

Pass the input and the held keys to `gmeow_gts::v2::reader::read_wire_with_keys`. The reader verifies each signature of each eligible frame against the held keys and reports the status and the reason of each in the signature results of the frame. Supply trusted identifiers and held keys to `read_wire_with_trust` to judge authentication under a cryptographic credit.

## Examples

Two signers sign the same frame with distinct composite keys. Each P6 subject includes its signer's key identifier. Joining the first signer's post-quantum half to the second signer's classical half fails the classical check under the first key.

**Signature records are ordered by their first 3373 value octets.** A difference at octet 3373 decides the order of two records of one signer. Records whose values agree over the first 3373 octets have equal order keys, so a frame that holds them is malformed as `unordered_or_repeated`, whatever follows octet 3373.
<!-- raf:tested-by gmeow_gts::test_crate::v2_frame::signature_order_includes_only_the_first_3373_value_octets -->

**Algorithm and key decisions precede length checks.** Steps 1 to 3 of P6 6.2 run before the lengths are checked: an unknown algorithm is unverified, an absent key is `key_not_held`, and a held key that is inconsistent with its identifier is `key_mismatch`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::algorithm_and_held_key_steps_come_before_the_lengths -->

## Constraints

- A composite value is the post-quantum half followed by the classical half, and both halves are checked over one representative of the subject.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half -->

## Explanation

Forging a signature on a new subject requires passing both component checks under the named key and the binding assumptions of P6 §8. Two valid signatures from the same key over the same subject can exchange halves and still verify for that subject. [P6 §8](../v2/P6.md)

## Verification

The `composite-halves-two-keys` and `composite-halves-two-subjects` vectors substitute an Ed25519 half from another key or subject. The verifier reports `invalid` with the classical reason in each case. A vector test reads a composite signature with only the Ed25519 half of its key held and checks the unverified status and the `key_not_held` reason. A frame test reads the `sig-order-prefix` vectors at octets 3373 and 3374, and a vector test reads the algorithm and key cases with their lengths.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_frame::signature_order_includes_only_the_first_3373_value_octets` | test | [Examples](#examples) |
| `gmeow_gts::test_crate::v2_wire_reader::a_known_registry_rejects_a_mixed_list_before_verification` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::algorithm_and_held_key_steps_come_before_the_lengths` | test | [Examples](#examples) |
| `gmeow_gts::test_crate::v2_wire_reader::composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::frames_without_a_subject_or_in_grammar_carry_no_signature_result` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::honest_composite_signatures_are_valid` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::retired_signature_code_is_malformed_even_in_a_newer_registry` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::wire_authenticity_matches_signed_and_unsigned_prefixes` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification` | test | [Contract](#contract) |
| `gmeow_gts::v2::reader::read_wire_with_keys` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
