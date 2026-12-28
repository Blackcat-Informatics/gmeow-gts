---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-sealed-frames
title: "Sealed frames of registry version 2"
description: "Derives the sealing keys of a segment, wraps and unwraps them to a recipient with X-Wing, seals and opens frames, and pads their plaintext."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::sealing
  tests:
    - gmeow_gts::test_crate::v2_sealing::aes_256_gcm_siv_reproduces_the_rfc_8452_answers
    - gmeow_gts::test_crate::v2_sealing::hmac_sha_256_reproduces_the_known_answer
    - gmeow_gts::test_crate::v2_sealing::the_key_schedule_and_hkdf_reproduce_the_known_answers
    - gmeow_gts::test_crate::v2_sealing::the_key_wrap_reproduces_the_known_answer
    - gmeow_gts::test_crate::v2_sealing::xwing_reproduces_the_first_vector_of_the_draft
    - gmeow_gts::test_crate::v2_sealing::an_entry_unwrapped_under_another_segments_info_fails
    - gmeow_gts::test_crate::v2_sealing::the_sealed_frames_of_the_worked_example_are_sealed_again_byte_for_byte
    - gmeow_gts::v2::sealing::crypto::tests::padme_reproduces_the_printed_examples
    - gmeow_gts::test_crate::v2_sealed_ab::a_sealed_file_opens_with_its_own_key_input
    - gmeow_gts::test_crate::v2_sealed_ab::a_sealed_file_without_its_key_is_missing_key
    - gmeow_gts::test_crate::v2_sealed_ab::a_withdrawn_key_leaves_every_view_of_a_missing_key_and_file_b_open
    - gmeow_gts::test_crate::v2_sealed_ab::each_view_of_the_custody_file_keeps_b_and_its_outer_checks_without_the_key_of_a
    - gmeow_gts::test_crate::v2_sealed_ab::a_surviving_recipient_wrap_keeps_a_readable_without_its_segment_key
    - gmeow_gts::test_crate::v2_sealed_ab::a_shared_secret_retained_from_b_reopens_a_under_a_original_identifier
    - gmeow_gts::test_crate::v2_sealed_ab::a_retained_key_agent_backup_reopens_a_after_its_withdrawal
    - gmeow_gts::test_crate::v2_sealed_ab::write_sealed_ab_fixture
    - gmeow_gts::test_crate::v2_sealed_ab::a_segment_key_reproduced_from_a_retained_master_reopens_a
    - gmeow_gts::test_crate::v2_sealed_ab::the_writer_reproduces_the_pinned_bytes_of_file_a
    - gmeow_gts::test_crate::v2_sealed_ab::the_writer_reproduces_the_pinned_bytes_of_file_b
    - gmeow_gts::v2::sealing::crypto::tests::a_flipped_ciphertext_or_another_place_is_refused
    - gmeow_gts::v2::sealing::inner::tests::a_deep_inner_record_is_refused_for_depth
    - gmeow_gts::v2::sealing::inner::tests::a_deep_inner_payload_is_refused_for_depth
    - gmeow_gts::v2::sealing::inner::tests::a_content_value_failure_stands_before_a_deep_inner_payload
    - gmeow_gts::v2::sealing::inner::tests::a_shallow_typed_failure_stands_before_a_deep_inner_item
    - gmeow_gts::v2::sealing::inner::tests::the_id_base_of_a_deep_inner_terms_frame_stands_before_a_newer_order
    - gmeow_gts::v2::sealing::inner::tests::a_newer_inner_type_within_the_bound_is_unsupported_critical
    - gmeow_gts::v2::sealing::inner::tests::a_sealed_snapshot_is_no_unknown_type_to_a_reader_of_version_3
    - gmeow_gts::v2::sealing::inner::tests::an_inner_record_payload_is_judged_as_a_clear_frame_is
    - gmeow_gts::v2::sealing::inner::tests::a_record_payload_is_typed_before_an_unknown_storage
  examples:
    - gmeow_gts::v2::sealing::SealKeys::derive
depends: []
---

# Sealed frames of registry version 2

## Purpose

A segment of registry version 2 may hold frames whose content is sealed under a segment key, and a key frame that wraps that key to each recipient. A reader must derive the keys, open the frames and refuse every frame that does not open, without trusting the file.

## Contract

**Key schedule.** The AEAD key and the commitment key of a segment derive from its segment key by HKDF-SHA-256 with a salt of 32 zero bytes. The derivation, the AES-256-GCM-SIV cipher and the HMAC-SHA-256 commitment reproduce the published known answers.
<!-- raf:tested-by gmeow_gts::test_crate::v2_sealing::the_key_schedule_and_hkdf_reproduce_the_known_answers,gmeow_gts::test_crate::v2_sealing::aes_256_gcm_siv_reproduces_the_rfc_8452_answers,gmeow_gts::test_crate::v2_sealing::hmac_sha_256_reproduces_the_known_answer -->

**Key wrap.** A segment key is wrapped to a recipient with HPKE base mode over X-Wing, HKDF-SHA-256 and AES-256-GCM. The key schedule, the X-Wing encapsulation and the wrap reproduce the known answers, and an entry that is unwrapped under the information of another segment fails.
<!-- raf:tested-by gmeow_gts::test_crate::v2_sealing::xwing_reproduces_the_first_vector_of_the_draft,gmeow_gts::test_crate::v2_sealing::the_key_wrap_reproduces_the_known_answer,gmeow_gts::test_crate::v2_sealing::an_entry_unwrapped_under_another_segments_info_fails -->

**Sealing.** Sealing the plaintext of a sealed frame of the worked example under its associated data gives the stored bytes of that frame.
<!-- raf:tested-by gmeow_gts::test_crate::v2_sealing::the_sealed_frames_of_the_worked_example_are_sealed_again_byte_for_byte -->

## Usage

Derive the keys of a segment with `gmeow_gts::v2::sealing::SealKeys::derive`, whose rustdoc example seals and opens a payload, seal with `SealKeys::seal` and open with `SealKeys::open`, each over the associated data that `gmeow_gts::v2::sealing::associated_data` gives. Offer the segment keys and recipient keys of a read as a `SealingInput`.

## Examples

The worked example of the key wrap and of the sealed pack opens under the seed of its recipient key and seals again to the same stored bytes.

## Constraints

- A ciphertext with a flipped byte, or opened for another place, is refused, and the commitment is compared whole.
<!-- raf:tested-by gmeow_gts::v2::sealing::crypto::tests::a_flipped_ciphertext_or_another_place_is_refused -->

- The padded length of a plaintext follows the Padme rule: lengths of 0 and 1 are kept, and a length that is already a multiple of its quantum is kept.
<!-- raf:tested-by gmeow_gts::v2::sealing::crypto::tests::padme_reproduces_the_printed_examples -->

- The inner record and the decoded inner payload are roots of their own under the nesting bound of 1024 levels, in a segment of any declared registry version. An item deeper than the bound in either refuses the sealed frame with `exceeds_capacity` and the reason `nesting_depth`, with its payload unchecked. A sealed snapshot, which is not admitted, is the exception.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::a_deep_inner_record_is_refused_for_depth,gmeow_gts::v2::sealing::inner::tests::a_deep_inner_payload_is_refused_for_depth -->

- A failure that the bytes before the too-deep item decide stands in place of that refusal: a shape or type failure of the inner record, a value of `inner_content`, or a typed failure of the decoded payload.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::a_content_value_failure_stands_before_a_deep_inner_payload,gmeow_gts::v2::sealing::inner::tests::a_shallow_typed_failure_stands_before_a_deep_inner_item,gmeow_gts::v2::sealing::inner::tests::the_id_base_of_a_deep_inner_terms_frame_stands_before_a_newer_order -->

- An opened `bindings` or `suppress` frame is judged by the checks of a clear frame of its type, and a failure leaves it unfolded.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::an_inner_record_payload_is_judged_as_a_clear_frame_is -->

- The fields of an inner record are typed before its storage is judged, whether or not an item of the record is deeper than the nesting bound.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::a_record_payload_is_typed_before_an_unknown_storage -->

- An inner type that the reader's registry version does not hold, in a segment of a later version, passes the checks of its record and payload and is `unsupported_critical`, which stops the fold of the segment.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::a_newer_inner_type_within_the_bound_is_unsupported_critical -->

- A sealed snapshot, inner type 11, is not admitted: the reader opens no snapshot body from a sealed frame and judges the frame `malformed_value` with `unregistered_value`, in a segment of version 3 or later, whatever the body holds and however deep it nests.
<!-- raf:tested-by gmeow_gts::v2::sealing::inner::tests::a_sealed_snapshot_is_no_unknown_type_to_a_reader_of_version_3 -->

## Explanation

The keys of one segment are separate from the keys of every other, and the associated data binds a sealed frame to its place, so that a frame moved to another place or another segment fails to open instead of opening to other content. Committing to the key in the synthetic value keeps one ciphertext from opening under two keys. [P8](../v2/P8.md)

## Verification

The selective-erasure tests in `rust/tests/v2_sealed_ab.rs` read each file with the default `ReadCapacity` at registry version 2, the cryptographic credit unlimited, and no profile. The custody-view test reads `vectors/v2/examples/custody.gts`. The files of the other tests are the test-side writer's output under `rust/tests/common/sealed_file.rs`; file A's length and BLAKE3 digest are pinned by `the_writer_reproduces_the_pinned_bytes_of_file_a`, and file B's by `the_writer_reproduces_the_pinned_bytes_of_file_b`. The module documents the metadata that a keyless reader sees.

The known-answer tests compare each primitive with its published answer. The worked example seals its frames again byte for byte. The unit tests refuse a damaged or displaced ciphertext and check the padding examples. The key-custody tests write two sealed files with a writer of their own, then read them with the key, without it, with a withdrawn key and with a key kept as a surviving recipient wrap, a shared secret or a derivation from a retained master, or with a backup that a key agent kept, and pin the bytes of both files. One test reads the original, checkpoint, predecessor and restored views of the custody file of the corpus without the key of scope A: the frames of A stay closed, scope B opens to the same members, and every link, signature result and commit is unchanged.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_sealed_ab::a_retained_key_agent_backup_reopens_a_after_its_withdrawal` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_sealed_file_opens_with_its_own_key_input` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_sealed_file_without_its_key_is_missing_key` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_segment_key_reproduced_from_a_retained_master_reopens_a` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_shared_secret_retained_from_b_reopens_a_under_a_original_identifier` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_surviving_recipient_wrap_keeps_a_readable_without_its_segment_key` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::a_withdrawn_key_leaves_every_view_of_a_missing_key_and_file_b_open` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::each_view_of_the_custody_file_keeps_b_and_its_outer_checks_without_the_key_of_a` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::the_writer_reproduces_the_pinned_bytes_of_file_a` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::the_writer_reproduces_the_pinned_bytes_of_file_b` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealed_ab::write_sealed_ab_fixture` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_sealing::aes_256_gcm_siv_reproduces_the_rfc_8452_answers` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::an_entry_unwrapped_under_another_segments_info_fails` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::hmac_sha_256_reproduces_the_known_answer` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::the_key_schedule_and_hkdf_reproduce_the_known_answers` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::the_key_wrap_reproduces_the_known_answer` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::the_sealed_frames_of_the_worked_example_are_sealed_again_byte_for_byte` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_sealing::xwing_reproduces_the_first_vector_of_the_draft` | test | [Contract](#contract) |
| `gmeow_gts::v2::sealing::SealKeys::derive` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::sealing::crypto::tests::a_flipped_ciphertext_or_another_place_is_refused` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::crypto::tests::padme_reproduces_the_printed_examples` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_content_value_failure_stands_before_a_deep_inner_payload` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_deep_inner_payload_is_refused_for_depth` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_deep_inner_record_is_refused_for_depth` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_newer_inner_type_within_the_bound_is_unsupported_critical` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_record_payload_is_typed_before_an_unknown_storage` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_sealed_snapshot_is_no_unknown_type_to_a_reader_of_version_3` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::a_shallow_typed_failure_stands_before_a_deep_inner_item` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::an_inner_record_payload_is_judged_as_a_clear_frame_is` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::sealing::inner::tests::the_id_base_of_a_deep_inner_terms_frame_stands_before_a_newer_order` | test | [Constraints](#constraints) |
<!-- raf:generated:end -->
