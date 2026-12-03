# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The P7 secure-acceptance algorithm composes security facts without hiding them."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import cbor2
import pytest
from blake3 import blake3

from gts.v2 import (
    ContentCapacity,
    SecureAcceptancePolicy,
    encode_secure_acceptance,
    secure_acceptance_checkpoint,
)
from gts.v2 import (
    evaluate_secure_acceptance as evaluate_candidate,
)
from gts.v2.content import read_content
from gts.v2.reader import read_wire
from gts.v2.secure_acceptance import (
    _counted_positions,
    _evaluate_secure_observation,
    _SecureObservation,
)
from gts.v2.signatures import HeldKey, SignatureVerifier

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
KEY_A = bytes.fromhex(
    "25a804f84e01a6b1bd43de2e983e0ea0a0dd3ef7cca20ee51d63c40617aec1b8"
)
KEY_B = bytes.fromhex(
    "a58986c6319cd3c6b1ad3ee9a675c99860c61134df3cbf7027e98ceeef6272e2"
)


def _case(part: str, name: str, label: str = "") -> tuple[bytes, list[object]]:
    descriptor = json.loads((VECTORS / part / f"{name}.json").read_text())
    case = next(item for item in descriptor["cases"] if item.get("label", "") == label)
    data = (VECTORS / part / case["input_file"]).read_bytes()
    result = cbor2.loads(bytes.fromhex(case["read_result"]))
    return data, result


def _policy(
    *key_ids: bytes, algorithms: tuple[int, ...] = (2,)
) -> SecureAcceptancePolicy:
    return SecureAcceptancePolicy(key_ids, algorithms)


def _reader_config(
    read_result: list[object],
) -> tuple[ContentCapacity, SignatureVerifier]:
    recorded = read_result[3]
    assert isinstance(recorded, list)
    inputs = read_result[5]
    assert isinstance(inputs, list)
    trusted, held = inputs
    capacity = ContentCapacity(
        stored_bytes_per_frame=recorded[0],
        decoded_bytes_per_frame=recorded[1],
        decoded_bytes_per_read=recorded[4],
        items_per_read=recorded[5],
        rebuilt_bytes_per_read=recorded[6],
        formed_bytes_per_read=recorded[7],
        labelled_lines=recorded[3],
        labelled_bytes_per_read=recorded[8],
        labelling_units=recorded[2],
    )
    verifier = SignatureVerifier(
        trusted_keys=trusted,
        held_keys=[HeldKey(*key) for key in held],
    )
    return capacity, verifier


def _recorded_counted_positions(
    data: bytes, read_result: list[object]
) -> tuple[tuple[int, ...], ...]:
    capacity = read_result[3]
    assert isinstance(capacity, list)
    wire = read_wire(
        data,
        items_per_read=capacity[5],
        stored_bytes_per_frame=capacity[0],
        decoded_bytes_per_frame=capacity[1],
        decoded_bytes_per_read=capacity[4],
        first_and_second=read_result[0] == 2,
    )
    result: list[tuple[int, ...]] = []
    for segment in wire.segments:
        ordinary_position = 0
        counted: list[int] = []
        for frame in segment.frames:
            if frame.transparent or frame.link.effective_identifier is None:
                continue
            if frame.frame_type != 15:
                counted.append(ordinary_position)
            ordinary_position += 1
        result.append(tuple(counted))
    return tuple(result)


def evaluate_secure_acceptance(
    data: bytes,
    read_result: object,
    policy: SecureAcceptancePolicy,
    checkpoint: bytes,
    *,
    stream_end: bool | None = None,
    observed_length: int | None = None,
    observed_digest: bytes | None = None,
    observation_data: bytes | None = None,
    counted_positions: tuple[tuple[int, ...], ...] | None = None,
):
    assert isinstance(read_result, list)
    bound_data = data if observation_data is None else observation_data
    return _evaluate_secure_observation(
        data,
        _SecureObservation(
            input_length=(
                len(bound_data) if observed_length is None else observed_length
            ),
            input_digest=(
                blake3(bound_data).digest()
                if observed_digest is None
                else observed_digest
            ),
            access=read_result[3][9],
            end=True if stream_end is None else stream_end,
            file_result=read_result[6],
            counted_positions=(
                _recorded_counted_positions(bound_data, read_result)
                if counted_positions is None
                else counted_positions
            ),
        ),
        policy,
        checkpoint,
    )


def test_complete_exact_checkpoint_and_two_required_signers_are_accepted() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    policy = _policy(KEY_A, KEY_B)
    capacity, verifier = _reader_config(read_result)

    result = evaluate_candidate(
        data,
        policy,
        secure_acceptance_checkpoint(data, policy),
        capacity=capacity,
        verifier=verifier,
    )

    assert result.decision == "accepted"
    assert result.integrity == "meets"
    assert result.cryptographic_validity == "meets"
    assert result.deployment_trust == "meets"
    assert result.visibility == "meets"
    assert result.sealed_content == "meets"
    assert result.checkpoint == "matches"
    assert result.findings == ()


def test_counted_positions_keep_index_ordinal_gap_before_commit() -> None:
    data, read_result = _case("P1", "resync-cosigned-not-scanned")
    capacity, verifier = _reader_config(read_result)

    read = read_content(data, capacity, verifier=verifier)

    assert _counted_positions(read) == ((0, 1, 3),)


def test_counted_positions_exclude_frame_without_effective_identifier() -> None:
    data, read_result = _case("P1", "identifier-ill-typed-identity-ill-typed")
    capacity, verifier = _reader_config(read_result)

    read = read_content(data, capacity, verifier=verifier)

    assert _counted_positions(read) == ((0, 1, 2),)


def test_intermediate_index_does_not_inflate_authenticated_frame_count() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    read_result = copy.deepcopy(read_result)
    segment = read_result[6][1][0]
    frames = segment[16]
    index = copy.deepcopy(frames[0])
    index[0] = 2
    index[3] = [2, 15]
    index[7] = []
    frames[1][0] = 3
    for signature in frames[1][7]:
        signature[5] = 3
    frames.insert(1, index)
    segment[10] = 3
    segment[11] = 3
    segment[12] = 2
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
        counted_positions=((0, 2),),
    )

    assert result.decision == "accepted"
    assert result.integrity == "meets"
    assert result.deployment_trust == "meets"
    assert result.findings == ()


def test_stripped_required_cosignature_fails_trust_even_at_its_checkpoint() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "second-removed")
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.decision == "rejected"
    assert result.cryptographic_validity == "does_not_meet"
    assert result.deployment_trust == "does_not_meet"
    assert result.checkpoint == "matches"
    assert {(finding.code, finding.key_id) for finding in result.findings} >= {
        ("required_signature_missing", KEY_B),
        ("required_signer_not_trusted", KEY_B),
    }


def test_valid_earlier_object_fails_a_later_exact_checkpoint() -> None:
    earlier, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    later, _ = _case("P6", "cosign-append-commit")
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(
        earlier,
        read_result,
        policy,
        secure_acceptance_checkpoint(later, policy),
    )

    assert result.integrity == "meets"
    assert result.cryptographic_validity == "meets"
    assert result.deployment_trust == "meets"
    assert result.visibility == "meets"
    assert result.checkpoint == "differs"
    assert result.decision == "rejected"


def test_suffix_after_the_authenticated_commit_is_rejected() -> None:
    data, read_result = _case("P6", "auth-tail")
    policy = _policy(KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.integrity == "does_not_meet"
    assert any(
        finding.code == "end_not_authenticated_commit" for finding in result.findings
    )


def test_unauthenticated_suppression_is_reported_as_visibility_not_freshness() -> None:
    data, read_result = _case("P3", "suppress-unauthenticated")
    policy = _policy(KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.visibility == "does_not_meet"
    assert result.checkpoint == "matches"
    assert any(
        finding.code == "unauthenticated_suppress" for finding in result.findings
    )


def test_unopened_sealed_content_is_never_a_complete_accepted_view() -> None:
    data, read_result = _case("P8", "p8-audiences", "public")
    policy = _policy(KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.visibility == "does_not_meet"
    assert result.sealed_content == "does_not_meet"
    assert any(finding.code == "sealed_content_unopened" for finding in result.findings)


def test_empty_input_fails_only_dimensions_with_unsatisfied_conditions() -> None:
    data, read_result = _case("P7", "read__empty")
    policy = _policy(KEY_A)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.decision == "rejected"
    assert result.integrity == "does_not_meet"
    assert result.cryptographic_validity == "meets"
    assert result.deployment_trust == "meets"
    assert result.visibility == "meets"
    assert result.sealed_content == "meets"
    assert result.checkpoint == "matches"
    assert tuple(finding.code for finding in result.findings) == (
        "segment_required",
        "end_not_authenticated_commit",
    )


def test_unfolded_suppress_does_not_fail_sealed_content_without_sealed_frames() -> None:
    data, read_result = _case("P3", "suppress-not-folded")
    policy = _policy(KEY_A)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.visibility == "does_not_meet"
    assert result.sealed_content == "meets"
    assert any(finding.code == "visibility_incomplete" for finding in result.findings)
    assert any(finding.code == "suppress_not_folded" for finding in result.findings)
    assert not any(
        finding.code == "sealed_content_unopened" for finding in result.findings
    )


def test_cryptographic_validity_does_not_imply_deployment_trust() -> None:
    data, read_result = _case("P6", "key-held-not-trusted")
    signature = read_result[-1][1][0][16][-1][7][0]
    policy = _policy(signature[3])

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.cryptographic_validity == "meets"
    assert result.deployment_trust == "does_not_meet"


def test_classical_only_policy_is_refused() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    policy = _policy(KEY_A, KEY_B, algorithms=(1,))
    result = evaluate_secure_acceptance(data, read_result, policy, bytes(32))
    assert result.decision == "refused"
    assert result.findings[0].code == "acceptable_algorithm_unknown"


def test_nonfinal_forward_observation_refuses_before_any_security_decision() -> None:
    data, read_result = _case("P7", "stream-forward-and-whole", "forward")
    policy = _policy(KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
        stream_end=False,
    )

    assert result.decision == "refused"
    assert result.integrity == "not_evaluated"
    assert result.checkpoint == "not_evaluated"
    assert result.findings[0].code == "input_not_complete"


def test_forward_observation_length_must_equal_the_checkpointed_bytes() -> None:
    data, read_result = _case("P7", "stream-forward-and-whole", "forward")
    longer = data + b"\x00"
    policy = _policy(KEY_B)

    result = evaluate_secure_acceptance(
        longer,
        read_result,
        policy,
        secure_acceptance_checkpoint(longer, policy),
        stream_end=True,
        observed_length=len(longer),
    )

    assert result.decision == "refused"
    assert result.checkpoint == "not_evaluated"
    assert result.findings[0].code == "input_not_complete"


def test_same_length_observation_from_other_bytes_is_refused() -> None:
    other, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    data = other[:-1] + bytes([other[-1] ^ 1])
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
        observation_data=other,
    )

    assert len(other) == len(data)
    assert other != data
    assert result.decision == "refused"
    assert result.integrity == "not_evaluated"
    assert result.checkpoint == "not_evaluated"
    assert tuple(finding.code for finding in result.findings) == (
        "observation_not_bound",
    )


def test_sparse_observation_refuses_without_a_partial_security_decision() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    read_result[3][-1] = 3
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(
        data,
        read_result,
        policy,
        secure_acceptance_checkpoint(data, policy),
    )

    assert result.decision == "refused"
    assert result.integrity == "not_evaluated"
    assert result.findings[0].code == "access_not_supported"


def test_unsupported_policy_algorithm_refuses_instead_of_failing_open() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    policy = _policy(KEY_A, algorithms=(3,))

    result = evaluate_secure_acceptance(data, read_result, policy, bytes(32))

    assert result.decision == "refused"
    assert result.cryptographic_validity == "not_evaluated"
    assert result.findings[0].code == "acceptable_algorithm_unknown"


def test_invalid_checkpoint_input_has_its_own_refusal_finding() -> None:
    data, read_result = _case("P6", "cosign-remove-signature", "two-signatures")
    policy = _policy(KEY_A, KEY_B)

    result = evaluate_secure_acceptance(data, read_result, policy, b"")

    assert result.decision == "refused"
    assert result.findings[0].code == "checkpoint_invalid"
    assert encode_secure_acceptance(result)[-1][0][0] == 19


def test_checkpoint_preimage_is_stable() -> None:
    policy = _policy(KEY_A, KEY_B, algorithms=(2,))
    assert secure_acceptance_checkpoint(b"abc", policy).hex() == (
        "84722bd91eadc89a0615f1b00c9c172856e286b1ceb00b57ee0fee40447310d3"
    )


def test_recorded_secure_acceptance_cases_match_the_algorithm() -> None:
    descriptor = json.loads((VECTORS / "P7/secure-acceptance.json").read_text())
    for case in descriptor["cases"]:
        data = (VECTORS / "P7" / case["input_file"]).read_bytes()
        policy = SecureAcceptancePolicy(
            tuple(bytes.fromhex(value) for value in case["policy"]["required_key_ids"]),
            tuple(case["policy"]["acceptable_algorithms"]),
        )
        checkpoint_policy = policy
        if "checkpoint_algorithms" in case:
            with pytest.raises(ValueError, match="acceptable_algorithm_unknown"):
                policy.record()
            checkpoint_policy = SecureAcceptancePolicy(
                policy.required_key_ids, tuple(case["checkpoint_algorithms"])
            )
        else:
            assert policy.record() == [
                case["policy"]["version"],
                sorted(policy.required_key_ids),
                sorted(policy.acceptable_algorithms),
                case["policy"]["frame_scope"],
                case["policy"]["sealed_content"],
                case["policy"]["tail"],
                case["policy"]["checkpoint_kind"],
            ]
        expected_checkpoint = bytes.fromhex(case["checkpoint"])
        result = evaluate_secure_acceptance(
            data,
            cbor2.loads(bytes.fromhex(case["read_result"])),
            policy,
            expected_checkpoint,
            stream_end=case.get("stream_end"),
            observed_length=case["observed_length"],
            observed_digest=bytes.fromhex(case["observed_digest"]),
        )

        assert cbor2.dumps(encode_secure_acceptance(result), canonical=True) == (
            bytes.fromhex(case["acceptance_result"])
        )
        checkpoint_file = case.get("checkpoint_file", case["input_file"])
        checkpoint_data = (VECTORS / "P7" / checkpoint_file).read_bytes()
        assert secure_acceptance_checkpoint(checkpoint_data, checkpoint_policy) == (
            expected_checkpoint
        )
