# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Strict application acceptance over a complete GTS v2 observation (P7 section 8)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

import cbor2
from blake3 import blake3

from .content import ContentCapacity, ContentRead, _read_content_raising
from .frame import _is_index_accelerator
from .read_encoding import encode_file
from .reader import _segment_registry
from .signatures import HeldKey
from .typed_file import file_result

type Decision = Literal["accepted", "rejected", "refused"]
type Dimension = Literal["meets", "does_not_meet", "not_evaluated"]
type CheckpointDimension = Literal["matches", "differs", "not_evaluated"]

_CHECKPOINT_CONTEXT = "gts2 secure acceptance"
_POLICY_VERSION = 1
_FIXED_RULE = 1
_KNOWN_ALGORITHMS = frozenset((2,))
_DECISION = {"accepted": 1, "rejected": 2, "refused": 3}
_DIMENSION = {"meets": 1, "does_not_meet": 2, "not_evaluated": 3}
_CHECKPOINT_DIMENSION = {"matches": 1, "differs": 2, "not_evaluated": 3}
_FINDING = {
    "segment_required": 1,
    "segment_not_intact": 2,
    "committed_history_detached": 3,
    "uncommitted_tail": 4,
    "end_not_authenticated_commit": 5,
    "content_left_out": 6,
    "required_signature_missing": 7,
    "segment_not_authenticated": 8,
    "required_signer_not_trusted": 9,
    "visibility_incomplete": 10,
    "suppress_not_folded": 11,
    "unauthenticated_suppress": 12,
    "sealed_content_unopened": 13,
    "checkpoint_mismatch": 14,
    "policy_invalid": 15,
    "read_result_invalid": 16,
    "access_not_supported": 17,
    "input_not_complete": 18,
    "checkpoint_invalid": 19,
    "observation_not_bound": 20,
}
_POLICY_FINDINGS = frozenset(
    (
        "required_signer_missing",
        "required_key_id_invalid",
        "required_key_id_repeated",
        "acceptable_algorithm_missing",
        "acceptable_algorithm_unknown",
        "acceptable_algorithm_repeated",
    )
)


@dataclass(frozen=True, slots=True)
class SecureAcceptancePolicy:
    """The required signer identifiers and acceptable signature algorithms.

    Version 1 fixes all other rules: every required signer authenticates every
    committed counted frame; unopened sealed content is rejected; the file ends
    at an authenticated commit; and freshness uses an exact-byte checkpoint.
    """

    required_key_ids: tuple[bytes, ...]
    acceptable_algorithms: tuple[int, ...]

    def record(self) -> list[object]:
        """Return the canonical version 1 policy record used by the checkpoint."""
        error = _policy_error(self)
        if error is not None:
            raise ValueError(error)
        return [
            _POLICY_VERSION,
            sorted(set(self.required_key_ids)),
            sorted(set(self.acceptable_algorithms)),
            _FIXED_RULE,  # every required signer covers every committed counted frame
            _FIXED_RULE,  # reject unopened sealed content
            _FIXED_RULE,  # require the end at an authenticated commit
            _FIXED_RULE,  # exact-byte checkpoint
        ]


@dataclass(frozen=True, slots=True)
class _SecureObservation:
    """Private conformance input; not an application trust boundary."""

    input_length: int
    input_digest: bytes
    access: int
    end: bool
    file_result: object
    counted_positions: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class AcceptanceFinding:
    """One stable reason why secure acceptance rejected or refused the input."""

    code: str
    segment: int | None = None
    key_id: bytes | None = None


@dataclass(frozen=True, slots=True)
class SecureAcceptanceResult:
    """Separate security dimensions followed by their derived decision."""

    decision: Decision
    integrity: Dimension
    cryptographic_validity: Dimension
    deployment_trust: Dimension
    visibility: Dimension
    sealed_content: Dimension
    checkpoint: CheckpointDimension
    findings: tuple[AcceptanceFinding, ...]


def secure_acceptance_checkpoint(data: bytes, policy: SecureAcceptancePolicy) -> bytes:
    """Return the exact-byte checkpoint value for ``data`` and ``policy``.

    A caller compares this value only with a checkpoint obtained from an
    external authority. Computing both sides from the candidate proves nothing
    about whether that candidate is the authority's current object.
    """
    return _checkpoint_from_digest(blake3(data).digest(), policy)


def _checkpoint_from_digest(
    whole_file_digest: bytes, policy: SecureAcceptancePolicy
) -> bytes:
    """Return the checkpoint for one already computed whole-file digest."""
    preimage = cbor2.dumps(
        [_POLICY_VERSION, policy.record(), whole_file_digest], canonical=True
    )
    return blake3(preimage, derive_key_context=_CHECKPOINT_CONTEXT).digest()


def evaluate_secure_acceptance(
    data: bytes,
    policy: SecureAcceptancePolicy,
    expected_checkpoint: bytes,
    *,
    capacity: ContentCapacity | None = None,
    trusted_keys: Iterable[bytes] = (),
    held_keys: Iterable[HeldKey] = (),
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
) -> SecureAcceptanceResult:
    """Read and judge ``data`` against the strict acceptance policy.

    The public security boundary accepts no decoded result or reader callback. It
    runs this package's whole-input reader on ``data`` and evaluates the file result
    from that same call, so a result from different bytes cannot be substituted.
    """
    policy_failure = _policy_error(policy)
    if policy_failure is not None:
        return _refusal(policy_failure)
    if not isinstance(expected_checkpoint, bytes) or len(expected_checkpoint) != 32:
        return _refusal("checkpoint_invalid")

    try:
        read_capacity = ContentCapacity() if capacity is None else capacity
        read = _read_content_raising(
            data,
            read_capacity,
            trusted_keys=trusted_keys,
            held_keys=held_keys,
            first_and_second=first_and_second,
            holds_reference_encoder=holds_reference_encoder,
        )
        encoded_file = encode_file(file_result(read, data, read_capacity))
    except (TypeError, ValueError):
        return _refusal("read_result_invalid")

    candidate_digest = blake3(data).digest()
    return _evaluate_secure_observation(
        data,
        _SecureObservation(
            input_length=len(data),
            input_digest=candidate_digest,
            access=1,
            end=True,
            file_result=encoded_file,
            counted_positions=_counted_positions(read),
        ),
        policy,
        expected_checkpoint,
        candidate_digest=candidate_digest,
    )


def _evaluate_secure_observation(
    data: bytes,
    observation: _SecureObservation,
    policy: SecureAcceptancePolicy,
    expected_checkpoint: bytes,
    *,
    candidate_digest: bytes | None = None,
) -> SecureAcceptanceResult:
    """Evaluate a recorded observation for conformance tests and corpus generation.

    Application code uses :func:`evaluate_secure_acceptance`, which performs the
    read itself. This private entry point deliberately is not a trust boundary.
    """
    policy_failure = _policy_error(policy)
    if policy_failure is not None:
        return _refusal(policy_failure)
    if not isinstance(expected_checkpoint, bytes) or len(expected_checkpoint) != 32:
        return _refusal("checkpoint_invalid")

    if observation.access not in (1, 2):
        return _refusal("access_not_supported")
    if observation.access == 2 and observation.end is not True:
        return _refusal("input_not_complete")
    if (
        not isinstance(observation.input_length, int)
        or isinstance(observation.input_length, bool)
        or observation.input_length != len(data)
    ):
        return _refusal("input_not_complete")
    if (
        not isinstance(observation.input_digest, bytes)
        or len(observation.input_digest) != 32
    ):
        return _refusal("observation_not_bound")
    candidate_digest = (
        blake3(data).digest() if candidate_digest is None else candidate_digest
    )
    if observation.input_digest != candidate_digest:
        return _refusal("observation_not_bound")

    try:
        encoded_file = _record(observation.file_result, 7, "file_result")
        if _uint(encoded_file[0], "file_result.tag") != 2:
            raise ValueError("first_generation")
        segments = _sequence(encoded_file[1], "segments")
        observed_end = 0
        ranges_contiguous = True
        for raw_segment in segments:
            segment_extent = _record(raw_segment, 18, "segment_result")
            segment_offset = _uint(segment_extent[1], "segment.offset")
            segment_length = _uint(segment_extent[2], "segment.length")
            if segment_offset != observed_end or segment_length == 0:
                ranges_contiguous = False
            observed_end = segment_offset + segment_length
        end = _uint(encoded_file[5], "file_result.end")
        left_out = _uint(encoded_file[6], "file_result.left_out")
        visible = _sequence(encoded_file[4], "file_result.visible")
        if len(observation.counted_positions) != len(segments):
            raise ValueError("counted_positions")
    except (TypeError, ValueError):
        return _refusal("read_result_invalid")

    if not ranges_contiguous or observed_end != observation.input_length:
        return _refusal("input_not_complete")

    findings: list[AcceptanceFinding] = []
    integrity_ok = bool(segments)
    cryptographic_ok = True
    trust_ok = True
    required = tuple(sorted(set(policy.required_key_ids)))
    algorithms = frozenset(policy.acceptable_algorithms)

    if not segments:
        findings.append(AcceptanceFinding("segment_required"))

    try:
        for ordinal, raw_segment in enumerate(segments):
            segment = _record(raw_segment, 18, "segment_result")
            integrity = _uint(segment[8], "segment.integrity")
            authenticity = _uint(segment[9], "segment.authenticity")
            anchored = _uint(segment[10], "segment.anchored_frames")
            committed = _uint(segment[11], "segment.committed_frames")
            authenticated = _uint(segment[12], "segment.authenticated_frames")
            frames = _sequence(segment[16], "segment.frames")

            if integrity != 1:
                integrity_ok = False
                findings.append(AcceptanceFinding("segment_not_intact", ordinal))
            if anchored < committed:
                integrity_ok = False
                findings.append(
                    AcceptanceFinding("committed_history_detached", ordinal)
                )
            counted_positions: list[int] = []
            previous_position = -1
            for raw_position in observation.counted_positions[ordinal]:
                counted_position = _uint(raw_position, "counted_position")
                if counted_position <= previous_position:
                    raise ValueError("counted_positions")
                counted_positions.append(counted_position)
                previous_position = counted_position
            required_positions = [
                position for position in counted_positions if position < committed
            ]
            if authenticity != 1 or authenticated != len(required_positions):
                trust_ok = False
                findings.append(AcceptanceFinding("segment_not_authenticated", ordinal))
            if any(position >= committed for position in counted_positions):
                integrity_ok = False
                findings.append(AcceptanceFinding("uncommitted_tail", ordinal))

            valid_intervals: dict[bytes, list[tuple[int, int]]] = {
                key_id: [] for key_id in required
            }
            trusted_intervals: dict[bytes, list[tuple[int, int]]] = {
                key_id: [] for key_id in required
            }
            for raw_frame in frames:
                frame = _record(raw_frame, 11, "frame_result")
                for raw_signature in _sequence(frame[7], "frame.signatures"):
                    signature = _record(raw_signature, 7, "signature_result")
                    status = _uint(signature[0], "signature.status")
                    algorithm = _uint(signature[2], "signature.algorithm")
                    key_id = _octets(signature[3], "signature.key_id")
                    first = _uint(signature[4], "signature.coverage_first")
                    finish = _uint(signature[5], "signature.coverage_end")
                    authenticates = _bool(signature[6], "signature.authenticated")
                    if (
                        status == 1
                        and algorithm in algorithms
                        and key_id in valid_intervals
                        and first <= finish
                    ):
                        valid_intervals[key_id].append((first, finish))
                        if authenticates:
                            trusted_intervals[key_id].append((first, finish))

            for key_id in required:
                if not _covers(valid_intervals[key_id], required_positions):
                    cryptographic_ok = False
                    findings.append(
                        AcceptanceFinding("required_signature_missing", ordinal, key_id)
                    )
                if not _covers(trusted_intervals[key_id], required_positions):
                    trust_ok = False
                    findings.append(
                        AcceptanceFinding(
                            "required_signer_not_trusted", ordinal, key_id
                        )
                    )
    except (TypeError, ValueError):
        return _refusal("read_result_invalid")

    if end != 1:
        integrity_ok = False
        findings.append(AcceptanceFinding("end_not_authenticated_commit"))
    if left_out != 0:
        integrity_ok = False
        findings.append(AcceptanceFinding("content_left_out"))

    visibility_ok = False
    sealed_ok = False
    try:
        if len(visible) == 2 and _uint(visible[0], "visibility.tag") == 1:
            unauthenticated = _uint(visible[1], "unauthenticated_suppress")
            visibility_ok = unauthenticated == 0
            sealed_ok = True
            if unauthenticated:
                findings.append(AcceptanceFinding("unauthenticated_suppress"))
        elif len(visible) == 4 and _uint(visible[0], "visibility.tag") == 2:
            unfolded = _uint(visible[1], "unfolded_suppress")
            unopened = _uint(visible[2], "unopened_sealed")
            unauthenticated = _uint(visible[3], "unauthenticated_suppress")
            sealed_ok = unopened == 0
            findings.append(AcceptanceFinding("visibility_incomplete"))
            if unopened:
                findings.append(AcceptanceFinding("sealed_content_unopened"))
            if unfolded:
                findings.append(AcceptanceFinding("suppress_not_folded"))
            if unauthenticated:
                findings.append(AcceptanceFinding("unauthenticated_suppress"))
        else:
            raise ValueError("visibility")
    except (TypeError, ValueError):
        return _refusal("read_result_invalid")

    checkpoint_ok = (
        _checkpoint_from_digest(candidate_digest, policy) == expected_checkpoint
    )
    if not checkpoint_ok:
        findings.append(AcceptanceFinding("checkpoint_mismatch"))

    dimensions = (
        integrity_ok,
        cryptographic_ok,
        trust_ok,
        visibility_ok,
        sealed_ok,
        checkpoint_ok,
    )
    return SecureAcceptanceResult(
        "accepted" if all(dimensions) else "rejected",
        _dimension(integrity_ok),
        _dimension(cryptographic_ok),
        _dimension(trust_ok),
        _dimension(visibility_ok),
        _dimension(sealed_ok),
        "matches" if checkpoint_ok else "differs",
        tuple(findings),
    )


def _counted_positions(read: ContentRead) -> tuple[tuple[int, ...], ...]:
    """Return counted ordinary positions from one live reader result.

    ``committed_frames`` is an ordinary-position boundary, not the number of
    counted frames: an intermediate index consumes a position but is omitted
    from each returned tuple.
    """
    result: list[tuple[int, ...]] = []
    for segment in read.wire.segments:
        ordinary_position = 0
        counted: list[int] = []
        for frame in segment.frames:
            if frame.transparent or frame.link.effective_identifier is None:
                continue
            if not _is_index_accelerator(
                frame.frame_type, _segment_registry(segment, read.wire.reader_registry)
            ):
                counted.append(ordinary_position)
            ordinary_position += 1
        result.append(tuple(counted))
    return tuple(result)


def encode_secure_acceptance(result: SecureAcceptanceResult) -> list[object]:
    """Return the deterministic P7 section 8 record for ``result``."""
    return [
        _DECISION[result.decision],
        [_DIMENSION[result.integrity]],
        [_DIMENSION[result.cryptographic_validity]],
        [_DIMENSION[result.deployment_trust]],
        [_DIMENSION[result.visibility]],
        [_DIMENSION[result.sealed_content]],
        [_CHECKPOINT_DIMENSION[result.checkpoint]],
        [
            [
                _finding_code(finding.code),
                _option(finding.segment),
                _option(finding.key_id),
            ]
            for finding in result.findings
        ],
    ]


def _policy_error(policy: SecureAcceptancePolicy) -> str | None:
    if not policy.required_key_ids:
        return "required_signer_missing"
    if any(
        not isinstance(key_id, bytes) or len(key_id) != 32
        for key_id in policy.required_key_ids
    ):
        return "required_key_id_invalid"
    if len(set(policy.required_key_ids)) != len(policy.required_key_ids):
        return "required_key_id_repeated"
    if not policy.acceptable_algorithms:
        return "acceptable_algorithm_missing"
    if any(
        not isinstance(algorithm, int)
        or isinstance(algorithm, bool)
        or algorithm not in _KNOWN_ALGORITHMS
        for algorithm in policy.acceptable_algorithms
    ):
        return "acceptable_algorithm_unknown"
    if len(set(policy.acceptable_algorithms)) != len(policy.acceptable_algorithms):
        return "acceptable_algorithm_repeated"
    return None


def _refusal(code: str) -> SecureAcceptanceResult:
    return SecureAcceptanceResult(
        "refused",
        "not_evaluated",
        "not_evaluated",
        "not_evaluated",
        "not_evaluated",
        "not_evaluated",
        "not_evaluated",
        (AcceptanceFinding(code),),
    )


def _finding_code(code: str) -> int:
    if code in _POLICY_FINDINGS:
        return _FINDING["policy_invalid"]
    try:
        return _FINDING[code]
    except KeyError as error:
        raise ValueError(f"unknown secure-acceptance finding {code!r}") from error


def _option(value: object | None) -> list[object]:
    return [1] if value is None else [2, value]


def _dimension(value: bool) -> Dimension:
    return "meets" if value else "does_not_meet"


def _covers(intervals: list[tuple[int, int]], positions: list[int]) -> bool:
    return all(
        any(first <= position < finish for first, finish in intervals)
        for position in positions
    )


def _record(value: object, length: int, name: str) -> Sequence[object]:
    record = _sequence(value, name)
    if len(record) != length:
        raise ValueError(name)
    return record


def _sequence(value: object, name: str) -> Sequence[object]:
    if not isinstance(value, list | tuple):
        raise TypeError(name)
    return value


def _uint(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise TypeError(name)
    return value


def _octets(value: object, name: str) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(name)
    return value


def _option_uint(value: object, name: str) -> int | None:
    option = _sequence(value, name)
    if option == [1] or option == (1,):
        return None
    if len(option) == 2 and _uint(option[0], name) == 2:
        return _uint(option[1], name)
    raise ValueError(name)


def _bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(name)
    return value
