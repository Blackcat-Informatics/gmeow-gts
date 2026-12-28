# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Convert first-generation GTS to canonical v2 with a detached P9 proof."""

from collections.abc import Callable

from ._conversion_output import (
    _DEFAULT_CAPACITY,
    ConversionCapacity,
    conversion_budget,
)
from ._conversion_result import Converted, ResultRead, ResultSegment, _convert
from ._decode import WireError
from .blobs import BlobLocation
from .budget import (
    BudgetExhausted,
    BudgetRefusal,
    Cancelled,
    ReadCancelled,
    WorkBudget,
)
from .content import ContentCapacity, ContentRead, _read_content_raising
from .conversion_fold import ConversionStop
from .items import DamagedRegion
from .reader import WireSegment
from .rebuild import RebuildResult, RefusedRebuild, UncheckedRebuild

_ERROR_FINDINGS = frozenset(
    (
        "unsupported_registry_version",
        "unsupported_critical",
        "malformed_value",
        "damaged_frame",
        "commit_count_mismatch",
        "commit_root_mismatch",
        "declared_order_violated",
        "forward_reference",
        "position_constraint",
        "ill_formed_term",
        "canonical_violated",
        "parity_mismatch",
        "repair_failed",
        "conflicting_declaration",
    )
)
# Error-severity codes of the P2 finding table that result admission does not emit.
# The proof codes belong to range and consistency proofs; the P9 proof is checked by
# comparing the content digest of the result read with the expected digest.
_UNCHECKED_ERROR_CODES = frozenset(
    (
        "chain_break",
        "proof_malformed",
        "proof_failed",
        "signature_invalid",
        "profile_violation",
    )
)
_CAPACITY_REASONS = ("stored_size", "decoded_size", "total_decoded")


def _rebuilds(
    read: ContentRead, ordinal: int
) -> tuple[tuple[BlobLocation, RebuildResult], ...]:
    segment = read.blob_segments[ordinal]
    return () if segment is None else segment.rebuilds


def _capacity_refused(read: ContentRead) -> bool:
    return (
        read.wire.item_limit_offset is not None
        or any(
            frame.payload.state == "unchecked"
            and frame.payload.reason in _CAPACITY_REASONS
            for segment in read.wire.segments
            for frame in segment.frames
        )
        or any(
            finding.code == "labelling_refused"
            or finding.code == "exceeds_capacity"
            and finding.reason == "total_formed"
            for finding in read.findings
        )
        or any(
            isinstance(outcome, RefusedRebuild)
            for ordinal in range(len(read.wire.segments))
            for _, outcome in _rebuilds(read, ordinal)
        )
    )


def _intact(read: ContentRead, segment: WireSegment, ordinal: int) -> bool:
    opener = segment.opener.value
    return (
        not isinstance(opener, WireError)
        and opener.identifier is not None
        and not any(
            isinstance(item, DamagedRegion) or item.reason is not None
            for item in segment.items
        )
        and all(
            frame.transparent
            or (
                not isinstance(frame.envelope, WireError)
                and frame.link.state != "broken"
                and frame.payload.state == "verified"
            )
            for frame in segment.frames
        )
        and all(
            note.segment != ordinal
            or (
                note.code not in ("malformed_value", "damaged_frame")
                and note.reason != "total_formed"
            )
            for note in read.findings
        )
        and all(
            not isinstance(outcome, RefusedRebuild | UncheckedRebuild)
            for _, outcome in _rebuilds(read, ordinal)
        )
        and all(
            finding.reason in ("index_offsets", "index_locator", "snapshot_locator")
            for finding in segment.closing
        )
    )


def _read_result(
    data: bytes, capacity: ConversionCapacity, budget: WorkBudget | None = None
) -> ResultRead:
    """Project the independent reader's observations for P9 result admission."""
    read = _read_content_raising(
        data,
        ContentCapacity(
            stored_bytes_per_frame=capacity.stored_bytes_per_frame,
            decoded_bytes_per_frame=capacity.decoded_bytes_per_frame,
            decoded_bytes_per_read=capacity.decoded_bytes_per_read,
            items_per_read=capacity.items_per_read,
            rebuilt_bytes_per_read=capacity.rebuilt_bytes_per_read,
            formed_bytes_per_read=capacity.formed_bytes_per_read,
            labelled_lines=capacity.labelled_lines,
            labelled_bytes_per_read=capacity.labelled_bytes_per_read,
            labelling_units=capacity.labelling_units,
            cryptographic_units=capacity.cryptographic_units,
        ),
        budget=budget,
        registry_version=3,
    )
    refused = _capacity_refused(read)
    if refused or read.wire.opening.decision == "first_generation":
        return ResultRead(
            segments=None,
            content_digest=None,
            visible_complete=False,
            capacity_refused=refused,
            error_or_fatal=False,
        )
    error = (
        read.wire.opening.damaged_prefix is not None
        or any(
            segment.framing_failure is not None
            and segment.framing_failure.failure == "undelimitable_input"
            for segment in read.wire.segments
        )
        or any(finding.code in _ERROR_FINDINGS for finding in read.findings)
        or any(
            signature.outcome.status == "invalid"
            for segment in read.authentication
            for _, signatures in segment.signatures
            for signature in signatures
        )
    )
    segments = []
    for ordinal, (segment, canonical, report) in enumerate(
        zip(read.wire.segments, read.canonical, read.own_labelling, strict=True)
    ):
        intact = _intact(read, segment, ordinal)
        verified = canonical.structure.state == "verified"
        segments.append(
            ResultSegment(
                canonical_claimed=canonical.claimed,
                structure_verified=verified,
                labelling_verified=canonical.labelling.state == "verified",
                intact=intact,
                content_digest=None if report is None else report.content_digest,
            )
        )
    return ResultRead(
        segments=tuple(segments),
        content_digest=None if read.fold is None else read.fold.content_digest,
        visible_complete=read.fold is not None
        and read.visibility is not None
        and read.visibility.complete,
        capacity_refused=False,
        error_or_fatal=error,
    )


def convert(
    read: Callable[[], bytes],
    capacity: ConversionCapacity = _DEFAULT_CAPACITY,
    *,
    cancelled: Callable[[], bool] | None = None,
) -> Converted | ConversionStop | BudgetRefusal | Cancelled:
    """Read the source twice and return verified canonical v2 bytes and a proof.

    Every L1 run debits the labelling credit of ``capacity`` (P9 6): the runs outside
    compaction at tag 7 and the run of compaction at tag 8. A debit that the credit
    cannot cover returns the refusal ``BudgetRefusal``; a signal of ``cancelled``
    observed at an observation point returns ``Cancelled``. Neither is a conversion
    result or a ``ConversionStop``.
    """
    budget = conversion_budget(capacity, cancelled)

    def read_result(data: bytes, observed: ConversionCapacity) -> ResultRead:
        return _read_result(data, observed, budget)

    try:
        return _convert(read, read_result, capacity, budget)
    except BudgetExhausted as exhausted:
        return exhausted.refusal
    except ReadCancelled:
        return Cancelled()
