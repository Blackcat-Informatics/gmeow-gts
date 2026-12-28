# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Capacity accounting and payload checks for GTS v2 (P1 §§3.5, 5.3–5.4)."""

from array import array
from bisect import bisect_right
from collections.abc import Callable
from copy import copy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import zstandard

from ._zstd import ZSTD_CODEC, zstd_header
from .frame import (
    CompressedStorage,
    Frame,
    ReferenceStorage,
    UnknownStorage,
    _is_cbor_root,
    _payload_digest,
    _PayloadFields,
    _read_payload_fields,
    _storage_matches,
)
from .framing import NESTING_LIMIT, depth_refusal

if TYPE_CHECKING:
    from .marks import MarkLimits

_UINT_MAX = (1 << 64) - 1

type PayloadReason = Literal[
    "stored_size",
    "decoded_size",
    "total_decoded",
    "unknown_codec",
    "codec_constraint",
    "decode_failed",
    "decoded_length",
    "payload_digest",
    "nesting_depth",
    "reference_target",
]


# The frame type of a sealed frame (P8 3.1); the container checks its stored bytes only.
_SEALED_FRAME_TYPE = 18


@dataclass(frozen=True, slots=True)
class ReferenceTarget:
    """The result of looking up the target of a `stored_reference` (P1 §3.1a).

    A `verified` target carries its decoded bytes. An `unchecked` target carries
    its own reason and count, which the referring frame repeats. Any other
    outcome of the lookup is `damaged`.
    """

    state: Literal["verified", "unchecked", "damaged"]
    decoded: bytes | memoryview | None = None
    reason: PayloadReason | None = None
    count: int | None = None


@dataclass(frozen=True, slots=True)
class PayloadCheck:
    state: Literal["verified", "unchecked", "damaged"]
    stored_matches: bool | None
    reason: PayloadReason | None = None
    count: int | None = None
    decoded: bytes | memoryview | None = None
    # The codec or storage tag of an unknown codec: the subject of its finding.
    codec: int | None = None
    pending: "_PendingPayload | None" = field(default=None, compare=False, repr=False)
    # The decoded payload of a frame refused for depth: the content stage lifts the
    # refusal when a value of the content record decides the frame (P3 1.4, step 1).
    refused: bytes | memoryview | None = field(default=None, compare=False, repr=False)
    # Whether the reason is that of the target of a `stored_reference`, whose own
    # finding identifies the refusal (P1-40c): the referring frame has no finding.
    inherited: bool = False

    def finish(self) -> "PayloadCheck":
        return self if self.pending is None else self.pending.finish()


@dataclass(slots=True)
class _PendingPayload:
    run: Callable[[], PayloadCheck] | None
    result: PayloadCheck | None = None

    def finish(self, previous: PayloadCheck | None = None) -> PayloadCheck:
        if self.result is None:
            assert self.run is not None
            self.result = previous if previous is not None else self.run()
            self.run = None
        return self.result


@dataclass(frozen=True, slots=True)
class WireCorrection:
    slot: int
    decoded: int
    refused: bool
    inner_requested: int


class WireDebits:
    """Wire charge sizes after the first sealed frame of a keyed forward read."""

    def __init__(self, correction: WireCorrection | None = None) -> None:
        self.charges = array("Q")
        self.per_frame: set[int] = set()
        self.correction = correction
        self.initial: PayloadBudget | None = None


class PayloadBudget:
    """The stored, decoded and cumulative byte limits for one read.

    Use one instance across every segment and charge frames and recovery
    candidates in reader order. The stored check runs even when capacity
    refuses decoding.
    """

    def __init__(
        self,
        *,
        stored_bytes_per_frame: int,
        decoded_bytes_per_frame: int,
        decoded_bytes_per_read: int,
    ) -> None:
        limits = (
            stored_bytes_per_frame,
            decoded_bytes_per_frame,
            decoded_bytes_per_read,
        )
        if any(
            type(limit) is not int or not 0 <= limit <= _UINT_MAX for limit in limits
        ):
            raise ValueError("payload limits must be uint values")
        self._stored_limit = stored_bytes_per_frame
        self._decoded_limit = decoded_bytes_per_frame
        self._total_limit = decoded_bytes_per_read
        self._total_decoded = 0
        self._total_refused = False
        self.inner_requested = 0
        self.trace: WireDebits | None = None
        self.slot = 0
        self._synced_slot = -1
        self.defer = False
        # The registry version the reader declares, and that of the segment whose
        # frames are checked: a deep payload's typed grammar is judged by P1 2.7.
        self.reader_version = 1
        self.segment_version = 1
        # The budget of the limits of an honoured `hostile` mark of the scope being
        # read, kept over the frames of that scope alone (P7 2.1), or `None`.
        self.scope: PayloadBudget | None = None
        # The limits of the input `marks`, or `None` for a reader that honours no mark.
        self.marks: MarkLimits | None = None

    @property
    def total_refused(self) -> bool:
        self._sync_inner()
        return self._total_refused

    def _sync_inner(self) -> None:
        if self.trace is not None and self.slot != self._synced_slot:
            self._synced_slot = self.slot
            before = self.trace.correction
            if before is not None and self.slot == before.slot:
                self._total_decoded = before.decoded
                self._total_refused = before.refused
                self.inner_requested = before.inner_requested

    @property
    def decoded_total(self) -> int:
        return self._total_decoded

    def with_prior_inner(self, cumulative: list[int], refused: bool) -> "PayloadBudget":
        """Apply preceding inner payloads after the current prefix's wire phase."""
        budget = copy(self)
        if not budget.total_refused:
            admitted = bisect_right(cumulative, self._total_limit - self.decoded_total)
            if admitted:
                budget._total_decoded += cumulative[admitted - 1]
            budget._total_refused = refused or admitted < len(cumulative)
        return budget

    def charge_inner(self, length: int) -> int | None:
        self.inner_requested += length
        return self._charge(length)

    def after_primary_inner(self, requested: int) -> "PayloadBudget":
        """Apply earlier R11 charges after this prefix has completed its wire checks."""
        budget = copy(self)
        if requested > _UINT_MAX:
            budget._total_refused = True
        elif requested:
            budget._charge(requested)
        return budget

    def charge_decoded(self, length: int) -> int | None:
        """Charge work against the read total or return the refused count."""
        if self.trace is not None:
            self._sync_inner()
            result = self._charge(length)
            if self.trace.correction is None:
                self.trace.charges.append(length)
            self.slot += 1
            return result
        return self._charge(length)

    def _charge(self, length: int) -> int | None:
        if type(length) is not int or not 0 <= length <= _UINT_MAX:
            raise ValueError("decoded charge must be a uint")
        total = self._total_decoded + length
        if self._total_refused or total > self._total_limit:
            self._total_refused = True
            return min(total, _UINT_MAX)
        self._total_decoded = total
        return None

    def _skipped(self, length: int) -> None:
        if self.trace is not None:
            if self.trace.correction is None:
                self.trace.per_frame.add(self.slot)
                self.trace.charges.append(length)
            self.slot += 1

    def _allows_plain_candidate(self, length: int) -> bool:
        """Check the two per-frame limits for a plain recovery candidate."""
        return length <= self._stored_limit and length <= self._decoded_limit

    def check(
        self, frame: Frame, target: ReferenceTarget | None = None
    ) -> PayloadCheck:
        """Check a frame whose payload fields have passed envelope validation.

        A `stored_reference` frame is checked against the lookup `target` that the
        caller made in its segment; without one the reference is unresolved.
        """
        return self._check(frame, frame.check_storage(), target)

    def recheck(self, frame: Frame) -> bool:
        """Require a matching stored check before charging a repair's payload."""
        stored = frame.check_storage()
        if frame.storage is not None and stored is not True:
            return False
        # The repair's payload was judged by the mark when its frame was read.
        scope, self.scope = self.scope, None
        try:
            checked = self._check(frame, stored)
        finally:
            self.scope = scope
        return checked.state == "verified" or (
            isinstance(frame.storage, CompressedStorage)
            and checked.state == "unchecked"
        )

    def _check_invalid_envelope(
        self,
        data: bytes,
        starts: tuple[int, ...],
        *,
        newer: bool,
        frame_type: int | None = None,
        reference: bool = False,
        segment_version: int = 1,
    ) -> PayloadCheck:
        fields, stored = _read_payload_fields(
            data,
            starts,
            newer=newer,
            reference=reference,
            segment_version=segment_version,
        )
        if fields is None:
            return PayloadCheck("damaged", stored)
        if isinstance(fields.storage, ReferenceStorage):
            # P1-40b: an envelope fault on a reference leaves its payload damaged.
            return PayloadCheck("damaged", None)
        result = self._check(
            fields, _storage_matches(fields.storage, fields.stored_payload)
        )
        if result.pending is not None:

            def invalid() -> PayloadCheck:
                checked = result.finish()
                return (
                    PayloadCheck(checked.state, checked.stored_matches)
                    if checked.reason == "codec_constraint"
                    else refuse_unjudged(frame_type, checked, self.reader_version)
                )

            return PayloadCheck(
                "unchecked", result.stored_matches, pending=_PendingPayload(invalid)
            )
        if result.reason == "codec_constraint":
            return PayloadCheck(result.state, result.stored_matches)
        # A field rule gave the frame its `malformed_value`: its content is not judged.
        return refuse_unjudged(frame_type, result, self.reader_version)

    def _check_sealed(self, frame: Frame, stored: bool | None) -> PayloadCheck:
        """Check a sealed frame's stored bytes as its container payload (P8 6.1)."""
        payload = frame.stored_payload
        if frame.decoded_length != len(payload):
            return PayloadCheck("damaged", stored, "decoded_length")
        if _payload_digest(payload) != frame.payload_digest:
            return PayloadCheck("damaged", stored, "payload_digest")
        return PayloadCheck("verified", stored, decoded=payload)

    def _check(
        self,
        frame: Frame | _PayloadFields,
        stored: bool | None,
        target: ReferenceTarget | None = None,
    ) -> PayloadCheck:
        length = frame.decoded_length
        if not self.total_refused:
            for size in (
                len(frame.stored_payload),
                len(frame.content),
                frame.encoded_signatures_size,
            ):
                if size > self._stored_limit:
                    self._skipped(length)
                    return PayloadCheck("unchecked", stored, "stored_size", size)

            if length > self._decoded_limit:
                self._skipped(length)
                return PayloadCheck("unchecked", stored, "decoded_size", length)
        refused = self.charge_decoded(length)
        if refused is not None:
            return PayloadCheck("unchecked", stored, "total_decoded", refused)
        if self.scope is not None:
            # The limits of an honoured mark refuse after the capacity step; a frame
            # they refuse stays in the total of the read (P7 2.1).
            scoped = self.scope._admit_scoped(frame, stored)
            if scoped is not None:
                return scoped
        if self.defer:
            limits = copy(self)
            limits.trace = None
            return PayloadCheck(
                "unchecked",
                stored,
                pending=_PendingPayload(lambda: limits._decode(frame, stored, target)),
            )
        return self._decode(frame, stored, target)

    def _admit_scoped(
        self, frame: Frame | _PayloadFields, stored: bool | None
    ) -> PayloadCheck | None:
        """Return the refusal of a frame by this budget, or `None` when it is admitted.

        The stored size, the decoded size and the total, in that order, as the capacity
        step judges them; a refused total refuses every later frame.
        """
        length = frame.decoded_length
        if not self._total_refused:
            for size in (
                len(frame.stored_payload),
                len(frame.content),
                frame.encoded_signatures_size,
            ):
                if size > self._stored_limit:
                    return PayloadCheck("unchecked", stored, "stored_size", size)
            if length > self._decoded_limit:
                return PayloadCheck("unchecked", stored, "decoded_size", length)
        refused = self._charge(length)
        if refused is not None:
            return PayloadCheck("unchecked", stored, "total_decoded", refused)
        return None

    def _decode(
        self,
        frame: Frame | _PayloadFields,
        stored: bool | None,
        target: ReferenceTarget | None = None,
    ) -> PayloadCheck:
        length = frame.decoded_length
        if isinstance(frame, Frame) and frame.frame_type == _SEALED_FRAME_TYPE:
            # P7-44 counts ciphertext here and its inner payload at P8 step 9.
            return self._check_sealed(frame, stored)

        payload = frame.stored_payload
        storage = frame.storage
        decoded: bytes | memoryview
        if isinstance(storage, UnknownStorage):
            return PayloadCheck("unchecked", stored, "unknown_codec", codec=storage.tag)
        if isinstance(storage, CompressedStorage):
            if storage.codec != ZSTD_CODEC:
                return PayloadCheck(
                    "unchecked", stored, "unknown_codec", codec=storage.codec
                )
            if length == 0:
                return PayloadCheck("damaged", stored, "codec_constraint")
            header = zstd_header(length)
            if payload[: len(header)] != header:
                return PayloadCheck("damaged", stored, "codec_constraint")
            try:
                # The matched header fixes the content size and window. Require
                # the decoder to consume exactly one frame and the whole input.
                decoded = zstandard.ZstdDecompressor().decompress(
                    payload,
                    max_output_size=length,
                    read_across_frames=False,
                    allow_extra_data=False,
                )
            except (zstandard.ZstdError, OverflowError, MemoryError):
                return PayloadCheck("damaged", stored, "decode_failed")
            if len(decoded) != length:
                return PayloadCheck("damaged", stored, "decode_failed")
        elif isinstance(storage, ReferenceStorage):
            if target is None or target.state == "damaged":
                return PayloadCheck("damaged", stored, "reference_target")
            if target.state == "unchecked":
                return _inherited(target.reason, target.count)
            assert target.decoded is not None
            decoded = target.decoded
            if len(decoded) != length:
                return PayloadCheck("damaged", stored, "decoded_length")
        else:
            decoded = payload
            if len(decoded) != length:
                return PayloadCheck("damaged", stored, "decoded_length")

        return self._judge_decoded(frame, stored, decoded)

    def _judge_decoded(
        self,
        frame: Frame | _PayloadFields,
        stored: bool | None,
        decoded: bytes | memoryview,
    ) -> PayloadCheck:
        checked = _check_digest(frame, stored, decoded)
        if checked.state == "verified" and isinstance(frame, Frame):
            return judge_depth(
                frame, checked, self.segment_version, self.reader_version
            )
        return checked


def _check_digest(
    frame: Frame | _PayloadFields, stored: bool | None, decoded: bytes | memoryview
) -> PayloadCheck:
    if _payload_digest(decoded) != frame.payload_digest:
        return PayloadCheck("damaged", stored, "payload_digest")
    return PayloadCheck("verified", stored, decoded=decoded)


def judge_depth(
    frame: Frame, check: PayloadCheck, segment_version: int, reader_version: int
) -> PayloadCheck:
    """Refuse a verified payload that nests too deep (P1 6.3a, form 2).

    The bound holds in a segment of any declared version. The refusal keeps the decoded
    bytes for the content stage, which lifts it when a content value decides the frame.
    """
    # Imported here: the typed grammars import the reader, which imports this module.
    from ._nesting_probe import refused_for_depth

    assert check.decoded is not None
    if not refused_for_depth(frame, check.decoded, segment_version, reader_version):
        return check
    return PayloadCheck(
        "unchecked",
        check.stored_matches,
        "nesting_depth",
        NESTING_LIMIT + 1,
        refused=check.decoded,
    )


def refuse_unjudged(
    frame_type: int | None, check: PayloadCheck, reader_version: int
) -> PayloadCheck:
    """Refuse a payload that nests too deep where no rule of the part is judged.

    No typed finding is made for the frame, so none stands before the refusal (P1 6.3a,
    SHALLOW FINDINGS).
    """
    if (
        check.state != "verified"
        or check.decoded is None
        or not _is_cbor_root(frame_type, reader_version)
        or depth_refusal(check.decoded) is None
    ):
        return check
    return PayloadCheck(
        "unchecked", check.stored_matches, "nesting_depth", NESTING_LIMIT + 1
    )


def settle_reference(
    frame: Frame,
    check: PayloadCheck,
    target: PayloadCheck,
    segment_version: int,
    reader_version: int,
) -> PayloadCheck:
    """Recheck a `stored_reference` whose target the content stage has decided.

    The wire phase resolves the reference against the depth refusal that it made of the
    target, which the content stage can lift or make (P1 3.1a, P1-40c).
    """
    if check.reason not in (None, "nesting_depth", "decoded_length", "payload_digest"):
        return check
    if target.reason == "nesting_depth":
        return _inherited(target.reason, target.count)
    if not check.inherited or target.state != "verified":
        return check
    assert target.decoded is not None
    if len(target.decoded) != frame.decoded_length:
        return PayloadCheck("damaged", None, "decoded_length")
    checked = _check_digest(frame, None, target.decoded)
    if checked.state != "verified":
        return checked
    return judge_depth(frame, checked, segment_version, reader_version)


def _inherited(reason: PayloadReason | None, count: int | None) -> PayloadCheck:
    return PayloadCheck("unchecked", None, reason, count, inherited=True)
