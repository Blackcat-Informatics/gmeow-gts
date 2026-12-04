# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Capacity accounting and payload checks for GTS v2 (P1 §§3.5, 5.3–5.4)."""

from bisect import bisect_right
from copy import copy
from dataclasses import dataclass
from typing import Literal

import zstandard

from ._zstd import ZSTD_CODEC, zstd_header
from .frame import (
    CompressedStorage,
    Frame,
    UnknownStorage,
    _payload_digest,
    _PayloadFields,
    _read_payload_fields,
    _storage_matches,
)
from .framing import CBOR_PAYLOAD_TYPES, NESTING_LIMIT, depth_refusal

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
]


# The frame type of a sealed frame (P8 3.1); the container checks its stored bytes only.
_SEALED_FRAME_TYPE = 18


@dataclass(frozen=True, slots=True)
class PayloadCheck:
    state: Literal["verified", "unchecked", "damaged"]
    stored_matches: bool | None
    reason: PayloadReason | None = None
    count: int | None = None
    decoded: bytes | memoryview | None = None
    # The codec or storage tag of an unknown codec: the subject of its finding.
    codec: int | None = None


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
        # Set by the reader of registry version 3 or later (P1 6.3a).
        self.bound_nesting = False
        # The registry version the reader declares, and that of the segment whose
        # frames are checked: a deep payload's typed grammar is judged by P1 2.7.
        self.reader_version = 1
        self.segment_version = 1

    @property
    def total_refused(self) -> bool:
        return self._total_refused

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
        return self.charge_decoded(length)

    def after_primary_inner(self, requested: int) -> "PayloadBudget":
        """Apply earlier R11 charges after this prefix has completed its wire checks."""
        budget = copy(self)
        if requested > _UINT_MAX:
            budget._total_refused = True
        elif requested:
            budget.charge_decoded(requested)
        return budget

    def charge_decoded(self, length: int) -> int | None:
        """Charge work against the read total or return the refused count."""
        if type(length) is not int or not 0 <= length <= _UINT_MAX:
            raise ValueError("decoded charge must be a uint")
        total = self._total_decoded + length
        if self._total_refused or total > self._total_limit:
            self._total_refused = True
            return min(total, _UINT_MAX)
        self._total_decoded = total
        return None

    def _allows_plain_candidate(self, length: int) -> bool:
        """Check the two per-frame limits for a plain recovery candidate."""
        return length <= self._stored_limit and length <= self._decoded_limit

    def check(self, frame: Frame) -> PayloadCheck:
        """Check a frame whose payload fields have passed envelope validation."""
        return self._check(frame, frame.check_storage())

    def recheck(self, frame: Frame) -> bool:
        """Require a matching stored check before charging a repair's payload."""
        stored = frame.check_storage()
        if frame.storage is not None and stored is not True:
            return False
        checked = self._check(frame, stored)
        return checked.state == "verified" or (
            isinstance(frame.storage, CompressedStorage)
            and checked.state == "unchecked"
        )

    def _check_invalid_envelope(
        self, data: bytes, starts: tuple[int, ...], *, newer: bool
    ) -> PayloadCheck:
        fields, stored = _read_payload_fields(data, starts, newer=newer)
        if fields is None:
            return PayloadCheck("damaged", stored)
        result = self._check(
            fields, _storage_matches(fields.storage, fields.stored_payload)
        )
        if result.reason == "codec_constraint":
            return PayloadCheck(result.state, result.stored_matches)
        return result

    def _check_sealed(self, frame: Frame, stored: bool | None) -> PayloadCheck:
        """Check a sealed frame's stored bytes as its container payload (P8 6.1)."""
        payload = frame.stored_payload
        if frame.decoded_length != len(payload):
            return PayloadCheck("damaged", stored, "decoded_length")
        if _payload_digest(payload) != frame.payload_digest:
            return PayloadCheck("damaged", stored, "payload_digest")
        return PayloadCheck("verified", stored, decoded=payload)

    def _check(
        self, frame: Frame | _PayloadFields, stored: bool | None
    ) -> PayloadCheck:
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
        refused = self.charge_decoded(length)
        if refused is not None:
            return PayloadCheck("unchecked", stored, "total_decoded", refused)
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
        else:
            decoded = payload
            if len(decoded) != length:
                return PayloadCheck("damaged", stored, "decoded_length")

        if _payload_digest(decoded) != frame.payload_digest:
            return PayloadCheck("damaged", stored, "payload_digest")
        if (
            self.bound_nesting
            and isinstance(frame, Frame)
            and frame.frame_type in CBOR_PAYLOAD_TYPES
        ):
            refusal = depth_refusal(decoded, NESTING_LIMIT)
            # Imported here: the typed grammars import the reader, which imports us.
            from ._nesting_probe import fails_before_refusal

            if refusal is not None and not fails_before_refusal(
                frame, decoded, refusal, self.segment_version, self.reader_version
            ):
                # P1 6.3a form 2: the frame is refused for the depth of its payload
                # unless its typed grammar fails on bytes before the refused item.
                return PayloadCheck(
                    "unchecked", stored, "nesting_depth", NESTING_LIMIT + 1
                )
        return PayloadCheck("verified", stored, decoded=decoded)
