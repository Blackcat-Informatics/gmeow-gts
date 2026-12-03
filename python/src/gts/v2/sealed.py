# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Sealed frames of registry version 2: the sealing input, the keys and the opening.

A reader holds a ``SealingInput`` (P8 4.4). It validates the input under the tag-9
schedule of P7 2.2 before it reads the file, applies the ``keys`` frames of each segment
(P8 4.2, 4.3, 9.3), resolves the segment key of each key entry (P8 9.4, tags 1) and
opens each sealed frame by the steps of P8 7.2 (tag 2 before the decryption). An opened
frame is returned as its inner frame (P8 6.7), which the content fold judges as a clear
frame of its type.

A sealed frame that is not opened gives an opaque reason and counts in
`unopened_sealed`. The findings of P8 3.4 that the opening produces
(`segment_key_not_held`, `unwrap_failed`, `key_conflict`, `seal_failed`, and
`exceeds_capacity` with `failed_openings`, and the inner payload findings of 7.2 step
9) are returned in `OpenedSegment.findings`. Not implemented, and so refused rather
than folded: an inner payload with a codec other than `zstd`, and the inner types
`sealed_members` (10) and `snapshot` (11). A sealing input that is not valid raises
`SealingInputRefused`.
"""

from __future__ import annotations

import hashlib
import hmac
import io
from dataclasses import dataclass, field
from typing import Literal

import cbor2
import zstandard
from blake3 import blake3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.hpke import (
    AEAD,
    KDF,
    KEM,
    MLKEM768X25519PrivateKey,
    Suite,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ._decode import WireError
from ._zstd import ZSTD_CODEC, zstd_header
from .budget import (
    CRYPTOGRAPHIC,
    OPENING_CHARGE,
    RECIPIENT_KEY_CHARGE,
    SEALED_KEY_RESOLUTION,
    SEALED_OPENING,
    UNWRAP_CHARGE,
    WorkBudget,
    primitive_charge,
)
from .frame import Frame, _payload_digest
from .items import DamagedRegion, Item
from .payload import PayloadCheck
from .reader import WireFrame, WireSegment
from .signatures import _head_length, _scan, _Schedule

type SealedReason = Literal["malformed", "damaged", "missing_key", "exceeds_capacity"]

KEYS_FRAME = 17
SEALED_FRAME = 18
# The frame type of each `sealed_inner_type` that this reader folds (P8 3.2, P1 3.1).
# Inner types 1 to 7 are frame types of the same number; `external` (8) is frame type
# 12 and `pack` (9) is frame type 13. Types 10 and 11 are not folded here.
_INNER_FRAME_TYPES = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 12, 9: 13}
_AES256_GCM_SIV = 1
_HPKE_BASE_XWING = 1
_SEAL_PURPOSE_AEAD = 1
_SEAL_PURPOSE_COMMIT = 2
_MAX_KEY_CONTEXT = 64
_MAX_FAILED_OPENINGS = 1 << 10
_MAX_SEALED_PAYLOAD = (1 << 27) + 16
_MIN_SEALED_PAYLOAD = 17
_WRAP_ENCAPSULATION = 1120
_WRAP_WRAPPED = 48
_SEED = 32
_DIGEST = 32


class SealingInputRefused(Exception):
    """
    The sealing input is not valid (P8 4.4); the read ends before the file is read.
    """

    def __init__(self, reason: str, index: int) -> None:
        self.reason = reason
        self.index = index
        super().__init__(f"sealing input refused: {reason} at entry {index}")


class UnsupportedSealedFrame(Exception):
    """An opened frame needs a part of P8 that this reader does not yet implement."""


@dataclass(frozen=True, slots=True)
class SegmentKey:
    """A segment key that the reader holds for one key identifier (P8 4.4)."""

    key_id: bytes
    segment_key: bytes

    def __post_init__(self) -> None:
        _check_bytes32(self.key_id)
        _check_bytes32(self.segment_key)


@dataclass(frozen=True, slots=True)
class RecipientKey:
    """
    A recipient decapsulation key that the reader holds in its seed form (P8 4.4, 9.1).
    """

    suite: int
    recipient_key_id: bytes
    seed: bytes

    def __post_init__(self) -> None:
        _check_bytes32(self.recipient_key_id)
        if len(self.seed) != _SEED:
            raise ValueError("a recipient seed is 32 bytes")


@dataclass(frozen=True, slots=True)
class SealingInput:
    """The reader's own key input for sealing (P8 4.4)."""

    segment_keys: tuple[SegmentKey, ...] = ()
    recipient_keys: tuple[RecipientKey, ...] = ()


def _check_bytes32(value: bytes) -> None:
    if not isinstance(value, bytes) or len(value) != _DIGEST:
        raise ValueError("a key identifier is 32 bytes")


def _segment_length(entry: SegmentKey) -> int:
    """The length of the deterministic encoding `[key_id, segment_key]` (P7 2.2)."""
    return (
        1
        + _head_length(len(entry.key_id))
        + len(entry.key_id)
        + _head_length(len(entry.segment_key))
        + len(entry.segment_key)
    )


def _recipient_length(entry: RecipientKey) -> int:
    """The length of the deterministic encoding `[suite, recipient_key_id, seed]`."""
    return (
        1
        + _head_length(entry.suite)
        + _head_length(len(entry.recipient_key_id))
        + len(entry.recipient_key_id)
        + _head_length(len(entry.seed))
        + len(entry.seed)
    )


def _xwing_keys(
    seed: bytes,
) -> tuple[mlkem.MLKEM768PrivateKey, x25519.X25519PrivateKey]:
    """
    Expand a 32-byte X-Wing seed: ML-KEM-768 from 64 bytes, X25519 from the last 32.
    """
    expanded = hashlib.shake_256(seed).digest(96)
    return (
        mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        x25519.X25519PrivateKey.from_private_bytes(expanded[64:]),
    )


def _recipient_identifier(suite: int, seed: bytes) -> bytes:
    """
    Return `H_ctx(recipient_key_id, E([suite, public_key]))` of the seed's public key.
    """
    mlkem_key, x_key = _xwing_keys(seed)
    public_key = (
        mlkem_key.public_key().public_bytes_raw()
        + x_key.public_key().public_bytes_raw()
    )
    return blake3(
        cbor2.dumps([suite, public_key]), derive_key_context="gts2 recipient key id"
    ).digest()


@dataclass(frozen=True, slots=True)
class ValidatedSealing:
    """The segment keys and recipient keys of a valid sealing input, by identifier."""

    segment_keys: dict[bytes, bytes] = field(default_factory=dict)
    recipient_seeds: dict[tuple[int, bytes], bytes] = field(default_factory=dict)


def validate_sealing_input(
    sealing: SealingInput, budget: WorkBudget | None
) -> ValidatedSealing:
    """
    Judge the sealing input (P8 4.4) under the tag-9 schedule (P7 2.2).

    Each list is scanned and ordered under its debits; each recipient key is derived
    only after its debit. Raises `SealingInputRefused` at the first invalid entry, in
    the order of P8 4.4, and `BudgetExhausted` at the first debit the credit cannot
    cover.
    """
    schedule = _Schedule(budget)
    segments = _scan(sealing.segment_keys, schedule, _segment_length)
    seen_keys: set[bytes] = set()
    for index, segment in enumerate(segments):
        if segment.key_id in seen_keys:
            raise SealingInputRefused("duplicate_segment_key", index)
        seen_keys.add(segment.key_id)
    recipients = _scan(sealing.recipient_keys, schedule, _recipient_length)
    validated = ValidatedSealing(
        segment_keys={segment.key_id: segment.segment_key for segment in segments}
    )
    seen_pairs: set[tuple[int, bytes]] = set()
    for index, recipient in enumerate(recipients):
        pair = (recipient.suite, recipient.recipient_key_id)
        if pair in seen_pairs:
            raise SealingInputRefused("duplicate_recipient_key", index)
        seen_pairs.add(pair)
        if recipient.suite != _HPKE_BASE_XWING:
            raise SealingInputRefused("recipient_key_mismatch", index)
        schedule.debit(
            "recipient_key",
            primitive_charge(RECIPIENT_KEY_CHARGE, len(recipient.seed)),
        )
        derived = _recipient_identifier(recipient.suite, recipient.seed)
        if derived != recipient.recipient_key_id:
            raise SealingInputRefused("recipient_key_mismatch", index)
        validated.recipient_seeds[pair] = recipient.seed
    return validated


@dataclass(frozen=True, slots=True)
class _Recipient:
    """A recipient entry that the keys frame admits (P8 9.3)."""

    suite: int
    recipient_key_id: bytes
    encapsulation: bytes
    wrapped: bytes


@dataclass(frozen=True, slots=True)
class _KeyEntry:
    key_id: bytes
    cipher: int
    context: bytes
    recipients: tuple[_Recipient, ...]


@dataclass(frozen=True, slots=True)
class SealedFinding:
    """A finding of P8 3.4 (or of 7.2 step 9) that the opening of a segment produces.

    The fields are those of the finding of P7 1.1 that the code and reason allow; a
    field that the code does not allow is None. `position` is the frame that the
    finding is reported at, and `offset` and `length` are those of that frame's item.
    """

    position: int
    code: str
    reason: str | None = None
    count: int | None = None
    offset: int | None = None
    length: int | None = None


@dataclass(frozen=True, slots=True)
class OpenedSegment:
    """What the opening of one segment gives to the fold (P8 6.7, 7.2)."""

    # The inner frame of each sealed frame that opened, keyed by the sealed frame's
    # position.
    inner: dict[int, WireFrame] = field(default_factory=dict)
    # The positions of the keys frames that the table applies.
    applied_keys: frozenset[int] = frozenset()
    # The opaque reason of each sealed frame that did not open.
    reasons: dict[int, SealedReason] = field(default_factory=dict)
    # The findings of the opening, in the order that the steps produced them.
    findings: tuple[SealedFinding, ...] = ()
    # The payload check of each sealed frame whose opening changed its payload state
    # (P8 7.2 steps 6, 7 and 9), keyed by position. A frame not listed keeps its own.
    payloads: dict[int, PayloadCheck] = field(default_factory=dict)


def _derive(segment_key: bytes) -> tuple[bytes, bytes]:
    """Return `K_aead` and `K_commit` (P8 5): HKDF-SHA256 with salt `0^32`."""

    def expand(purpose: int) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=bytes(32),
            info=cbor2.dumps([_AES256_GCM_SIV, purpose]),
        ).derive(segment_key)

    return expand(_SEAL_PURPOSE_AEAD), expand(_SEAL_PURPOSE_COMMIT)


def _padme(length: int) -> int:
    """Return `padme(n)` of P8 6.5."""
    if length < 2:
        return length
    exponent = length.bit_length() - 1
    shift = exponent - exponent.bit_length()
    quantum = 1 << shift
    return -(-length // quantum) * quantum


def _key_index(frame: WireFrame) -> int | None:
    """
    Return the `key_index` of a sealed frame, read from its envelope alone (P8 6.1).
    """
    envelope = frame.envelope
    if frame.frame_type != SEALED_FRAME or not isinstance(envelope, Frame):
        return None
    try:
        content = cbor2.loads(bytes(envelope.content))
    except cbor2.CBORError:
        return None
    if isinstance(content, list) and content and type(content[0]) is int:
        return content[0] if content[0] >= 0 else None
    return None


def _uint(value: object) -> bool:
    return type(value) is int and value >= 0


def _admitted_recipients(
    entries: list[object], key_id: bytes
) -> tuple[_Recipient, ...] | None:
    """
    Admit the recipient entries of a keys frame that holds one key entry (P8 9.3).

    Returns None when the list is not of the shape of P8 4.2, so that the frame is not
    applied (P8 4.3). An entry that breaks a rule of P8 9.3 is not admitted.
    """
    rows: list[tuple[int, bytes, bytes, bytes, bytes]] = []
    for row in entries:
        if not (
            isinstance(row, list)
            and len(row) == 5
            and _uint(row[0])
            and isinstance(row[1], bytes)
            and isinstance(row[2], bytes)
            and isinstance(row[3], bytes)
            and isinstance(row[4], bytes)
        ):
            return None
        rows.append((row[0], row[1], row[2], row[3], row[4]))
    admitted: list[_Recipient] = []
    previous: tuple[bytes, bytes] | None = None
    for suite, recipient_key_id, target, encapsulation, wrapped in rows:
        pair = (recipient_key_id, target)
        in_order = previous is None or pair > previous
        previous = pair
        if (
            in_order
            and target == key_id
            and suite == _HPKE_BASE_XWING
            and len(encapsulation) == _WRAP_ENCAPSULATION
            and len(wrapped) == _WRAP_WRAPPED
            and len(recipient_key_id) == _DIGEST
        ):
            admitted.append(_Recipient(suite, recipient_key_id, encapsulation, wrapped))
    return tuple(admitted)


def _keys_entries(
    frame: WireFrame,
    sealed_indexes: set[int],
    table_size: int,
    following: WireFrame | None,
) -> _KeyEntry | None:
    """
    Parse one keys frame and apply P8 4.2 and the layout of P8 4.3 (P8-61).

    Returns the one key entry the frame applies, or None when the frame is not applied.
    """
    envelope = frame.envelope
    if (
        not isinstance(envelope, Frame)
        or frame.transparent
        or frame.link.state == "broken"
        or frame.payload.state != "verified"
        or frame.payload.decoded is None
        or envelope.storage is not None
    ):
        return None
    try:
        counts = cbor2.loads(bytes(envelope.content))
        payload = cbor2.loads(bytes(frame.payload.decoded))
    except cbor2.CBORError:
        return None
    if not (
        isinstance(counts, list)
        and len(counts) == 2
        and all(_uint(v) for v in counts)
        and isinstance(payload, list)
        and len(payload) == 2
        and isinstance(payload[0], list)
        and isinstance(payload[1], list)
    ):
        return None
    entries, recipients = payload
    if counts[0] != len(entries) or counts[1] != len(recipients):  # P8-9
        return None
    if len(entries) + len(recipients) < 1 or len(entries) != 1:  # P8-10; layout
        return None
    key = entries[0]
    if not (
        isinstance(key, list)
        and len(key) == 3
        and isinstance(key[0], bytes)
        and len(key[0]) == _DIGEST
        and _uint(key[1])
        and isinstance(key[2], bytes)
        and len(key[2]) <= _MAX_KEY_CONTEXT
    ):
        return None
    index = table_size
    if (
        following is None
        or _key_index(following) != index  # P8-61: the next item is a sealed frame
        or index in sealed_indexes  # P8-61: no earlier sealed frame under it
    ):
        return None
    admitted = _admitted_recipients(recipients, key[0])
    if admitted is None:
        return None
    return _KeyEntry(key[0], key[1], key[2], admitted)


def _under_each_entry(frames: tuple[WireFrame, ...]) -> dict[int, tuple[int, int]]:
    """
    Return, for each key index, the first sealed frame under it and how many there are.

    A sealed frame is under the entry that its `key_index` names, judged on the envelope
    alone whatever its link, payload or outcome (P8 4.3).
    """
    under: dict[int, tuple[int, int]] = {}
    for frame in frames:
        index = _key_index(frame)
        if index is None:
            continue
        first, count = under.get(index, (frame.position, 0))
        under[index] = (min(first, frame.position), count + 1)
    return under


@dataclass(slots=True)
class _Opening:
    """The state of the opening of one segment: its key table, caches and findings."""

    header: bytes
    sealing: ValidatedSealing
    budget: WorkBudget
    failed_openings: dict[bytes, int]
    decoded_limit: int
    items: tuple[Item | DamagedRegion, ...]
    # The first sealed frame under each key index and the number of those frames.
    under: dict[int, tuple[int, int]]
    table: list[_KeyEntry] = field(default_factory=list)
    resolved: dict[int, bytes | None] = field(default_factory=dict)
    findings: list[SealedFinding] = field(default_factory=list)
    payloads: dict[int, PayloadCheck] = field(default_factory=dict)

    def span(self, position: int) -> tuple[int, int]:
        """Return the offset and the length of the item at `position`."""
        item = self.items[position]
        return item.offset, item.end - item.offset


@dataclass(frozen=True, slots=True)
class _Resolution:
    """The outcome of resolving one key entry (P8 9.4)."""

    segment_key: bytes | None
    outcome: Literal["key", "not_held", "conflict"]
    unwrap_failures: int


def open_segment(
    segment: WireSegment,
    *,
    budget: WorkBudget,
    sealing: ValidatedSealing,
    failed_openings: dict[bytes, int],
    decoded_bytes_per_frame: int,
) -> OpenedSegment:
    """
    Apply the keys frames of a segment and open its sealed frames (P8 4.3, 7.2).

    The debits are made in the order of the segment's frames: the unwrap of each
    admitted recipient entry (tag 1) before the first sealed frame under its key entry,
    and the opening (tag 2) of each sealed frame before its decryption.
    `failed_openings` counts, per segment key and within one read, the openings that end
    at step 6 or 7 (P8-37). `decoded_bytes_per_frame` is the decoded size limit that the
    payload check of an inner payload is judged against (P1 5.4, step 1).
    """
    opener = segment.opener.value
    if isinstance(opener, WireError) or opener.identifier is None:
        return OpenedSegment()
    registry = opener.header.registry_version
    if registry < 2:
        return OpenedSegment()
    frames = segment.frames
    state = _Opening(
        header=opener.identifier,
        sealing=sealing,
        budget=budget,
        failed_openings=failed_openings,
        decoded_limit=decoded_bytes_per_frame,
        items=segment.items,
        under=_under_each_entry(frames),
    )
    sealed_indexes: set[int] = set()
    applied: set[int] = set()
    inner: dict[int, WireFrame] = {}
    reasons: dict[int, SealedReason] = {}
    ordinal = 0
    for at, frame in enumerate(frames):
        position = frame.position
        this_ordinal = ordinal
        if not frame.transparent and frame.link.effective_identifier is not None:
            ordinal += 1
        if frame.frame_type == KEYS_FRAME:
            following = next((f for f in frames[at + 1 :] if not f.transparent), None)
            entry = _keys_entries(frame, sealed_indexes, len(state.table), following)
            if entry is not None:
                state.table.append(entry)
                applied.add(position)
            continue
        if frame.frame_type != SEALED_FRAME:
            continue
        index = _key_index(frame)
        if index is not None:
            sealed_indexes.add(index)
        if frame.transparent or frame.link.state == "broken":
            continue  # P8 7.2 step 1: not judged, not opened, no opening counted
        if index is None:  # P8-19: the content names no key index
            reasons[position] = "malformed"
            continue
        opened = _open_sealed(frame, this_ordinal, state)
        if isinstance(opened, WireFrame):
            inner[position] = opened
        else:
            reasons[position] = opened
    return OpenedSegment(
        inner,
        frozenset(applied),
        reasons,
        tuple(state.findings),
        state.payloads,
    )


def _open_sealed(
    frame: WireFrame,
    ordinal: int,
    state: _Opening,
) -> WireFrame | SealedReason:
    """
    Run steps 2 to 9 of P8 7.2 for one sealed frame; return its inner frame or reason.
    """
    envelope = frame.envelope
    assert isinstance(envelope, Frame)
    if frame.payload.state != "verified":
        return "damaged"
    if envelope.storage is not None:  # P8-19: a sealed frame is stored plain
        return "malformed"
    try:
        content = cbor2.loads(bytes(envelope.content))
    except cbor2.CBORError:
        return "malformed"
    if not (
        isinstance(content, list)
        and len(content) == 3
        and _uint(content[0])
        and _uint(content[1])
        and isinstance(content[2], bytes)
        and len(content[2]) == _DIGEST
    ):
        return "malformed"  # P8-19
    key_index, claimed, sv = content
    ciphertext = bytes(envelope.stored_payload)
    if key_index >= len(state.table):  # P8-20
        return "malformed"
    if claimed != ordinal:  # P8-21
        return "malformed"
    if not _MIN_SEALED_PAYLOAD <= len(ciphertext) <= _MAX_SEALED_PAYLOAD:  # P8-22
        return "malformed"
    segment_key = _resolve_entry(state, key_index)
    if segment_key is None:  # P8 9.4: no candidate, or a conflict
        return "missing_key"
    if state.failed_openings.get(segment_key, 0) >= _MAX_FAILED_OPENINGS:  # P8-37
        state.findings.append(
            SealedFinding(
                frame.position,
                "exceeds_capacity",
                "failed_openings",
                _MAX_FAILED_OPENINGS,
                *state.span(frame.position),
            )
        )
        return "exceeds_capacity"
    entry = state.table[key_index]
    aead_key, commit_key = _derive(segment_key)
    associated = cbor2.dumps(
        [state.header, entry.key_id, entry.context, key_index, claimed]
    )
    state.budget.debit(
        CRYPTOGRAPHIC,
        SEALED_OPENING,
        "sealed_opening",
        primitive_charge(OPENING_CHARGE, len(ciphertext)),
    )
    span = state.span(frame.position)
    try:
        plain = AESGCMSIV(aead_key).decrypt(sv[:12], ciphertext, associated)
    except InvalidTag:
        _count_failed_opening(state, segment_key)
        state.findings.append(
            SealedFinding(frame.position, "seal_failed", "aead", None, *span)
        )
        return _damaged_payload(state, frame.position)
    if not hmac.compare_digest(
        hmac.digest(commit_key, associated + plain, "sha256"), sv
    ):  # P8 7.2 step 7
        _count_failed_opening(state, segment_key)
        state.findings.append(
            SealedFinding(frame.position, "seal_failed", "commitment", None, *span)
        )
        return _damaged_payload(state, frame.position)
    return _inner(frame, plain, state)


def _damaged_payload(state: _Opening, position: int) -> SealedReason:
    """Give the sealed frame at `position` the payload state `damaged` (P8 7.2)."""
    state.payloads[position] = PayloadCheck("damaged", None)
    return "damaged"


def _count_failed_opening(state: _Opening, segment_key: bytes) -> None:
    """Count one opening that ended at step 6 or 7 under the segment key (P8-37)."""
    state.failed_openings[segment_key] = state.failed_openings.get(segment_key, 0) + 1


def _resolve_entry(state: _Opening, index: int) -> bytes | None:
    """
    Resolve the segment key of a key entry once for the read (P8 9.4) and report it.

    The findings are reported at the first sealed frame under the entry: one
    `unwrap_failed` for each unwrap that fails, a `key_conflict` when two candidates
    differ, and one `segment_key_not_held` with the count of the frames under the entry
    when there is no candidate.
    """
    if index not in state.resolved:
        resolution = _resolve(
            state.table[index], state.header, state.sealing, state.budget
        )
        first, count = state.under[index]
        state.findings.extend(
            SealedFinding(first, "unwrap_failed")
            for _ in range(resolution.unwrap_failures)
        )
        if resolution.outcome == "conflict":
            state.findings.append(SealedFinding(first, "key_conflict"))
        elif resolution.outcome == "not_held":
            state.findings.append(
                SealedFinding(first, "segment_key_not_held", count=count)
            )
        state.resolved[index] = resolution.segment_key
    return state.resolved[index]


def _resolve(
    entry: _KeyEntry,
    header: bytes,
    sealing: ValidatedSealing,
    budget: WorkBudget,
) -> _Resolution:
    """
    Resolve the segment key of a key entry (P8 9.4), debiting each unwrap at tag 1.
    """
    if entry.cipher != _AES256_GCM_SIV:
        # A cipher the reader does not hold has no candidate (9.4, step 1 and step 3).
        return _Resolution(None, "not_held", 0)
    candidates: set[bytes] = set()
    failures = 0
    if entry.key_id in sealing.segment_keys:
        candidates.add(sealing.segment_keys[entry.key_id])
    for recipient in entry.recipients:
        seed = sealing.recipient_seeds.get(
            (recipient.suite, recipient.recipient_key_id)
        )
        if seed is None:
            continue
        budget.debit(
            CRYPTOGRAPHIC,
            SEALED_KEY_RESOLUTION,
            "unwrap",
            primitive_charge(UNWRAP_CHARGE, len(recipient.wrapped)),
        )
        info = cbor2.dumps(
            [header, recipient.suite, recipient.recipient_key_id, entry.key_id]
        )
        mlkem_key, x_key = _xwing_keys(seed)
        private = MLKEM768X25519PrivateKey(mlkem_key, x_key)
        suite = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
        try:
            unwrapped = suite.decrypt(
                recipient.encapsulation + recipient.wrapped, private, info
            )
        except InvalidTag:
            failures += 1  # P8 9.4: an unwrap that fails gives no candidate
            continue
        candidates.add(unwrapped)
    if not candidates:
        return _Resolution(None, "not_held", failures)
    if len(candidates) > 1:
        return _Resolution(None, "conflict", failures)
    (segment_key,) = candidates
    return _Resolution(segment_key, "key", failures)


def _damaged(frame: WireFrame, state: _Opening, reason: str) -> SealedReason:
    """Report a `damaged_frame` of an inner payload (P8 7.2 step 9)."""
    state.findings.append(
        SealedFinding(
            frame.position,
            "damaged_frame",
            reason,
            None,
            *state.span(frame.position),
        )
    )
    return _damaged_payload(state, frame.position)


def _codec_refused(frame: WireFrame, state: _Opening) -> SealedReason:
    """Report a `codec_constraint` of the inner payload and return `malformed`."""
    state.findings.append(
        SealedFinding(
            frame.position,
            "malformed_value",
            "codec_constraint",
            None,
            *state.span(frame.position),
        )
    )
    _damaged_payload(state, frame.position)
    return "malformed"  # the opaque reason of a clear frame's codec_constraint


def _inner_payload(
    frame: WireFrame,
    state: _Opening,
    payload: bytes,
    length: int,
    digest: bytes,
    codec: int | None,
) -> bytes | SealedReason:
    """
    Check the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9).

    The decoded size is judged against the reader's per-frame limit. A `zstd` payload is
    decoded and checked as the container checks a clear compressed payload. The read's
    total decoded length is not charged for a sealed payload.
    """
    if length > state.decoded_limit:  # P1 5.4, step 1: decoded_size
        state.findings.append(
            SealedFinding(
                frame.position,
                "exceeds_capacity",
                "decoded_size",
                length,
                *state.span(frame.position),
            )
        )
        state.payloads[frame.position] = PayloadCheck("unchecked", None, "decoded_size")
        return "exceeds_capacity"
    if codec is None:
        if len(payload) != length:  # P1 5.4, step 5
            return _damaged(frame, state, "decoded_length")
        decoded = payload
    else:
        if codec != ZSTD_CODEC:
            raise UnsupportedSealedFrame(
                f"a sealed payload with codec {codec} is not decoded by this reader"
            )
        if length == 0:
            return _codec_refused(frame, state)
        header = zstd_header(length)
        if payload[: len(header)] != header:
            return _codec_refused(frame, state)
        try:
            # The matched header fixes the content size; the decoder must consume one
            # frame and the whole input, as the container requires.
            decoded = zstandard.ZstdDecompressor().decompress(
                payload,
                max_output_size=length,
                read_across_frames=False,
                allow_extra_data=False,
            )
        except (zstandard.ZstdError, OverflowError, MemoryError):
            return _damaged(frame, state, "decode_failed")
        if len(decoded) != length:
            return _damaged(frame, state, "decode_failed")
    if _payload_digest(decoded) != digest:  # P1 5.4, step 7
        return _damaged(frame, state, "payload_digest")
    return decoded


def _inner(frame: WireFrame, plain: bytes, state: _Opening) -> WireFrame | SealedReason:
    """
    Judge the padded plaintext (P8 6.5, 6.6, 7.2 steps 8 and 9) and make the inner
    frame.
    """
    stream = io.BytesIO(plain)
    try:
        item = cbor2.CBORDecoder(stream).decode()
    except cbor2.CBORError:
        return "malformed"
    end = stream.tell()
    if cbor2.dumps(item, canonical=True) != plain[:end]:  # P8-31: deterministic
        return "malformed"
    if len(plain) - end != _padme(end) - end or any(plain[end:]):  # P8-31
        return "malformed"
    if not (isinstance(item, list) and len(item) == 6):  # P8-32
        return "malformed"
    inner_type, content, decoded_length, digest, storage, payload = item
    if not (_uint(inner_type) and _uint(decoded_length) and isinstance(digest, bytes)):
        return "malformed"
    if len(digest) != _DIGEST or not isinstance(payload, bytes):
        return "malformed"
    if inner_type in (10, 11):
        raise UnsupportedSealedFrame(
            f"sealed inner type {inner_type} is not folded by this reader"
        )
    if inner_type not in _INNER_FRAME_TYPES:
        return "malformed"  # P8-32: a value that is not of sealed_inner
    if storage == [1]:  # stored_plain
        codec = None
    elif (
        isinstance(storage, list)
        and len(storage) == 2
        and storage[0] == 2
        and _uint(storage[1])
    ):  # stored_compressed, with its codec
        codec = storage[1]
    else:
        return "malformed"  # P8-32: sealed_storage is [1] or [2, codec]
    decoded = _inner_payload(frame, state, payload, decoded_length, digest, codec)
    if not isinstance(decoded, bytes):
        return decoded
    envelope = frame.envelope
    assert isinstance(envelope, Frame)
    opened = Frame(
        frame_type=_INNER_FRAME_TYPES[inner_type],
        critical=True,  # every inner type is critical (P8-33)
        transparent=False,
        content=memoryview(cbor2.dumps(content, canonical=True)),
        decoded_length=decoded_length,
        payload_digest=digest,
        storage=None,
        stored_payload=memoryview(decoded),
        identifier=envelope.identifier,
        signatures=(),
        encoded_signatures_size=0,
        identity_fields=envelope.identity_fields,
        next_offset=envelope.next_offset,
    )
    return WireFrame(
        frame.position,
        _INNER_FRAME_TYPES[inner_type],
        False,
        opened,
        frame.link,
        PayloadCheck("verified", True, decoded=decoded),
        frame.detached,
    )
