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
9) are returned in `SegmentOpening.findings`. The fold checks the layout of opened
member indexes and compares their claims on whole reads. A sealing input that fails
validation raises `SealingInputRefused`.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass, field, replace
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

from ._decode import WireError, _Decoder
from ._replay import ReplayCache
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
from .frame import (
    Frame,
    _content,
    _known_frame_types,
    _payload_digest,
    _registry_code,
)
from .framing import (
    CBOR_PAYLOAD_TYPES,
    NESTING_LIMIT,
    ItemFramingError,
    depth_refusal,
    item_end,
)
from .payload import PayloadBudget, PayloadCheck, depth_refused
from .reader import WireFrame, WireSegment
from .sealed_members import MemberIndex
from .signatures import _head_length, _scan, _Schedule

type SealedReason = Literal[
    "malformed",
    "damaged",
    "missing_key",
    "exceeds_capacity",
    "unknown_codec",
    "unsupported_critical",
]

# The subject kind of a codec (P2, `subject_kind` tag 1), of `unknown_codec`.
SUBJECT_KIND_CODEC = 1
KEYS_FRAME = 17
SEALED_FRAME = 18
# The frame type of each `sealed_inner_type` that this reader folds as a frame (P8 3.2,
# P1 3.1). Inner types 1 to 7 are frame types of the same number; `external` (8) is
# frame type 12, `pack` (9) is frame type 13 and `snapshot` (11) is frame type 19.
# `sealed_members` (10) is no frame type and is judged by 8.3.
_INNER_FRAME_TYPES = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 12, 9: 13, 11: 19}
_TERMS = 1
_EXTERNAL = 8
INNER_PACK = 9
# The last `sealed_inner_type` code of registry version 2 (P8 3.2).
_SEALED_MEMBERS = 10
_SNAPSHOT = 11
_STORED_PLAIN = 1
_STORED_COMPRESSED = 2
_STORED_REFERENCE = 3


def _last_inner_type(registry: int) -> int:
    """Return the last `sealed_inner_type` that a registry version holds (P8 3.2)."""
    return _SNAPSHOT if registry >= 3 else _SEALED_MEMBERS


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
    encapsulation: memoryview
    wrapped: memoryview


@dataclass(frozen=True, slots=True)
class _KeyEntry:
    key_id: bytes
    cipher: int
    context: bytes
    recipients: tuple[_Recipient, ...]
    source: int | None = None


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
    # The typed subject (`subject_kind`, subject value) of a finding that states one.
    subject: tuple[int, int] | None = None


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


_Row = tuple[int, bytes, bytes, memoryview, memoryview]


@dataclass(frozen=True, slots=True)
class _KeysVerdict:
    """The judgement of one `keys` frame (P8 4.2, 4.3, 9.3).

    `reason` is the one `malformed_value` of the frame, when the frame breaks a rule of
    P8-6, 4.2 or 4.3, and then `entry` is None. Otherwise `entry` is the key entry that
    the frame applies, and `recipient_reasons` gives one reason for each recipient entry
    that breaks a rule of 9.3, in list order.
    """

    reason: str | None = None
    entry: _KeyEntry | None = None
    recipient_reasons: tuple[str, ...] = ()
    needs_following: bool = False


def _refused(reason: str) -> _KeysVerdict:
    return _KeysVerdict(reason=reason)


def _keys_payload(
    decoded: bytes | memoryview, newer: bool
) -> tuple[list[tuple[bytes, int, memoryview]], list[_Row]]:
    """Read the key and recipient fields in wire order (P8-59)."""
    decoder = _Decoder(decoded, 0, WireError)
    decoder.record(2)
    keys = []
    for _ in range(decoder.array()):
        decoder.record(3)
        key_id = bytes(decoder.bytes(_DIGEST))
        cipher = _registry_code(decoder, _AES256_GCM_SIV, newer)
        keys.append((key_id, cipher, decoder.bytes()))
    rows = []
    for _ in range(decoder.array()):
        decoder.record(5)
        suite = _registry_code(decoder, _HPKE_BASE_XWING, newer)
        recipient = bytes(decoder.bytes(_DIGEST))
        target = bytes(decoder.bytes(_DIGEST))
        rows.append((suite, recipient, target, decoder.bytes(), decoder.bytes()))
    if decoder.offset != len(decoded):
        raise WireError("wrong_length", decoder.offset)
    return keys, rows


def _judge_recipients(
    rows: list[_Row],
    key_id: bytes,
    key_indexes: dict[bytes, int],
    sealed_indexes: set[int],
) -> tuple[tuple[_Recipient, ...], tuple[str, ...]]:
    """Judge the recipient entries of an applied frame (P8 9.3), in list order."""
    admitted: list[_Recipient] = []
    reasons: list[str] = []
    previous: tuple[bytes, bytes] | None = None
    for suite, recipient_key_id, target, encapsulation, wrapped in rows:
        pair = (recipient_key_id, target)
        in_order = previous is None or pair > previous  # P8-57
        previous = pair
        if suite != _HPKE_BASE_XWING:  # a suite from a later registry (P8-59)
            continue
        target_index = len(key_indexes) if target == key_id else key_indexes.get(target)
        if len(encapsulation) != _WRAP_ENCAPSULATION or len(wrapped) != _WRAP_WRAPPED:
            reasons.append("wrong_length")  # P8-48
        elif target_index is None:  # P8-49, first clause
            reasons.append("out_of_range")
        elif target_index in sealed_indexes:  # P8-49, second clause
            reasons.append("unordered_or_repeated")
        elif not in_order:
            reasons.append("unordered_or_repeated")  # P8-57
        else:
            admitted.append(_Recipient(suite, recipient_key_id, encapsulation, wrapped))
    return tuple(admitted), tuple(reasons)


def _judge_keys(
    frame: WireFrame,
    key_indexes: dict[bytes, int],
    sealed_indexes: set[int],
    following: WireFrame | None,
    newer: bool,
) -> _KeysVerdict | None:
    """Judge one `keys` frame in the order of P8-59, then its recipient entries (9.3).

    Returns None when the frame is not judged: its link is broken, or its payload is not
    verified (P8-59 judges the frames whose link is `linked` or `healed` and whose
    payload is `verified`).
    """
    envelope = frame.envelope
    if not isinstance(envelope, Frame) or frame.link.state == "broken":
        return None
    # The grammar of a keys payload names every item, so a payload that the wire phase
    # refuses for its depth fails here (P1 6.3a).
    decoded = frame.payload.decoded
    if frame.payload.refused is not None:
        decoded = frame.payload.refused
    elif frame.payload.state != "verified":
        return None
    if envelope.storage is not None:  # P8-12
        return _refused("forbidden_combination")
    if decoded is None:
        return None
    decoder = _Decoder(envelope.content, 0, WireError)
    try:
        decoder.record(2)
        entry_count, recipient_count = decoder.uint(), decoder.uint()
        if entry_count + recipient_count < 1:  # P8-10
            return _refused("out_of_range")
        keys, rows = _keys_payload(decoded, newer)
    except WireError as error:
        return _refused(error.reason)
    if entry_count != len(keys) or recipient_count != len(rows):  # P8-9
        return _refused("inconsistent_counts")
    if any(len(context) > _MAX_KEY_CONTEXT for _, _, context in keys):  # P8-11
        return _refused("wrong_length")
    seen: set[bytes] = set()
    for key_id, _, _ in keys:  # P8-14
        if key_id in key_indexes or key_id in seen:
            return _refused("unordered_or_repeated")
        seen.add(key_id)
    index = len(key_indexes)
    # P8-61: exactly one entry, the next item is a sealed frame under it, and no sealed
    # frame earlier in the segment is under it.
    if len(keys) != 1 or index in sealed_indexes:
        return _refused("unordered_or_repeated")
    if following is None or following.sealed_key_index != index:
        return _KeysVerdict(reason="unordered_or_repeated", needs_following=True)
    key_id, cipher, context = keys[0]
    admitted, reasons = _judge_recipients(rows, key_id, key_indexes, sealed_indexes)
    return _KeysVerdict(
        entry=_KeyEntry(key_id, cipher, bytes(context), admitted),
        recipient_reasons=reasons,
        needs_following=True,
    )


def _under_each_entry(frames: tuple[WireFrame, ...]) -> dict[int, tuple[int, int]]:
    """
    Return, for each key index, the first sealed frame under it and how many there are.

    A sealed frame is under the entry that its `key_index` names, judged on the envelope
    alone whatever its link, payload or outcome (P8 4.3).
    """
    under: dict[int, tuple[int, int]] = {}
    for frame in frames:
        index = frame.sealed_key_index
        if index is None:
            continue
        first, count = under.get(index, (frame.position, 0))
        under[index] = (min(first, frame.position), count + 1)
    return under


@dataclass(slots=True)
class SealingReplay:
    """Outcomes of the same P8 operations in an earlier complete prefix."""

    has_projection: Callable[[int], bool]
    resolutions: ReplayCache[tuple[int, bytes, _KeyEntry], _Resolution] = field(
        default_factory=ReplayCache
    )
    openings: ReplayCache[
        tuple[int, int, bytes, bytes, bytes], bytes | Literal["aead", "commitment"]
    ] = field(default_factory=ReplayCache)


@dataclass(slots=True)
class SegmentOpening:
    """The state of the opening of one segment: its key table, caches and findings."""

    header: bytes
    sealing: ValidatedSealing
    budget: WorkBudget
    failed_openings: dict[bytes, int]
    decoded_limit: int
    payload_budget: PayloadBudget
    segment: WireSegment
    # The registry versions that the segment declares and the reader implements.
    registry_version: int
    reader_version: int
    # The first sealed frame under each key index and the number of those frames.
    under: dict[int, tuple[int, int]]
    replay: SealingReplay | None = None
    record_replay: bool = False
    table: list[_KeyEntry] = field(default_factory=list)
    key_indexes: dict[bytes, int] = field(default_factory=dict)
    resolved: dict[int, bytes | None] = field(default_factory=dict)
    findings: list[SealedFinding] = field(default_factory=list)
    payloads: dict[int, PayloadCheck] = field(default_factory=dict)

    sealed_indexes: set[int] = field(default_factory=set)
    applied_keys: set[int] = field(default_factory=set)
    layout_keys: set[int] = field(default_factory=set)
    inner: dict[int, WireFrame] = field(default_factory=dict)
    # The type of each inner frame. It exists once steps 8 and 9 of the opening passed,
    # whatever step 10 gives (P8 6.7), and the sealed frame is resolved (P8-62).
    inner_types: dict[int, int] = field(default_factory=dict)
    members: dict[int, MemberIndex | None] = field(default_factory=dict)
    # The content of each inner `terms` frame whose payload is refused for its depth.
    refused_terms: dict[int, memoryview] = field(default_factory=dict)
    reasons: dict[int, SealedReason] = field(default_factory=dict)

    @property
    def newer(self) -> bool:
        """Whether the segment declares a version above the reader's (P1 2.7)."""
        return self.registry_version > self.reader_version

    def refresh(self, segment: WireSegment) -> None:
        self.segment = segment
        self.under = _under_each_entry(segment.frames)
        counts = {position: count for position, count in self.under.values()}
        for at, finding in enumerate(self.findings):
            if finding.code == "segment_key_not_held":
                self.findings[at] = replace(finding, count=counts[finding.position])

    def span(self, position: int) -> tuple[int, int]:
        """Return the offset and the length of the item at `position`."""
        item = self.segment.items[position]
        return item.offset, item.end - item.offset

    def refuse_depth(self, position: int) -> None:
        """Refuse an opened frame for the depth of its inner payload (P8 7.2, DEPTH)."""
        inner = self.inner.pop(position)
        if inner.frame_type == _TERMS:
            # Its ids stay reserved, as for a clear frame (P3 2.1).
            assert isinstance(inner.envelope, Frame)
            self.refused_terms[position] = inner.envelope.content
        self.reasons[position] = _too_deep(position, self)

    def judge(self, at: int, frame: WireFrame, ordinal: int) -> None:
        """Apply P8 to one frame admitted by the content fold (P7 R11)."""
        position = frame.position
        if frame.frame_type == KEYS_FRAME:
            # Only ordinary keys frames look ahead, over disjoint transparent runs.
            following = (
                None if frame.transparent else _following_item(self.segment.frames, at)
            )
            verdict = _judge_keys(
                frame,
                self.key_indexes,
                self.sealed_indexes,
                following,
                self.newer,
            )
            if verdict is None:
                return
            if verdict.needs_following:
                self.layout_keys.add(position)
            if (
                verdict.reason is not None
            ):  # P8-13: one finding, the frame is not applied
                self.findings.append(
                    SealedFinding(
                        position, "malformed_value", verdict.reason, None,
                        *self.span(position),
                    )
                )  # fmt: skip
                return
            for reason in verdict.recipient_reasons:  # P8 9.3: one per entry
                self.findings.append(
                    SealedFinding(
                        position, "malformed_value", reason, None,
                        *self.span(position),
                    )
                )  # fmt: skip
            if verdict.entry is not None:
                self.key_indexes[verdict.entry.key_id] = len(self.table)
                self.table.append(
                    replace(verdict.entry, source=self.segment.items[position].offset)
                )
                self.applied_keys.add(position)
            return
        if frame.frame_type != SEALED_FRAME:
            return
        index = frame.sealed_key_index
        if index is not None:
            self.sealed_indexes.add(index)
        if frame.transparent or frame.link.state == "broken":
            return  # P8 7.2 step 1: not judged, not opened, no opening counted
        if not isinstance(frame.envelope, Frame):
            self.reasons[position] = "malformed"
            return
        if self.replay is not None:
            self.record_replay = self.replay.has_projection(
                self.span(frame.position)[0]
            )
        opened = _open_sealed(frame, ordinal, self)
        if isinstance(opened, WireFrame):
            self.inner[position] = opened
        elif isinstance(opened, _MemberOpened):
            self.members[position] = opened.index
            if opened.index is None:
                self.reasons[position] = "malformed"
        else:
            self.reasons[position] = opened


@dataclass(frozen=True, slots=True)
class _Resolution:
    """The outcome of resolving one key entry (P8 9.4)."""

    segment_key: bytes | None
    outcome: Literal["key", "not_held", "conflict"]
    unwrap_failures: int


def _following_item(frames: tuple[WireFrame, ...], at: int) -> WireFrame | None:
    """Skip consecutive transparent frames. A gap in positions is a non-frame item."""
    position = frames[at].position
    for index in range(at + 1, len(frames)):
        position += 1
        frame = frames[index]
        if frame.position != position:
            break
        if not frame.transparent:
            return frame
    return None


def begin_opening(
    segment: WireSegment,
    *,
    budget: WorkBudget,
    sealing: ValidatedSealing,
    failed_openings: dict[bytes, int],
    payload_budget: PayloadBudget,
    decoded_bytes_per_frame: int,
    reader_registry: int,
) -> SegmentOpening:
    """Index the sealed envelopes. Key resolution begins at an admitted use (P8 9.4)."""
    opener = segment.opener.value
    assert not isinstance(opener, WireError) and opener.identifier is not None
    return SegmentOpening(
        header=opener.identifier,
        sealing=sealing,
        budget=budget,
        failed_openings=failed_openings,
        decoded_limit=decoded_bytes_per_frame,
        payload_budget=payload_budget,
        segment=segment,
        registry_version=opener.header.registry_version,
        reader_version=reader_registry,
        under=_under_each_entry(segment.frames)
        if min(opener.header.registry_version, reader_registry) >= 2
        else {},
    )


def _open_sealed(
    frame: WireFrame,
    ordinal: int,
    state: SegmentOpening,
) -> WireFrame | _MemberOpened | SealedReason:
    """
    Run steps 2 to 9 of P8 7.2 for one sealed frame; return its inner frame or reason.
    A sealed member index returns its `_MemberOpened` (P8 8.3).
    """
    envelope = frame.envelope
    assert isinstance(envelope, Frame)
    if frame.payload.state != "verified":
        if frame.payload.state == "unchecked" and frame.payload.reason in (
            "stored_size",
            "decoded_size",
            "total_decoded",
        ):
            # P8 7.2 step 1: above the reader's capacity the frame is opaque with
            # `exceeds_capacity`; its finding is the payload check's (P1, step 1).
            return "exceeds_capacity"
        return "damaged"
    # P8 7.2 step 2: P8-19 to P8-22 in order; the first violation is the finding.
    decoder = _Decoder(envelope.content, 0, WireError)
    try:
        decoder.record(3)
        key_index, claimed, sv = decoder.uint(), decoder.uint(), decoder.bytes(_DIGEST)
    except WireError as error:
        return _malformed(frame, state, error.reason)
    if envelope.storage is not None:  # P8-19: a sealed frame is stored plain
        return _malformed(frame, state, "forbidden_combination")
    ciphertext = envelope.stored_payload
    if key_index >= len(state.table):  # P8-20
        return _malformed(frame, state, "out_of_range")
    if claimed != ordinal:  # P8-21
        return _malformed(frame, state, "sealed_ordinal")
    if not _MIN_SEALED_PAYLOAD <= len(ciphertext) <= _MAX_SEALED_PAYLOAD:  # P8-22
        return _malformed(frame, state, "out_of_range")
    segment_key = _resolve_entry(state, key_index)
    if segment_key is None:  # P8 9.4: no candidate, or a conflict
        return "missing_key"
    entry = state.table[key_index]
    associated = cbor2.dumps(
        [state.header, entry.key_id, entry.context, key_index, claimed]
    )
    span = state.span(frame.position)
    replay = state.replay
    # The immutable source offset identifies the ciphertext. The remaining
    # inputs distinguish a frame reprojection under another key or context.
    key = state.segment.opener.item.offset, span[0], segment_key, associated, bytes(sv)
    if state.failed_openings.get(segment_key, 0) >= _MAX_FAILED_OPENINGS:
        state.findings.append(
            SealedFinding(
                frame.position,
                "exceeds_capacity",
                "failed_openings",
                _MAX_FAILED_OPENINGS,
                *span,
            )
        )
        return "exceeds_capacity"
    checked = None if replay is None else replay.openings.get(key)
    if checked is None:
        state.budget.debit(
            CRYPTOGRAPHIC,
            SEALED_OPENING,
            "sealed_opening",
            primitive_charge(OPENING_CHARGE, len(ciphertext)),
        )
        aead_key, commit_key = _derive(segment_key)
        try:
            plain = AESGCMSIV(aead_key).decrypt(sv[:12], ciphertext, associated)
        except InvalidTag:
            checked = "aead"
        else:
            checked = (
                plain
                if hmac.compare_digest(
                    hmac.digest(commit_key, associated + plain, "sha256"), sv
                )
                else "commitment"
            )
        if replay is not None and state.record_replay:
            replay.openings.remember(span[0], key, checked)
    if isinstance(checked, str):
        _count_failed_opening(state, segment_key)
        state.findings.append(
            SealedFinding(frame.position, "seal_failed", checked, None, *span)
        )
        return _damaged_payload(state, frame.position)
    plain = checked
    return _inner(frame, plain, state, ordinal, key_index)


def _malformed(frame: WireFrame, state: SegmentOpening, reason: str) -> SealedReason:
    """Report a `malformed_value` of `reason` for a sealed frame; return `malformed`."""
    state.findings.append(
        SealedFinding(
            frame.position,
            "malformed_value",
            reason,
            None,
            *state.span(frame.position),
        )
    )
    return "malformed"


def _damaged_payload(state: SegmentOpening, position: int) -> SealedReason:
    """Give the sealed frame at `position` the payload state `damaged` (P8 7.2)."""
    state.payloads[position] = PayloadCheck("damaged", None)
    return "damaged"


def _count_failed_opening(state: SegmentOpening, segment_key: bytes) -> None:
    """Count one opening that ended at step 6 or 7 under the segment key (P8-37)."""
    state.failed_openings[segment_key] = state.failed_openings.get(segment_key, 0) + 1


def _resolve_entry(state: SegmentOpening, index: int) -> bytes | None:
    """
    Resolve the segment key of a key entry once for the read (P8 9.4) and report it.

    The findings are reported at the first sealed frame under the entry: one
    `unwrap_failed` for each unwrap that fails, a `key_conflict` when two candidates
    differ, and one `segment_key_not_held` with the count of the frames under the entry
    when there is no candidate.
    """
    if index not in state.resolved:
        entry = state.table[index]
        replay = state.replay
        key = state.segment.opener.item.offset, state.header, entry
        resolution = None if replay is None else replay.resolutions.get(key)
        if resolution is None:
            resolution = _resolve(entry, state.header, state.sealing, state.budget)
            if replay is not None and state.record_replay:
                assert entry.source is not None
                replay.resolutions.remember(
                    state.span(state.under[index][0])[0], key, resolution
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
                b"".join((recipient.encapsulation, recipient.wrapped)), private, info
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


def _damaged(frame: WireFrame, state: SegmentOpening, reason: str) -> SealedReason:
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


def _codec_refused(frame: WireFrame, state: SegmentOpening) -> SealedReason:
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
    state: SegmentOpening,
    payload: bytes,
    length: int,
    digest: bytes,
    storage: _SealedStorage,
) -> bytes | SealedReason:
    """
    Check the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9).

    The decoded size is judged against the reader's per-frame limit and the decoded
    length is charged to the read's total before any decoding. A `zstd` payload is
    decoded and checked as the container checks a clear compressed payload; any other
    codec or storage tag is `unknown_codec` with payload state `unchecked`.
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
    refused = state.payload_budget.charge_inner(length)  # P1 5.4, step 1: total
    if refused is not None:
        state.findings.append(
            SealedFinding(
                frame.position,
                "exceeds_capacity",
                "total_decoded",
                refused,
                *state.span(frame.position),
            )
        )
        state.payloads[frame.position] = PayloadCheck(
            "unchecked", None, "total_decoded", refused
        )
        return "exceeds_capacity"
    if storage.tag == _STORED_PLAIN:
        if len(payload) != length:  # P1 5.4, step 5
            return _damaged(frame, state, "decoded_length")
        decoded = payload
    else:
        if storage.codec != ZSTD_CODEC:
            unknown = storage.tag if storage.codec is None else storage.codec
            state.findings.append(
                SealedFinding(
                    frame.position,
                    "unknown_enumeration_value",
                    "unknown_codec",
                    subject=(SUBJECT_KIND_CODEC, unknown),
                )
            )
            state.payloads[frame.position] = PayloadCheck(
                "unchecked", None, "unknown_codec", codec=unknown
            )
            return "unknown_codec"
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


def _too_deep(position: int, state: SegmentOpening) -> SealedReason:
    """Refuse a sealed frame for the depth of one of its inner roots (P8 7.2, DEPTH)."""
    state.payloads[position] = depth_refused(None)
    state.findings.append(
        SealedFinding(
            position,
            "exceeds_capacity",
            "nesting_depth",
            NESTING_LIMIT + 1,
            *state.span(position),
        )
    )
    return "exceeds_capacity"


@dataclass(frozen=True, slots=True)
class _SealedStorage:
    """The `sealed_storage` of an inner record (P8 6.6).

    `codec` is None for `stored_plain` and for a tag that the reader does not hold,
    which step 9 of 7.2 refuses as `unknown_codec`.
    """

    tag: int
    codec: int | None = None


def _sealed_storage(decoder: _Decoder, state: SegmentOpening) -> _SealedStorage:
    """Judge `sealed_storage` in byte order (P8-32, P1-40b).

    A tag or a codec that the reader does not hold is admitted only in a segment whose
    registry version is above the reader's; the rest of such a list is a closed item.
    """
    start = decoder.offset
    size = decoder.array()
    if size == 0:
        raise WireError("wrong_length", start)
    at = decoder.offset
    tag = decoder.uint(minimum=1, reason="unregistered_value")
    if tag == _STORED_REFERENCE and state.reader_version >= 3:
        raise WireError("forbidden_combination", at)
    if tag > _STORED_COMPRESSED:
        if not state.newer:
            raise WireError("unregistered_value", at)
        for _ in range(size - 1):
            decoder.closed_item()
        return _SealedStorage(tag)
    if size != tag:
        raise WireError("wrong_length", start)
    if tag == _STORED_PLAIN:
        return _SealedStorage(tag)
    return _SealedStorage(tag, _registry_code(decoder, ZSTD_CODEC, state.newer))


def _member_malformed(
    frame: WireFrame, state: SegmentOpening, reason: str
) -> _MemberOpened:
    """Report a `malformed_value` of a sealed member index's P8-43 and give no index."""
    _malformed(frame, state, reason)
    return _MemberOpened(None)


def _member_index(
    frame: WireFrame,
    state: SegmentOpening,
    ordinal: int,
    key_index: int,
    content: memoryview,
    decoded: bytes,
) -> _MemberOpened:
    """
    Judge the values and the decoded payload of a sealed member index (P8 8.3, P8-43).

    The payload is the list of member entries, `E` of it. The layout and the claims of
    the index are judged after the fold, from the frames of the segment (P8-62, P8-44).
    """
    record = _Decoder(content, 0, WireError)
    record.record(2)
    first, count = record.uint(), record.uint()
    # The grammar fails on bytes before any item that stands at depth 4, so no payload
    # of this type reaches the nesting bound (P1 6.3a, SHALLOW FINDINGS).
    decoder = _Decoder(decoded, 0, WireError)
    entries: list[tuple[bytes, int, int]] = []
    try:
        for _ in range(decoder.array()):
            decoder.record(3)
            entries.append(
                (bytes(decoder.bytes(_DIGEST)), decoder.uint(), decoder.uint())
            )
    except WireError as error:
        return _member_malformed(frame, state, error.reason)
    if decoder.offset != len(decoded):
        return _member_malformed(frame, state, "wrong_length")
    if count != len(entries):  # P8-43: entry_count is the length of the list
        return _member_malformed(frame, state, "inconsistent_counts")
    if first >= ordinal:  # P8-43: first names an earlier frame
        return _member_malformed(frame, state, "out_of_range")
    if any(
        before >= after for before, after in zip(entries, entries[1:], strict=False)
    ):
        return _member_malformed(frame, state, "unordered_or_repeated")  # P8-43
    index = MemberIndex(frame.position, ordinal, key_index, first, tuple(entries))
    return _MemberOpened(index)


@dataclass(frozen=True, slots=True)
class _MemberOpened:
    """A sealed member index that opened to an inner frame (P8 6.7); `index` is None
    when its content or payload fails P8-43."""

    index: MemberIndex | None


@dataclass(frozen=True, slots=True)
class _InnerRecord:
    """A value of `sealed_inner` (P8 6.6); `known`: the reader holds its type."""

    inner_type: int
    known: bool
    content: memoryview
    decoded_length: int
    payload_digest: bytes
    storage: _SealedStorage
    payload: bytes


def _inner_record(plain: memoryview, state: SegmentOpening) -> _InnerRecord:
    """Decode the first item of `plain` as `sealed_inner` (P8-32).

    Raise `WireError` for the first violation in the order of the bytes. Of the content
    of an inner type that the reader holds, only the shape is judged here and its values
    at step 10, as for a clear frame; the content of any other type is one item.
    """
    decoder = _Decoder(plain, 0, WireError)
    decoder.record(6)
    last = _last_inner_type(state.reader_version)
    inner_type = _registry_code(
        decoder, _last_inner_type(state.registry_version), state.newer, last
    )
    known = inner_type <= last
    start = decoder.offset
    if not known:
        decoder.closed_item()
    elif inner_type == _SEALED_MEMBERS:
        decoder.record(2)
        decoder.uint()
        decoder.uint()
    else:
        _content(
            decoder,
            _INNER_FRAME_TYPES[inner_type],
            _known_frame_types(state.reader_version),
        )
    # A copy: the view of the content must not retain the whole plaintext.
    content = memoryview(bytes(plain[start : decoder.offset]))
    return _InnerRecord(
        inner_type,
        known,
        content,
        decoder.uint(),
        bytes(decoder.bytes(_DIGEST)),
        _sealed_storage(decoder, state),
        bytes(decoder.bytes()),
    )


def _inner(
    frame: WireFrame,
    plain: bytes,
    state: SegmentOpening,
    ordinal: int,
    key_index: int,
) -> WireFrame | _MemberOpened | SealedReason:
    """
    Judge the padded plaintext (P8 6.5, 6.6, 7.2 steps 8 and 9) and make the inner
    frame. Each violation is the frame's `malformed_value` with the reason P1 gives.
    """
    bounded = state.reader_version >= 3
    refusal = None
    try:
        end = item_end(plain, 0, NESTING_LIMIT if bounded else None)
    except ItemFramingError as error:
        if error.reason != "nesting_depth":
            # The plaintext holds no complete item (P8 7.2, step 8).
            return _malformed(frame, state, "wrong_length")
        refusal = end = error.examined_end
    try:
        # Only the bytes before a refused item decide a violation (P1 6.3a).
        inner = _inner_record(memoryview(plain)[:end], state)
    except WireError as error:
        if refusal is None or error.offset < refusal:
            return _malformed(frame, state, error.reason)
        return _too_deep(frame.position, state)
    # P8-32 judges the item before P8-31 judges the bytes after it (7.2 step 8).
    if len(plain) != _padme(end) or any(plain[end:]):  # P8-31
        return _malformed(frame, state, "padding")
    # P4-18: the field rule of an external frame, judged at 7.2 step 8.
    if inner.inner_type == _EXTERNAL and inner.decoded_length != 0:
        return _malformed(frame, state, "out_of_range")
    # P1-35 and P8-66: neither an empty payload nor a snapshot is compressed.
    if inner.storage.tag == _STORED_COMPRESSED and (
        inner.decoded_length == 0 or (inner.known and inner.inner_type == _SNAPSHOT)
    ):
        return _malformed(frame, state, "forbidden_combination")
    decoded = _inner_payload(
        frame,
        state,
        inner.payload,
        inner.decoded_length,
        inner.payload_digest,
        inner.storage,
    )
    if not isinstance(decoded, bytes):
        return decoded
    state.inner_types[frame.position] = inner.inner_type
    if not inner.known:  # P8-33, P2-62
        state.findings.append(SealedFinding(frame.position, "unsupported_critical"))
        return "unsupported_critical"
    if inner.inner_type == _SEALED_MEMBERS:
        return _member_index(frame, state, ordinal, key_index, inner.content, decoded)
    envelope = frame.envelope
    assert isinstance(envelope, Frame)
    frame_type = _INNER_FRAME_TYPES[inner.inner_type]
    opened = Frame(
        frame_type=frame_type,
        critical=True,  # every inner type is critical (P8-33)
        transparent=False,
        content=inner.content,
        decoded_length=inner.decoded_length,
        payload_digest=inner.payload_digest,
        storage=None,
        stored_payload=memoryview(decoded),
        identifier=envelope.identifier,
        signatures=(),
        encoded_signatures_size=0,
        identity_fields=envelope.identity_fields,
        next_offset=envelope.next_offset,
    )
    deep = (
        bounded
        and frame_type in CBOR_PAYLOAD_TYPES
        and depth_refusal(decoded) is not None
    )
    return WireFrame(
        frame.position,
        frame_type,
        False,
        opened,
        frame.link,
        depth_refused(True, decoded)
        if deep
        else PayloadCheck("verified", True, decoded=decoded),
        frame.detached,
    )
