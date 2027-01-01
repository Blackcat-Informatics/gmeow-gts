# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Frame envelope, identity and stored bytes (P1 §§3.1–3.3, 4.2, 5.3)."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass

import cbor2
from blake3 import blake3
from zstandard import ZstdCompressor

from ._decode import WireError, _Decoder
from ._zstd import ZSTD_CODEC, compressed_payload
from .framing import (
    CBOR_PAYLOAD_TYPES,
    NESTING_LIMIT,
    _byte_string_chunks,
    depth_refusal,
    item_end,
)

_LAST_FRAME_TYPE = 16
# The last frame type of registry version 2 (P8 3.1), which this reader implements.
_KEYS = 17
_SEALED = 18
_REGISTRY_2_LAST_FRAME_TYPE = _SEALED
_REGISTRY_3_LAST_FRAME_TYPE = 26
_SNAPSHOT = 19
_CERTIFICATION = 20
_STATE_PAGE = 23
_EXECUTABLE = 24
_SUMMARY = 22
_STRING_INDEX = 25
_SOURCE_INDEX = 26
# The types that require stored_plain (P11 1.1, P1 3.2), parity aside.
_PLAIN_TYPES = (
    _CERTIFICATION,
    _STATE_PAGE,
    _EXECUTABLE,
    _STRING_INDEX,
    _SOURCE_INDEX,
)
_STORED_REFERENCE = 3
_STRUCTURAL_INDEX = 21
_CHUNK = 8
_EXTERNAL = 12
_COMMIT = 14
_PARITY = 16
_PACK = 13


def _reference_eligible(frame_type: int) -> bool:
    """Return whether a frame type may refer to an earlier payload (P1-40a)."""
    return 1 <= frame_type <= 11 or frame_type == _PACK


def _known_frame_types(registry: int) -> int:
    if registry >= 3:
        return _REGISTRY_3_LAST_FRAME_TYPE
    return _REGISTRY_2_LAST_FRAME_TYPE if registry == 2 else _LAST_FRAME_TYPE


class FrameError(WireError):
    """The first envelope field violation in wire order."""


@dataclass(frozen=True, slots=True)
class CompressedStorage:
    codec: int
    check: bytes


@dataclass(frozen=True, slots=True)
class UnknownStorage:
    tag: int
    encoded: memoryview


@dataclass(frozen=True, slots=True)
class ReferenceStorage:
    """`stored_reference`: the payload of the ordinary frame `target` (P1 §3.1a)."""

    target: int


@dataclass(frozen=True, slots=True)
class Signature:
    algorithm: int
    key_id: bytes
    value: memoryview


@dataclass(frozen=True, slots=True)
class _PayloadFields:
    content: memoryview
    decoded_length: int
    payload_digest: bytes
    storage: CompressedStorage | UnknownStorage | ReferenceStorage | None
    stored_payload: memoryview
    encoded_signatures_size: int
    # Element 1, or None when it is no value.
    frame_type: int | None = None


@dataclass(frozen=True, slots=True)
class Frame:
    frame_type: int
    critical: bool
    transparent: bool
    content: memoryview
    decoded_length: int
    payload_digest: bytes
    storage: CompressedStorage | UnknownStorage | ReferenceStorage | None
    stored_payload: memoryview
    identifier: bytes
    signatures: tuple[Signature, ...]
    encoded_signatures_size: int
    identity_fields: memoryview
    next_offset: int

    def computed_identifier(self, predecessor: bytes) -> bytes:
        """Hash the predecessor and the original bytes of identity elements."""
        return _identifier(predecessor, self.identity_fields)

    def check_storage(self) -> bool | None:
        """Check a compressed frame's stored bytes when its storage tag is known."""
        return _storage_matches(self.storage, self.stored_payload)

    def check_decoded_payload(self, decoded: bytes | memoryview) -> bool:
        """Check the length and digest of bytes already decoded by the caller."""
        return len(decoded) == self.decoded_length and (
            _payload_digest(decoded) == self.payload_digest
        )


def _identifier(predecessor: bytes, fields: bytes | memoryview) -> bytes:
    if len(predecessor) != 32:
        raise ValueError("frame predecessor must be a 32-byte digest")
    hasher = blake3(derive_key_context="gts2 frame")
    hasher.update(b"\x87\x58\x20")
    hasher.update(predecessor)
    hasher.update(fields)
    return hasher.digest()


def _payload_digest(decoded: bytes | memoryview) -> bytes:
    return blake3(decoded, derive_key_context="gts2 payload").digest()


def _stored_check(codec: int, payload: bytes | memoryview) -> bytes:
    return _stored_check_chunks(codec, (payload,))


def _stored_check_chunks(codec: int, chunks: Iterable[bytes | memoryview]) -> bytes:
    hasher = blake3(cbor2.dumps([codec]), derive_key_context="gts2 stored")
    for chunk in chunks:
        hasher.update(chunk)
    return hasher.digest(length=16)


def _storage_matches(
    storage: CompressedStorage | UnknownStorage | ReferenceStorage | None,
    payload: memoryview,
) -> bool | None:
    if isinstance(storage, CompressedStorage):
        return _stored_check(storage.codec, payload) == storage.check
    return None


def _registry_code(
    decoder: _Decoder, last: int, newer: bool, known: int | None = None
) -> int:
    """Return a registry code of the header's version (P1 2.7).

    `known` is the last code of the registry version that the reader implements. A
    code above `last` that the reader knows from that later version is
    `forbidden_combination` (P1 2.7, case (a)); any other code above `last` is
    `unregistered_value`.
    """
    offset = decoder.offset
    code = decoder.uint(minimum=1, reason="unregistered_value")
    if code > last and not newer:
        if known is not None and code <= known:
            raise FrameError("forbidden_combination", offset)
        raise FrameError("unregistered_value", offset)
    return code


def _is_index_accelerator(frame_type: int | None, registry_version: int) -> bool:
    """Return whether a frame is an index accelerator at a registry version (P5 4.1a).

    An `index` frame is one at every version. A `structural_index` frame is one only at
    registry version 3 or later; a reader of an earlier version does not know the type.
    `registry_version` is the version the segment is read at (P1 2.7).
    """
    return frame_type == 15 or (registry_version >= 3 and frame_type == 21)


def _content(decoder: _Decoder, frame_type: int, known: int | None) -> None:
    # P1 §3.2 checks the shape here and leaves values to the part that owns
    # the type. A reader that does not know the type leaves its content opaque.
    if frame_type == _STATE_PAGE and known is not None and known >= frame_type:
        decoder.record(6)
        decoder.uint()
        decoder.bytes(32)
        decoder.record(2)
        decoder.record(2)
        algorithm = decoder.uint()
        decoder.bytes(32 if algorithm == 1 else None)
        decoder.uint()
        decoder.uint()
        decoder.uint()
        decoder.uint()
        return
    if (
        frame_type in (_SNAPSHOT, _CERTIFICATION)
        and known is not None
        and known >= frame_type
    ):
        decoder.record(0)
        return
    if frame_type == _EXECUTABLE and known is not None and known >= frame_type:
        decoder.record(1)
        decoder.uint()
        return
    if frame_type == _SUMMARY and known is not None and known >= frame_type:
        decoder.record(2)
        decoder.uint()
        decoder.uint()
        return
    if frame_type == _STRING_INDEX and known is not None and known >= frame_type:
        decoder.record(6)
        decoder.uint()
        _option_shape(decoder, decoder.uint)
        decoder.record(2)
        algorithm = decoder.uint()
        decoder.bytes(32 if algorithm == 1 else None)
        decoder.uint()
        decoder.uint()
        decoder.uint()
        return
    if frame_type == _SOURCE_INDEX and known is not None and known >= frame_type:
        decoder.record(5)
        for _ in range(5):
            decoder.uint()
        return
    if frame_type in (_SNAPSHOT, _CERTIFICATION) and (
        known is not None and known >= frame_type
    ):
        decoder.record(0)
        return
    # The keys and sealed records (P8 4.2, 6.1) are known to a reader of registry
    # version 2 or later, whatever the segment's version (P1 3.1).
    if frame_type == _SEALED and known is not None and known >= frame_type:
        decoder.record(3)
        decoder.uint()
        decoder.uint()
        decoder.bytes(32)
        return
    if frame_type == _KEYS and known is not None and known >= frame_type:
        decoder.record(2)
        decoder.uint()
        decoder.uint()
        return
    if frame_type == _STRUCTURAL_INDEX and known is not None and known >= frame_type:
        decoder.record(2)
        decoder.uint()
        decoder.bytes(32)
        return
    if not 1 <= frame_type <= _LAST_FRAME_TYPE:
        decoder.closed_item()
        return
    if frame_type == 1:
        decoder.record(4)
        decoder.uint()
        for _ in range(decoder.array()):
            decoder.record(2)
            decoder.uint()
            decoder.uint()
        decoder.uint()
        decoder.uint()
        return

    # u = uint, d = digest, m = optional media_type, n = qualified_name
    shapes = (
        "uu",
        "uu",
        "uu",
        "u",
        "u",
        "u",
        "d",
        "dm",
        "dumu",
        "duu",
        "num",
        "uu",
        "ud",
        "ud",
        "uuudd",
    )
    shape = shapes[frame_type - 2]
    decoder.record(len(shape))
    for field in shape:
        match field:
            case "u":
                decoder.uint()
            case "d":
                decoder.bytes(32)
            case "m":
                _option_shape(decoder, decoder.text)
            case "n":
                decoder.record(2)
                algorithm = decoder.uint()
                decoder.bytes(32 if algorithm == 1 else None)


def _option_shape(decoder: _Decoder, value: Callable[[], object]) -> None:
    start = decoder.offset
    length = decoder.array()
    if length == 0:
        raise FrameError("wrong_length", start)
    tag = decoder.uint()
    if tag in (1, 2):
        if length != tag:
            raise FrameError("wrong_length", start)
        if tag == 2:
            value()
    else:
        # The content phase judges the tag. Its raw value participates in
        # the link even when this reader does not recognize it.
        for _ in range(length - 1):
            decoder.closed_item()


def _storage(
    decoder: _Decoder,
    *,
    newer: bool,
    reference: bool = False,
    segment_version: int = 1,
    values: bool = True,
) -> CompressedStorage | UnknownStorage | ReferenceStorage | None:
    """Decode `storage_form`; `reference` is whether the reader holds tag 3.

    `newer` is whether the segment's version is above the reader's. Otherwise the tag
    and the codec are judged against `segment_version` (P2-57). Without `values` only
    the shape is judged, and any tag or codec is read.
    """
    start = decoder.offset
    size = decoder.array()
    if size == 0:
        raise FrameError("wrong_length", start)
    tag = (
        _registry_code(
            decoder,
            _STORED_REFERENCE if segment_version >= 3 else 2,
            newer,
            _STORED_REFERENCE if reference else None,
        )
        if values
        else decoder.uint()
    )
    if tag == _STORED_REFERENCE and reference:
        if size != 2:
            raise FrameError("wrong_length", start)
        return ReferenceStorage(decoder.uint())
    if tag not in (1, 2):
        for _ in range(size - 1):
            decoder.closed_item()
        return UnknownStorage(tag, memoryview(decoder.data)[start : decoder.offset])

    if size != (1 if tag == 1 else 3):
        raise FrameError("wrong_length", start)
    if tag == 1:
        return None
    codec = _registry_code(decoder, 1, newer) if values else decoder.uint()
    check = bytes(decoder.bytes(16))
    return CompressedStorage(codec, check)


def _signatures(decoder: _Decoder, *, newer: bool) -> tuple[Signature, ...]:
    previous = b""
    signatures = []
    for _ in range(decoder.array()):
        start = decoder.offset
        decoder.record(3)
        algorithm = decoder.uint(
            minimum=2,
            maximum=(1 << 64) - 1 if newer else 2,
            reason="unregistered_value",
        )
        key_id = bytes(decoder.bytes(32))
        value = decoder.bytes()
        # P6 §1 keeps the original length head, then at most 3373 value octets.
        key_end = decoder.offset - max(0, len(value) - 3373)
        order_key = bytes(memoryview(decoder.data)[start:key_end])
        if order_key <= previous:
            raise FrameError("unordered_or_repeated", start)
        previous = order_key
        signatures.append(Signature(algorithm, key_id, value))
    return tuple(signatures)


def _identity(
    decoder: _Decoder,
    *,
    newer: bool | None,
    known: int | None = None,
    segment_version: int | None = None,
) -> tuple[int, bool, bool, memoryview, int, int, bytes]:
    # P1 §5.1 needs the typed shape even if a value rule fails. The envelope
    # decoder additionally checks registry membership and both flag values.
    frame_type = (
        decoder.uint()
        if newer is None
        else _registry_code(
            decoder, _known_frame_types(segment_version or 1), newer, known
        )
    )
    # P8-6 adds keys (ordinary, noncritical) and sealed (ordinary, critical).
    check_flags = newer is not None and frame_type <= min(
        known or _LAST_FRAME_TYPE, _REGISTRY_2_LAST_FRAME_TYPE
    )
    # Snapshots, certifications, P5 accelerators and P12 frames are noncritical.
    version_three = (
        newer is not None
        and frame_type
        in (
            _SNAPSHOT,
            _CERTIFICATION,
            _STRUCTURAL_INDEX,
            _SUMMARY,
            _STATE_PAGE,
            _EXECUTABLE,
            _STRING_INDEX,
            _SOURCE_INDEX,
        )
        and known is not None
        and known >= frame_type
    )

    offset = decoder.offset
    critical = decoder.boolean()
    if (check_flags or version_three) and critical != (
        frame_type < _COMMIT or frame_type == _SEALED
    ):
        raise FrameError("forbidden_combination", offset)
    offset = decoder.offset
    transparent = decoder.boolean()
    if (check_flags or version_three) and transparent != (
        frame_type in (_PARITY, _STATE_PAGE)
    ):
        raise FrameError("forbidden_combination", offset)

    offset = decoder.offset
    _content(decoder, frame_type, known)
    content = memoryview(decoder.data)[offset : decoder.offset]

    decoded_length_offset = decoder.offset
    decoded_length = decoder.uint()
    digest = bytes(decoder.bytes(32))
    return (
        frame_type,
        critical,
        transparent,
        content,
        decoded_length_offset,
        decoded_length,
        digest,
    )


def decode_frame(
    data: bytes,
    offset: int = 0,
    *,
    registry_version: int = 1,
    reader_version: int | None = None,
) -> Frame:
    """Decode one BLAKE3 frame envelope of a segment of `registry_version`.

    `reader_version` is the version that the reader implements, by default the version
    of the segment. A code that neither holds is unknown only in a segment above it.

    Field errors identify where envelope parsing failed. The file reader owns
    recovery, payload decoding and capacity, signature verification, and the
    interpretation of content after the link check.
    """
    if reader_version is None:
        reader_version = registry_version
    if registry_version < 1 or reader_version < 1:
        raise ValueError("registry version must be positive")
    item_end(data, offset)
    return _decode_frame_at(
        data,
        offset,
        newer=registry_version > reader_version,
        known=_known_frame_types(reader_version),
        segment_version=registry_version,
    )


def _decode_frame_at(
    data: bytes | memoryview,
    offset: int,
    *,
    newer: bool,
    known: int | None = None,
    segment_version: int | None = None,
    part_rules: bool = True,
) -> Frame:
    """Decode a complete frame item.

    Without `part_rules`, leave out the `decoded_length` rules of the parts that define
    `chunk`, `external` and `commit`, which are no term of the framing test (P1 6.7).
    """
    decoder = _Decoder(data, offset, FrameError)
    decoder.record(11)
    decoder.uint(minimum=2, maximum=2, reason="unregistered_value")
    identity_start = decoder.offset
    (
        frame_type,
        critical,
        transparent,
        content,
        decoded_length_offset,
        decoded_length,
        digest,
    ) = _identity(decoder, newer=newer, known=known, segment_version=segment_version)
    identity = memoryview(data)[identity_start : decoder.offset]

    offset = decoder.offset
    reference = known is not None and known >= _REGISTRY_3_LAST_FRAME_TYPE
    storage = _storage(
        decoder,
        newer=newer,
        reference=reference,
        segment_version=segment_version or 1,
    )
    # P8 7.2 judges the storage of a sealed frame, after its payload check (P1-40b).
    referring = isinstance(storage, ReferenceStorage) and frame_type != _SEALED
    if referring and (not _reference_eligible(frame_type) or not decoded_length):
        raise FrameError("forbidden_combination", offset)
    # A tag that the reader does not hold is no field failure (P1 3.3), parity excepted.
    if storage is not None and (
        frame_type == _PARITY
        or (
            frame_type in _PLAIN_TYPES
            and known is not None
            and known >= frame_type
            and not isinstance(storage, UnknownStorage)
        )
        or (isinstance(storage, CompressedStorage) and decoded_length == 0)
    ):
        raise FrameError("forbidden_combination", offset)
    payload_offset = decoder.offset
    payload = decoder.bytes()
    if referring and len(payload):
        raise FrameError("forbidden_combination", payload_offset)
    identifier = bytes(decoder.bytes(32))
    offset = decoder.offset
    signatures = _signatures(decoder, newer=newer)
    if signatures and (
        frame_type == _PARITY
        or (
            frame_type in (_CERTIFICATION, _STATE_PAGE)
            and known is not None
            and known >= frame_type
        )
    ):
        raise FrameError("forbidden_combination", offset)
    if part_rules and (
        (frame_type in (_COMMIT, _EXTERNAL) and decoded_length)
        or (frame_type == _CHUNK and not decoded_length)
    ):
        raise FrameError("out_of_range", decoded_length_offset)
    return Frame(
        frame_type,
        critical,
        transparent,
        content,
        decoded_length,
        digest,
        storage,
        payload,
        identifier,
        signatures,
        decoder.offset - offset,
        identity,
        decoder.offset,
    )


def _frame_field_offsets(data: bytes, offset: int) -> tuple[int, ...]:
    """Find the ten remaining fields of a frame and its exclusive end."""
    starts = [offset + 2]
    for _ in range(10):
        starts.append(item_end(data, starts[-1]))
    return tuple(starts)


def _compressed_index(data: bytes, starts: tuple[int, ...], known: int) -> bool:
    """Return whether a string or source index is compressed (P1 3.2, 5.4 step 0)."""
    try:
        frame_type = _Decoder(data, starts[0], FrameError).uint()
        storage = _Decoder(data, starts[6], FrameError)
        storage.array()
        tag = storage.uint()
    except FrameError:
        return False
    return (
        frame_type in (_STRING_INDEX, _SOURCE_INDEX)
        and frame_type <= known
        and tag == 2
    )


def _read_payload_fields(
    data: bytes,
    starts: tuple[int, ...],
    *,
    newer: bool,
    known: int = _LAST_FRAME_TYPE,
    segment_version: int = 1,
) -> tuple[_PayloadFields | None, bool | None]:
    """Read the payload inputs independently of earlier envelope errors.

    `known` is the last frame type that the reader holds. For a reader that holds type
    18, the payload check of a sealed frame takes the stored bytes whatever value its
    storage holds (P8 7.2 step 1). A tag or codec outside the grammar of the segment's
    version gives that frame no stored check (P1 5.3).

    The first result is None when the payload is damaged at step 0 of P1 5.4: a field
    is outside its grammar, or a reference breaks a rule of P1-40b.
    """
    try:
        frame_type = _Decoder(data, starts[0], FrameError).uint()
    except FrameError:
        frame_type = None
    sealed = frame_type == _SEALED and known >= _SEALED
    decoded = _Decoder(data, starts[4], FrameError)
    stored = _Decoder(data, starts[6], FrameError)
    try:
        storage = _storage(
            stored,
            newer=newer,
            reference=known >= _REGISTRY_3_LAST_FRAME_TYPE,
            segment_version=segment_version,
        )
    except FrameError:
        if not sealed:
            return None, None
        stored = _Decoder(data, starts[6], FrameError)
        try:
            _storage(stored, newer=newer, reference=True, values=False)
        except FrameError:
            return None, None
        storage = None
    try:
        payload = stored.bytes()
    except FrameError:
        stored_matches = None
        if isinstance(storage, CompressedStorage) and data[starts[7]] >> 5 == 2:
            stored_matches = (
                _stored_check_chunks(
                    storage.codec, _byte_string_chunks(data, starts[7])
                )
                == storage.check
            )
        return None, stored_matches
    try:
        length = decoded.uint()
        digest = bytes(decoded.bytes(32))
    except FrameError:
        return None, _storage_matches(storage, payload)
    if (
        isinstance(storage, ReferenceStorage)
        and not sealed
        and (
            frame_type is None
            or not _reference_eligible(frame_type)
            or not length
            or len(payload)
        )
    ):
        return None, None
    return _PayloadFields(
        memoryview(data)[starts[3] : starts[4]],
        length,
        digest,
        storage,
        payload,
        starts[10] - starts[9],
        frame_type,
    ), None


def _value_depth(value: object) -> int:
    """Return the depth of the deepest item of a content value, a scalar being 1."""
    deepest = 1
    pending: list[tuple[object, int]] = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        deepest = max(deepest, depth)
        if isinstance(item, list | tuple):
            pending.extend((child, depth + 1) for child in item)
    return deepest


def _check_depth(frame_type: int, content: list[object], payload: bytes) -> None:
    """Refuse an item deeper than the bound (P1 6.3a, writers).

    The content record stands at depth 2 of the envelope, and the payload of a
    frame whose payload is CBOR is a root of its own.
    """
    if _value_depth(content) + 1 > NESTING_LIMIT or (
        frame_type in CBOR_PAYLOAD_TYPES and depth_refusal(payload) is not None
    ):
        raise ValueError(f"an item nests deeper than {NESTING_LIMIT}")


def encode_plain_frame(
    predecessor: bytes, frame_type: int, content: list[object], payload: bytes
) -> bytes:
    """Encode an unsigned, uncompressed registry version 1 frame envelope.

    Supply the content record and decoded payload defined by the frame type.
    The caller handles the frame's semantic and segment-level constraints.
    """
    _check_depth(frame_type, content, payload)
    return _encode_frame(predecessor, frame_type, content, payload)[0]


def _encode_frame(
    predecessor: bytes,
    frame_type: int,
    content: list[object],
    payload: bytes,
    *,
    compressor: ZstdCompressor | None = None,
    registry_version: int = 1,
) -> tuple[bytes, bytes]:
    if (
        type(frame_type) is not int
        or not 1 <= frame_type <= _REGISTRY_3_LAST_FRAME_TYPE
    ):
        raise ValueError("frame type must be assigned in registry version 3")
    if frame_type in (_STATE_PAGE, _EXECUTABLE) and registry_version < 3:
        raise ValueError("a P12 frame requires a registry version 3 header")
    if frame_type == _SUMMARY and registry_version < 3:
        raise ValueError("a summary requires a registry version 3 header")
    if frame_type == _STRING_INDEX and registry_version < 3:
        raise ValueError("a string index requires a registry version 3 header")
    if not isinstance(payload, bytes):
        raise TypeError("frame payload must be bytes")

    fields = b"".join(
        cbor2.dumps(field)
        for field in (
            frame_type,
            frame_type < _COMMIT,
            frame_type in (_PARITY, _STATE_PAGE),
            content,
            len(payload),
            _payload_digest(payload),
        )
    )
    identifier = _identifier(predecessor, fields)
    stored = (
        compressed_payload(payload, compressor)
        if compressor is not None
        and frame_type not in (_PARITY, _SUMMARY, *_PLAIN_TYPES)
        else None
    )
    storage = (
        b"\x81\x01"
        if stored is None
        else cbor2.dumps([2, ZSTD_CODEC, _stored_check(ZSTD_CODEC, stored)])
    )
    encoded = (
        b"\x8b\x02"
        + fields
        + storage
        + cbor2.dumps(payload if stored is None else stored)
        + cbor2.dumps(identifier)
        + b"\x80"
    )
    decode_frame(encoded, registry_version=registry_version)
    return encoded, identifier
