# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""The findings of a sealed frame's opening, read against the P8 corpus (P8 3.4, 8.3).

Each case reads one P8 vector with its sealing input and its verifier inputs through the
production reader. The `file` record (element 6 of `read_result`, P7 1.1) must equal the
file result of that read. The vectors cover the findings `segment_key_not_held`,
`unwrap_failed`, `key_conflict`, `seal_failed`, `seal_scope_violated`, the
`malformed_value` of the sealed frame's content, the layout and claims of the sealed
member index, and the damage of a compressed inner payload.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Never

import cbor2
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

import gts.v2.content as content_module
from gts.v2._content import UnknownContentCode
from gts.v2.access import Access
from gts.v2.budget import CRYPTOGRAPHIC, SEALED_OPENING, UINT_MAX, WorkBudget
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.findings import finding_record
from gts.v2.frame import _identifier, _payload_digest
from gts.v2.header import decode_header
from gts.v2.read_encoding import encode_file
from gts.v2.read_result import ReadDeclaration, read_result
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sealed import (
    RecipientKey,
    SealingInput,
    SegmentKey,
    _derive,
    _padme,
)
from gts.v2.segment_result import frame_results, segment_results
from gts.v2.signatures import HeldKey
from gts.v2.typed_file import file_result

_P8 = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P8"
_CAPACITY_FIELDS = (
    "stored_bytes_per_frame",
    "decoded_bytes_per_frame",
    "labelling_units",
    "cryptographic_units",
    "labelled_lines",
    "decoded_bytes_per_read",
    "items_per_read",
    "rebuilt_bytes_per_read",
    "formed_bytes_per_read",
    "labelled_bytes_per_read",
)
_VECTORS = (
    "p8-16.5-mutations",
    "p8-aead",
    "p8-flags",
    "p8-audiences",
    "p8-audiences-suppress",
    "p8-commitment",
    "p8-committing-ciphertext",
    "p8-context",
    "p8-continue",
    "p8-failed-openings",
    "p8-failed-openings-order",
    "p8-failed-openings-storage",
    "p8-index-out-of-range",
    "p8-inner-count",
    "p8-inner-count-and-decode",
    "p8-inner-count-and-digest",
    "p8-inner-external-length",
    "p8-inner-grammar",
    "p8-inner-payload",
    "p8-inner-precedence",
    "p8-inner-type",
    "p8-input-duplicate",
    "p8-input-mismatch",
    "p8-keys-context",
    "p8-layout-pass",
    "p8-members",
    "p8-members-grammar",
    "p8-members-layout-empty",
    "p8-members-layout-misplaced",
    "p8-members-layout-missing-small",
    "p8-members-lookup",
    "p8-members-order",
    "p8-ordinal",
    "p8-padding",
    "p8-private-dictionary",
    "p8-recipient-conflict",
    "p8-seal-kat",
    "p8-seal-kat-keyless",
    "p8-seal-scope",
    "p8-sealed-pack",
    "p8-sealed-pack-charge",
    "p8-sealed-storage",
    "p8-segment-lift",
    "p8-state-sealed-blob",
    "p8-two-audiences",
    "p8-two-keys",
    "p8-wrap-conflict",
    "p8-wrap-kat",
    "p8-wrap-order",
    "p8-wrap-partial",
    "p8-wrap-tamper",
    "p8-wrap-trial-order",
    "p8-writer-layout",
    "sealed-inner-newer-value",
    "sealed-inner-newer-value-terms",
)


def _cases() -> list[object]:
    params = []
    for name in _VECTORS:
        document = json.loads((_P8 / f"{name}.json").read_text(encoding="utf-8"))
        for case in document["cases"]:
            params.append(pytest.param(name, case, id=f"{name}:{case['label']}"))
    return params


def _sealing(read: dict) -> SealingInput | None:
    declared = read.get("sealing_input")
    if declared is None:
        return None
    segment_keys = []
    for entry in declared.get("segment_keys", []):
        if isinstance(entry, dict):
            key_id, segment_key = entry["key_id"], entry["segment_key"]
        else:
            key_id, segment_key = entry
        segment_keys.append(
            SegmentKey(bytes.fromhex(key_id), bytes.fromhex(segment_key))
        )
    recipients = tuple(
        RecipientKey(
            entry["suite"],
            bytes.fromhex(entry["recipient_key_id"]),
            bytes.fromhex(entry["seed"]),
        )
        for entry in declared.get("recipient_keys", [])
    )
    return SealingInput(tuple(segment_keys), recipients)


def _held(read: dict) -> tuple[tuple[bytes, ...], tuple[HeldKey, ...]]:
    trusted = tuple(bytes.fromhex(key) for key in read.get("trusted_keys", []))
    held = []
    for entry in read.get("held_keys", []):
        if isinstance(entry, dict):
            key_id, algorithm, public = (
                entry["key_id"],
                entry["algorithm"],
                entry["public_key"],
            )
        else:
            key_id, algorithm, public = entry
        held.append(HeldKey(bytes.fromhex(key_id), algorithm, bytes.fromhex(public)))
    return trusted, tuple(held)


@pytest.mark.parametrize(("name", "case"), _cases())
def test_a_sealed_vector_reads_to_its_recorded_file_result(
    name: str, case: dict
) -> None:
    raw = (_P8 / case["input_file"]).read_bytes()
    capacity = ContentCapacity(
        **{field: case["capacity"][field] for field in _CAPACITY_FIELDS}
    )
    read = case.get("read", {})
    trusted, held = _held(read)
    result = read_content(
        raw,
        capacity,
        trusted_keys=trusted,
        held_keys=held,
        sealing_input=_sealing(read),
    )
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))[6]
    produced = encode_file(file_result(result, raw, capacity))
    assert cbor2.dumps(produced, canonical=True) == cbor2.dumps(
        recorded, canonical=True
    )


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_an_opened_suppress_frame_is_authenticated_by_its_sealed_frame(
    access: Access,
) -> None:
    """The visibility state counts it like a clear frame (P3 9.4)."""
    cases = json.loads((_P8 / "p8-audiences-suppress.json").read_text())["cases"]
    case = next(case for case in cases if case["label"] == "every-key")
    trusted, held = _held(case["read"])
    for keys, count in ((trusted, 0), ((), 1)):
        result = read_content(
            (_P8 / case["input_file"]).read_bytes(),
            ContentCapacity(access=access),
            trusted_keys=keys,
            held_keys=held,
            sealing_input=_sealing(case["read"]),
        )
        assert isinstance(result, ContentRead) and result.visibility is not None
        assert result.visibility.complete
        assert result.visibility.unauthenticated_suppress == count


def _keys_malformed(
    payload: bytes, *, recipients: int = 0, registry: int = 2, intervening: bytes = b""
) -> list[str | None]:
    header = cbor2.dumps([1, 2, registry, 1, [1], [1], [1]])
    previous = decode_header(header).identifier
    assert previous is not None
    items = [header]
    for code, content, stored in (
        (17, [1, recipients], payload),
        (18, [0, 1, bytes(32)], bytes(17)),
    ):
        fields = [
            code,
            code == 18,
            False,
            content,
            len(stored),
            _payload_digest(stored),
        ]
        previous = _identifier(previous, b"".join(map(cbor2.dumps, fields)))
        if code == 18:
            items.append(intervening)
        items.append(cbor2.dumps([2, *fields, [1], stored, previous, []]))
    result = read_content(b"".join(items), ContentCapacity())
    assert isinstance(result, ContentRead)
    return [
        n.reason
        for n in result.findings
        if n.position == 1 and n.code == "malformed_value"
    ]


@pytest.mark.parametrize(
    ("cipher", "suffix", "reason"),
    [
        (b"\x18\x01", b"", "not_deterministic"),
        (b"\xc2\x41\x01", b"", "wrong_type"),
        (b"\x01", b"\x00", "wrong_length"),
    ],
)
def test_keys_payload_requires_exact_typed_encoding(
    cipher: bytes, suffix: bytes, reason: str
) -> None:
    # One key triple with the given cipher and an empty recipient list.
    payload = b"\x82\x81\x83" + cbor2.dumps(bytes(32)) + cipher + b"\x40\x80" + suffix
    assert _keys_malformed(payload) == [reason]


@pytest.mark.parametrize("registry", [2, 3])
def test_recipient_suite_membership_precedes_recipient_rules(registry: int) -> None:
    key_id = bytes(32)
    payload = cbor2.dumps([[[key_id, 1, b""]], [[2, key_id, key_id, b"", b""]]])
    assert _keys_malformed(payload, recipients=1, registry=registry) == (
        ["unregistered_value"] if registry == 2 else []
    )


def test_keys_layout_stops_at_an_intervening_nonframe_item() -> None:
    payload = cbor2.dumps([[[bytes(32), 1, b""]], []])
    assert _keys_malformed(payload, intervening=cbor2.dumps([42])) == [
        "unordered_or_repeated"
    ]


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_an_inner_content_stop_skips_the_next_key_and_opening(
    access: Access, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The fixture has two ordinary key/pack pairs. Model the inner pack decoder
    # encountering an unsupported content value on the first opened pack.
    def unsupported_pack(*args: object, **kwargs: object) -> Never:
        raise UnknownContentCode(9, 0, introduced=2)

    monkeypatch.setattr(content_module, "decode_blob_content", unsupported_pack)
    (case,) = json.loads((_P8 / "p8-layout-pass.json").read_text())["cases"]
    budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
    result = read_content(
        (_P8 / case["input_file"]).read_bytes(),
        ContentCapacity(access=access),
        sealing_input=_sealing(case["read"]),
        budget=budget,
    )
    assert isinstance(result, ContentRead)
    assert result.opaque_reasons[0, 2] == "unsupported_critical"
    assert result.opaque_reasons[0, 3] == result.opaque_reasons[0, 4] == "stopped"
    assert not [note for note in result.findings if note.position in (3, 4)]
    assert result.visibility is not None and result.visibility.unopened_sealed == 2
    assert result.wire.segments[0].frames[-1].link.state == "linked"
    assert budget.ledger is not None
    stages = [debit.stage for debit in budget.ledger if debit.resource == CRYPTOGRAPHIC]
    assert stages.count(SEALED_OPENING) == 1


@pytest.mark.parametrize("label", ["keyless", "key-R"])
@pytest.mark.parametrize("registry", [2, 3])
def test_a_sealed_snapshot_publication_reads_to_its_recorded_result(
    registry: int, label: str
) -> None:
    path = _P8.parent / "P7" / "read__sealed-snapshot.json"
    case = next(
        case
        for case in json.loads(path.read_text(encoding="utf-8"))["cases"]
        if case["label"] == f"registry-{registry}-{label}"
    )
    read = case["read"]
    result = read_result(
        (path.parent / case["input_file"]).read_bytes(),
        ContentCapacity(**{name: case["capacity"][name] for name in _CAPACITY_FIELDS}),
        ReadDeclaration(readers=2, registry_version=registry, profiles=()),
        holds_reference_encoder=read["holds_reference_encoder"],
        sealing_input=_sealing(read),
    )
    # `readers` names the independent readers that agree on the vector.
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))
    assert cbor2.dumps(result[6], canonical=True) == cbor2.dumps(
        recorded[6], canonical=True
    )


_IRI = cbor2.dumps([[[1, [0], [3], b"a:b"]], []])
_TERMS = [0, [[1, 1]], 2, 1]


def _inner_item(
    inner_type: int = 1,
    content: object = _TERMS,
    payload: bytes = _IRI,
    *,
    storage: object = (1,),
    length: int | None = None,
    digest: bytes | None = None,
    stored: object = None,
) -> bytes:
    return cbor2.dumps(
        [
            inner_type,
            content,
            len(payload) if length is None else length,
            _payload_digest(payload) if digest is None else digest,
            storage,
            payload if stored is None else stored,
        ]
    )


def _read_inner(
    inner: bytes,
    segment: int,
    reader: int,
    access: Access,
    padding: bytes | None,
    *,
    tail: tuple[tuple[int, list | None, bytes], ...] = ((1, _TERMS, _IRI),),
    items: int = 1 << 26,
) -> ContentRead:
    """Read a `keys` frame, a sealed `inner` and the frames of `tail`.

    A frame of `tail` without a content is sealed, and its bytes are its inner record.
    """
    key, key_id = bytes(range(32)), bytes(32)
    header = cbor2.dumps([1, 2, segment, 1, [1], [1], [1]])
    opener = previous = decode_header(header).identifier
    assert opener is not None and previous is not None
    aead, commit = _derive(key)

    def seal(ordinal: int, inner: bytes, padding: bytes | None) -> tuple[list, bytes]:
        if padding is None:
            padding = bytes(_padme(len(inner)) - len(inner))
        plain = inner + padding
        associated = cbor2.dumps([opener, key_id, b"", 0, ordinal])
        sv = hmac.new(commit, associated + plain, hashlib.sha256).digest()
        sealed = AESGCMSIV(aead).encrypt(sv[:12], plain, associated)
        return [0, ordinal, sv], sealed

    encoded = [header]
    for code, content, stored in (
        (17, [1, 0], cbor2.dumps([[[key_id, 1, b""]], []])),
        (18, *seal(1, inner, padding)),
        *(
            (18, *seal(at, part, None)) if record is None else (code, record, part)
            for at, (code, record, part) in enumerate(tail, 2)
        ),
    ):
        fields = [
            code,
            code != 17,
            False,
            content,
            len(stored),
            _payload_digest(stored),
        ]
        previous = _identifier(previous, b"".join(map(cbor2.dumps, fields)))
        encoded.append(cbor2.dumps([2, *fields, [1], stored, previous, []]))
    result = read_content(
        b"".join(encoded),
        ContentCapacity(access=access, items_per_read=items),
        registry_version=reader,
        sealing_input=SealingInput((SegmentKey(key_id, key),), ()),
    )
    assert isinstance(result, ContentRead)
    return result


_MALFORMED = "malformed_value"
_COMBINATION = (_MALFORMED, "forbidden_combination")
_UNREGISTERED = (_MALFORMED, "unregistered_value")
_LENGTH = (_MALFORMED, "wrong_length")
_TYPE = (_MALFORMED, "wrong_type")
_CODEC = ("unknown_enumeration_value", "unknown_codec")
_UNSUPPORTED = ("unsupported_critical", None)
_DAMAGED = ("damaged_frame", "payload_digest")
_BAD = b"\x01"
_ZERO = bytes(32)


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize(
    ("inner", "segment", "reader", "padding", "expected"),
    [
        # P8-32: the first violation in the order of the bytes.
        (b"\x86\x18\x01" + _inner_item(storage=[0])[2:], 2, 2, _BAD,
         (_MALFORMED, "not_deterministic")),
        (_inner_item(content=[0], digest=b""), 2, 2, _BAD, _LENGTH),
        (_inner_item(storage=[0], stored=1), 2, 2, None, _UNREGISTERED),
        (_inner_item(storage=[]), 2, 2, None, _LENGTH),
        (_inner_item(stored=1), 2, 2, None, _TYPE),
        (_inner_item()[:-3], 2, 2, b"", _LENGTH),
        # The inner type, by the versions of the segment and of the reader.
        (_inner_item(0, []), 4, 3, None, _UNREGISTERED),
        (_inner_item(12, []), 3, 3, None, _UNREGISTERED),
        (_inner_item(11, [], cbor2.dumps([1, []])), 2, 3, None, _COMBINATION),
        (_inner_item(11, [], cbor2.dumps([1, []])), 3, 3, None, None),
        (_inner_item(11, [], cbor2.dumps([9, []])), 3, 3, None, _UNREGISTERED),
        (_inner_item(11, [], cbor2.dumps([1, []])), 3, 2, None, _UNSUPPORTED),
        # P8-33: an unknown inner type is judged after the padding and step 9.
        (_inner_item(12, [], digest=_ZERO), 4, 3, None, _DAMAGED),
        (_inner_item(12, []), 4, 3, _BAD, (_MALFORMED, "padding")),
        (_inner_item(content=[0, [[1, 1]], 9, 1]), 4, 3, None, _UNSUPPORTED),
        # P1-40b: tag 3 of the storage, then a tag and a codec that no version holds.
        (_inner_item(storage=[3, 0]), 2, 2, None, _UNREGISTERED),
        (_inner_item(storage=[3, 0]), 2, 3, None, _COMBINATION),
        (_inner_item(storage=[3, 0]), 3, 2, None, _CODEC),
        (_inner_item(storage=[4, 0]), 3, 3, None, _UNREGISTERED),
        (_inner_item(storage=[4, 0]), 4, 3, None, _CODEC),
        (_inner_item(storage=[2, 2]), 3, 3, None, _UNREGISTERED),
        (_inner_item(storage=[2, 2]), 4, 3, None, _CODEC),
        # The rules of the envelope alone follow the padding.
        (_inner_item(payload=b"", storage=[2, 1]), 2, 2, None, _COMBINATION),
        (_inner_item(11, [], storage=[2, 1]), 3, 3, None, _COMBINATION),
        (_inner_item(11, [], storage=[2, 1]), 3, 2, None,
         (_MALFORMED, "codec_constraint")),
        (_inner_item(11, [], storage=[2, 1]), 3, 3, _BAD, (_MALFORMED, "padding")),
    ],
)  # fmt: skip
def test_an_inner_record_is_judged_in_the_order_of_its_steps(
    inner: bytes,
    segment: int,
    reader: int,
    padding: bytes | None,
    expected: tuple[str, str | None] | None,
    access: Access,
) -> None:
    """P8 7.2 steps 8 to 10: one finding, and only an unknown value stops the fold."""
    read = _read_inner(inner, segment, reader, access, padding)
    found = [(note.code, note.reason) for note in read.findings if note.position == 2]
    assert found == ([] if expected is None else [expected])
    assert ((0, 2) in read.opaque_reasons) == (expected is not None)
    assert read.visibility is not None
    assert read.visibility.unopened_sealed == (expected is not None)
    # The payload state that the opening gives decides the integrity (P7 1.3).
    integrity = {None: "intact", _CODEC: "intact_unchecked", _UNSUPPORTED: "intact"}
    (result,) = segment_results(read, b"", ContentCapacity())
    assert result.integrity == integrity.get(expected, "damaged")
    stopped = read.opaque_reasons.get((0, 3)) == "stopped"
    assert stopped == (expected == _UNSUPPORTED)
    if stopped:
        assert read.opaque_reasons[0, 2] == "unsupported_critical"
        (record,) = (
            finding_record(note, read) for note in read.findings if note.position == 2
        )
        assert record.subject == (2, 18)


@pytest.mark.parametrize(("depth", "reason"), [(1023, None), (1024, "nesting_depth")])
def test_an_inner_record_is_a_root_for_the_nesting_bound(
    depth: int, reason: str | None
) -> None:
    """P8 7.2, DEPTH: the content of an unknown type stands at depth 2 of the record."""
    inner = _inner_item(12, []).replace(
        b"\x0c\x80", b"\x0c" + b"\x81" * (depth - 1) + b"\x80", 1
    )
    read = _read_inner(inner, 4, 3, Access.WHOLE, None)
    (note,) = (note for note in read.findings if note.position == 2)
    if reason is None:
        assert note.code == "unsupported_critical"
    else:
        assert (note.code, note.reason, note.count) == (
            "exceeds_capacity",
            reason,
            1025,
        )
        assert read.opaque_reasons[0, 2] == "exceeds_capacity"


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("sealed", [True, False])
def test_runs_of_an_unregistered_kind_reserve_no_id(
    sealed: bool, access: Access
) -> None:
    """The frame adds 0 to the expected base in an implemented version (P3-5)."""
    unknown = [0, [[9, 1]], 2, 1]
    for segment, reader, following in ((3, 3, None), (4, 3, "stopped")):
        read = _read_inner(
            _inner_item(content=unknown) if sealed else _inner_item(digest=_ZERO),
            segment,
            reader,
            access,
            None,
            tail=((1, _TERMS, _IRI),)
            if sealed
            else ((1, unknown, _IRI), (1, _TERMS, _IRI)),
        )
        last = read.wire.segments[0].frames[-1].position
        assert read.opaque_reasons.get((0, last)) == following


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_a_terms_payload_refused_for_its_depth_reserves_its_ids(
    access: Access,
) -> None:
    """The inner frame is not folded; the next one starts after its ids (P3 2.1)."""
    # The block kind of a later version decides nothing before the deep item.
    deep = b"\x82\x81\x82\x18\x63" + b"\x81" * 1022 + b"\x80\x80"
    following = [1, *_TERMS[1:]]
    read = _read_inner(
        _inner_item(payload=deep), 4, 3, access, None, tail=((1, following, _IRI),)
    )
    found = [(note.code, note.reason) for note in read.findings if note.position == 2]
    assert found == [("exceeds_capacity", "nesting_depth")]
    assert (0, 3) not in read.opaque_reasons


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("in_record", [True, False])
def test_a_sealed_frame_refused_for_its_payload_depth_is_resolved(
    in_record: bool, access: Access
) -> None:
    """Only a refusal of the record leaves it unresolved for a member index (P8-62)."""
    enclosures = b"\x81" * 1100 + b"\x80"
    # The block kind of a later version decides nothing before the deep item.
    inner = (
        _inner_item(12, []).replace(b"\x0c\x80", b"\x0c" + enclosures, 1)
        if in_record
        else _inner_item(payload=b"\x82\x81\x82\x18\x63" + enclosures + b"\x80")
    )
    index = _inner_item(10, [0, 0], b"\x80")
    read = _read_inner(inner, 4, 3, access, None, tail=((18, None, index),))
    assert read.opaque_reasons[0, 2] == "exceeds_capacity"
    found = [(note.code, note.reason) for note in read.findings if note.position == 3]
    # The index follows a resolved frame that is no pack, which breaks its layout.
    broken = [(_MALFORMED, "unordered_or_repeated")]
    assert found == ([] if in_record else broken)


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_a_read_that_stops_keeps_what_its_frames_gave(access: Access) -> None:
    """Payload states hold for both accesses, findings of R16 for forward (P7 3.7)."""
    kind, content, payload = encode_rows([QuadRow(0, 0, 0)])
    rows = (kind, content, payload)
    read = _read_inner(
        _inner_item(digest=_ZERO), 3, 3, access, None, tail=(rows, rows), items=4
    )
    sealed = frame_results(read, 0)[1]
    assert sealed.payload == "damaged"
    found = [note.code for note in read.findings if note.position == 3]
    assert found == (["forward_reference"] if access is Access.FORWARD else [])
