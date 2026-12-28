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

import json
from pathlib import Path
from typing import Never

import cbor2
import pytest

import gts.v2.content as content_module
from gts.v2._content import UnknownContentCode
from gts.v2.access import Access
from gts.v2.budget import CRYPTOGRAPHIC, SEALED_OPENING, UINT_MAX, WorkBudget
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.frame import _identifier, _payload_digest
from gts.v2.header import decode_header
from gts.v2.read_encoding import encode_file
from gts.v2.sealed import RecipientKey, SealingInput, SegmentKey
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
    record = cbor2.loads(bytes.fromhex(case["read_result"]))
    assert record[1] == read.get("registry_version", 3) == 3
    trusted, held = _held(read)
    result = read_content(
        raw,
        capacity,
        trusted_keys=trusted,
        held_keys=held,
        sealing_input=_sealing(read),
        registry_version=record[1],
    )
    recorded = record[6]
    produced = encode_file(file_result(result, raw, capacity))
    assert cbor2.dumps(produced, canonical=True) == cbor2.dumps(
        recorded, canonical=True
    )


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
    assert result.wire.segments[0].frames[-1].link.state == "linked"
    assert budget.ledger is not None
    stages = [debit.stage for debit in budget.ledger if debit.resource == CRYPTOGRAPHIC]
    assert stages.count(SEALED_OPENING) == 1
