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

import cbor2
import pytest

from gts.v2.content import ContentCapacity, read_content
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
