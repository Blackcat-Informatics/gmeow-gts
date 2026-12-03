# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""The findings of a sealed frame's opening, read against the P8 corpus (P8 3.4, 9.4).

Each case reads one P8 vector with its sealing input and its verifier inputs through the
production reader. The `file` record (element 6 of `read_result`, P7 1.1) must equal the
file result of that read. The vectors below name the findings `segment_key_not_held`,
`unwrap_failed`, `key_conflict` and `seal_failed`, and the segments whose sealed frames
open or stay opaque, and `p8-inner-count-and-decode` the damage of a compressed inner
payload. The vectors `p8-wrap-conflict` and `p8-wrap-kat` are not listed:
they also name `index_claim_failed` for the sealed member index (P8 8.3), which the
reader does not yet judge.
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
    "p8-recipient-conflict",
    "p8-wrap-trial-order",
    "p8-state-sealed-blob",
    "p8-audiences",
    "p8-committing-ciphertext",
    "p8-16.5-mutations",
    "p8-inner-count-and-decode",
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
