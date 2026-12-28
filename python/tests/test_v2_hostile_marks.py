# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""A read whose input `marks` is present honours an applicable `hostile` mark (P7 2.1).

Each recorded case is read with the `limits` its own `read_result` states and must give
the recorded result byte for byte: what a mark refuses is what a capacity refusal gives.
"""

import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.content import ContentCapacity
from gts.v2.read_result import ReadDeclaration, read_result

_P7 = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P7"
_CASES = [
    (path.stem, case)
    for path in sorted(_P7.glob("marks-*.json"))
    for case in json.loads(path.read_text(encoding="utf-8")).get("cases", [])
]


def _declaration(recorded: list) -> ReadDeclaration:
    marks = recorded[4]
    return ReadDeclaration(
        readers=recorded[0],
        registry_version=recorded[1],
        marks=tuple(marks[1]) if marks[0] == 2 else None,
    )


@pytest.mark.parametrize(
    ("stem", "case"), _CASES, ids=[f"{s}:{c['label']}" for s, c in _CASES]
)
def test_an_applicable_hostile_mark_refuses_as_a_capacity_refusal_does(
    stem: str, case: dict
) -> None:
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))
    capacity = ContentCapacity(
        **{k: v for k, v in case["capacity"].items() if k != "access"}
    )
    raw = (_P7 / case["input_file"]).read_bytes()
    record = read_result(raw, capacity, _declaration(recorded))
    assert isinstance(record, list)
    assert cbor2.dumps(record, canonical=True).hex() == case["read_result"]
