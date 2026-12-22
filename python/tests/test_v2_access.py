# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The access of a read, the outer `read_result` record and the minimum capacity."""

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import cbor2
import pytest

from gts.v2.access import Access, UnsupportedReadCapability, claims_minimum_capacity
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.read_result import ReadDeclaration, read_result
from gts.v2.signatures import HeldKey

_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P3"
_STEM = "state-selector-compaction"


def _case() -> tuple[dict, bytes]:
    """Return the signed `appended` case of a recorded read and its input file."""
    document = json.loads((_VECTORS / f"{_STEM}.json").read_text(encoding="utf-8"))
    case = next(c for c in document["cases"] if c["label"] == "appended")
    return case, (_VECTORS / case["input_file"]).read_bytes()


def _capacity(case: dict) -> ContentCapacity:
    counts: dict[str, Any] = {
        k: v for k, v in case["capacity"].items() if k != "access"
    }
    return ContentCapacity(**counts)


def test_access_defaults_to_whole() -> None:
    assert ContentCapacity().access is Access.WHOLE


@pytest.mark.parametrize("value", [0, 4, -1, True, "whole", 1.0, None])
def test_an_unknown_access_is_refused(value: object) -> None:
    with pytest.raises(ValueError, match="not an access"):
        ContentCapacity(access=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("access", [Access.SPARSE, 3])
def test_a_sparse_read_is_refused_pointing_to_the_answer_procedure(
    access: int,
) -> None:
    # P7 3.9 and P7-1: a sparse read returns an answer from read_by_range.
    _, raw = _case()
    with pytest.raises(UnsupportedReadCapability, match="read_by_range"):
        read_content(raw, ContentCapacity(access=access))  # type: ignore[arg-type]


def test_a_forward_read_of_a_whole_input_leaves_the_content_digest_absent() -> None:
    # P7 3.7, FIELDS BY ACCESS: under forward the content digest is `absent`, as no
    # labelling runs.
    _, raw = _case()
    read = read_content(raw, ContentCapacity(access=Access.FORWARD))
    assert isinstance(read, ContentRead)
    assert read.fold is not None and read.fold.content_digest is None


def test_the_read_result_states_all_seven_elements_as_recorded() -> None:
    # The recorded record of a signed read, whose keys are offered as a caller offers
    # them: the record equals the engine's byte for byte, elements 0 to 6.
    case, raw = _case()
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))
    declared = case["read"]
    declaration = ReadDeclaration(
        readers=recorded[0],
        registry_version=recorded[1],
        trusted_keys=tuple(bytes.fromhex(k) for k in declared["trusted_keys"]),
        held_keys=tuple(
            HeldKey(bytes.fromhex(k), a, bytes.fromhex(p))
            for k, a, p in declared["held_keys"]
        ),
    )
    record = read_result(raw, _capacity(case), declaration)
    assert isinstance(record, list)
    assert cbor2.dumps(record, canonical=True).hex() == case["read_result"]


def test_the_capacity_is_eleven_fields_in_the_order_of_the_record() -> None:
    case, raw = _case()
    capacity = ContentCapacity(
        stored_bytes_per_frame=(1 << 26) + 1,
        decoded_bytes_per_frame=(1 << 26) + 2,
        decoded_bytes_per_read=(1 << 36) + 3,
        items_per_read=(1 << 26) + 4,
        rebuilt_bytes_per_read=(1 << 37) + 5,
        formed_bytes_per_read=(1 << 37) + 6,
        labelled_lines=(1 << 26) + 7,
        labelled_bytes_per_read=(1 << 37) + 8,
        labelling_units=(1 << 64) - 9,
        cryptographic_units=(1 << 64) - 10,
    )
    record = read_result(raw, capacity)
    assert isinstance(record, list)
    assert len(record) == 7
    assert record[3] == [
        (1 << 26) + 1,  # stored_bytes_per_frame
        (1 << 26) + 2,  # decoded_bytes_per_frame
        (1 << 64) - 9,  # labelling_units
        (1 << 64) - 10,  # cryptographic_units
        (1 << 26) + 7,  # labelled_lines
        (1 << 36) + 3,  # decoded_bytes_per_read
        (1 << 26) + 4,  # items_per_read
        (1 << 37) + 5,  # rebuilt_bytes_per_read
        (1 << 37) + 6,  # formed_bytes_per_read
        (1 << 37) + 8,  # labelled_bytes_per_read
        1,  # access: whole
    ]


def test_the_key_inputs_are_stated_as_sets() -> None:
    # P7-38: whatever the order and the repeats of the offered list, the result lists
    # each key once, in ascending bytewise order.
    _, raw = _case()
    low, high = b"\x01" * 32, b"\x02" * 32
    offered = ReadDeclaration(trusted_keys=(high, low, high))
    record = read_result(raw, ContentCapacity(), offered)
    assert isinstance(record, list)
    assert record[5] == [[low, high], []]


def test_profiles_must_ascend_without_repeat() -> None:
    with pytest.raises(ValueError, match="ascend"):
        ReadDeclaration(profiles=((2, 8), (1, 5)))
    with pytest.raises(ValueError, match="ascend"):
        ReadDeclaration(profiles=((1, 5), (1, 5)))


@pytest.mark.parametrize(
    "declaration",
    [
        ReadDeclaration(profiles=((8, 1),)),
        ReadDeclaration(profiles=((3, 0),)),
        ReadDeclaration(profiles=((3, 3),)),
    ],
)
def test_a_declaration_the_engine_does_not_run_is_refused(
    declaration: ReadDeclaration,
) -> None:
    # A record that claimed a profile check would state work the read did not do.
    _, raw = _case()
    with pytest.raises(UnsupportedReadCapability) as refused:
        read_result(raw, ContentCapacity(), declaration)
    assert refused.value.capability == "profiles"


# Each requirement of P7 2 with its minimum value, its field, and the accesses it binds.
_EVERY_ACCESS = (
    ("stored_bytes_per_frame", 1 << 26),  # P7-8
    ("decoded_bytes_per_frame", 1 << 26),  # P7-8
    ("decoded_bytes_per_read", 1 << 36),  # P7-34
    ("items_per_read", 1 << 26),  # P7-35
    ("formed_bytes_per_read", 1 << 37),  # P7-47
)
_WHOLE_ONLY = (
    ("labelled_lines", 1 << 26),  # P7-33
    ("rebuilt_bytes_per_read", 1 << 37),  # P7-45
    ("labelled_bytes_per_read", 1 << 37),  # P7-48
)


def _with(access: Access, field: str, value: int) -> ContentCapacity:
    changed: dict[str, Any] = {field: value}
    return replace(ContentCapacity(access=access), **changed)


def test_the_default_capacity_claims_the_minimum() -> None:
    assert claims_minimum_capacity(ContentCapacity())


@pytest.mark.parametrize("access", list(Access))
@pytest.mark.parametrize(("field", "minimum"), _EVERY_ACCESS)
def test_a_minimum_that_holds_for_every_access_binds_each(
    field: str, minimum: int, access: Access
) -> None:
    assert claims_minimum_capacity(_with(access, field, minimum))
    assert not claims_minimum_capacity(_with(access, field, minimum - 1))


@pytest.mark.parametrize(("field", "minimum"), _WHOLE_ONLY)
def test_a_minimum_of_the_access_whole_does_not_bind_forward_or_sparse(
    field: str, minimum: int
) -> None:
    assert not claims_minimum_capacity(_with(Access.WHOLE, field, minimum - 1))
    assert claims_minimum_capacity(_with(Access.FORWARD, field, minimum - 1))
    assert claims_minimum_capacity(_with(Access.SPARSE, field, minimum - 1))


def test_neither_credit_has_a_minimum() -> None:
    capacity = replace(ContentCapacity(), labelling_units=0, cryptographic_units=0)
    assert claims_minimum_capacity(capacity)
