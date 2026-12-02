# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The work budget: its worked examples, its corpus vectors and its two evaluations.

The reference evaluation is the reader that debits as it goes and stops at the first
debit its credit cannot cover. The other is `first_refusal`, which finds that debit from
the prefix sums of the complete ledger of an unlimited read. They must agree on the
refusal, the resource and the stage, for every credit at a boundary of the ledger.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import cbor2
import pytest

from gts.v2._conversion_output import ConversionCapacity
from gts.v2.budget import (
    CANCELLED_ENCODING,
    CRYPTOGRAPHIC,
    LABELLING,
    UINT_MAX,
    BudgetRefusal,
    Debit,
    WorkBudget,
    first_refusal,
    sort_charge,
)
from gts.v2.conversion import convert

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "gen_work_budget_vectors.py"
sys.path.insert(0, str(_SCRIPT.parent))  # the script imports its sibling helper
_spec = importlib.util.spec_from_file_location("gen_work_budget_vectors", _SCRIPT)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

_CORPUS = gen.CORPUS
_NO_KEYS = ((), ())


def test_one_sort_of_five_keys_is_charged_ninety() -> None:
    assert sort_charge([8, 24, 40, 40, 88]) == 90


def test_the_cryptographic_worked_example_fails_its_last_debit_at_199() -> None:
    ledger = [
        Debit(CRYPTOGRAPHIC, tag, item, units)
        for tag, item, units in (
            (9, "scan", 10),
            (9, "identifier", 12),
            (9, "scan", 10),
            (9, "identifier", 68),
            (1, "unwrap", 38),
            (2, "opening", 22),
            (5, "first", 20),
            (5, "second", 20),
        )
    ]
    assert first_refusal(ledger, (UINT_MAX, 200)) is None
    assert first_refusal(ledger, (UINT_MAX, 199)) == BudgetRefusal(CRYPTOGRAPHIC, 5)
    assert first_refusal(ledger, (UINT_MAX, 100)) == BudgetRefusal(CRYPTOGRAPHIC, 1)


def test_a_credit_is_debited_before_the_operation_and_never_below_zero() -> None:
    budget = WorkBudget(5, 0)
    budget.debit(LABELLING, 3, "a", 5)
    assert budget.remaining == [0, 0]
    with pytest.raises(Exception, match="labelling credit at stage 4"):
        budget.debit(LABELLING, 4, "b", 1)
    assert budget.remaining == [0, 0]


_READ_NAMES = (
    "read__budget__one-quad",
    "read__budget__signature",
    "read__budget__signatures-repeated",
    "read__budget__cancelled",
    "read__labelling__limit",
)


def _keys(case: dict):
    declared = case.get("read", {})
    return (
        tuple(bytes.fromhex(key) for key in declared.get("trusted_keys", [])),
        tuple(
            gen.HeldKey(bytes.fromhex(k), a, bytes.fromhex(p))
            for k, a, p in declared.get("held_keys", [])
        ),
    )


def _read_pairs(part: str, names: tuple[str, ...]):
    for name in names:
        document = json.loads(
            (_CORPUS / part / f"{name}.json").read_text(encoding="utf-8")
        )
        for case in document["cases"]:
            yield pytest.param(part, case, id=f"{name}:{case['label']}")


@pytest.mark.parametrize(
    "part, case",
    [
        *_read_pairs("P7", _READ_NAMES),
        *_read_pairs(
            "P3", ("labelling-limit-guaranteed", "labelling-limit-not-guaranteed")
        ),
    ],
)
def test_a_vector_read_stops_or_returns_as_recorded(part: str, case: dict) -> None:
    raw = (_CORPUS / part / case["input_file"]).read_bytes()
    capacity = case["capacity"]
    credits = (capacity["labelling_units"], capacity["cryptographic_units"])
    signalled = "signal" in case.get("read", {})
    stop, result = gen._read(
        raw, credits, _keys(case), readers=_readers(case), signalled=signalled
    )
    if "read_stopped" in case:
        assert stop.hex() == case["read_stopped"]
        assert not signalled or stop == CANCELLED_ENCODING
    else:
        assert stop == b""
        assert result is not None
        if part == "P7" and case["input_file"].startswith("read__budget__"):
            assert result.hex() == case["read_result"]


@pytest.mark.parametrize(
    "stem", ["convert__capacity", "convert__compaction-stop-labelling"]
)
def test_a_conversion_stops_at_the_stage_of_its_debit(stem: str) -> None:
    document = json.loads((_CORPUS / "P9" / f"{stem}.json").read_text(encoding="utf-8"))
    stages = set()
    for case in document["cases"]:
        raw = (_CORPUS / "P9" / case["input_file"]).read_bytes()
        outcome = convert(
            lambda raw=raw: raw,
            ConversionCapacity(labelling_units=case["capacity"]["labelling_units"]),
        )
        (entry,) = case["result"]["conversions"]
        assert isinstance(outcome, BudgetRefusal)
        assert outcome.encode().hex() == entry["read_stopped"]
        stages.add(outcome.stage)
    assert stages == {7, 8}


def _boundaries(ledger: list[Debit], resource: int, limit: int | None = None):
    total = 0
    points = {0}
    for debit in ledger:
        if debit.resource != resource:
            continue
        points.update((total, total + debit.units - 1, total + debit.units))
        total += debit.units
    ordered = sorted(p for p in points if p >= 0)
    if limit is None or len(ordered) <= limit:
        return ordered
    step = len(ordered) // limit + 1
    return ordered[::step] + ordered[-3:]


@pytest.mark.parametrize(
    "part, name",
    [
        ("P7", "read__budget__one-quad"),
        ("P7", "read__budget__signature"),
        ("P7", "read__budget__signatures-repeated"),
        ("P3", "labelling-limit-guaranteed"),
    ],
)
def test_the_reference_and_the_ledger_evaluation_agree_at_every_boundary(
    part: str, name: str
) -> None:
    document = json.loads((_CORPUS / part / f"{name}.json").read_text(encoding="utf-8"))
    case = document["cases"][-1]
    raw = (_CORPUS / part / case["input_file"]).read_bytes()
    keys = _keys(case)
    ledger = gen._ledger(raw, keys, _readers(case))
    for resource in (LABELLING, CRYPTOGRAPHIC):
        for credit in _boundaries(ledger, resource):
            credits = (
                (credit, UINT_MAX) if resource == LABELLING else (UINT_MAX, credit)
            )
            stop, _ = gen._read(raw, credits, keys, readers=_readers(case))
            expected = first_refusal(ledger, credits)
            assert (expected.encode() if expected else b"") == stop, (resource, credit)


def _readers(case: dict) -> int:
    record = case.get("read_result")
    return cbor2.loads(bytes.fromhex(record))[0] if record else 2


def test_the_not_guaranteed_graph_stops_at_sampled_boundaries_as_its_ledger_says() -> (
    None
):
    document = json.loads(
        (_CORPUS / "P3" / "labelling-limit-not-guaranteed.json").read_text(
            encoding="utf-8"
        )
    )
    case = document["cases"][-1]
    raw = (_CORPUS / "P3" / case["input_file"]).read_bytes()
    ledger = gen._ledger(raw, _NO_KEYS, 1)
    for credit in _boundaries(ledger, LABELLING, limit=24):
        stop, _ = gen._read(raw, (credit, UINT_MAX), _NO_KEYS, readers=1)
        expected = first_refusal(ledger, (credit, UINT_MAX))
        assert (expected.encode() if expected else b"") == stop, credit
