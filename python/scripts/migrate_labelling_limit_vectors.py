#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Restate the two labelling-limit vectors of P3 as work-budget vectors.

A credit that cannot cover a labelling debit ends the read with a `read_stopped`: the
vector records its encoding and no `read_result`. A read whose credit covers the whole
labelling records the unchanged result under that credit. The total debit `T` of each
input is the one the Python reader makes; the cases read at `0`, `T - 1`, `T` and
`2^64 - 1`.

    python scripts/migrate_labelling_limit_vectors.py
"""

from __future__ import annotations

import json

import cbor2

from _v2_sums import CORPUS, refresh
from gts.v2.budget import UINT_MAX, BudgetRefusal, WorkBudget
from gts.v2.content import ContentCapacity, read_content

P3 = CORPUS / "P3"


def _total(raw: bytes) -> int:
    budget = WorkBudget(UINT_MAX, UINT_MAX)
    read_content(raw, ContentCapacity(), budget=budget)
    return budget.spent(0)


def _stops(raw: bytes, credit: int) -> tuple[int, int]:
    outcome = read_content(raw, ContentCapacity(labelling_units=credit))
    if not isinstance(outcome, BudgetRefusal):
        raise AssertionError(f"a read at the credit {credit} does not stop")
    return outcome.resource, outcome.stage


def _with_credit(template: dict, record: str, credit: int) -> tuple[dict, str]:
    value = cbor2.loads(bytes.fromhex(record))
    # The work budget is read by the registry-2 reader, which declares version 2.
    value[1] = 2
    value[3][2] = credit
    case = json.loads(json.dumps(template))
    case["capacity"]["labelling_units"] = credit
    return case, cbor2.dumps(value, canonical=True).hex()


def _rewrite(name: str, note: str, labels: dict[str, str]) -> None:
    path = P3 / f"{name}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    template = document["cases"][-1]
    record = template["read_result"]
    raw = (P3 / template["input_file"]).read_bytes()
    total = _total(raw)
    credits = {"0": 0, "below": total - 1, "total": total, "unlimited": UINT_MAX}
    cases = []
    for key, label in labels.items():
        credit = credits[key]
        case, hex_result = _with_credit(template, record, credit)
        case["label"] = label
        if key in ("0", "below"):
            resource, stage = _stops(raw, credit)
            assert resource == 0
            del case["read_result"]
            case["read_stopped"] = cbor2.dumps([1, resource, stage]).hex()
        else:
            case["read_result"] = hex_result
        cases.append(case)
    document["note"] = note.format(total=total)
    document["cases"] = cases
    path.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", "utf-8")
    refresh([f"P3/{name}.json"])


def _rewrite_limit_cases() -> None:
    """Restate `read/labelling/limit`: its zero-credit reads stop, the others read."""
    path = CORPUS / "P7" / "read__labelling__limit.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    by_label = {case["label"]: case for case in document["cases"]}

    def find(*labels: str) -> dict:
        # The labels of the first restatement are replaced by the second when re-run.
        return next(by_label[label] for label in labels if label in by_label)

    large = find("paley13-limit-large", "paley13-credit-large")
    raw = (path.parent / large["input_file"]).read_bytes()
    total = _total(raw)
    cases = []
    for label, template, credit in (
        ("paley13-credit-zero", find("paley13-limit-zero", "paley13-credit-zero"), 0),
        ("paley13-credit-total-minus-1", large, total - 1),
        ("paley13-credit-total", large, total),
        ("paley13-credit-large", large, large["capacity"]["labelling_units"]),
        ("cube-credit-zero", find("cube-limit-zero", "cube-credit-zero"), 0),
    ):
        case, hex_result = _with_credit(template, large["read_result"], credit)
        case["label"] = label
        source = (path.parent / template["input_file"]).read_bytes()
        if credit < _total(source):
            resource, stage = _stops(source, credit)
            assert resource == 0
            case.pop("read_result", None)
            case["read_stopped"] = cbor2.dumps([1, resource, stage]).hex()
        else:
            case["read_result"] = hex_result
        cases.append(case)
    document["note"] = (
        "the work budget on labelling: the Paley graph on 13 vertices and the graph of "
        "the cube on 8 vertices, each a vertex-transitive graph of blank nodes that is "
        "not guaranteed, are read with the labelling credit 0 and stopped with the "
        "budget refusal of the labelling resource at stage 3 and no result; the "
        f"Paley graph debits {total} units in the two runs of its own fold and of the "
        "file fold: it stops at stage 4 one below that total, and at the total and at "
        "2^40 it is labelled and has a content digest"
    )
    document["cases"] = cases
    path.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", "utf-8")
    refresh(["P7/read__labelling__limit.json"])


def main() -> int:
    _rewrite_limit_cases()
    labels = {
        "0": "credit-0",
        "below": "credit-total-minus-1",
        "total": "credit-total",
        "unlimited": "credit-2-pow-64-minus-1",
    }
    _rewrite(
        "labelling-limit-guaranteed",
        "a guaranteed input whose labelling debits {total} units in its two runs: "
        "read with the labelling credit 0 and one below the total, stopped with the "
        "budget refusal of the labelling resource at stage 3 and at stage 4 and with "
        "no result, and with the total and with 2^64 - 1, each read with the same "
        "result",
        labels,
    )
    _rewrite(
        "labelling-limit-not-guaranteed",
        "the Paley graph on 13 vertices, an input that is not guaranteed and whose "
        "labelling debits {total} units: read with the labelling credit 0 and one "
        "below the total, stopped with the budget refusal of the labelling resource at "
        "stage 3 and at stage 4 and with no result, and with the total and with "
        "2^64 - 1, each labelled with the same content digest",
        labels,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
