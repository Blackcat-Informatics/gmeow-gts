# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Evaluate the logical descriptor cases against P10 section 4.7 and section 8.6."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from _descriptor_evaluator import evaluate  # noqa: E402

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "vectors"
    / "v2"
    / "P10"
    / "snapshot-descriptors"
)
DOC = json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DOC["cases"], ids=lambda c: c["name"])
def test_case_follows_the_descriptor_requirements(case: dict[str, Any]) -> None:
    assert evaluate(case, DOC["bindings"]) == case["expected"]


@pytest.mark.parametrize(
    "case",
    [c for c in DOC["cases"] if "compare_with" in c],
    ids=lambda c: c["name"],
)
def test_accelerator_does_not_change_the_result(case: dict[str, Any]) -> None:
    # QS-14 and QS-15: enabled and disabled runs agree on the outcome and on
    # exact results.
    other = next(c for c in DOC["cases"] if c["name"] == case["compare_with"])
    left = evaluate(case, DOC["bindings"])
    right = evaluate(other, DOC["bindings"])
    assert left["outcome"] == right["outcome"]
    # QS-14: any two decided results (`exact` or `absent`) are equal.
    if {left["outcome"], right["outcome"]} <= {"exact", "absent"}:
        assert (left["rows"], left["value"]) == (right["rows"], right["value"])


def test_case_names_are_unique() -> None:
    names = [case["name"] for case in DOC["cases"]]
    assert len(names) == len(set(names))


def test_checksums_cover_every_vector_file() -> None:
    listed: dict[str, str] = {}
    for line in (VECTORS / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    present = sorted(
        p.relative_to(VECTORS).as_posix()
        for p in VECTORS.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS"
    )
    assert sorted(listed) == present
    for name, digest in listed.items():
        assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == digest
