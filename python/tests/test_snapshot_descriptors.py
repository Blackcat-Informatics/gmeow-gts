# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Evaluate the logical descriptor cases against GIP-snapshot-descriptors.md."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "vectors"
    / "v2"
    / "proposals"
    / "snapshot-descriptors"
)
DOC = json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))
KINDS = {1, 2, 3, 4, 5}
CLASSES = {"pattern_scan": 1, "label_lookup": 2, "text_search": 3, "count": 4}


def evaluate(case: dict[str, Any], bindings: dict[str, Any]) -> dict[str, Any]:
    """Apply QM-2 to QM-7 to one case and return its outcome."""
    snapshot = bindings[case["binding"]]
    descriptors = list(case["descriptors"])
    findings: set[str] = set()
    card = case.get("card")
    if card is not None:
        # QM-7: a card contributes only when it describes this snapshot.
        if bindings[card["binding"]] == snapshot:
            descriptors += card["descriptors"]
        else:
            findings.add("binding")
    disabled = set(case["disabled"])
    status: dict[str, str] = {}
    accepted: list[dict[str, Any]] = []
    for descriptor in descriptors:
        if descriptor["id"] in disabled:
            continue
        if descriptor["kind"] not in KINDS:
            state = "unknown"
        elif descriptor["payload"] != "ok":
            state = "payload"
        elif bindings[descriptor["binding"]] != snapshot:
            state = "binding"
        else:
            state = "accepted"
        status[descriptor["id"]] = state
        if state == "accepted":
            accepted.append(descriptor)
        else:
            findings.add(state)
    query = CLASSES[case["query"]["class"]]
    # QM-3: an unavailable required descriptor blocks only the classes it serves.
    for descriptor in descriptors:
        if descriptor["id"] in disabled:
            continue
        if (
            descriptor["requirement"] == 1
            and query in descriptor["serves"]
            and status[descriptor["id"]] != "accepted"
        ):
            return _result("unsupported", None, [], findings)
    serving = [d for d in accepted if query in d["serves"]]
    core_rows = sorted(case["core_rows"])
    if case["core"] == "complete":
        # QM-4: candidates are verified against the core scan; they never add or
        # remove a row.
        used = sorted(d["id"] for d in serving if d["candidates"])
        return _result("exact", core_rows, used, findings)
    # QM-5 and QM-C2: a partial core scan is never exact; a certified bound is
    # reported.
    if query == 4:
        bounds = [d["bound"] for d in serving if d["coverage"] == 4]
        return _result(
            "incomplete",
            None,
            [],
            findings,
            lower=len(core_rows),
            upper=min(bounds) if bounds else None,
        )
    return _result("incomplete", core_rows, [], findings)


def _result(
    outcome: str,
    rows: list[str] | None,
    used: list[str],
    findings: set[str],
    lower: int | None = None,
    upper: int | None = None,
) -> dict[str, Any]:
    return {
        "outcome": outcome,
        "rows": rows,
        "used": used,
        "findings": sorted(findings),
        "lower_bound": lower,
        "upper_bound": upper,
    }


@pytest.mark.parametrize("case", DOC["cases"], ids=lambda c: c["name"])
def test_case_follows_the_descriptor_requirements(case: dict[str, Any]) -> None:
    assert evaluate(case, DOC["bindings"]) == case["expected"]


@pytest.mark.parametrize(
    "case",
    [c for c in DOC["cases"] if "compare_with" in c],
    ids=lambda c: c["name"],
)
def test_accelerator_does_not_change_the_result(case: dict[str, Any]) -> None:
    # QM-C1 and QM-C2: the disabled and enabled runs agree on the outcome and on
    # exact rows.
    other = next(c for c in DOC["cases"] if c["name"] == case["compare_with"])
    left = evaluate(case, DOC["bindings"])
    right = evaluate(other, DOC["bindings"])
    assert left["outcome"] == right["outcome"]
    if left["outcome"] == "exact":
        assert left["rows"] == right["rows"]


def test_case_names_are_unique() -> None:
    names = [case["name"] for case in DOC["cases"]]
    assert len(names) == len(set(names))


def test_checksums_cover_every_vector_file() -> None:
    listed: dict[str, str] = {}
    for line in (VECTORS / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    present = sorted(p.name for p in VECTORS.iterdir() if p.name != "SHA256SUMS")
    assert sorted(listed) == present
    for name, digest in listed.items():
        assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == digest
