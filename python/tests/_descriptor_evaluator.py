# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The scoped descriptor evaluator of GIP-snapshot-descriptors.md, for the tests."""

from __future__ import annotations

from typing import Any

KNOWN_KINDS = {1, 2, 3, 4, 5}
KNOWN_REVISIONS = {1: {1}, 2: {1}, 3: {1}, 4: {1}}
CLASSES = {"pattern_scan": 1, "label_lookup": 2, "text_search": 3, "count": 4, "ask": 6}


def _state(
    descriptor: dict[str, Any], snapshot: dict[str, Any], bindings: dict[str, Any]
) -> str:
    """QM-2 and QM-6: classify one descriptor before any use."""
    if descriptor["kind"] not in KNOWN_KINDS:
        return "unknown"
    if descriptor["revision"] not in KNOWN_REVISIONS[descriptor["kind"]]:
        return "unsupported"
    if descriptor["payload"] != "ok":
        return "payload"
    if bindings[descriptor["binding"]] != snapshot:
        return "binding"
    return "accepted"


def evaluate(case: dict[str, Any], bindings: dict[str, Any]) -> dict[str, Any]:
    """Apply QM-2 to QM-C2 to one case."""
    snapshot = bindings[case["binding"]]
    descriptors = list(case["descriptors"])
    findings: set[str] = set()
    card = case.get("card")
    if card is not None:
        # QM-7: a card contributes only when it describes this binding.
        if bindings[card["binding"]] == snapshot:
            descriptors += card["descriptors"]
        else:
            findings.add("binding")
    disabled = set(case["disabled"])
    live = [d for d in descriptors if d["id"] not in disabled]
    accepted: list[dict[str, Any]] = []
    for descriptor in live:
        state = _state(descriptor, snapshot, bindings)
        if state != "accepted":
            findings.add(state)
            continue
        accepted.append(descriptor)
        # QM-4: exclusion and witnesses count only when verified or attested.
        trusted = descriptor["verified"] or descriptor["attested"]
        if descriptor["coverage"] == 1 and not trusted:
            findings.add("unverified")
        if descriptor["witnesses"] and not trusted:
            findings.add("unverified")
    query = CLASSES[case["query"]["class"]]
    # QM-3: an unavailable required descriptor blocks only the classes it serves.
    for descriptor in live:
        if descriptor["requirement"] == 1 and query in descriptor["serves"]:
            if descriptor not in accepted:
                return _result("unsupported", None, None, [], findings)
    serving = [d for d in accepted if query in d["serves"]]
    trusted_serving = [d for d in serving if d["verified"] or d["attested"]]
    core_rows = sorted(case["core_rows"])
    complete = case["core"] == "complete"
    if query == 6:
        # QM-C2: verified witnesses and verified covering exclusions decide existence.
        witnessed = [d["id"] for d in trusted_serving if d["witnesses"]]
        if witnessed:
            return _result("exact", None, True, witnessed, findings)
        covering = [
            d["id"] for d in trusted_serving if d["covers_query"] and d["coverage"] == 1
        ]
        if covering:
            return _result("exact", None, False, covering, findings)
        if complete:
            return _result("exact", None, bool(core_rows), [], findings)
        return _result("incomplete", None, None, [], findings)
    if query == 4 and not complete:
        bounds = [d["bound"] for d in trusted_serving if d["coverage"] == 4]
        return _result(
            "incomplete",
            None,
            None,
            [],
            findings,
            lower=len(core_rows),
            upper=min(bounds) if bounds else None,
        )
    if complete:
        # QM-4a: candidates verify against the core scan; they never add or remove rows.
        used = sorted(d["id"] for d in trusted_serving if d["candidates"])
        return _result("exact", core_rows, None, used, findings)
    return _result("incomplete", core_rows, None, [], findings)


def _result(
    outcome: str,
    rows: list[str] | None,
    value: bool | None,
    used: list[str],
    findings: set[str],
    lower: int | None = None,
    upper: int | None = None,
) -> dict[str, Any]:
    return {
        "outcome": outcome,
        "value": value,
        "rows": rows,
        "used": sorted(used),
        "findings": sorted(findings),
        "lower_bound": lower,
        "upper_bound": upper,
    }
