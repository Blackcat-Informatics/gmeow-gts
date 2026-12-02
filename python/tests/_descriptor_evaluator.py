# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The scoped descriptor evaluator of P10 section 4.7 and section 8.6, for the tests."""

from __future__ import annotations

from typing import Any

# P10 section 8.6 defines kinds 1 and 2. Kinds 3 and 4 are reserved, so a reader
# treats every revision of them as unsupported unless a case models an extension.
KNOWN_REVISIONS = {1: {1}, 2: {1}}
CLASSES = {"pattern_scan": 1, "label_lookup": 2, "text_search": 3, "count": 4, "ask": 6}


def _state(
    descriptor: dict[str, Any],
    snapshot: dict[str, Any],
    bindings: dict[str, Any],
    extension: set[tuple[int, int]],
) -> str:
    """QS-14: classify one descriptor before any use."""
    kind, revision = descriptor["kind"], descriptor["revision"]
    if (kind, revision) not in extension and revision not in KNOWN_REVISIONS.get(
        kind, set()
    ):
        return "unsupported"
    if descriptor["payload"] != "ok":
        return "payload"
    # QS-13: an unknown binding is a mismatch.
    if bindings.get(descriptor["binding"]) != snapshot:
        return "binding"
    return "accepted"


def evaluate(case: dict[str, Any], bindings: dict[str, Any]) -> dict[str, Any]:
    """Apply QS-14 to QS-15 to one case."""
    snapshot = bindings[case["binding"]]
    invocation = case["invocation"]  # core_only, accelerator or required
    if invocation == "core_only":
        # QS-14: a core-only invocation consults no descriptor and reports no finding.
        case = {**case, "descriptors": [], "card": None}
    if invocation == "required" and case.get("discovery") == "withheld":
        # QS-14: a withheld page of the required discovery is a deciding extent.
        return _result("incomplete", None, None, [], {"withheld"})
    if invocation == "required" and case.get("discovery") == "unavailable":
        # QS-11, QS-14: discovery needs a certificate or a local verification.
        return _result("incomplete", None, None, [], {"certification"})
    extension = {tuple(pair) for pair in case.get("extension", [])}
    descriptors = list(case["descriptors"])
    findings: set[str] = set()
    card = case.get("card")
    if card is not None:
        # QS-13: a card contributes only when it describes this binding.
        if bindings[card["binding"]] == snapshot:
            descriptors += card["descriptors"]
        else:
            findings.add("binding")
    disabled = set(case["disabled"])
    live = [d for d in descriptors if d["id"] not in disabled]
    if invocation == "accelerator":
        # QS-14: an accelerator ignores required descriptors, silently.
        live = [d for d in live if d["requirement"] != 1]
    accepted: list[dict[str, Any]] = []
    query = CLASSES[case["query"]["class"]]
    for descriptor in live:
        if descriptor.get("withheld"):
            # QS-14: a withheld deciding extent decides a required invocation as
            # incomplete. An accelerator falls back to the core scan.
            findings.add("withheld")
            if (
                invocation == "required"
                and descriptor["requirement"] == 1
                and query in descriptor["serves"]
            ):
                return _result("incomplete", None, None, [], findings)
            continue
        state = _state(descriptor, snapshot, bindings, extension)
        if state != "accepted":
            findings.add(state)
            continue
        accepted.append(descriptor)
        # QS-15: exclusion and witnesses count only when verified or attested.
        trusted = descriptor["verified"] or descriptor["attested"]
        if descriptor["coverage"] == 1 and not trusted:
            findings.add("unverified")
        if descriptor["witnesses"] and not trusted:
            findings.add("unverified")
    # QS-14: an unavailable required descriptor blocks only the classes it serves.
    for descriptor in live:
        if (
            invocation == "required"
            and descriptor["requirement"] == 1
            and query in descriptor["serves"]
        ):
            if descriptor not in accepted:
                return _result("unsupported", None, None, [], findings)
    serving = [d for d in accepted if query in d["serves"]]
    trusted_serving = [d for d in serving if d["verified"] or d["attested"]]
    core_rows = sorted(case["core_rows"])
    complete = case["core"] == "complete"
    if query == 6:
        # QS-15: a verified covering exclusion decides absence; witnesses do not.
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
        # QS-15: candidates verify against the core scan; they never add or remove rows.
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
    if outcome == "exact" and (rows == [] or value is False):
        outcome = "absent"  # QS-9: verified nonmembership is `absent`
    return {
        "outcome": outcome,
        "value": value,
        "rows": rows,
        "used": sorted(used),
        "findings": sorted(findings),
        "lower_bound": lower,
        "upper_bound": upper,
    }
