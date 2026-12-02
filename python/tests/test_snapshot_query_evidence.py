# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The compound query evidence vectors hold the outcomes of the proposal's laws.

These are proposal vectors under vectors/v2/proposals/; the proposal is `proposed`.
This module implements the composition laws from the proposal text. It shares no code
with a generator: every expected result in cases.json is written by hand.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "vectors"
    / "v2"
    / "proposals"
    / "snapshot-query-evidence"
)
COMPLETE = ("exact", "absent")
PROPAGATED = ("failed", "unsupported")

Solution = dict[str, str]


@dataclass
class Result:
    """A compound result: exact or incomplete, or a propagated kind."""

    kind: str
    solutions: list[Solution] = field(default_factory=list)
    undecided: list[Solution] = field(default_factory=list)
    decided_by: list[str] = field(default_factory=list)


def is_variable(slot: Any) -> bool:
    return isinstance(slot, str) and slot.startswith("?")


def union(*names: list[str]) -> list[str]:
    out: list[str] = []
    for group in names:
        for name in group:
            if name not in out:
                out.append(name)
    return out


def match(pattern: list[Any], row: list[Any]) -> Solution | None:
    """Match one row against a pattern (proposal section 2)."""
    solution: Solution = {}
    for index, (slot, term) in enumerate(zip(pattern, row, strict=True)):
        if is_variable(slot):
            if index == 3 and term is None:
                return None  # a graph variable ranges over named graphs only
            if slot in solution and solution[slot] != term:
                return None
            solution[slot] = term
        elif slot != term:
            return None
    return solution


def compatible(left: Solution, right: Solution) -> bool:
    return all(left[name] == right[name] for name in left.keys() & right.keys())


def substitute(pattern: list[Any], solution: Solution) -> list[Any]:
    return [solution.get(slot, slot) if is_variable(slot) else slot for slot in pattern]


class Case:
    def __init__(self, case: dict[str, Any], bindings: dict[str, Any]) -> None:
        self.scans: dict[str, Any] = case["scans"]
        self.bindings = bindings

    def scan_named(self, name: str) -> Result:
        scan = self.scans[name]
        result = scan["result"]
        rows = result.get("rows", [])
        for row in rows:
            bound = zip(scan["pattern"], row, strict=True)
            assert all(is_variable(slot) or slot == term for slot, term in bound), (
                f"{name}: a row does not match the bound slots of its pattern"
            )
        solutions = [
            s for s in (match(scan["pattern"], row) for row in rows) if s is not None
        ]
        kind = "exact" if result["kind"] in COMPLETE else "incomplete"
        return Result(kind, solutions, [], [name])

    def scan_for(self, pattern: list[Any]) -> Result:
        names = [
            name for name, scan in self.scans.items() if scan["pattern"] == pattern
        ]
        assert len(names) == 1, f"no single scan for the inner pattern {pattern}"
        return self.scan_named(names[0])

    def evaluate(self, expr: dict[str, Any]) -> Result:
        if "scan" in expr:
            return self.scan_named(expr["scan"])
        if "join" in expr:
            return self.join(*(self.evaluate(side) for side in expr["join"]))
        for operator in ("bind_join", "exists", "not_exists"):
            if operator in expr:
                spec = expr[operator]
                return self.correlated(
                    operator, self.evaluate(spec["outer"]), spec["inner"]
                )
        if "project" in expr:
            inner = self.evaluate(expr["project"])
            kept = [{name: s[name] for name in expr["vars"]} for s in inner.solutions]
            if expr.get("distinct", False):
                kept = distinct(kept)
            return Result(inner.kind, kept, [], inner.decided_by)
        raise AssertionError(f"unknown operator {sorted(expr)}")

    def join(self, left: Result, right: Result) -> Result:
        for side in (left, right):
            if side.kind == "exact" and not side.solutions:
                return Result("exact", [], [], side.decided_by)
        merged = [
            {**a, **b}
            for a in left.solutions
            for b in right.solutions
            if compatible(a, b)
        ]
        kind = "exact" if left.kind == right.kind == "exact" else "incomplete"
        return Result(kind, merged, [], union(left.decided_by, right.decided_by))

    def correlated(self, operator: str, outer: Result, inner: list[Any]) -> Result:
        if operator == "bind_join" and outer.kind == "exact" and not outer.solutions:
            return Result("exact", [], [], outer.decided_by)
        kept: list[Solution] = []
        undecided: list[Solution] = []
        decided_by = list(outer.decided_by)
        complete = outer.kind == "exact"
        for mu in outer.solutions:
            run = self.scan_for(substitute(inner, mu))
            decided_by = union(decided_by, run.decided_by)
            witnesses = [nu for nu in run.solutions if compatible(mu, nu)]
            empty_and_complete = run.kind == "exact" and not witnesses
            if operator == "bind_join":
                kept.extend({**mu, **nu} for nu in witnesses)
                complete = complete and run.kind == "exact"
            elif witnesses:
                if operator == "exists":
                    kept.append(mu)
            elif empty_and_complete:
                if operator == "not_exists":
                    kept.append(mu)
            else:
                undecided.append(mu)
        if undecided:
            complete = False
        return Result(
            "exact" if complete else "incomplete", kept, undecided, decided_by
        )


def distinct(solutions: list[Solution]) -> list[Solution]:
    seen: list[Solution] = []
    for solution in solutions:
        if solution not in seen:
            seen.append(solution)
    return seen


def canonical(solutions: list[Solution]) -> list[Solution]:
    return sorted(solutions, key=lambda s: json.dumps(s, sort_keys=True))


def propagated(case: Case) -> dict[str, Any] | None:
    """Apply QE-1 and the propagation rule before any law of section 3."""
    keys = set()
    for scan in case.scans.values():
        binding = dict(case.bindings[scan["binding"]])
        binding.pop("snapshot", None)
        keys.add(json.dumps(binding, sort_keys=True))
    if len(keys) > 1:
        return {"kind": "unsupported", "reason": "binding"}
    for kind in PROPAGATED:
        for name, scan in case.scans.items():
            if scan["result"]["kind"] == kind:
                return {"kind": kind, "scan": name}
    return None


def outcome(case_json: dict[str, Any], bindings: dict[str, Any]) -> dict[str, Any]:
    case = Case(case_json, bindings)
    early = propagated(case)
    if early is not None:
        return early
    query = case_json["query"]
    if "ask" in query:
        result = case.evaluate(query["ask"])
        if result.solutions:
            return {"kind": "exact", "value": True, "decided_by": result.decided_by}
        if result.kind == "exact":
            return {"kind": "exact", "value": False, "decided_by": result.decided_by}
        return {"kind": "incomplete", "decided_by": result.decided_by}
    if "count" in query:
        result = case.evaluate(query["count"])
        solutions = result.solutions
        if query.get("distinct", False):
            solutions = distinct(solutions)
        key = "count" if result.kind == "exact" else "lower_bound"
        return {
            "kind": result.kind,
            key: len(solutions),
            "decided_by": result.decided_by,
        }
    result = case.evaluate(query)
    out: dict[str, Any] = {
        "kind": result.kind,
        "solutions": canonical(result.solutions),
        "decided_by": result.decided_by,
    }
    if result.undecided:
        out["undecided"] = canonical(result.undecided)
    return out


def load_cases() -> dict[str, Any]:
    return json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))


VECTOR = load_cases()


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda case: case["name"])
def test_case_outcome_follows_the_composition_laws(case: dict[str, Any]) -> None:
    expected = dict(case["expected"])
    if "solutions" in expected:
        expected["solutions"] = canonical(expected["solutions"])
    if "undecided" in expected:
        expected["undecided"] = canonical(expected["undecided"])
    assert outcome(case, VECTOR["bindings"]) == expected


def test_case_names_are_unique() -> None:
    names = [case["name"] for case in VECTOR["cases"]]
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
