# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The compound query evidence vectors hold the outcomes of the proposal's laws.

These are proposal vectors under vectors/v2/proposals/; the proposal is `proposed`.
This module implements the reading order, propagation, short-circuit and
composition laws
of the proposal text. It shares no code with a generator: every expected result in
cases.json is written by hand.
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

Solution = dict[str, str]


class Stop(Exception):
    """An operation that ends with a propagated or binding outcome."""

    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload)
        self.payload = payload


@dataclass
class Result:
    """A composed result.

    `decided_by` names the scans of an exact assertion. `proofs[i]` is the proof of
    `solutions[i]`: the scans whose verified rows make it a match.
    """

    kind: str
    solutions: list[Solution] = field(default_factory=list)
    undecided: list[Solution] = field(default_factory=list)
    decided_by: list[str] = field(default_factory=list)
    proofs: list[list[str]] = field(default_factory=list)


def is_variable(slot: Any) -> bool:
    return isinstance(slot, str) and slot.startswith("?")


def union(*groups: list[str]) -> list[str]:
    out: list[str] = []
    for group in groups:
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


def binding_key(binding: dict[str, Any]) -> str:
    """The binding of a scan. The snapshot identity is not part of it (section 1)."""
    return json.dumps(
        {k: v for k, v in binding.items() if k != "snapshot"}, sort_keys=True
    )


def distinct(solutions: list[Solution]) -> list[Solution]:
    seen: list[Solution] = []
    for solution in solutions:
        if solution not in seen:
            seen.append(solution)
    return seen


class Run:
    """One evaluation of a query: scans are read in the order of the operations."""

    def __init__(self, case: dict[str, Any], bindings: dict[str, Any]) -> None:
        self.scans: dict[str, Any] = case["scans"]
        self.bindings = bindings
        self.consulted: list[str] = []
        self.query_key: str | None = None

    def read(self, name: str) -> Result:
        scan = self.scans[name]
        key = binding_key(self.bindings[scan["binding"]])
        if self.query_key is None:
            self.query_key = key
        elif key != self.query_key:
            raise Stop({"kind": "unsupported", "reason": "binding"})
        if name not in self.consulted:
            self.consulted.append(name)
        result = scan["result"]
        if result["kind"] in ("failed", "unsupported"):
            raise Stop({"kind": result["kind"], "scan": name})
        rows = result.get("rows", [])
        for row in rows:
            bound_ok = all(
                is_variable(slot) or slot == term
                for slot, term in zip(scan["pattern"], row, strict=True)
            )
            assert bound_ok, f"{name}: a row differs in a bound slot of its pattern"
        solutions = [
            s for s in (match(scan["pattern"], row) for row in rows) if s is not None
        ]
        kind = "exact" if result["kind"] in COMPLETE else "incomplete"
        return Result(kind, solutions, [], [name], [[name] for _ in solutions])

    def name_for(self, pattern: list[Any]) -> str:
        names = [
            name for name, scan in self.scans.items() if scan["pattern"] == pattern
        ]
        assert len(names) == 1, f"no single scan for the inner pattern {pattern}"
        return names[0]

    def evaluate(self, expr: dict[str, Any]) -> Result:
        if "scan" in expr:
            return self.read(expr["scan"])
        if "join" in expr:
            left = self.evaluate(expr["join"][0])
            if left.kind == "exact" and not left.solutions:
                return Result("exact", [], [], left.decided_by)
            right = self.evaluate(expr["join"][1])
            if right.kind == "exact" and not right.solutions:
                return Result("exact", [], [], right.decided_by)
            merged: list[Solution] = []
            proofs: list[list[str]] = []
            for a, pa in zip(left.solutions, left.proofs, strict=True):
                for b, pb in zip(right.solutions, right.proofs, strict=True):
                    if compatible(a, b):
                        merged.append({**a, **b})
                        proofs.append(union(pa, pb))
            if left.kind == right.kind == "exact":
                decided = union(left.decided_by, right.decided_by)
                return Result("exact", merged, [], decided, proofs)
            return Result("incomplete", merged, [], [], proofs)
        for operator in ("bind_join", "exists", "not_exists"):
            if operator in expr:
                return self.correlated(operator, expr[operator])
        if "project" in expr:
            inner = self.evaluate(expr["project"])
            kept: list[Solution] = []
            kept_proofs: list[list[str]] = []
            for s, proof in zip(inner.solutions, inner.proofs, strict=True):
                projected = {name: s[name] for name in expr["vars"]}
                if expr.get("distinct", False) and projected in kept:
                    continue
                kept.append(projected)
                kept_proofs.append(proof)
            return Result(inner.kind, kept, [], inner.decided_by, kept_proofs)
        raise AssertionError(f"unknown operator {sorted(expr)}")

    def correlated(self, operator: str, spec: dict[str, Any]) -> Result:
        outer = self.evaluate(spec["outer"])
        if operator == "bind_join" and outer.kind == "exact" and not outer.solutions:
            return Result("exact", [], [], outer.decided_by)
        kept: list[Solution] = []
        kept_proofs: list[list[str]] = []
        undecided: list[Solution] = []
        decided = list(outer.decided_by)
        complete = outer.kind == "exact"
        for mu, outer_proof in zip(outer.solutions, outer.proofs, strict=True):
            inner_name = self.name_for(substitute(spec["inner"], mu))
            run = self.read(inner_name)
            witnesses = [
                (nu, proof)
                for nu, proof in zip(run.solutions, run.proofs, strict=True)
                if compatible(mu, nu)
            ]
            if operator == "bind_join":
                for nu, proof in witnesses:
                    kept.append({**mu, **nu})
                    kept_proofs.append(union(outer_proof, proof))
                if run.kind != "exact":
                    complete = False
                else:
                    decided = union(decided, [inner_name])
            elif witnesses:
                decided = union(decided, [inner_name])
                if operator == "exists":
                    kept.append(mu)
                    kept_proofs.append(union(outer_proof, witnesses[0][1]))
            elif run.kind == "exact":
                decided = union(decided, [inner_name])
                if operator == "not_exists":
                    kept.append(mu)
                    kept_proofs.append(union(outer_proof, [inner_name]))
            else:
                undecided.append(mu)
        if undecided:
            complete = False
        if complete:
            return Result("exact", kept, [], decided, kept_proofs)
        return Result("incomplete", kept, undecided, [], kept_proofs)


def canonical(solutions: list[Solution]) -> list[Solution]:
    return sorted(solutions, key=lambda s: json.dumps(s, sort_keys=True))


def witnesses(
    solutions: list[Solution], proofs: list[list[str]]
) -> list[dict[str, Any]]:
    """Observed solutions of an incomplete result, each with its proof."""
    pairs = [
        {"solution": s, "proof": p} for s, p in zip(solutions, proofs, strict=True)
    ]
    return sorted(pairs, key=lambda w: json.dumps(w, sort_keys=True))


def outcome(case: dict[str, Any], bindings: dict[str, Any]) -> dict[str, Any]:
    """The typed outcome of a case: consulted scans, and deciding scans when exact."""
    run = Run(case, bindings)
    query = case["query"]
    try:
        if "ask" in query:
            result = run.evaluate(query["ask"])
            if result.solutions:
                return {
                    "kind": "exact",
                    "value": True,
                    "decided_by": result.proofs[0],
                    "consulted": run.consulted,
                }
            if result.kind == "exact":
                return {
                    "kind": "exact",
                    "value": False,
                    "decided_by": result.decided_by,
                    "consulted": run.consulted,
                }
            return {"kind": "incomplete", "consulted": run.consulted}
        if "count" in query:
            result = run.evaluate(query["count"])
            solutions = (
                distinct(result.solutions)
                if query.get("distinct", False)
                else result.solutions
            )
            if result.kind == "exact":
                return {
                    "kind": "exact",
                    "count": len(solutions),
                    "decided_by": result.decided_by,
                    "consulted": run.consulted,
                }
            return {
                "kind": "incomplete",
                "lower_bound": len(solutions),
                "consulted": run.consulted,
            }
        result = run.evaluate(query)
    except Stop as stop:
        return {**stop.payload, "consulted": run.consulted}
    out: dict[str, Any] = {"kind": result.kind, "consulted": run.consulted}
    if result.kind == "exact":
        out["solutions"] = canonical(result.solutions)
        out["decided_by"] = result.decided_by
    else:
        out["witnesses"] = witnesses(result.solutions, result.proofs)
    if result.undecided:
        out["undecided"] = canonical(result.undecided)
    return out


VECTOR = json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda case: case["name"])
def test_case_outcome_follows_the_composition_laws(case: dict[str, Any]) -> None:
    expected = dict(case["expected"])
    if "solutions" in expected:
        expected["solutions"] = canonical(expected["solutions"])
    if "undecided" in expected:
        expected["undecided"] = canonical(expected["undecided"])
    if "witnesses" in expected:
        expected["witnesses"] = sorted(
            expected["witnesses"], key=lambda w: json.dumps(w, sort_keys=True)
        )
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


INVOCATIONS = json.loads((VECTORS / "invocations.json").read_text(encoding="utf-8"))
DISCOVERY = json.loads(
    (VECTORS.parent / "snapshot-publication" / "discovery.json").read_text(
        encoding="utf-8"
    )
)


def test_invocation_names_are_unique() -> None:
    names = [case["name"] for case in INVOCATIONS["cases"]]
    assert len(names) == len(set(names))


@pytest.mark.parametrize(
    "invocation",
    [
        c
        for c in INVOCATIONS["cases"]
        if "source_row" in c and "case" in c["source_row"]
    ],
    ids=lambda c: c["name"],
)
def test_publication_pin_is_the_discovery_file_on_disk(
    invocation: dict[str, Any],
) -> None:
    raw = (VECTORS.parent / "snapshot-publication" / "discovery.json").read_bytes()
    assert invocation["source_sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize(
    "invocation",
    [c for c in INVOCATIONS["cases"] if "transport" in c],
    ids=lambda c: c["name"],
)
def test_publication_transport_matches_its_discovery_case(
    invocation: dict[str, Any],
) -> None:
    case = DISCOVERY[invocation["source_row"]["case"]]
    transport = invocation["transport"]
    assert transport["requests"] == case["requests"]
    assert transport["ranges"] == case["ranges"]
    assert transport["manifest"] == case["manifest"]


AUTHORITY = VECTORS.parent / "snapshot-authority" / "cases.json"
AUTHORITY_ROWS = [
    c for c in INVOCATIONS["cases"] if c["source"] == "snapshot-authority/cases.json"
]


def _authority_row(auth: dict[str, Any], kind: str, label: str) -> list[Any]:
    matches = [row for row in auth[kind] if row[0] == label]
    assert len(matches) == 1, (
        f"{kind}/{label} is not a single row of the authority vectors"
    )
    return matches[0]


@pytest.mark.parametrize("invocation", AUTHORITY_ROWS, ids=lambda c: c["name"])
def test_authority_row_matches_the_source_file(invocation: dict[str, Any]) -> None:
    # A missing authority file fails here: the composed tree must carry it.
    assert AUTHORITY.is_file(), f"missing authority vectors at {AUTHORITY}"
    raw = AUTHORITY.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == invocation["source_sha256"]
    auth = json.loads(raw)["cases"]
    kind, label = invocation["row"].split("/")
    row = _authority_row(auth, kind, label)
    if kind == "derivations":
        assert invocation["inputs"] == {
            "snapshot": row[1],
            "attestation": row[2],
            "request_local_check": row[3],
        }
        assert invocation["expected"] == {
            "integrity": row[4],
            "derivation": row[5],
            "reason": row[6],
        }
    elif kind == "checkpoints":
        assert invocation["inputs"] == {
            "state": row[1],
            "selected_release": row[2],
            "records": row[3],
        }
        assert invocation["expected"] == {"freshness": row[4], "reason": row[5]}
    else:
        assert kind == "combined", kind
        assert invocation["inputs"] == {
            "derivation": f"derivations/{row[1]}",
            "checkpoint": f"checkpoints/{row[2]}",
        }
        _authority_row(auth, "derivations", row[1])
        _authority_row(auth, "checkpoints", row[2])
        assert invocation["expected"] == {
            "integrity": row[3],
            "derivation": row[4],
            "freshness": row[5],
        }
