# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare native P10 answers and certifier grants for FX-119.

The private input is available to this comparison harness. Neither this
calculation nor the signature verifies an external proof.
"""

import json
from hashlib import sha256

import cbor2
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from _application_example import EXAMPLES
from test_snapshot_query_evidence import VECTOR, outcome

INPUT = json.loads((EXAMPLES / "private-query.json").read_bytes())
CASES = INPUT["cases"]
NOW = INPUT["evaluation_time"]
CERTIFIER = Ed25519PublicKey.from_public_bytes(
    bytes.fromhex(INPUT["certifier_ed25519"])
)


def statement(case):
    values = case["public_statement"].copy()
    for i in (4, 9):
        values[i] = bytes.fromhex(values[i])
        assert len(values[i]) == 32
    return values


def binding(case):
    values = case["private_input"]["binding"].copy()
    for i in (0, 4, 6):
        values[i] = bytes.fromhex(values[i])
        assert len(values[i]) == 32
    return values


def commitment(case, inputs):
    opening = bytes.fromhex(case["private_input"]["opening"])
    assert len(opening) == 32
    return sha256(cbor2.dumps(["example.p10.binding", 1, opening, inputs])).digest()


def check_grant(public, signature, *, now, authorized, consumed):
    grant = ["example.p10.grant", 1, *public[4:6], *public[7:]]
    encoded = cbor2.dumps(grant)
    assert len(encoded) + len(cbor2.dumps(public)) <= 65536
    CERTIFIER.verify(signature, encoded)
    if not authorized or now >= public[10] or public[9] in consumed:
        raise PermissionError("grant unavailable")


def native(case, query, left, right):
    coverage = left[7]
    # The composition harness compares bindings as JSON.
    left = cbor2.dumps(left).hex()
    right = cbor2.dumps(right).hex()
    if query == ["ask", "knows"]:
        scan = next(c for c in VECTOR["cases"] if c["name"] == case["name"])
        evidence = scan["scans"]["knows"]["result"]
        assert coverage == [
            "knows",
            "prefix" if evidence.get("missing") else "complete",
        ]
        assert len(evidence.get("rows", [])) <= 4
        result = outcome(scan, {"visible": {"binding": left}})
        return (
            ["exact", result["value"]] if result["kind"] == "exact" else ["incomplete"]
        )

    if query not in (
        ["count", kind, ["project", "?x", ["join", "L", "R"]]]
        for kind in ("bag", "distinct")
    ):
        return ["unsupported"]
    data = INPUT["join_inputs"]
    assert coverage[:3] == ["L", "complete", "R"] and coverage[3] in (
        "prefix",
        "complete",
    )
    scans = {}
    for name in ("L", "R"):
        rows = data[name].copy()
        partial = name == "R" and coverage[3] == "prefix"
        if partial:
            rows.remove(data["withheld"])
        predicate = f"<urn:example:{name}>"
        scans[name] = {
            "binding": name,
            "pattern": ["?x", predicate, "?" + name.lower(), None],
            "result": {
                "kind": "incomplete" if partial else "exact",
                "rows": [
                    [f"<urn:example:{s}>", predicate, f"<urn:example:{o}>", None]
                    for s, o in rows
                ],
            },
        }
    assert sum(len(s["result"]["rows"]) for s in scans.values()) <= 4
    join = {"join": [{"scan": "L"}, {"scan": "R"}]}
    request = {
        "count": {"project": join, "vars": ["?x"]},
        "distinct": query[1] == "distinct",
    }
    result = outcome(
        {"scans": scans, "query": request},
        {"L": {"binding": left}, "R": {"binding": right}},
    )
    if result["kind"] == "unsupported":
        assert "solutions" not in result and "count" not in result
        return ["unsupported", result["reason"]]
    if result["kind"] == "exact":
        return ["exact", result["count"]]
    return ["lower-bound", result["lower_bound"]]


def test_private_inputs():
    raw = (EXAMPLES / INPUT["native_input"]).read_bytes()
    assert sha256(raw).hexdigest() == INPUT["native_sha256"]
    assert json.loads(raw) == VECTOR
    assert len({c["private_input"]["opening"] for c in CASES}) == len(CASES) == 7
    assert len({statement(c)[9] for c in CASES}) == len(CASES)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_native_answer_and_grant(case):
    inputs, public = binding(case), statement(case)
    assert public[:4] == ["example.p10.answer", 1, "example-suite", "example-vk"]
    assert public[7:9] == ["eligibility", inputs[3]]
    assert public[4] == commitment(case, inputs)
    original = native(case, public[5], inputs, inputs)
    assert cbor2.dumps(original) == cbor2.dumps(public[6])
    signature = bytes.fromhex(case["grant_signature"])
    check_grant(public, signature, now=NOW, authorized=True, consumed=set())
    # A valid grant alone cannot establish an answer. The result is outside it.
    changed = public.copy()
    changed[6] = ["exact", 99]
    check_grant(changed, signature, now=NOW, authorized=True, consumed=set())
    assert changed[6] != original
    for index, replacement in (
        (4, bytes(32)),
        (5, ["other"]),
        (9, bytes(32)),
        (10, NOW),
    ):
        changed = public.copy()
        changed[index] = replacement
        with pytest.raises(InvalidSignature):
            check_grant(changed, signature, now=NOW, authorized=True, consumed=set())
    for now, authorized, used in (
        (NOW, False, set()),
        (public[10], True, set()),
        (NOW, True, {public[9]}),
    ):
        with pytest.raises(PermissionError):
            check_grant(
                public, signature, now=now, authorized=authorized, consumed=used
            )


def test_incompatible_scans_and_scope():
    case = next(c for c in CASES if c["name"] == "join-bag")
    inputs, public = binding(case), statement(case)
    assert native(case, ["unsupported-operation"], inputs, inputs) == ["unsupported"]
    for index, replacement in (
        (0, bytes(32)),
        (1, 2),
        (3, "other"),
        (4, bytes(32)),
        (5, "other"),
    ):
        changed = inputs.copy()
        changed[index] = replacement
        assert commitment(case, changed) != public[4]
        assert native(case, public[5], inputs, changed) == ["unsupported", "binding"]
