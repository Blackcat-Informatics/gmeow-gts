# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare external key withdrawal with surviving access paths in FX-118.

Each read compares the complete P7 record and its charges. `test_v2_custody_views.py`
checks the same views in both accesses.
"""

import hmac
import json
from hashlib import sha256

import cbor2
import pytest

from _application_example import EXAMPLES, read_example, unit
from gts.v2.sealed import RecipientKey

BASE = json.loads((EXAMPLES / "custody.json").read_bytes())
CONTROLS = json.loads((EXAMPLES / "custody-controls.json").read_bytes())["cases"]
A, B = (s["external_segment_key"] for s in BASE["scopes"])


def pin(raw):
    return [[1, unit(raw)], len(raw)]


def check_scope(data, scope, pair):
    record = cbor2.dumps(["sample", scope["scope"], b"green"])
    manifest = cbor2.dumps(["inventory", 1, [pin(record), pin(record)]])
    for index, raw in enumerate((record, manifest)):
        member = pair[index]
        assert member.location.position == (2 if scope["scope"] == "A" else 5)
        assert member.location.member == index and member.state == "complete"
        assert member.bytes() == raw and member.name == (1, unit(raw))
        key = ("record", "manifest")[index]
        assert scope[key] == [[1, unit(raw).hex()], len(raw)]
        assert raw not in data and unit(raw) not in data


def check_access(data, view, name, b, *, a=None, recipients=(), backup=False):
    assert len(data) == view["length"] and sha256(data).hexdigest() == view["sha256"]
    assert b"green" not in data
    opened = ("both", [b] if a is None else [a, b], recipients)
    steps = [("b_only", [b], ()), opened]
    if backup:
        steps.insert(0, opened)
    for held, keys, readers in steps:
        result = read_example(data, keys, f"{name}/{held}", readers)
        (segment,) = result.wire.segments
        assert segment.frames[-1].envelope.identifier.hex() == view["commit"]
        expected = BASE["cases"][int(held == "b_only")]
        assert (
            result.visibility.unopened_sealed
            == result.coverage.left_out
            == expected["unopened_sealed"]
        )
        assert result.opaque_reasons == {
            (0, p): expected["opaque_reason"] for p in expected["opaque_items"]
        }
        if held == "b_only":
            (finding,) = result.findings
            assert {
                k: getattr(finding, k) for k in ("code", "position", "count", "reason")
            } == expected["finding"]
        else:
            assert not result.findings
        members = result.blob_segments[0].declarations
        scopes = [s for s in BASE["scopes"] if s["scope"] in expected["readable"]]
        assert len(members) == 2 * len(scopes)
        for i, scope in enumerate(scopes):
            check_scope(data, scope, members[2 * i : 2 * i + 2])


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("original", "original"),
        ("predecessor", "predecessor"),
        ("checkpoint", "original"),
        ("restored", "predecessor"),
    ],
)
def test_withdrawal_and_backup(name, source):
    """Withdraw key A from each view, then restore it from a surviving backup."""
    views = BASE["views"]
    data = (EXAMPLES / BASE["input_file"]).read_bytes()
    assert len(data) == views["original"]["length"]
    assert name == source or views[name] == source
    assert A[0] != B[0] and A[1] != B[1]
    view = views[source]
    check_access(
        data[: view["length"]], view, f"custody.json/{source}", B, a=A, backup=True
    )


@pytest.mark.parametrize("case", CONTROLS, ids=lambda case: case["path"])
def test_surviving_access(case):
    data = (EXAMPLES / case["input_file"]).read_bytes()
    b, retained = case["b_key"], case["retained"]
    name = f"custody-controls.json/{case['path']}"
    if case["path"] == "wrap":
        suite, identifier, seed = retained["recipient"]
        key = RecipientKey(suite, bytes.fromhex(identifier), bytes.fromhex(seed))
        check_access(data, case, name, b, recipients=(key,))
        return
    if case["path"] == "derived":

        def derive(scope):
            message = cbor2.dumps(["example.custody", 1, scope])
            return hmac.digest(bytes.fromhex(retained["root"]), message, "sha256").hex()

        assert derive("B") == b[1]
        secret = derive("A")
    else:
        assert case["path"] == "shared"
        secret = b[1]
    check_access(data, case, name, b, a=(retained["a_id"], secret))
