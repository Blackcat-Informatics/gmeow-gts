# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare external key withdrawal with surviving access paths in FX-118."""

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


def check_access(data, view, b, *, a=None, recipients=(), backup=False):
    assert len(data) == view["length"] and sha256(data).hexdigest() == view["sha256"]
    assert b"green" not in data
    opened = (False, [b] if a is None else [a, b], recipients)
    steps = [(True, [b], ()), opened]
    if backup:
        steps.insert(0, opened)
    for restricted, held, readers in steps:
        result = read_example(
            data, held, view["b_only" if restricted else "both"], readers
        )
        (segment,) = result.wire.segments
        assert segment.frames[-1].envelope.identifier.hex() == view["commit"]
        case = BASE["cases"][int(restricted)]
        assert (
            result.visibility.unopened_sealed
            == result.coverage.left_out
            == case["unopened_sealed"]
        )
        assert result.opaque_reasons == {
            (0, p): case["opaque_reason"] for p in case["opaque_items"]
        }
        if restricted:
            (finding,) = result.findings
            assert {
                k: getattr(finding, k) for k in ("code", "position", "count", "reason")
            } == case["finding"]
        else:
            assert not result.findings
        members = result.blob_segments[0].declarations
        scopes = [s for s in BASE["scopes"] if s["scope"] in case["readable"]]
        assert len(members) == 2 * len(scopes)
        for i, scope in enumerate(scopes):
            check_scope(data, scope, members[2 * i : 2 * i + 2])


@pytest.mark.parametrize("name", ["original", "predecessor", "checkpoint", "restored"])
def test_withdrawal_and_backup(name):
    views = BASE["views"]
    data = (EXAMPLES / BASE["input_file"]).read_bytes()
    assert len(data) == views["original"]["length"]
    view = views[name]
    if name in ("checkpoint", "restored"):
        assert view == {"checkpoint": "original", "restored": "predecessor"}[name]
        view = views[view]
    assert A[0] != B[0] and A[1] != B[1]
    check_access(data[: view["length"]], view, B, a=A, backup=True)


@pytest.mark.parametrize("case", CONTROLS, ids=lambda case: case["path"])
def test_surviving_access(case):
    data = (EXAMPLES / case["input_file"]).read_bytes()
    b, retained = case["b_key"], case["retained"]
    if case["path"] == "wrap":
        suite, identifier, seed = retained["recipient"]
        key = RecipientKey(suite, bytes.fromhex(identifier), bytes.fromhex(seed))
        check_access(data, case, b, recipients=(key,))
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
    check_access(data, case, b, a=(retained["a_id"], secret))
