# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the frozen QSA cases with the P3/P5/P6 readers and QS-6 construction."""

import importlib
import json
from collections import defaultdict
from pathlib import Path

import cbor2
import pytest

from gts.v2.content import read_content
from gts.v2.frame import decode_frame
from gts.v2.header import decode_header
from gts.v2.rebuild import unit_digest
from gts.v2.signatures import (
    HeldKey,
    SignatureVerifier,
    key_identifier,
    signature_message,
)

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "vectors/v2/proposals/snapshot-authority"
V = json.loads((CASES / "cases.json").read_bytes())
HISTORY = bytes.fromhex(V["history"])
KEYS = {
    role: HeldKey(key_identifier(1, bytes.fromhex(raw)), 1, bytes.fromhex(raw))
    for role, raw in V["public_keys"].items()
}
TRUST = SignatureVerifier(
    held_keys=KEYS.values(), trusted_keys=[k.key_id for k in KEYS.values()]
)


@pytest.fixture(scope="module")
def source():
    with pytest.MonkeyPatch.context() as paths:
        paths.syspath_prepend(str(ROOT / "python/scripts"))
        baseline = importlib.import_module("gen_snapshot_vectors")
    return baseline, baseline.read_source((CASES / V["source_file"]).read_bytes())


@pytest.fixture(scope="module")
def statements():
    """Require exact committed, authenticated segments before using their claims."""
    opened = {}
    for name, row in V["envelopes"].items():
        raw = bytes.fromhex(row["signed_segment"])
        assert len(raw) <= V["capacity"]["carrier_bytes"]
        opener = decode_header(raw)
        assert raw[: opener.next_offset] == cbor2.dumps([1, 2, 1, 1, [1], [1], [1]])
        blob = decode_frame(raw, opener.next_offset)
        commit = decode_frame(raw, blob.next_offset)
        assert commit.next_offset == len(raw)
        assert (blob.frame_type, commit.frame_type) == (9, 14)
        assert blob.signatures == () and blob.storage is None and commit.storage is None
        payload = bytes(blob.stored_payload)
        assert bytes(blob.content) == cbor2.dumps([unit_digest(payload), [1]])
        assert payload.hex() == row["statement"]
        record = cbor2.loads(payload)
        assert cbor2.dumps(record) == payload
        (sig,) = commit.signatures
        assert sig.key_id == record[2] == KEYS[row["key"]].key_id
        assert (
            signature_message(
                sig.algorithm, sig.key_id, opener.identifier, commit.identifier
            ).hex()
            == row["p6_message"]
        )
        read = read_content(raw, verifier=TRUST)
        assert not read.findings and read.last_commits == {0: 2}
        (authentication,) = read.authentication
        assert authentication.authenticated_positions == {1, 2}
        opened[name] = record
    return opened


def derivation(row, statements, source):
    _, name, envelope, local, *_ = row
    item = V["snapshots"][name]
    if item["file"] is None:
        return "unavailable", "unestablished", "manifest_unavailable"
    raw = (CASES / V["snapshot_directory"] / item["file"]).read_bytes()
    baseline, state = source
    start, length = baseline.parse_trailer(raw[-33:], len(raw))
    manifest = raw[start : start + length]
    assert len(manifest) <= V["capacity"]["manifest_bytes"]
    pin = bytes.fromhex(item["pin"])
    if unit_digest(manifest) != pin:
        return "mismatch", "unestablished", "manifest_identity"
    m = cbor2.loads(manifest)
    assert m[:5] == [1, 1, [1, state.state], [1, 1], [1]] and m[8][0][0] == 1
    if local:
        rebuilt = baseline.build_snapshot(state, *m[7]).manifest.identity
        if rebuilt == pin:
            return "verified", "rebuilt", "local_construction"
        return "verified", "contradicted", "rebuild_mismatch"
    if envelope is None:
        return "verified", "unestablished", "no_attestation"
    record = statements[envelope]
    expected = [
        "gts2 snapshot derivation",
        1,
        record[2],
        HISTORY,
        [1, state.state],
        [1, 1],
        [1],
        [1],
        [1],
        m[5],
        pin,
    ]
    if cbor2.dumps(record) != cbor2.dumps(expected):
        return "verified", "unestablished", "statement_mismatch"
    if record[2] not in {KEYS[k].key_id for k in V["derivation_grants"]}:
        return "verified", "unestablished", "unauthorized_certifier"
    return "verified", "attested", "delegated"


def freshness(row, statements, source):
    _, name, selector, names, *_ = row
    if selector is None:
        return "unavailable", "no_release_selector"
    assert len(names) <= V["capacity"]["checkpoints"]
    _, base = source
    state = {"base": base.state, "later": bytes.fromhex(V["later_state"])}[name]
    selections = defaultdict(set)
    for label in names:
        cp = statements[label]
        if (
            cp[:2] == ["gts2 snapshot checkpoint", 1]
            and cp[2] in {KEYS[k].key_id for k in V["release_grants"]}
            and cp[3] == HISTORY
            and cp[5] == [1]
            and cp[6][0] == 1
        ):
            selections[cp[4]].add(cp[6][1])
    if any(release > selector for release in selections):
        return "conflict", "superseded_selector"
    current = selections.get(selector, set())
    if not current:
        return "unavailable", "no_authorized_checkpoint"
    if len(current) > 1:
        return "conflict", "conflicting_checkpoints"
    if state in current:
        return "current", "selected_state"
    if {state} in selections.values():
        return "historical", "earlier_release"
    return "different_state", "different_selected_state"


@pytest.mark.parametrize("row", V["cases"]["derivations"], ids=lambda r: r[0])
def test_derivation(row, statements, source):
    assert derivation(row, statements, source) == tuple(row[-3:])


@pytest.mark.parametrize("row", V["cases"]["checkpoints"], ids=lambda r: r[0])
def test_checkpoint(row, statements, source):
    assert freshness(row, statements, source) == tuple(row[-2:])
    reversed_row = [*row[:3], list(reversed(row[3])), *row[4:]]
    assert freshness(reversed_row, statements, source) == tuple(row[-2:])


@pytest.mark.parametrize("case", V["cases"]["combined"], ids=lambda r: r[0])
def test_derivation_and_freshness_of_the_same_named_state(case, statements, source):
    _, claim, checkpoint, *expected = case
    d = next(r for r in V["cases"]["derivations"] if r[0] == claim)
    c = next(r for r in V["cases"]["checkpoints"] if r[0] == checkpoint)
    assert c[1] == "base"
    assert [
        *derivation(d, statements, source)[:2],
        freshness(c, statements, source)[0],
    ] == expected


def test_old_and_new_checkpoint_refer_to_actual_commits_after_append(source):
    before = (CASES / V["source_file"]).read_bytes()
    read = read_content(before + bytes.fromhex(V["appended_segment"]))
    assert not read.findings
    assert [
        frame.link.effective_identifier
        for ordinal, segment in enumerate(read.wire.segments)
        for frame in segment.frames
        if frame.position == read.last_commits[ordinal]
    ] == [source[1].state, bytes.fromhex(V["later_state"])]
