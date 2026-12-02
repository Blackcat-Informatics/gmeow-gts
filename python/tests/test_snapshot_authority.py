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
from gts.v2.range import RangeAccumulator
from gts.v2.signatures import (
    HeldKey,
    SignatureVerifier,
    key_identifier,
    signature_message,
)

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "vectors/v2/proposals/snapshot-authority"
V = json.loads((CASES / "cases.json").read_bytes())
V.update(json.loads((CASES / V["materials"]).read_bytes()))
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
        native = importlib.import_module("gen_native_snapshot_vectors")
    fixture = native.fixture()
    assert fixture["source.bin"] == (CASES / V["source_file"]).read_bytes()
    oracle = json.loads(fixture["cases.json"])
    manifest = decode_frame(
        fixture["snapshot.bin"],
        V["snapshots"]["base"]["manifest_offset"],
        registry_version=3,
    )
    assert manifest.payload_digest.hex() == oracle["pin"]
    _, body = cbor2.loads(bytes(manifest.stored_payload))
    return (
        native_view(
            fixture["snapshot.bin"], V["snapshots"]["base"]["manifest_offset"], body
        ),
        native.base.read_source(fixture["source.bin"]),
    )


@pytest.fixture(scope="module")
def statements():
    """Read the signed range and check the separately recorded complete segment."""
    opened = {}
    for name, row in V["envelopes"].items():
        raw = bytes.fromhex(row["signed_segment"])
        opener = decode_header(raw)
        assert raw[: opener.next_offset] == cbor2.dumps([1, 2, 3, 1, [1], [1], [1]])
        start, length = row["authority_offset"], row["authority_length"]
        assert (
            start == opener.next_offset
            and length <= V["capacity"]["authority_frame_bytes"]
        )
        frame = decode_frame(raw[start : start + length], registry_version=3)
        assert frame.next_offset == length and frame.frame_type == 19
        assert not frame.critical and not frame.transparent
        assert bytes(frame.content) == cbor2.dumps([]) and frame.storage is None
        assert frame.computed_identifier(opener.identifier) == frame.identifier
        payload = bytes(frame.stored_payload)
        assert frame.check_decoded_payload(payload) and payload.hex() == row["payload"]
        role, record = cbor2.loads(payload)
        assert role == 3 and cbor2.dumps([3, record]) == payload
        (sig,) = frame.signatures
        assert sig.key_id == record[2] == KEYS[row["key"]].key_id
        assert (
            signature_message(
                sig.algorithm, sig.key_id, opener.identifier, frame.identifier
            ).hex()
            == row["p6_message"]
        )
        assert TRUST.verify(sig, opener.identifier, frame.identifier).status == "valid"
        commit = decode_frame(raw, start + length)
        assert commit.next_offset == len(raw) and commit.frame_type == 14
        assert commit.signatures == () and commit.storage is None
        assert not commit.stored_payload and commit.check_decoded_payload(b"")
        assert commit.computed_identifier(frame.identifier) == commit.identifier
        tree = RangeAccumulator(opener.identifier)
        tree.append(frame.identifier)
        assert bytes(commit.content) == cbor2.dumps([1, tree.root().digest])
        opened[name] = record
    return opened


def native_view(raw, root, manifest):
    """Read every located node and retain its actual fences and rows."""

    def child(parent, home):
        if len(home) == 2:
            assert home[0] == 3 and isinstance(home[1], list)
            return home
        child_digest, distance, encoded, decoded = home
        assert 0 < encoded <= distance <= parent
        start = parent - distance
        frame = decode_frame(raw[start : start + encoded], registry_version=3)
        assert frame.next_offset == encoded and frame.decoded_length == decoded
        assert frame.payload_digest == child_digest and frame.check_decoded_payload(
            frame.stored_payload
        )
        tag, node = cbor2.loads(bytes(frame.stored_payload))
        assert tag == 2 and cbor2.dumps([2, node]) == bytes(frame.stored_payload)
        if node[0] == 2:
            return [
                *node[:3],
                [[*entry[:2], child(start, entry[2])] for entry in node[3]],
            ]
        assert node[0] == 3
        return node

    return manifest[:6], {family: child(root, home) for family, home in manifest[6]}


def derivation(row, statements, source):
    _, name, envelope, local, *_ = row
    item = V["snapshots"][name]
    if item["file"] is None:
        return "unavailable", "unestablished", "manifest_unavailable"
    raw = (CASES / item["file"]).read_bytes()
    oracle, state = source
    frame = decode_frame(raw, item["manifest_offset"], registry_version=3)
    manifest = bytes(frame.stored_payload)
    assert frame.check_decoded_payload(manifest)
    assert manifest.hex() == item["manifest_payload"]
    assert len(manifest) <= V["capacity"]["manifest_bytes"]
    pin = bytes.fromhex(item["pin"])
    if frame.payload_digest != pin:
        return "mismatch", "unestablished", "manifest_identity"
    role, m = cbor2.loads(manifest)
    assert role == 2 and m[:2] == [0, 1] and m[2] == state.dataset_digest
    actual = native_view(raw, item["manifest_offset"], m)
    if local:
        # These inputs use the source fixture's page divisions. The publication chooses
        # its own subset of the independently reconstructed optional permutations.
        expected = oracle[0], {f: oracle[1][f] for f in actual[1]}
        if actual == expected:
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
        [m[1], [family for family, _ in m[6]], []],
        [m[4], m[2]],
        pin,
    ]
    if cbor2.dumps(record) != cbor2.dumps(expected):
        return "verified", "unestablished", "statement_mismatch"
    if (
        record[2] not in {KEYS[k].key_id for k in V["derivation_grants"]}
        or record[8] != V["family_grant"]
    ):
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


def test_moving_an_authority_frame_requires_resigning_its_actual_subject():
    row = V["envelopes"]["base"]
    raw = bytes.fromhex(row["signed_segment"])
    opener = decode_header(raw)
    frame = decode_frame(raw, opener.next_offset, registry_version=3)
    (sig,) = frame.signatures
    other = bytes.fromhex(V["later_state"])
    moved = frame.computed_identifier(other)
    assert moved != frame.identifier
    assert TRUST.verify(sig, opener.identifier, moved).status == "invalid"
    assert TRUST.verify(sig, other, frame.identifier).status == "invalid"
    assert TRUST.verify(sig, opener.identifier, frame.identifier).status == "valid"
