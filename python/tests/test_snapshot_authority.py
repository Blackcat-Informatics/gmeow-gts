# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the frozen QSA cases with the P3/P5/P6 readers and QS-6 construction."""

import importlib
import json
from collections import Counter, defaultdict
from functools import cache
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
CASES = ROOT / "vectors/v2/P10/snapshot-authority"
V = json.loads((CASES / "cases.json").read_bytes())
V.update(json.loads((CASES / V["materials"]).read_bytes()))
HISTORY = bytes.fromhex(V["history"])
KEYS = {
    role: HeldKey(key_identifier(2, bytes.fromhex(raw)), 2, bytes.fromhex(raw))
    for role, raw in V["public_keys"].items()
}
TRUST = SignatureVerifier(
    held_keys=KEYS.values(), trusted_keys=[k.key_id for k in KEYS.values()]
)


@cache
def projected_entries():
    """Resolve only a requested local check, directly from the original P3 source."""
    with pytest.MonkeyPatch.context() as paths:
        paths.syspath_prepend(str(ROOT / "python/scripts"))
        base = importlib.import_module("gen_snapshot_vectors")
    state = base.read_source((CASES / V["source_file"]).read_bytes())
    assert state.state.hex() == V["source_state"]
    terms = set(state.empty_graphs)
    for s, p, o, graph in state.quads:
        terms.update([s, p, o])
        if graph[0] == 2:
            terms.add(graph[1])
    pending = list(terms)
    while pending:
        term = pending.pop()
        if term[0] == 4:
            for child in term[1:]:
                if child not in terms:
                    terms.add(child)
                    pending.append(child)
    dictionary = sorted(terms, key=base.term_key)
    ranks = {term: i for i, term in enumerate(dictionary, 1)}
    compact = [
        [4, base.depth(t), *(ranks[c] for c in t[1:])] if t[0] == 4 else list(t)
        for t in dictionary
    ]
    rows = [
        [ranks[s], ranks[p], ranks[o], ranks[g[1]] if g[0] == 2 else 0]
        for s, p, o, g in state.quads
    ]
    counts = Counter(r[3] for r in rows if r[3])
    counts.update({ranks[t]: 0 for t in state.empty_graphs})
    families = {0: compact, 1: [[g, n] for g, n in sorted(counts.items())]}
    for family, perm in enumerate(
        ("0123", "1203", "2013", "3012", "0213", "1023", "2103", "3120", "3201"), 2
    ):
        families[family] = sorted([r[int(i)] for i in perm] for r in rows)
    return state, families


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
        assert sig.algorithm == 2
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


def check_offered_tree(fetch, start, manifest, expected):
    """Compare each advertised interval, fence and expanded page to the named source."""
    state, families = expected
    counts = [len(families[f]) for f in (0, 2, 1)]
    if manifest[:6] != [0, 1, state.dataset_digest, *counts]:
        return False

    def matches(family, home, parent, level, first, end, root):
        entries = families[family]
        if len(home) == 2:
            assert root and home[0] == 3
            node = [3, family, home[1]]
        else:
            digest, distance, encoded, decoded = home
            if not 0 < encoded <= distance <= parent:
                return False
            parent -= distance
            raw = fetch(parent, encoded)
            if raw is None:
                return None
            frame = decode_frame(raw, registry_version=3)
            payload = bytes(frame.stored_payload)
            assert frame.next_offset == encoded and frame.decoded_length == decoded
            assert frame.payload_digest == digest and frame.check_decoded_payload(
                payload
            )
            role, node = cbor2.loads(payload)
            assert frame.frame_type == 19 and role == 2
            assert cbor2.dumps([role, node], canonical=True) == payload
        if node[1] != family:
            return False
        if node[0] == 3:
            records = node[2]
            if level not in (0, None) or len(records) != end - first:
                return False
            if family < 2 or not records:
                return records == entries[first:end]
            previous = records[0]
            if previous != entries[first]:
                return False
            for i, (width, *suffix) in enumerate(records[1:], first + 1):
                if not (
                    0 <= width < 4
                    and len(suffix) == 4 - width
                    and suffix[0] > previous[width]
                ):
                    return False
                previous = previous[:width] + suffix
                if previous != entries[i]:
                    return False
            return True
        if node[0] != 2:
            return False
        height, children = node[2:]
        if not (
            1 <= height <= 64
            and level in (None, height)
            and len(children) >= (2 if root else 1)
        ):
            return False
        if children[0][0] != first:
            return False
        for i, (ordinal, key, child) in enumerate(children):
            until = children[i + 1][0] if i + 1 < len(children) else end
            if not first <= ordinal < until <= end:
                return False
            if key != (entries[ordinal][0] if family == 1 else entries[ordinal]):
                return False
            matched = matches(family, child, parent, height - 1, ordinal, until, False)
            if matched is not True:
                return matched
        return True

    codes = [family for family, _ in manifest[6]]
    if (
        codes != sorted(set(codes))
        or codes[:6] != list(range(6))
        or any(f > 10 for f in codes)
    ):
        return False
    for family, home in manifest[6]:
        matched = matches(family, home, start, None, 0, len(families[family]), True)
        if matched is not True:
            return matched
    return True


def derivation(row, statements):
    _, name, envelope, local, *_ = row
    item = V["snapshots"][name]
    if item["file"] is None:
        return "unavailable", "unestablished", "manifest_unavailable"
    with (CASES / item["file"]).open("rb") as stream:

        def fetch(offset, length):
            start = offset - item.get("available_from", 0)
            if start < 0:
                return None
            stream.seek(start)
            data = stream.read(length)
            return data if len(data) == length else None

        start, length = item["manifest_offset"], item["manifest_length"]
        raw = fetch(start, length)
        assert raw is not None
        frame = decode_frame(raw, registry_version=3)
        assert frame.next_offset == length and frame.frame_type == 19
        manifest = bytes(frame.stored_payload)
        assert frame.check_decoded_payload(manifest)
        assert manifest.hex() == item["manifest_payload"]
        assert len(manifest) <= V["capacity"]["manifest_bytes"]
        pin = bytes.fromhex(item["pin"])
        if frame.payload_digest != pin:
            return "mismatch", "unestablished", "manifest_identity"
        role, m = cbor2.loads(manifest)
        assert role == 2 and m[:2] == [0, 1]
        if local:
            proven = check_offered_tree(fetch, start, m, projected_entries())
            if proven is True:
                return "verified", "rebuilt", "local_construction"
            if proven is False:
                return "verified", "contradicted", "rebuild_mismatch"
    if envelope is None:
        return (
            "verified",
            "unestablished",
            "reconstruction_unavailable" if local else "no_attestation",
        )
    record = statements[envelope]
    expected = [
        "gts2 snapshot derivation",
        1,
        record[2],
        HISTORY,
        [1, bytes.fromhex(V["source_state"])],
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
        or record[8] not in V["family_grants"]
    ):
        return "verified", "unestablished", "unauthorized_certifier"
    return "verified", "attested", "delegated"


def freshness(row, statements):
    _, name, selector, names, *_ = row
    if selector is None:
        return "unavailable", "no_release_selector"
    assert len(names) <= V["capacity"]["checkpoints"]
    state = {
        "base": bytes.fromhex(V["source_state"]),
        "later": bytes.fromhex(V["later_state"]),
    }[name]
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
def test_derivation(row, statements):
    assert derivation(row, statements) == tuple(row[-3:])


@pytest.mark.parametrize("row", V["cases"]["checkpoints"], ids=lambda r: r[0])
def test_checkpoint(row, statements):
    assert freshness(row, statements) == tuple(row[-2:])
    reversed_row = [*row[:3], list(reversed(row[3])), *row[4:]]
    assert freshness(reversed_row, statements) == tuple(row[-2:])


@pytest.mark.parametrize("case", V["cases"]["combined"], ids=lambda r: r[0])
def test_derivation_and_freshness_of_the_same_named_state(case, statements):
    _, claim, checkpoint, *expected = case
    d = next(r for r in V["cases"]["derivations"] if r[0] == claim)
    c = next(r for r in V["cases"]["checkpoints"] if r[0] == checkpoint)
    assert c[1] == "base"
    assert [
        *derivation(d, statements)[:2],
        freshness(c, statements)[0],
    ] == expected


def test_old_and_new_checkpoint_refer_to_actual_commits_after_append():
    before = (CASES / V["source_file"]).read_bytes()
    read = read_content(before + bytes.fromhex(V["appended_segment"]))
    assert not read.findings
    assert [
        frame.link.effective_identifier
        for ordinal, segment in enumerate(read.wire.segments)
        for frame in segment.frames
        if frame.position == read.last_commits[ordinal]
    ] == [projected_entries()[0].state, bytes.fromhex(V["later_state"])]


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
