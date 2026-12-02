# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the confined proposal corpus against P1, P3, P5, P6 and P8."""

import hashlib
import hmac
import json
from pathlib import Path

import cbor2
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from gts.v2.content import read_content
from gts.v2.frame import _payload_digest, decode_frame
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.rows import EmptyGraphRow, QuadRow
from gts.v2.signatures import HeldKey, SignatureVerifier, key_identifier
from gts.v2.writer import SegmentWriter

OUT = Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-recipient"
M = json.loads((OUT / "materials.json").read_bytes())
CASES = json.loads((OUT / "cases.json").read_bytes())
KEYS = {
    bytes.fromhex(v["id"]): (role, bytes.fromhex(v["test_key"]))
    for role, v in M["segment_keys"].items()
}
PREFIX = "https://example.org/"
REGISTRY = 3


def walk(raw):
    header = decode_header(raw)
    assert bytes(raw[: header.next_offset]) == cbor2.dumps([1, 2, 3, 1, [1], [1], [1]])
    previous = header.identifier
    assert previous is not None
    tree = RangeAccumulator(previous)
    start = header.next_offset
    ordinal = 0
    table = []
    while start < len(raw):
        frame = decode_frame(raw, start, registry_version=3)
        assert frame.identifier == frame.computed_identifier(previous)
        assert frame.check_decoded_payload(frame.stored_payload)
        assert frame.storage is None and not frame.transparent
        content = cbor2.loads(bytes(frame.content))
        if frame.frame_type == 14:
            assert content == [ordinal, tree.root().digest] and not frame.stored_payload
        elif frame.frame_type == 17:
            entries, wraps = cbor2.loads(bytes(frame.stored_payload))
            assert content == [1, 0] and not wraps and len(entries) == 1
            table.extend(entries)
        elif frame.frame_type == 18:
            index, claimed, sv = content
            assert frame.critical and type(index) is int and 0 <= index < len(table)
            assert claimed == ordinal and len(sv) == 32
        yield start, ordinal, previous, table, header.identifier, frame
        start, previous = frame.next_offset, frame.identifier
        tree.append(previous)
        ordinal += 1


def open_seal(frame, header, entry, key):
    index, ordinal, sv = cbor2.loads(bytes(frame.content))
    key_id, cipher, context = entry
    assert cipher == 1
    ad = cbor2.dumps([header, key_id, context, index, ordinal])
    aead, commit = (
        HKDF(hashes.SHA256(), 32, bytes(32), cbor2.dumps([1, purpose])).derive(key)
        for purpose in (1, 2)
    )
    plain = AESGCMSIV(aead).decrypt(sv[:12], bytes(frame.stored_payload), ad)
    assert hmac.compare_digest(sv, hmac.digest(commit, ad + plain, "sha256"))
    inner = cbor2.loads(plain)
    item = cbor2.dumps(inner, canonical=True)
    n = len(item)
    e = n.bit_length() - 1
    width = 1 << max(0, e - e.bit_length())
    assert plain == item + bytes((-n) % width)
    kind, content, size, digest, storage, payload = inner
    assert (
        storage == [1] and len(payload) == size and _payload_digest(payload) == digest
    )
    return kind, content, payload


def source(principal, state):
    target = bytes.fromhex(M["source_selectors"][state])
    replay = SegmentWriter()
    missing = False
    for _, _, _, table, header, frame in walk((OUT / "source.bin").read_bytes()):
        if frame.frame_type == 18:
            index = cbor2.loads(bytes(frame.content))[0]
            entry = table[index]
            role, key = KEYS[entry[0]]
            if role not in CASES["keys"][principal]:
                missing = True
                continue
            kind, content, payload = open_seal(frame, header, entry, key)
            replay.append(kind, content, payload)
        elif frame.frame_type == 14:
            if frame.identifier == target:
                if missing:
                    return None
                replay.commit()
                folded = read_content(replay.to_bytes())
                assert not folded.findings and folded.fold is not None
                assert folded.visibility is not None and folded.visibility.complete
                return folded.fold
        elif frame.frame_type != 17:
            replay.append(
                frame.frame_type,
                cbor2.loads(bytes(frame.content)),
                bytes(frame.stored_payload),
            )
    raise AssertionError("fixture state absent")


def lines(fold):
    rows, empty = [], []
    for line in fold.visible_dataset.lines:
        if isinstance(line, QuadRow):
            s, p, o = (
                fold.terms.term(i).text
                for i in (line.subject, line.predicate, line.object)
            )
            assert line.graph is None and p == PREFIX + "p"
            rows.append((s.removeprefix(PREFIX), o.removeprefix(PREFIX)))
        else:
            assert isinstance(line, EmptyGraphRow)
            empty.append(fold.terms.term(line.graph).text.removeprefix(PREFIX))
    return sorted(rows), sorted(empty)


@pytest.mark.parametrize("case", CASES["source"], ids=lambda r: "-".join(r[:2]))
def test_admit_original_commit_and_require_every_later_source_key(case):
    principal, selector, subjects, graphs = case
    fold = source(principal, selector)
    if subjects is None:
        assert fold is None and graphs is None
    else:
        rows, empty = lines(fold)
        assert [s for s, _ in rows] == subjects and empty == graphs


@pytest.mark.parametrize("candidate,allowed", CASES["output_candidates"])
def test_all_output_key_holders_are_granted_every_contributing_source(
    candidate, allowed
):
    grants = {k: set(v) for k, v in CASES["release_policy"].items()}
    assert (grants[candidate] <= grants["A"] & grants["B"]) == allowed


def publication():
    raw = (OUT / "publication.bin").read_bytes()
    rev, identity, opener, key_id, context, audience, commit, home, setup = cbor2.loads(
        bytes.fromhex(M["bootstrap"])
    )
    index = 0  # derived: the dedicated segment has one key entry at index zero
    assert rev == 1 and hashlib.sha256(raw).digest() == identity
    assert (
        audience.hex() == M["audience"] and key_id.hex() == M["segment_keys"]["R"]["id"]
    )
    outer = list(walk(raw))
    assert outer[-1][-1].identifier == commit and outer[-1][-1].frame_type == 14
    assert [row[-1].frame_type for row in outer] == [17, 18, 18, 18, 14]
    positions = {r[0]: r for r in outer}

    def fetch(ref, parent=None):
        pin, distance, extent, size, ordinal, previous = ref
        if parent is None:
            start = distance
        else:
            assert 0 < extent <= distance <= parent
            start = parent - distance
        physical, actual, chain, keys, header, frame = positions[start]
        assert header == opener and keys[index] == [key_id, 1, context]
        assert physical == start and actual == ordinal and chain == previous
        assert frame.next_offset == start + extent and frame.frame_type == 18
        claimed, o, _ = cbor2.loads(bytes(frame.content))
        assert claimed == index and o == ordinal
        inner, content, payload = open_seal(
            frame, opener, keys[claimed], KEYS[key_id][1]
        )
        assert (
            inner == 11
            and content == []
            and len(payload) == size
            and _payload_digest(payload) == pin
        )
        wrapper = cbor2.loads(payload)
        assert cbor2.dumps(wrapper) == payload
        return start, wrapper

    position, (role, binding) = fetch(home)
    assert role == 1
    expected = [
        1,
        audience,
        bytes.fromhex(M["history"]),
        [1, bytes.fromhex(M["source_selectors"]["final"])],
        [1, 1],
        [1, bytes.fromhex(M["dataset_digest"])],
        [1, list(range(6)), []],
    ]
    assert binding[:7] == expected
    _, (role, body) = fetch(binding[7], position)
    assert role == 2 and body[:6] == [0, 1, expected[5][1], 4, 1, 1]
    families = {f: records for f, (tag, records) in body[6] if tag == 3}
    assert len(body[6]) == 6 and sorted(families) == list(range(6))
    assert binding[8][0] == 2
    _, (role, signed) = fetch(binding[8][1], position)
    assert role == 3
    signed_frames = list(walk(signed))
    assert [r[-1].frame_type for r in signed_frames] == [19, 14]
    _, _, _, _, authority_opener, authority = signed_frames[0]
    assert not authority.critical and cbor2.loads(bytes(authority.content)) == []
    p6_role, statement = cbor2.loads(bytes(authority.stored_payload))
    issuer = bytes.fromhex(M["certifier_key_id"])
    public_key = bytes.fromhex(M["certifier_public_key"])
    assert key_identifier(1, public_key) == issuer and p6_role == 3
    assert statement == [
        "gts2 recipient snapshot derivation",
        1,
        issuer,
        *expected[2:5],
        [2, audience],
        [1],
        expected[6],
        expected[5],
        binding[7][0],
    ]
    (sig,) = authority.signatures
    assert sig.key_id == issuer
    verifier = SignatureVerifier(
        held_keys=[HeldKey(issuer, 1, public_key)], trusted_keys=[issuer]
    )
    assert (
        verifier.verify(sig, authority_opener, authority.identifier).status == "valid"
    )
    dictionary = [None, *(term[1].removeprefix(PREFIX) for term in families[0])]
    s, p, o, graph = families[2][0]
    assert p == dictionary.index("p") and graph == 0
    assert families[3] == [[p, o, s, 0]] and families[4] == [[o, s, p, 0]]
    assert families[5] == [[0, s, p, o]]
    empty, count = families[1][0]
    assert count == 0
    return [(dictionary[s], dictionary[o])], [dictionary[empty]]


@pytest.mark.parametrize(
    "case", CASES["private_queries"], ids=lambda r: "-".join(r[:2])
)
def test_private_results_and_mirror_response(case):
    principal, subject, outcome, count = case
    fold = source(principal, "final")
    if fold is None or principal not in CASES["release_policy"]["R"]:
        assert (outcome, count) == ("unavailable", None)
        return
    rows, graphs = publication()
    assert (rows, graphs) == lines(fold)
    found = [r for r in rows if r[0] == subject]
    assert (outcome, count) == ("exact" if found else "absent", len(found))


def test_outer_disclosures_and_cross_context_openings():
    raw = (OUT / "publication.bin").read_bytes()
    records = list(walk(raw))
    for _, _, _, _, _, frame in records:
        assert frame.signatures == () and frame.frame_type in (17, 18, 14)
    for private in ("history", "audience", "dataset_digest", "certifier_key_id"):
        assert bytes.fromhex(M[private]) not in raw
    assert PREFIX.encode() not in raw and b"gts2 recipient" not in raw
    _, _, _, entries, header, target = records[1]
    key_id, cipher, context = entries[0]
    with pytest.raises(InvalidTag):
        open_seal(target, header, [key_id, cipher, context + b"x"], KEYS[key_id][1])
    assert open_seal(target, header, entries[0], KEYS[key_id][1])[0] == 11


@pytest.mark.parametrize("old,first,new,now,usable", CASES["cache"])
def test_real_private_cache_entry_isolated_by_scope_and_generation(
    old, first, new, now, usable
):
    packet = bytes.fromhex(M["bootstrap"])
    assert source(old, "final") is not None
    # A private cache entry retains the admission for this immutable selection.
    cache = {(old, first, packet, "public"): publication()}
    authorized = new in CASES["release_policy"]["R"]
    hit = cache.get((new, now, packet, "public")) if authorized else None
    assert (hit is not None) == usable


@pytest.mark.parametrize("case", CASES["visibility_reuse"], ids=lambda row: row[0])
def test_authenticated_visibility_survives_only_its_admitted_run_and_access(case):
    _, selector, history, audience, policy, keys, current_access, usable = case
    # The fixture's private caller store admits a decision only after a complete
    # authenticated source read under the bound principal's own keys.
    principal = "reviewer"
    fold = source(principal, "final")
    assert fold is not None
    bound_history, bound_audience = (
        bytes.fromhex(M["history"]),
        bytes.fromhex(M["audience"]),
    )
    states = M["source_selectors"]
    admitted = {(principal, bound_history, states["final"], 1, bound_audience, 1, 1)}
    selected = (
        principal,
        bound_history if history == "bound" else bytes(32),
        states[selector],
        1,
        bound_audience if audience == "bound" else bytes(32),
        policy,
        keys,
    )
    # Cold reader has only the admitted decision, current policy and publication.
    # Both a membership and an absence query share it without rereading source.bin.
    admitted_now = current_access and selected in admitted
    assert admitted_now == usable
    if admitted_now:
        rows, graphs = publication()
        assert (rows, graphs) == lines(fold)
        assert [
            [r for r in rows if r[0] == subject] for subject in ("a", "public")
        ] == [[("a", "z")], []]


class Ranges:
    """A range reader over publication bytes that counts each request and byte."""

    def __init__(self, data, withheld=frozenset()):
        self.data = data
        self.withheld = withheld
        self.calls = 0
        self.bytes = 0

    def read(self, start, length):
        if start in self.withheld:
            raise LookupError("range withheld")
        self.calls += 1
        self.bytes += length
        return self.data[start : start + length]


class Refused(Exception):
    """A cold read refused before any sealed block was opened."""


def cold_publication(
    reader, bootstrap, *, max_read=None, on_block=None, admitted=None, scope=None
):
    """Read the publication from its bootstrap with ranged requests only.

    Setup (keys frame and adjacent first use) is read, then the root. An admitted setup
    for the same keys identifier, opener, context and scope skips the setup read.
    Each advertised extent is checked against max_read before its request.
    """
    _, _, opener_digest, key_id, context, _, _, root_ref, setup = bootstrap
    keys_ref, first_ref = setup

    def frame_at(ref, predecessor_identifier, identifier=None):
        """Fetch one frame. Setup refs name an identifier and an outer length."""
        _, start, extent, decoded, ordinal, predecessor = ref
        if max_read is not None and extent > max_read:
            raise Refused("capacity")
        frame = decode_frame(reader.read(start, extent), 0, registry_version=REGISTRY)
        if frame.identifier != frame.computed_identifier(predecessor):
            raise Refused("identifier")
        if identifier is not None and frame.identifier != identifier:
            raise Refused("identifier")
        if predecessor_identifier is not None and predecessor != predecessor_identifier:
            raise Refused("predecessor")
        if frame.next_offset != extent:
            raise Refused("extent")
        if identifier is not None and len(frame.stored_payload) != decoded:
            raise Refused("extent")
        return frame

    cache_key = (bytes(keys_ref[0]), opener_digest, key_id, context, scope)
    if admitted is not None and cache_key in admitted:
        first_identifier = admitted[cache_key]
    else:
        keys = frame_at(keys_ref, opener_digest, keys_ref[0])
        if keys.frame_type != 17 or cbor2.loads(bytes(keys.stored_payload))[0] != [
            [key_id, 1, context]
        ]:
            raise Refused("keys")
        first = frame_at(first_ref, keys.identifier, first_ref[0])
        if first_ref[1] != keys_ref[1] + keys_ref[2] or first.frame_type != 18:
            raise Refused("first_use")
        index, ordinal, _ = cbor2.loads(bytes(first.content))
        if index != 0 or ordinal != first_ref[4]:
            raise Refused("first_use")
        first_identifier = first.identifier
        if admitted is not None:
            admitted[cache_key] = first_identifier
        if on_block is not None:
            on_block("setup")
    root = frame_at(root_ref, None)
    if root.frame_type != 18:
        raise Refused("root")
    inner, _, payload = open_seal(
        root, opener_digest, [key_id, 1, context], KEYS[key_id][1]
    )
    if inner != 11:
        raise Refused("root")
    if _payload_digest(payload) != root_ref[0]:
        raise Refused("root")
    role, binding = cbor2.loads(payload)
    if role != 1:
        raise Refused("root")
    if on_block is not None:
        on_block("root")
    return binding


def test_cold_trace_reads_only_setup_then_root():
    # Cold path: keys frame, its adjacent first use, then the root. No history walk.
    raw = (OUT / "publication.bin").read_bytes()
    reader = Ranges(raw)
    binding = cold_publication(reader, cbor2.loads(bytes.fromhex(M["bootstrap"])))
    assert binding[0] == 1 and len(binding) == 9
    assert reader.calls == 3
    assert reader.bytes < len(raw)


def test_wrong_pinned_keys_frame_refuses_before_any_sealed_block():
    raw = (OUT / "publication.bin").read_bytes()
    bootstrap = cbor2.loads(bytes.fromhex(M["bootstrap"]))
    keys_ref = list(bootstrap[8][0])
    keys_ref[0] = bytes(32)  # a wrong identifier for the pinned keys frame
    bootstrap[8] = [keys_ref, bootstrap[8][1]]
    reader = Ranges(raw)
    opened = []
    with pytest.raises(Refused, match="identifier"):
        cold_publication(reader, bootstrap, on_block=opened.append)
    assert opened == [] and reader.calls == 1


def test_withheld_setup_range_is_an_incomplete_observation():
    raw = (OUT / "publication.bin").read_bytes()
    bootstrap = cbor2.loads(bytes.fromhex(M["bootstrap"]))
    first_start = bootstrap[8][1][1]
    reader = Ranges(raw, withheld=frozenset({first_start}))
    opened = []
    with pytest.raises(LookupError):
        cold_publication(reader, bootstrap, on_block=opened.append)
    assert opened == []


def test_capacity_refusal_precedes_any_callback_and_request():
    raw = (OUT / "publication.bin").read_bytes()
    bootstrap = cbor2.loads(bytes.fromhex(M["bootstrap"]))
    reader = Ranges(raw)
    opened = []
    with pytest.raises(Refused, match="capacity"):
        cold_publication(reader, bootstrap, max_read=8, on_block=opened.append)
    assert opened == [] and reader.calls == 0


def test_authorized_reuse_of_admitted_setup_reads_no_table():
    raw = (OUT / "publication.bin").read_bytes()
    bootstrap = cbor2.loads(bytes.fromhex(M["bootstrap"]))
    admitted = {}
    first = Ranges(raw)
    binding = cold_publication(first, bootstrap, admitted=admitted, scope="principal-a")
    assert first.calls == 3
    # The same scope reuses the admitted setup: only the root range is read.
    again = Ranges(raw)
    assert (
        cold_publication(again, bootstrap, admitted=admitted, scope="principal-a")
        == binding
    )
    assert again.calls == 1
    # A different principal or generation is another scope, so setup is read again.
    other = Ranges(raw)
    cold_publication(other, bootstrap, admitted=admitted, scope="principal-b")
    assert other.calls == 3
