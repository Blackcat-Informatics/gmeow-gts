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
from gts.v2.frame import FrameError, _payload_digest, decode_frame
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
    """Counts every range request, including requests a withheld range refuses."""

    def __init__(self, data, withheld=frozenset()):
        self.data = data
        self.withheld = withheld
        self.calls = 0
        self.bytes = 0
        self.starts = []

    def read(self, start, length):
        self.calls += 1
        self.bytes += length
        self.starts.append(start)
        if start in self.withheld:
            raise LookupError("range withheld")
        return self.data[start : start + length]


class Refused(Exception):
    """A cold read refused before the block it guards was opened."""


def _frame(reader, ref, identifier, max_read, max_decoded):
    """Admit and decode one ranged frame, checking its extent before the request."""
    _, start, extent, decoded, _, previous = ref
    if max_read is not None and extent > max_read:
        raise Refused("capacity")
    if max_decoded is not None and decoded > max_decoded:
        raise Refused("capacity")
    frame = decode_frame(reader.read(start, extent), 0, registry_version=REGISTRY)
    if frame.next_offset != extent or frame.identifier != frame.computed_identifier(
        previous
    ):
        raise Refused("extent")
    if identifier is not None:
        if frame.identifier != identifier or len(frame.stored_payload) != decoded:
            raise Refused("identifier")
    return frame


def cold_query(
    reader,
    bootstrap,
    subject,
    *,
    principal,
    authorized,
    admitted=None,
    max_read=None,
    max_decoded=None,
    on_block=None,
):
    """Answer one subject from ranged reads of setup, root and the deciding manifest.

    Authorization is checked before any cache lookup or request. A withheld range is an
    incomplete observation. A refused range raises Refused before its block is opened.
    """
    if not authorized(principal):
        return ("unavailable", None)
    _, representation, opener_digest, key_id, context, _, _, root_ref, setup = bootstrap
    keys_ref, first_ref = setup
    cache_key = (
        bytes(representation),
        bytes(keys_ref[0]),
        bytes(opener_digest),
        key_id,
        context,
        principal,
    )
    entry = [key_id, 1, context]
    first = None
    try:
        if admitted is not None and cache_key in admitted:
            pass
        else:
            keys = _frame(reader, keys_ref, keys_ref[0], max_read, max_decoded)
            if keys.frame_type != 17 or cbor2.loads(bytes(keys.stored_payload)) != [
                [entry],
                [],
            ]:
                raise Refused("keys")
            first = _frame(reader, first_ref, first_ref[0], max_read, max_decoded)
            if first_ref[1] != keys_ref[1] + keys_ref[2] or first.frame_type != 18:
                raise Refused("first_use")
            index, ordinal, _ = cbor2.loads(bytes(first.content))
            if index != 0 or ordinal != first_ref[4]:
                raise Refused("first_use")
            if admitted is not None:
                admitted[cache_key] = first.identifier
            if on_block is not None:
                on_block("setup")
        root = _frame(reader, root_ref, None, max_read, max_decoded)
        index, ordinal, _ = cbor2.loads(bytes(root.content))
        if index != 0 or ordinal != root_ref[4]:
            raise Refused("root")
        inner, _, payload = open_seal(
            root, bytes(opener_digest), entry, KEYS[key_id][1]
        )
        if inner != 11 or _payload_digest(payload) != root_ref[0]:
            raise Refused("root")
        role, binding = cbor2.loads(payload)
        if role != 1:
            raise Refused("root")
        if on_block is not None:
            on_block("root")
        pin, back, encoded, decoded, ordinal, previous = binding[7]
        if not 0 < encoded <= back <= root_ref[1]:
            raise Refused("manifest")
        start = root_ref[1] - back
        if first is not None and start == first_ref[1] and encoded == first_ref[2]:
            manifest = first  # the first use is the requested manifest: fetched once
        else:
            manifest = _frame(
                reader,
                [pin, start, encoded, decoded, ordinal, previous],
                None,
                max_read,
                max_decoded,
            )
        inner, _, payload = open_seal(
            manifest, bytes(opener_digest), entry, KEYS[key_id][1]
        )
        if inner != 11 or _payload_digest(payload) != pin:
            raise Refused("manifest")
        role, body = cbor2.loads(payload)
        if role != 2:
            raise Refused("manifest")
    except LookupError:
        return ("incomplete", None)
    families = {f: records for f, (tag, records) in body[6] if tag == 3}
    dictionary = [None, *(term[1].removeprefix(PREFIX) for term in families[0])]
    if "p" not in dictionary:
        return ("absent", 0)
    p_id = dictionary.index("p")
    found = [
        (dictionary[s], dictionary[o])
        for s, p, o, graph in families[2]
        if p == p_id and graph == 0 and dictionary[s] == subject
    ]
    return ("exact" if found else "absent", len(found))


def _authorized(principal):
    return principal in CASES["release_policy"]["R"]


def _bootstrap():
    return cbor2.loads(bytes.fromhex(M["bootstrap"]))


RAW = (OUT / "publication.bin").read_bytes()


@pytest.mark.parametrize(
    "case", CASES["private_queries"], ids=lambda r: "-".join(r[:2])
)
def test_cold_query_answers_every_private_case_from_ranges(case):
    principal, subject, outcome, count = case
    reader = Ranges(RAW)
    result = cold_query(
        reader, _bootstrap(), subject, principal=principal, authorized=_authorized
    )
    assert result == (outcome, count)
    assert reader.calls == (3 if _authorized(principal) else 0)


def test_warm_hit_and_absence_read_only_root_and_manifest():
    admitted = {}
    cold = Ranges(RAW)
    first = cold_query(
        cold,
        _bootstrap(),
        "a",
        principal="reviewer",
        authorized=_authorized,
        admitted=admitted,
    )
    assert first == ("exact", 1) and cold.calls == 3
    bootstrap = _bootstrap()
    warm = Ranges(RAW)
    assert (
        cold_query(
            warm,
            bootstrap,
            "a",
            principal="reviewer",
            authorized=_authorized,
            admitted=admitted,
        )
        == first
    )
    assert warm.calls == 2 and cold.bytes - warm.bytes == bootstrap[8][0][2]
    absent = Ranges(RAW)
    assert cold_query(
        absent,
        bootstrap,
        "public",
        principal="reviewer",
        authorized=_authorized,
        admitted=admitted,
    ) == ("absent", 0)
    assert absent.calls == 2


def test_withheld_first_use_or_root_is_incomplete_not_absent():
    discovery = Ranges(RAW)
    cold_query(
        discovery, _bootstrap(), "a", principal="reviewer", authorized=_authorized
    )
    first_use_start, root_start = discovery.starts[1], discovery.starts[2]
    # The first use is the manifest, fetched once; withheld first use opens nothing.
    assert len(discovery.starts) == 3  # keys, first use (the manifest), root
    reader = Ranges(RAW, withheld=frozenset({first_use_start}))
    opened = []
    result = cold_query(
        reader,
        _bootstrap(),
        "public",
        principal="reviewer",
        authorized=_authorized,
        on_block=opened.append,
    )
    assert result == ("incomplete", None) and opened == []
    # Withheld root: setup was admitted, and the root never opens.
    reader = Ranges(RAW, withheld=frozenset({root_start}))
    opened = []
    result = cold_query(
        reader,
        _bootstrap(),
        "public",
        principal="reviewer",
        authorized=_authorized,
        on_block=opened.append,
    )
    assert result == ("incomplete", None) and opened == ["setup"]


def test_revocation_is_checked_before_a_warm_hit_reads_anything():
    admitted = {}
    cold_query(
        Ranges(RAW),
        _bootstrap(),
        "a",
        principal="reviewer",
        authorized=_authorized,
        admitted=admitted,
    )
    assert admitted
    reader = Ranges(RAW)
    result = cold_query(
        reader,
        _bootstrap(),
        "a",
        principal="reviewer",
        authorized=lambda p: False,
        admitted=admitted,
    )
    assert result == ("unavailable", None) and reader.calls == 0


def test_capacity_refusal_precedes_every_callback_and_request():
    reader = Ranges(RAW)
    opened = []
    with pytest.raises(Refused, match="capacity"):
        cold_query(
            reader,
            _bootstrap(),
            "a",
            principal="reviewer",
            authorized=_authorized,
            max_decoded=8,
            on_block=opened.append,
        )
    assert opened == [] and reader.calls == 0


def test_wrong_pinned_keys_identifier_refused_before_any_sealed_open():
    bootstrap = _bootstrap()
    keys = list(bootstrap[8][0])
    keys[0] = bytes(32)
    bootstrap[8] = [keys, bootstrap[8][1]]
    reader = Ranges(RAW)
    opened = []
    with pytest.raises(Refused, match="identifier"):
        cold_query(
            reader,
            bootstrap,
            "a",
            principal="reviewer",
            authorized=_authorized,
            on_block=opened.append,
        )
    assert opened == [] and reader.calls == 1


def test_tampered_keys_payload_is_refused_by_frame_decoding():
    keys_start = _bootstrap()[8][0][1]
    tampered = bytearray(RAW)
    tampered[keys_start + 20] ^= 0x01
    with pytest.raises((Refused, FrameError)):
        cold_query(
            Ranges(bytes(tampered)),
            _bootstrap(),
            "a",
            principal="reviewer",
            authorized=_authorized,
        )
