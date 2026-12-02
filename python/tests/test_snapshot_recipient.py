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


def _frame(reader, ref, identifier, length, max_read, max_decoded):
    """Admit, read and decode one ranged frame.

    The extent is admitted against the immutable representation length with checked
    integer
    arithmetic before any request. The response must be exactly the requested length,
    and the
    decoded payload must match its declared digest.
    """
    _, start, extent, decoded, _, previous = ref
    if not (isinstance(start, int) and isinstance(extent, int)):
        raise Refused("extent")
    if not (0 <= start and 0 < extent and start + extent <= length):
        raise Refused("extent")
    if max_read is not None and extent > max_read:
        raise Refused("capacity")
    if max_decoded is not None and decoded > max_decoded:
        raise Refused("capacity")
    window = reader.read(start, extent)
    if len(window) != extent:
        raise Refused("short")
    frame = decode_frame(window, 0, registry_version=REGISTRY)
    if frame.next_offset != extent or frame.identifier != frame.computed_identifier(
        previous
    ):
        raise Refused("extent")
    if identifier is not None and frame.identifier != identifier:
        raise Refused("identifier")
    if not frame.check_decoded_payload(frame.stored_payload):
        raise Refused("payload")
    return frame


def _check_layout(frame, ref, predecessor, *, outer):
    """Check a ref's fields against its frame without opening the body.

    A setup ref's decoded length is the outer stored length. A located ref's decoded
    length is the
    inner payload length, checked after opening.
    """
    _, _, _, decoded, ordinal, previous = ref
    if predecessor is not None and previous != predecessor:
        raise Refused("predecessor")
    if outer and len(frame.stored_payload) != decoded:
        raise Refused("extent")
    index, content_ordinal, _ = cbor2.loads(bytes(frame.content))
    if index != 0 or content_ordinal != ordinal:
        raise Refused("ordinal")


def _open_checked(frame, ref, opener_digest, entry, key):
    """
    Open a located sealed frame and check its inner payload length against its ref.
    """
    inner, _, payload = open_seal(frame, opener_digest, entry, key)
    if inner != 11 or len(payload) != ref[3]:
        raise Refused("inner")
    return payload


def _verify_authority(authority_bytes, admission, expected):
    """Check the role-3 authority: its statement, its signer and its signature."""
    frames = list(walk(authority_bytes))
    if [r[-1].frame_type for r in frames] != [19, 14]:
        raise Refused("authority")
    _, _, _, _, header_identifier, authority = frames[0]
    p6_role, statement = cbor2.loads(bytes(authority.stored_payload))
    if p6_role != 3 or statement != expected:
        raise Refused("statement")
    issuer = admission["issuer"]
    public_key = admission["certifier_public_key"]
    (sig,) = authority.signatures
    verifier = SignatureVerifier(
        held_keys=[HeldKey(issuer, 1, public_key)], trusted_keys=[issuer]
    )
    if verifier.verify(sig, header_identifier, authority.identifier).status != "valid":
        raise Refused("signature")


def cold_query(
    reader,
    bootstrap,
    subject,
    *,
    admission,
    admitted=None,
    max_read=None,
    max_decoded=None,
    on_block=None,
):
    """Answer one subject from ranged reads of setup, root, manifest and authority.

    The admission is the caller's independently selected scope: principal,
    representation and its
    length, audience, history, source state, variant, dataset, certifier, policy and key
    generations. The bootstrap, the opened root, the role-3 statement and its signature
    are checked
    against it before any cached setup is reused. A withheld range is an incomplete
    observation.
    A refused range raises Refused before its block is opened. The result makes no P5
    membership
    claim: the bootstrap's publication commit is not checked on this path.
    """
    if admission is None or not admission["authorized"]:
        return ("unavailable", None)
    _, representation, opener_digest, key_id, context, audience, _, root_ref, setup = (
        bootstrap
    )
    if bytes(representation) != admission["representation"]:
        raise Refused("representation")
    if bytes(audience) != admission["audience"]:
        return ("unavailable", None)
    length = admission["length"]
    keys_ref, first_ref = setup
    if (
        bytes(keys_ref[5]) != bytes(opener_digest)
        or keys_ref[4] != 0
        or first_ref[4] != 1
    ):
        raise Refused("chain")
    scope = (
        admission["principal"],
        admission["audience"],
        admission["policy"],
        tuple(admission["generations"]),
    )
    cache_key = (
        bytes(representation),
        bytes(keys_ref[0]),
        bytes(opener_digest),
        key_id,
        context,
        scope,
    )
    entry = [key_id, 1, context]
    key = KEYS[key_id][1]
    first = None
    try:
        if admitted is None or cache_key not in admitted:
            keys = _frame(reader, keys_ref, keys_ref[0], length, max_read, max_decoded)
            if keys.frame_type != 17 or cbor2.loads(bytes(keys.stored_payload)) != [
                [entry],
                [],
            ]:
                raise Refused("keys")
            first = _frame(
                reader, first_ref, first_ref[0], length, max_read, max_decoded
            )
            if first_ref[1] != keys_ref[1] + keys_ref[2] or first.frame_type != 18:
                raise Refused("first_use")
            _check_layout(first, first_ref, keys.identifier, outer=True)
            if admitted is not None:
                admitted[cache_key] = first.identifier
            if on_block is not None:
                on_block("setup")
        root = _frame(reader, root_ref, None, length, max_read, max_decoded)
        if root.frame_type != 18:
            raise Refused("root")
        _check_layout(root, root_ref, None, outer=False)
        payload = _open_checked(root, root_ref, bytes(opener_digest), entry, key)
        if _payload_digest(payload) != root_ref[0]:
            raise Refused("root")
        role, binding = cbor2.loads(payload)
        if role != 1 or len(binding) != 9:
            raise Refused("root")
        if binding[1] != audience:
            return ("unavailable", None)
        expected_root = [
            1,
            admission["audience"],
            admission["history"],
            [1, admission["source_state"]],
            [1, admission["variant"]],
            [1, admission["dataset_digest"]],
            admission["capabilities"],
        ]
        if binding[:7] != expected_root:
            raise Refused("binding")
        if on_block is not None:
            on_block("root")
        pin, back, encoded, decoded, ordinal, previous = binding[7]
        if not 0 < encoded <= back <= root_ref[1] or not ordinal < root_ref[4]:
            raise Refused("manifest")
        start = root_ref[1] - back
        manifest_ref = [pin, start, encoded, decoded, ordinal, previous]
        if first is not None and start == first_ref[1] and encoded == first_ref[2]:
            manifest = first  # the first use is the requested manifest: fetched once
            if ordinal != first_ref[4] or previous != first_ref[5]:
                raise Refused("manifest")
            _check_layout(manifest, first_ref, keys.identifier, outer=True)
        else:
            manifest = _frame(reader, manifest_ref, None, length, max_read, max_decoded)
            _check_layout(manifest, manifest_ref, None, outer=False)
        if manifest.frame_type != 18:
            raise Refused("manifest")
        payload = _open_checked(
            manifest, manifest_ref, bytes(opener_digest), entry, key
        )
        if _payload_digest(payload) != pin:
            raise Refused("manifest")
        role, body = cbor2.loads(payload)
        if role != 2:
            raise Refused("manifest")
        authority_ref = binding[8]
        if (
            authority_ref[0] != 2
            or not 0 < authority_ref[1][2] <= authority_ref[1][1] <= root_ref[1]
            or not authority_ref[1][4] < root_ref[4]
        ):
            raise Refused("authority")
        a_pin, a_back, a_encoded, a_decoded, a_ordinal, a_previous = authority_ref[1]
        authority_ref = [
            a_pin,
            root_ref[1] - a_back,
            a_encoded,
            a_decoded,
            a_ordinal,
            a_previous,
        ]
        authority = _frame(reader, authority_ref, None, length, max_read, max_decoded)
        _check_layout(authority, authority_ref, None, outer=False)
        payload = _open_checked(
            authority, authority_ref, bytes(opener_digest), entry, key
        )
        if _payload_digest(payload) != a_pin:
            raise Refused("authority")
        role, signed = cbor2.loads(payload)
        if role != 3:
            raise Refused("authority")
        expected_statement = [
            "gts2 recipient snapshot derivation",
            1,
            admission["issuer"],
            admission["history"],
            [1, admission["source_state"]],
            [1, 1],
            [2, admission["audience"]],
            [1],
            admission["capabilities"],
            [1, admission["dataset_digest"]],
            pin,
        ]
        _verify_authority(signed, admission, expected_statement)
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


def _admission(principal):
    """The caller's scope for a principal, derived from the fixture materials.

    Every value comes from the fixture materials and the bytes of the publication, not
    from the
    bootstrap, so the bootstrap is checked against it rather than trusted to supply it.
    """
    if not _authorized(principal):
        return None
    return {
        "authorized": True,
        "principal": principal,
        "representation": hashlib.sha256(RAW).digest(),
        "length": len(RAW),
        "audience": bytes.fromhex(M["audience"]),
        "history": bytes.fromhex(M["history"]),
        "source_state": bytes.fromhex(M["source_selectors"]["final"]),
        "variant": 1,
        "dataset_digest": bytes.fromhex(M["dataset_digest"]),
        "issuer": bytes.fromhex(M["certifier_key_id"]),
        "certifier_public_key": bytes.fromhex(M["certifier_public_key"]),
        "capabilities": [1, list(range(6)), []],
        "policy": 1,
        "generations": [1, 1],
    }


def _bootstrap():
    return cbor2.loads(bytes.fromhex(M["bootstrap"]))


RAW = (OUT / "publication.bin").read_bytes()


@pytest.mark.parametrize(
    "case", CASES["private_queries"], ids=lambda r: "-".join(r[:2])
)
def test_cold_query_answers_every_private_case_from_ranges(case):
    principal, subject, outcome, count = case
    reader = Ranges(RAW)
    result = cold_query(reader, _bootstrap(), subject, admission=_admission(principal))
    assert result == (outcome, count)
    assert reader.calls == (4 if _authorized(principal) else 0)


def test_warm_hit_and_absence_read_only_root_and_manifest():
    admitted = {}
    cold = Ranges(RAW)
    first = cold_query(
        cold,
        _bootstrap(),
        "a",
        admission=_admission("reviewer"),
        admitted=admitted,
    )
    assert first == ("exact", 1) and cold.calls == 4
    bootstrap = _bootstrap()
    warm = Ranges(RAW)
    assert (
        cold_query(
            warm,
            bootstrap,
            "a",
            admission=_admission("reviewer"),
            admitted=admitted,
        )
        == first
    )
    assert warm.calls == 3 and cold.bytes - warm.bytes == bootstrap[8][0][2]
    absent = Ranges(RAW)
    assert cold_query(
        absent,
        bootstrap,
        "public",
        admission=_admission("reviewer"),
        admitted=admitted,
    ) == ("absent", 0)
    assert absent.calls == 3


def test_withheld_first_use_or_root_is_incomplete_not_absent():
    discovery = Ranges(RAW)
    cold_query(discovery, _bootstrap(), "a", admission=_admission("reviewer"))
    first_use_start, root_start = discovery.starts[1], discovery.starts[2]
    # The first use is the manifest, fetched once; withheld first use opens nothing.
    assert len(discovery.starts) == 4  # keys, first use (the manifest), root, authority
    reader = Ranges(RAW, withheld=frozenset({first_use_start}))
    opened = []
    result = cold_query(
        reader,
        _bootstrap(),
        "public",
        admission=_admission("reviewer"),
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
        admission=_admission("reviewer"),
        on_block=opened.append,
    )
    assert result == ("incomplete", None) and opened == ["setup"]


def test_revocation_is_checked_before_a_warm_hit_reads_anything():
    admitted = {}
    cold_query(
        Ranges(RAW),
        _bootstrap(),
        "a",
        admission=_admission("reviewer"),
        admitted=admitted,
    )
    assert admitted
    reader = Ranges(RAW)
    result = cold_query(
        reader,
        _bootstrap(),
        "a",
        admission=None,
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
            admission=_admission("reviewer"),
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
            admission=_admission("reviewer"),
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
            admission=_admission("reviewer"),
        )


def _cold(admission, bootstrap=None, reader=None, admitted=None, **kwargs):
    return cold_query(
        reader or Ranges(RAW),
        bootstrap or _bootstrap(),
        "a",
        admission=admission,
        admitted=admitted,
        **kwargs,
    )


def test_root_from_another_history_or_variant_is_refused_by_binding():
    other_history = _admission("reviewer")
    other_history["history"] = bytes(32)
    with pytest.raises(Refused, match="binding"):
        _cold(other_history)
    other_variant = _admission("reviewer")
    other_variant["variant"] = 2
    with pytest.raises(Refused, match="binding"):
        _cold(other_variant)


def test_statement_issuer_mismatch_is_refused_before_the_signature():
    wrong_issuer = _admission("reviewer")
    wrong_issuer["issuer"] = bytes(32)
    with pytest.raises(Refused, match="statement"):
        _cold(wrong_issuer)


def test_warm_hit_is_scoped_by_audience_and_generations():
    admitted = {}
    assert _cold(_admission("reviewer"), admitted=admitted) == ("exact", 1)
    other_audience = _admission("reviewer")
    other_audience["audience"] = bytes(32)
    reader = Ranges(RAW)
    assert _cold(other_audience, reader=reader, admitted=admitted) == (
        "unavailable",
        None,
    )
    assert reader.calls == 0
    regenerated = _admission("reviewer")
    regenerated["generations"] = [2, 2]
    reader = Ranges(RAW)
    assert _cold(regenerated, reader=reader, admitted=admitted) == ("exact", 1)
    assert (
        reader.calls == 4
    )  # the changed generation misses the cache and rereads setup


def test_setup_chain_must_be_opener_then_keys_ordinal_zero_then_first_use_ordinal_one():
    for path, value in ((("keys", 4), 1), (("first", 4), 2)):
        bootstrap = _bootstrap()
        ref = bootstrap[8][0] if path[0] == "keys" else bootstrap[8][1]
        ref[path[1]] = value
        with pytest.raises(Refused, match="chain|ordinal|predecessor"):
            _cold(_admission("reviewer"), bootstrap=bootstrap)
    bootstrap = _bootstrap()
    bootstrap[8][0][5] = bytes(32)  # keys predecessor is not the opener
    with pytest.raises(Refused, match="chain"):
        _cold(_admission("reviewer"), bootstrap=bootstrap)


@pytest.mark.parametrize("start", [-1, 2**64, len(RAW) + 1])
def test_out_of_range_extents_are_refused_before_any_request(start):
    bootstrap = _bootstrap()
    bootstrap[8][0][1] = start
    reader = Ranges(RAW)
    with pytest.raises(Refused, match="extent"):
        _cold(_admission("reviewer"), bootstrap=bootstrap, reader=reader)
    assert reader.calls == 0


class ShortRanges(Ranges):
    def read(self, start, length):
        return super().read(start, length)[:-1]


def test_short_response_is_refused():
    with pytest.raises(Refused, match="short"):
        _cold(_admission("reviewer"), reader=ShortRanges(RAW))
