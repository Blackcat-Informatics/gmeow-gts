# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the promoted P10 descriptor corpus against P10 section 4.7 and section 8.6.

The cases are read from `vectors/v2/P10/snapshot-descriptors/physical/cases.json`.
Each segment is opened from its pinned manifest through a counted byte-range source.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from _descriptor_evaluator import evaluate
from test_native_snapshot_vectors import CASES as NATIVE
from test_snapshot_descriptor_vectors import (
    DOC,
    LABEL_PAYLOAD,
    MULTI,
    PHYSICAL,
    PRIMARY,
    SECONDARY,
    SINGLE,
    OverBudget,
    Reader,
    Structure,
    Withheld,
    enumerate_frames,
    load,
    opened,
    pin,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
LABEL_KEY_BYTES = bytes([PRIMARY, 1, 1])
CASE = {case["name"]: case for case in DOC["cases"]}
ROWS = ["r1", "r2"]


@dataclass
class Certification:
    """A certified catalog: its entries, verified once, in ascending key order."""

    entries: list
    manifest: str  # the manifest pin (payload digest) it certifies, in hexadecimal
    catalog: str  # the catalog payload digest it certifies, in hexadecimal

    def matches(self, served: int) -> list:
        """The verified secondary entries of a class, from the pages already read."""
        prefix = bytes([SECONDARY, served])
        return [(k, t) for k, t in self.entries if bytes(k).startswith(prefix)]


def walk(
    reader: Reader, offset: int, body: list, lower: bytes | None, upper: bytes | None
) -> list:
    """Verified entries beneath a page, each page read once.

    The page keys ascend strictly and lie in the half-open range inherited from the
    parent. Each child's minimum is the exact minimum of its subtree.
    """
    children = body[2]
    if body[1] == 0:
        previous = None
        for key, _ in children:
            key = bytes(key)
            if previous is not None and key <= previous:
                raise Structure("catalog key")
            if (lower is not None and key < lower) or (
                upper is not None and key >= upper
            ):
                raise Structure("catalog fence")
            previous = key
        return list(children)
    minimums = [bytes(m) for m, _ in children]
    found: list = []
    for i, (_, child) in enumerate(children):
        minimum = minimums[i]
        if i and minimum <= minimums[i - 1]:
            raise Structure("catalog key")
        if (lower is not None and minimum < lower) or (
            upper is not None and minimum >= upper
        ):
            raise Structure("catalog fence")
        bound = minimums[i + 1] if i + 1 < len(minimums) else upper
        child_offset, child_body = reader.child(offset, body[1], child)
        got = walk(reader, child_offset, child_body, minimum, bound)
        if not got or bytes(got[0][0]) != minimum:
            raise Structure("catalog fence")
        found.extend(got)
    return found


def certify(reader: Reader, manifest_offset: int, manifest: list) -> Certification:
    """Certify the catalog: routing, key uniqueness, mask, projection and identity."""
    root_offset, root = reader.root(manifest_offset, manifest)
    entries = walk(reader, root_offset, root, None, None)
    primary: dict[bytes, list] = {}
    secondary: dict[bytes, list] = {}
    for key, target in entries:
        key = bytes(key)
        table = primary if key[0] == PRIMARY else secondary
        if key in table:  # full-key uniqueness, before any map insertion
            raise Structure("catalog key")
        table[key] = target
    mask = 0
    projected = set()
    for key, target in primary.items():
        if target[0] == 1:
            for served in target[2]:
                mask |= 1 << (served - 1)
                projected.add(bytes([SECONDARY, served]) + key[1:])
    if mask != manifest[7][0]:
        raise Structure("catalog mask")
    if projected != set(secondary):
        raise Structure("catalog projection")
    for key, target in secondary.items():
        mine = primary[bytes([PRIMARY]) + key[2:]]
        located = target[1]
        if target[0] != mine[1] or located[0] != mine[3][0] or located[3] != mine[3][3]:
            raise Structure("catalog identity")
    return Certification(
        entries, reader.locator["digest"], bytes(manifest[7][1][0]).hex()
    )


def certificate_for(
    reader: Reader, offset: int, manifest: list
) -> Certification | Structure:
    """Certify and keep the outcome: a failure is returned, never swallowed."""
    try:
        return certify(reader, offset, manifest)
    except Structure as failure:
        return failure


def withheld_catalog(name: str) -> frozenset[int]:
    return frozenset(enumerate_frames(load(name))) - {pin(name)["offset"]}


@pytest.mark.parametrize("name", ["packing-two-leaf", "packing-single-leaf"])
def test_packings_find_the_same_descriptor_at_their_own_height(name: str) -> None:
    case = CASE[name]
    reader, source, manifest = opened(case["segment"])
    leaf, target = reader.lookup(
        pin(case["segment"])["offset"], manifest, bytes(case["key"])
    )
    role, body = reader.payload(leaf, target)
    assert (role, body[:2]) == (2, [1, 1])
    assert source.requests == case["requests"]
    root = reader.root(pin(case["segment"])["offset"], manifest)[1]
    assert root[1] + 1 == case["height"]
    assert case["outcome"] == "exact"


def test_withheld_catalog_leaves_the_lookup_incomplete_without_reading_a_payload() -> (
    None
):
    case = CASE["withheld-catalog"]
    name = case["segment"]
    reader, source, manifest = opened(name, withheld=withheld_catalog(name))
    with pytest.raises(Withheld):
        reader.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    assert source.requests == case["requests"]
    assert source.withheld_attempts == case["withheld_attempts"]
    assert case["outcome"] == "incomplete"


def test_core_scan_reads_only_the_manifest_with_or_without_the_catalog() -> None:
    case = CASE["core-scan-fallback"]
    name = case["segment"]
    rows = dict(opened(name)[2][6])[case["family"]][1]
    reader, source, manifest = opened(name, withheld=withheld_catalog(name))
    assert dict(manifest[6])[case["family"]][1] == rows
    assert rows == [[NATIVE["tiny_packings"]["graph_id"], 0]]
    assert source.requests == case["requests"]
    assert source.served_ranges == [(pin(name)["offset"], pin(name)["length"])]
    assert source.withheld_attempts == 0
    assert case["outcome"] == "exact"


@pytest.mark.parametrize(
    "name",
    [
        "pruning-assertion-matches",
        "stale-binding-manifest",
        "stale-binding-source",
        "stale-binding-kind",
        "stale-binding-payload",
    ],
)
def test_assertion_prunes_only_when_binding_manifest_and_payload_match(
    name: str,
) -> None:
    case = CASE[name]
    selected = case["binding"]
    authority = case["authority"]
    payload = authority.get("payload", LABEL_PAYLOAD)
    attested = (
        authority["binding"] == selected
        and pin(authority["segment"])["digest"] == pin(case["segment"])["digest"]
        and payload == LABEL_PAYLOAD
        and (authority.get("kind", 1), authority.get("revision", 1)) == (1, 1)
    )
    snapshot = {**selected, "manifest": pin(case["segment"])["digest"]}
    result = evaluate(
        {
            "binding": "current",
            "descriptors": [
                {
                    "id": "D1",
                    "kind": 1,
                    "revision": 1,
                    "requirement": 2,
                    "serves": [2],
                    "coverage": 1,
                    "binding": "current",
                    "payload": "ok",
                    "verified": False,
                    "attested": attested,
                    "candidates": ["r1"],
                    "witnesses": [],
                    "covers_query": True,
                }
            ],
            "query": {"class": "label_lookup"},
            "invocation": "accelerator",
            "core": "complete",
            "core_rows": ROWS,
            "disabled": [],
        },
        {"current": snapshot},
    )
    assert result["outcome"] == case["outcome"]
    assert result["rows"] == ROWS  # the core scan decides in every case
    assert result["used"] == case["used"]
    assert result["findings"] == case["findings"]


def test_key_below_the_first_minimum_is_a_verified_absence() -> None:
    case = CASE["absence-below-first-minimum"]
    name = case["segment"]
    reader, source, manifest = opened(name)
    assert reader.lookup(pin(name)["offset"], manifest, bytes(case["key"])) is None
    assert source.requests == case["requests"]
    assert case["outcome"] == "absent"


def test_withheld_payload_is_incomplete_and_names_the_expected_identity() -> None:
    case = CASE["withheld-payload"]
    name = case["segment"]
    probe, _, manifest = opened(name)
    leaf, target = probe.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    payload_offset = leaf - target[3][1]
    reader, source, manifest = opened(name, withheld=frozenset({payload_offset}))
    leaf, target = reader.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    with pytest.raises(Withheld):
        reader.payload(leaf, target)
    assert bytes(target[3][0]).hex() == LABEL_PAYLOAD  # the identity still owed
    assert source.requests == case["requests"]
    assert source.withheld_attempts == case["withheld_attempts"]
    assert case["outcome"] == "incomplete"


def test_catalog_that_agrees_certifies_on_both_packings() -> None:
    for name in ("segment.bin", "segment-single-leaf.bin"):
        reader, _, manifest = opened(name)
        certify(reader, pin(name)["offset"], manifest)
    assert CASE["catalog-agrees"]["outcome"] == "exact"


@pytest.mark.parametrize(
    "name",
    [
        "mask-mismatch",
        "projection-mismatch",
        "secondary-length-mismatch",
        "secondary-identity-mismatch",
        "secondary-coverage-mismatch",
    ],
)
def test_certification_rejects_a_secondary_entry_that_disagrees_with_its_primary(
    name: str,
) -> None:
    case = CASE[name]
    segment = case["segment"]
    reader, source, manifest = opened(segment)
    with pytest.raises(Structure, match=case["failure"]):
        certify(reader, pin(segment)["offset"], manifest)
    # Certification compares the pages alone: no descriptor payload is fetched.
    assert len(source.served_ranges) == source.requests
    payloads = [
        offset
        for offset, frame in enumerate_frames(load(segment)).items()
        if frame["body"][0] in (1, 2) and frame["body"][1] == 1
    ]
    assert not {offset for offset, _ in source.served_ranges} & set(payloads)
    assert case["outcome"] == "failed"


def test_corpus_names_each_segment_it_uses() -> None:
    used = {case["segment"] for case in DOC["cases"]}
    used |= {c["authority"]["segment"] for c in DOC["cases"] if "authority" in c}
    assert used <= {v["segment"] for v in DOC["variants"]}
    assert all((PHYSICAL / name).is_file() for name in used)


# The remaining checks follow P10 section 8.6: a certificate before a clear bit is
# trusted, the shape of pages and manifests, admission, and the payload rules.
FOLDER = PHYSICAL.parent
SHAPES = json.loads((FOLDER / "shapes.json").read_text(encoding="utf-8"))
WITNESSES = json.loads((FOLDER / "witnesses.json").read_text(encoding="utf-8"))
PAGE_CAP = 4096


class Incomplete(Exception):
    """Discovery cannot be decided: the certification evidence is missing."""


def discover(
    reader: Reader,
    offset: int,
    manifest: list,
    served: int,
    certificate: Certification | Structure | None,
) -> list:
    """Discover the required descriptors of a class (QS-11 and QS-12).

    An admitted certificate outcome is used as given: a failed one raises whatever the
    bit or the traversal holds. Under a certificate a clear bit needs no read and a set
    bit scans the class prefix only. Without one the reader certifies the catalog
    itself within its limit, or reports `Incomplete`, and answers from the matches that
    certification verified, so no page is read twice.
    """
    if isinstance(certificate, Structure):
        raise certificate
    if isinstance(certificate, Certification) and (
        certificate.manifest != reader.locator["digest"]
        or certificate.catalog != bytes(manifest[7][1][0]).hex()
    ):
        certificate = None  # scoped to another manifest pin or catalog: not used
    if certificate is not None:
        if not manifest[7][0] & (1 << (served - 1)):
            return []
        return reader.prefix_scan(offset, manifest, bytes([SECONDARY, served]))
    try:
        local = certify(reader, offset, manifest)
    except OverBudget as exc:
        raise Incomplete(manifest[7][1][0]) from exc
    except Withheld as exc:
        raise Incomplete(exc.args[0], "withheld") from exc
    return local.matches(served)


def admitted(name: str) -> Certification | Structure:
    """A certificate outcome that another party obtained by reading the catalog."""
    reader, _, manifest = opened(name)
    return certificate_for(reader, pin(name)["offset"], manifest)


def test_clear_bit_with_a_certificate_needs_no_catalog_read() -> None:
    case = CASE["clear-bit-with-certificate"]
    certificate = admitted(case["segment"])
    assert isinstance(certificate, Certification)
    reader, source, manifest = opened(case["segment"])
    off = pin(case["segment"])["offset"]
    assert discover(reader, off, manifest, case["served"], certificate) == []
    assert source.requests == case["requests"]
    assert case["outcome"] == "absent"


def test_a_certificate_of_another_catalog_is_not_used() -> None:
    case = CASE["certificate-of-another-catalog-not-used"]
    foreign = admitted(case["certificate_segment"])
    assert isinstance(foreign, Certification)
    segment = case["segment"]
    reader, _, manifest = opened(segment)
    with pytest.raises(Structure, match=case["failure"]):
        discover(reader, pin(segment)["offset"], manifest, case["served"], foreign)
    # On an honest catalog the foreign certificate buys no shortcut either.
    honest = case["honest_segment"]
    reader, source, manifest = opened(honest)
    found = discover(
        reader, pin(honest)["offset"], manifest, case["honest_served"], foreign
    )
    assert found == [] and source.requests == case["honest_requests"]
    own = admitted(honest)
    reader, source, manifest = opened(honest)
    discover(reader, pin(honest)["offset"], manifest, case["honest_served"], own)
    assert source.requests == 1  # its own certificate does
    assert case["outcome"] == "failed"


def test_set_bit_with_a_certificate_scans_only_the_class_prefix() -> None:
    case = CASE["set-bit-with-certificate"]
    certificate = admitted(case["segment"])
    reader, source, manifest = opened(case["segment"])
    off = pin(case["segment"])["offset"]
    found = discover(reader, off, manifest, case["served"], certificate)
    assert len(found) == case["matches"]
    assert source.requests == case["requests"]  # fewer than the whole catalog
    assert case["outcome"] == "exact"


def test_clear_bit_without_a_certificate_is_verified_locally_within_the_limit() -> None:
    case = CASE["clear-bit-verified-locally"]
    reader, source, manifest = opened(case["segment"])
    off = pin(case["segment"])["offset"]
    assert discover(reader, off, manifest, case["served"], None) == []
    assert source.requests == case["requests"]
    over = CASE["clear-bit-uncertified-over-budget"]
    reader, source, manifest = opened(over["segment"], limit=over["request_limit"])
    with pytest.raises(Incomplete) as caught:
        discover(reader, off, manifest, over["served"], None)
    assert caught.value.args[0] == manifest[7][1][0]  # the catalog root identity
    assert over["finding"] == "certification" and over["outcome"] == "incomplete"


def test_withheld_page_without_a_certificate_leaves_discovery_incomplete() -> None:
    case = CASE["uncertified-withheld-page"]
    name = case["segment"]
    leaf = next(
        offset
        for offset, frame in enumerate_frames(load(name)).items()
        if frame["role"] == 2 and frame["body"][0] == 4 and frame["body"][1] == 0
    )
    reader, source, manifest = opened(name, withheld=frozenset({leaf}))
    with pytest.raises(Incomplete) as caught:
        discover(reader, pin(name)["offset"], manifest, case["served"], None)
    assert caught.value.args == (leaf, case["finding"])
    assert source.requests == case["requests"]
    assert source.withheld_attempts == case["withheld_attempts"]
    assert case["outcome"] == "incomplete"


def test_one_withheld_page_is_ignored_by_an_accelerator_and_decides_required_mode() -> (
    None
):
    case = CASE["withheld-page-accelerator-and-required"]
    name, off = case["segment"], pin(case["segment"])["offset"]
    key = bytes(case["key"])
    leaf = next(
        offset
        for offset, frame in enumerate_frames(load(name)).items()
        if frame["role"] == 2
        and frame["body"][0] == 4
        and frame["body"][1] == 0
        and any(bytes(k) == key for k, _ in frame["body"][2])
    )
    withheld = frozenset({leaf})

    advisory = {
        "id": "D1",
        "kind": 1,
        "revision": 1,
        "requirement": 2,
        "serves": [2],
        "coverage": 2,
        "binding": "current",
        "payload": "ok",
        "verified": True,
        "attested": False,
        "candidates": [],
        "witnesses": [],
        "covers_query": False,
    }

    def evaluated(descriptor: dict, **fields: object) -> dict:
        return evaluate(
            {
                "binding": "current",
                "descriptors": [descriptor],
                "query": {"class": "label_lookup"},
                "core": "complete",
                "core_rows": ROWS,
                "disabled": [],
                **fields,
            },
            {"current": {"binding": "current"}},
        )

    # Accelerator: the lookup meets the withheld page, and the evaluator is told
    # exactly what the reader met.
    reader, _, manifest = opened(name, withheld=withheld)
    try:
        reader.lookup(off, manifest, key)
    except Withheld:
        met = True
    else:
        met = False
    assert met
    result = evaluated({**advisory, "withheld": met}, invocation="accelerator")
    assert result["outcome"] == case["accelerator"]["outcome"]
    assert result["rows"] == case["accelerator"]["rows"] == ROWS
    assert result["findings"] == case["accelerator"]["findings"]
    # Required: discovery without a certificate reads the same page.
    reader, _, manifest = opened(name, withheld=withheld)
    try:
        discover(reader, off, manifest, case["served"], None)
    except Incomplete as incomplete:
        assert incomplete.args == (leaf, "withheld")
        discovery = incomplete.args[1]
    else:
        raise AssertionError("discovery decided over a withheld page")
    result = evaluated(advisory, invocation="required", discovery=discovery)
    assert result["outcome"] == case["required"]["outcome"]
    assert result["findings"] == case["required"]["findings"]
    assert result["rows"] is None
    assert case["outcome"] == "incomplete"


def test_local_certification_returns_its_matches_within_an_exact_budget() -> None:
    case = CASE["set-bit-uncertified-exact-budget"]
    reader, source, manifest = opened(case["segment"], limit=case["request_limit"])
    off = pin(case["segment"])["offset"]
    found = discover(reader, off, manifest, case["served"], None)
    assert len(found) == case["matches"]
    assert source.requests == case["requests"] == case["request_limit"]
    assert case["outcome"] == "exact"


@pytest.mark.parametrize(
    "name",
    [
        "mask-mismatch",
        "mask-clear-with-secondary",
        "omitted-secondary-with-clear-bit",
        "partial-secondary-with-set-bit",
        "fence-child-minimum-raised",
        "fence-child-minimum-lowered",
        "fence-key-above-upper",
        "duplicate-full-key",
    ],
)
def test_discovery_never_decides_from_a_catalog_that_fails_certification(
    name: str,
) -> None:
    case = CASE[name]
    segment, off = case["segment"], pin(case["segment"])["offset"]
    outcome = admitted(segment)
    assert isinstance(outcome, Structure)  # no certificate exists
    assert case["failure"] in str(outcome)
    reader, _, manifest = opened(segment)
    if "prefix_scan_rows" in case:
        # The prefix alone looks decided: empty like an empty class, or one entry.
        found = reader.prefix_scan(off, manifest, bytes([SECONDARY, case["served"]]))
        assert len(found) == case["prefix_scan_rows"]
    # The failed outcome is kept for every bit and traversal: it is never lost.
    with pytest.raises(Structure, match=case["failure"]):
        discover(reader, off, manifest, case["served"], outcome)
    reader, _, manifest = opened(segment)
    with pytest.raises(Structure, match=case["failure"]):
        discover(reader, off, manifest, case["served"], None)
    assert case["outcome"] == "failed"


def test_exact_routing_certifies_and_class_three_has_its_one_entry() -> None:
    case = CASE["fence-valid-neighbour"]
    segment, off = case["segment"], pin(case["segment"])["offset"]
    certificate = admitted(segment)
    assert isinstance(certificate, Certification)
    reader, _, manifest = opened(segment)
    found = discover(reader, off, manifest, case["served"], certificate)
    assert len(found) == case["matches"] == 1
    reader, _, manifest = opened(segment)
    assert len(discover(reader, off, manifest, case["served"], None)) == 1
    assert case["outcome"] == "exact"


def is_uint(value: object) -> bool:
    return type(value) is int and 0 <= value < 1 << 64


def as_bytes(value: object) -> bytes:
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value)


def check_located(ref: object, parent: int) -> None:
    ok = isinstance(ref, list) and len(ref) == 4
    ok = ok and len(as_bytes(ref[0])) == 32 and all(is_uint(v) for v in ref[1:])
    if not ok:
        raise Structure("target")
    _, distance, encoded, _ = ref
    if not 0 < encoded <= distance <= parent:
        raise Structure("located")


def check_key(key: bytes) -> None:
    if key[:1] == b"\x01":
        ok = len(key) == 3 and key[1] >= 1 and key[2] >= 1
    elif key[:1] == b"\x02":
        ok = len(key) == 4 and 1 <= key[1] <= 64 and key[2] >= 1 and key[3] >= 1
    else:
        ok = False
    if not ok:
        raise Structure("key")


def check_serves(serves: object) -> None:
    ok = isinstance(serves, list) and serves and all(is_uint(v) for v in serves)
    if not ok or any(not 1 <= v <= 64 for v in serves) or serves != sorted(set(serves)):
        raise Structure("serves")


def validate_page(
    level: int, encoded: int, decoded: int, children: list, parent: int
) -> str:
    """Check a catalog page. Return `ok` or `unsupported`, or raise Structure."""
    if encoded > PAGE_CAP or decoded > PAGE_CAP:
        raise Structure("size")
    if not 1 <= len(children) <= 16:
        raise Structure("children")
    result, previous = "ok", None
    for raw_key, target in children:
        key = as_bytes(raw_key)
        check_key(key)
        if previous is not None and key <= previous:
            raise Structure("order")
        previous = key
        if level > 0:
            check_located(target, parent)
            continue
        want = 4 if key[0] == PRIMARY else 2
        if not isinstance(target, list) or len(target) != want:
            raise Structure("target")
        values = target[:2] if key[0] == PRIMARY else target[:1]
        if not all(is_uint(v) for v in values):
            raise Structure("target")
        if key[0] == SECONDARY and key[1] > 6:
            result = "unsupported"  # a class from 7 to 64 is unimplemented
        if key[0] == PRIMARY:
            check_serves(target[2])
            if max(target[2]) > 6:
                result = "unsupported"
        check_located(target[-1], parent)
        requirement = target[0] if key[0] == PRIMARY else 1
        coverage = target[1] if key[0] == PRIMARY else target[0]
        if requirement not in (1, 2) or coverage not in (1, 2, 3, 4):
            result = "unsupported"
    return result


def check_manifest(arity: int, mask: int | None) -> str:
    if arity not in (7, 8):
        raise Structure("arity")
    if arity == 8 and mask is not None and not is_uint(mask):
        raise Structure("mask")
    return "ok"


def check_nesting(depth: int) -> str:
    if depth > 2:
        raise Structure("nesting")
    return "ok"


def admit(encoded: int, decoded: int, caller: int, page: bool = False) -> str:
    """Admit a body from its reference alone, before any read (QS-8)."""
    if page and (decoded > PAGE_CAP or encoded > PAGE_CAP):
        raise Structure("size")
    return "incomplete" if decoded > caller else "ok"


def run_shape(case: dict) -> str:
    kind = case["type"]
    if kind == "page":
        return validate_page(
            case["level"],
            case["encoded"],
            case["decoded"],
            case["children"],
            case["parent_offset"],
        )
    if kind == "manifest":
        return check_manifest(case["arity"], case.get("mask"))
    if kind == "nesting":
        return check_nesting(case["depth"])
    return admit(
        case["encoded"],
        case["decoded"],
        case["caller_decoded"],
        case.get("page", False),
    )


@pytest.mark.parametrize("case", SHAPES["cases"], ids=lambda c: c["name"])
def test_shape_cases_give_the_recorded_result(case: dict) -> None:
    expected = case["expected"]
    if expected.startswith("structure:"):
        with pytest.raises(Structure, match=expected.split(":", 1)[1]):
            run_shape(case)
    else:
        assert run_shape(case) == expected


@pytest.mark.parametrize("name", [MULTI, SINGLE])
def test_every_page_of_a_written_catalog_passes_the_shape_rules(name: str) -> None:
    pages = [
        (offset, frame)
        for offset, frame in enumerate_frames(load(name)).items()
        if frame["role"] == 2 and frame["body"][0] == 4
    ]
    assert pages
    for offset, frame in pages:
        body = frame["body"]
        assert (
            validate_page(body[1], frame["length"], frame["decoded"], body[2], offset)
            == "ok"
        )


def test_an_over_limit_payload_is_refused_before_any_request() -> None:
    reader, source, manifest = opened(MULTI)
    leaf, target = reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY_BYTES)
    ref = target[3]
    before = source.requests
    assert admit(ref[2], ref[3], ref[3] - 1) == "incomplete"
    assert source.requests == before  # refused from the reference alone
    assert admit(ref[2], ref[3], ref[3]) == "ok"
    assert reader.payload(leaf, target)[0] == 2
    assert source.requests == before + 1


def test_label_and_token_rules_give_the_witnessed_results() -> None:
    import gen_snapshot_descriptor_vectors as gen

    for case in WITNESSES["labels"]:
        assert gen.label_form(case["input"]) == (case["label"], case["key"]), case[
            "name"
        ]
    entries = WITNESSES["entries"]
    pairs = [tuple(pair) for pair in entries["input"]]
    assert gen.label_entries(pairs) == entries["expected"]
    for case in WITNESSES["tokens"]:
        assert gen.tokens(case["input"]) == case["tokens"], case["name"]
    postings = WITNESSES["postings"]
    literals = [tuple(pair) for pair in postings["input"]]
    assert gen.postings_from(literals) == postings["expected"]
    for case in WITNESSES["scopes"]:
        assert gen.scope_covers(case["scope"]) is case["covers"]
