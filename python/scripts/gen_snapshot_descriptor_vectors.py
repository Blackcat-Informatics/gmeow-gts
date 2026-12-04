# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generate the physical vectors of the snapshot descriptors of P10 section 8.6.

The segment is written by the publication Arena, so it begins with the segment
header and every frame names the identifier of the frame before it. It holds a
label descriptor (kind 1), a postings descriptor (kind 2) and a paged catalog
of role-2 pages. The catalog keys are primary and secondary descriptor keys, and
its pages hold no binding. Each descriptor is located from the catalog by
backward distance, encoded length and decoded length, and each payload pin is the
P1 payload digest of the decoded payload.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

import cbor2

import gen_snapshot_vectors as dataset
from gen_native_snapshot_vectors import ORDERS, prefix_page
from gts.v2.frame import decode_frame

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _snapshot_publication import Arena, Location  # noqa: E402

FANOUT = 16

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "v2" / "P10" / "snapshot-descriptors" / "physical"
NATIVE = ROOT / "vectors" / "v2" / "P10" / "snapshot-native-layout"
LABEL_CAP = 512
ROLE_BLOCK = 2  # the role-2 layout tag of the native layout
# The body tag of a descriptor catalog page (docs/v2/P10.md, section 8.6).
TAG_DESCRIPTORS = 4


def digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


UCD = json.loads(
    (ROOT / "vectors/v2/P10/snapshot-descriptors/ucd-17.0.0.json").read_text(
        encoding="utf-8"
    )
)


def _member(table: list[list[int]], cp: int) -> bool:
    """Return whether a code point lies in one of the sorted, disjoint ranges."""
    lo, hi = 0, len(table)
    while lo < hi:
        mid = (lo + hi) // 2
        a, b = table[mid]
        if cp < a:
            hi = mid
        elif cp > b:
            lo = mid + 1
        else:
            return True
    return False


LOWER = {cp: tuple(mapped) for cp, mapped in UCD["lower"]}
_CCC = dict(UCD["ccc"])
_DECOMP = {cp: tuple(mapping) for cp, mapping in UCD["decomposition"]}
_HANGUL_S, _HANGUL_L, _HANGUL_V, _HANGUL_T = 0xAC00, 0x1100, 0x1161, 0x11A7
_HANGUL_N = 21 * 28
_HANGUL_LAST = _HANGUL_S + 19 * _HANGUL_N - 1
_PAIRS = {
    mapping: cp
    for cp, mapping in _DECOMP.items()
    if len(mapping) == 2 and not _member(UCD["composition_exclusion"], cp)
}


def _ccc(cp: int) -> int:
    return _CCC.get(cp, 0)


def _decompose(cps: list[int]) -> list[int]:
    """Full canonical decomposition, recursive, with algorithmic Hangul syllables."""
    out: list[int] = []
    stack = list(reversed(cps))
    while stack:
        cp = stack.pop()
        if _HANGUL_S <= cp <= _HANGUL_LAST:
            index = cp - _HANGUL_S
            lead, rest = divmod(index, _HANGUL_N)
            vowel, tail = divmod(rest, 28)
            if tail:
                stack.append(_HANGUL_T + tail)
            stack.append(_HANGUL_V + vowel)
            stack.append(_HANGUL_L + lead)
        elif cp in _DECOMP:
            stack.extend(reversed(_DECOMP[cp]))
        else:
            out.append(cp)
    return out


def _reorder(cps: list[int]) -> list[int]:
    """Canonical ordering: stable-sort each run of non-starters by combining class."""
    out: list[int] = []
    run: list[int] = []
    for cp in cps:
        if _ccc(cp) == 0:
            out.extend(sorted(run, key=_ccc))
            run = []
            out.append(cp)
        else:
            run.append(cp)
    out.extend(sorted(run, key=_ccc))
    return out


def _compose_pair(first: int, second: int) -> int | None:
    """The primary composite of two scalars, algorithmic for Hangul."""
    if _HANGUL_L <= first < _HANGUL_L + 19 and _HANGUL_V <= second < _HANGUL_V + 21:
        return _HANGUL_S + ((first - _HANGUL_L) * 21 + (second - _HANGUL_V)) * 28
    if (
        _HANGUL_S <= first <= _HANGUL_LAST
        and (first - _HANGUL_S) % 28 == 0
        and _HANGUL_T < second < _HANGUL_T + 28
    ):
        return first + (second - _HANGUL_T)
    return _PAIRS.get((first, second))


def nfc(text: str) -> str:
    """Normalization Form C of UCD 17.0.0 (UAX #15), from the pinned tables only."""
    seq = _reorder(_decompose([ord(ch) for ch in text]))
    out: list[int] = []
    starter = -1
    last_ccc = -1
    for cp in seq:
        cc = _ccc(cp)
        if starter >= 0 and (last_ccc == -1 or last_ccc < cc):
            composed = _compose_pair(out[starter], cp)
            if composed is not None:
                out[starter] = composed
                continue
        if cc == 0:
            starter, last_ccc = len(out), -1
        else:
            last_ccc = cc
        out.append(cp)
    return "".join(chr(cp) for cp in out)


def is_white_space(cp: int) -> bool:
    return _member(UCD["white_space"], cp)


def is_alphanumeric(cp: int) -> bool:
    """Alphabetic or General_Category N, as pinned for descriptor kind 2."""
    return _member(UCD["alphabetic"], cp) or _member(UCD["number"], cp)


def _final_sigma(text: str, i: int) -> bool:
    """Final_Sigma: cased, then case-ignorable characters, before the sigma."""
    before = i - 1
    while before >= 0 and _member(UCD["case_ignorable"], ord(text[before])):
        before -= 1
    if before < 0 or not _member(UCD["cased"], ord(text[before])):
        return False
    after = i + 1
    while after < len(text) and _member(UCD["case_ignorable"], ord(text[after])):
        after += 1
    return not (after < len(text) and _member(UCD["cased"], ord(text[after])))


def lower_full(text: str) -> str:
    """Full lowercase of UCD 17.0.0, locale-independent, with contextual Final_Sigma."""
    sigma_cp, sigma_final = UCD["final_sigma"]
    out: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp == sigma_cp and _final_sigma(text, i):
            out.extend(chr(x) for x in sigma_final)
        elif cp in LOWER:
            out.extend(chr(x) for x in LOWER[cp])
        else:
            out.append(ch)
    return "".join(out)


def label_form(value: str) -> tuple[str, str]:
    """Return the label and its key under P10 section 8.6.

    The White_Space runs collapse to one U+0020 and the value is trimmed. The collapsed
    value is normalized to NFC once, then cut at the last scalar boundary within
    LABEL_CAP UTF-8 bytes. The key is the NFC of the full lowercase of the label.
    """
    collapsed = "".join(" " if is_white_space(ord(ch)) else ch for ch in value)
    collapsed = re.sub(" +", " ", collapsed).strip(" ")
    normal = nfc(collapsed)
    encoded = normal.encode("utf-8")
    if len(encoded) > LABEL_CAP:
        normal = encoded[:LABEL_CAP].decode("utf-8", errors="ignore")
    key = nfc(lower_full(normal))
    return normal, key


def tokens(text: str) -> list[str]:
    """Split on non-alphanumeric scalars; keep lowercased runs of two or more."""
    out: list[str] = []
    run: list[str] = []
    for ch in text:
        if is_alphanumeric(ord(ch)):
            run.append(ch)
        else:
            if len(run) >= 2:
                out.append(lower_full("".join(run)))
            run = []
    if len(run) >= 2:
        out.append(lower_full("".join(run)))
    return out


def label_entries(pairs: list[tuple[int, str]]) -> list[list[object]]:
    """The complete (key, subject) pairs of the labels, each with its smallest label.

    A pair is one normalized key of one subject. Two labels of a subject that share a
    key keep the smaller label in unsigned UTF-8 byte order. Entries sort by key then
    subject.
    """
    best: dict[tuple[str, int], str] = {}
    for subject, raw in pairs:
        label, key = label_form(raw)
        held = best.get((key, subject))
        if held is None or label.encode("utf-8") < held.encode("utf-8"):
            best[(key, subject)] = label
    return [[key, subject, best[(key, subject)]] for key, subject in sorted(best)]


def label_body() -> list[object]:
    """Kind 1, revision 1: [1, 1, entries], entries sorted by key then subject."""
    labelled = [
        (1, "Alice  Example"),
        (2, "alicia"),
        (3, "Bob"),
        (4, "  Carol   Dodd "),
    ]
    return [1, 1, label_entries(labelled)]


def postings_from(literals: list[tuple[int, str]]) -> list[list[object]]:
    """Posting lists: tokens ascending, each with its ascending distinct subjects."""
    index: dict[str, set[int]] = {}
    for subject, text in literals:
        for token in tokens(text):
            index.setdefault(token, set()).add(subject)
    return [[token, sorted(index[token])] for token in sorted(index)]


def scope_covers(scope: list[object]) -> bool:
    """Revision 1 knows the empty scope only; any other scope covers nothing."""
    return scope == []


def postings_body() -> list[object]:
    """Kind 2, revision 1: [2, 1, scope, postings]; scope [] names the default scope."""
    literals = [(1, "Alice Example likes glucose"), (3, "glucose levels")]
    return [2, 1, [], postings_from(literals)]


def binding() -> list[object]:
    """The complete binding: state, variant, audience, dataset, manifest pin."""
    return [
        digest("source-state"),
        1,
        1,
        digest("projected-dataset"),
        digest("layout-manifest"),
    ]


PRIMARY, SECONDARY = 1, 2
# (kind, revision, requirement, coverage, served classes).
# Requirement 1 is required, 2 advisory.
SPECS = [
    (
        1,
        1,
        2,
        1,
        [2],
    ),  # label and prefix, advisory, certified exclusion, serves label lookup
    (
        2,
        1,
        1,
        2,
        [3],
    ),  # full-text postings, required, candidate only, serves text search
]


def primary_key(kind: int, revision: int) -> bytes:
    """Key of the (kind, revision) prefix: every descriptor is reachable by it."""
    return bytes([PRIMARY, kind, revision])


def secondary_key(served: int, kind: int, revision: int) -> bytes:
    """Key of the (served class, kind, revision) prefix: required descriptors only."""
    return bytes([SECONDARY, served, kind, revision])


def required_mask() -> int:
    """Bit c-1 is set when some required descriptor serves class c."""
    mask = 0
    for _, _, requirement, _, serves in SPECS:
        if requirement == 1:
            for served in serves:
                mask |= 1 << (served - 1)
    return mask


def native_families() -> tuple[list[object], list[object]]:
    """Return the native tiny inline dataset identity and its six core families.

    The result is manifest fields 2 to 6 (projection root and counts) and the families
    list (codes 0 to 5, each stored inline). A core scan of the descriptor vector reads
    these fields from its manifest and needs no other block.
    """
    case = json.loads((NATIVE / "cases.json").read_bytes())["tiny_packings"]["inline"]
    data = (NATIVE / case["file"]).read_bytes()
    frame = decode_frame(data, case["start"], registry_version=3)
    role, body = cbor2.loads(bytes(frame.stored_payload))
    assert role == 2 and body[:2] == [0, 1] and len(body) == 7
    assert [code for code, _ in body[6]] == [0, 1, 2, 3, 4, 5]
    return body[2:6], body[6]


def skewed(record: list[object], skew: str) -> list[object]:
    """Return a located record whose identity or decoded length no longer matches."""
    digest_, distance, encoded, decoded = record
    if skew == "length":
        assert isinstance(decoded, int)
        return [digest_, distance, encoded, decoded + 1]
    if skew == "identity":
        assert isinstance(digest_, bytes)
        return [bytes([digest_[0] ^ 1]) + digest_[1:], distance, encoded, decoded]
    raise ValueError(skew)


def build(
    pack: int = 1, extra_mask: int = 0, skew: str | None = None
) -> tuple[bytes, dict[str, object]]:
    """Write the segment with the given leaf packing (1 to 16 entries per leaf).

    A skew changes every secondary entry, so that it no longer agrees with its primary
    entry on the payload identity, the decoded length or the coverage. The skew
    "missing" omits the secondary entries, so they are not the projection of the
    primary entries. The skew "maskclear" clears the mask while a required descriptor
    serves a class. The skew "missingclear" omits the secondary entries and clears the
    mask. The skew "partial" adds a second required descriptor of class 3 whose
    secondary entry is omitted, so the mask is set and one secondary entry remains.
    """
    if not 1 <= pack <= 16:
        raise ValueError("a leaf holds 1 to 16 entries")
    arena = Arena(0)
    located = {1: arena.put(label_body()), 2: arena.put(postings_body())}
    entries: list[tuple[bytes, int, int, list[int], Location]] = []
    specs = SPECS + [(2, 2, 1, 2, [3])] if skew == "partial" else SPECS
    for kind, revision, requirement, coverage, serves in specs:
        ref = located[kind]
        entries.append(
            (primary_key(kind, revision), requirement, coverage, serves, ref)
        )
        omitted = skew in ("missing", "missingclear") or (
            skew == "partial" and (kind, revision) == (2, 2)
        )
        if requirement == 1 and not omitted:
            for served in serves:
                entries.append(
                    (
                        secondary_key(served, kind, revision),
                        requirement,
                        coverage,
                        serves,
                        ref,
                    )
                )
    entries.sort(key=lambda e: e[0])
    level = 0
    nodes: list[tuple[bytes, Location]] = []
    for off in range(0, len(entries), pack):
        group = entries[off : off + pack]
        parent = arena.end
        children = [
            [
                key,
                [
                    cov + 1 if skew == "coverage" else cov,
                    skewed(ref.record(parent), skew)
                    if skew in ("length", "identity")
                    else ref.record(parent),
                ],
            ]
            if key[0] == SECONDARY
            else [key, [req, cov, serves, ref.record(parent)]]
            for key, req, cov, serves, ref in group
        ]
        page = arena.put([TAG_DESCRIPTORS, level, children])
        nodes.append((group[0][0], page))
    while len(nodes) > 1:
        level += 1
        parents: list[tuple[bytes, Location]] = []
        for off in range(0, len(nodes), FANOUT):
            band = nodes[off : off + FANOUT]
            parent = arena.end
            children = [[key, page.record(parent)] for key, page in band]
            page = arena.put([TAG_DESCRIPTORS, level, children])
            parents.append((band[0][0], page))
        nodes = parents
    root = nodes[0][1]
    mask = 0 if skew in ("maskclear", "missingclear") else required_mask() | extra_mask
    manifest_at = arena.end
    catalog = root.record(manifest_at)
    # Eight fields: the seven fields of P10 section 6 and the catalog reference. The
    # first seven carry the native tiny dataset, so the core families are real.
    (root_id, terms, quads, graphs), families = native_families()
    manifest = arena.put(
        [
            0,
            1,
            root_id,
            terms,
            quads,
            graphs,
            families,
            [mask, catalog],
        ]
    )
    segment = bytes(arena.data)
    return segment, {
        "pack": pack,
        "manifest_offset": manifest_at,
        "mask": mask,
        "entries": len(entries),
        "manifest_length": manifest.encoded,
        "manifest_decoded": manifest.decoded,
        "manifest_digest": manifest.digest.hex(),
        "label_payload": located[1].digest.hex(),
    }


def build_fence(skew: str) -> tuple[bytes, dict[str, object]]:
    """Write a catalog whose entries are exact but whose routing may be falsified.

    The catalog holds the primary and the secondary entry of the required postings
    descriptor, an exact mask and correct payload digests. The skew "valid" routes
    the two entries through two leaves. The skew "minimum" raises the minimum of the
    second child from the class 3 key to the class 4 key and leaves its leaf alone.
    The skew "duplicate" writes the secondary entry twice in one leaf. The skew
    "lowered" lowers the minimum of the second child below the least key of its leaf.
    The skew "upper" places the secondary entry in the first leaf, above the minimum
    of the second child, whose leaf holds a lower advisory key.
    """
    arena = Arena(0)
    payload = arena.put(postings_body())
    pkey, skey = primary_key(2, 1), secondary_key(3, 2, 1)
    if skew == "duplicate":
        parent = arena.end
        primary = [pkey, [1, 2, [3], payload.record(parent)]]
        secondary = [skey, [2, payload.record(parent)]]
        root = arena.put([TAG_DESCRIPTORS, 0, [primary, secondary, secondary]])
    else:
        left_at = arena.end
        left_entries = [[pkey, [1, 2, [3], payload.record(left_at)]]]
        if skew == "upper":
            left_entries.append([skey, [2, payload.record(left_at)]])
        left = arena.put([TAG_DESCRIPTORS, 0, left_entries])
        right_at = arena.end
        middle = primary_key(9, 1)
        if skew == "upper":
            right_entries = [[middle, [2, 2, [2], payload.record(right_at)]]]
        else:
            right_entries = [[skey, [2, payload.record(right_at)]]]
        right = arena.put([TAG_DESCRIPTORS, 0, right_entries])
        parent = arena.end
        second = {
            "minimum": secondary_key(4, 2, 1),
            "lowered": secondary_key(2, 2, 1),
            "upper": middle,
        }.get(skew, skey)
        root = arena.put(
            [
                TAG_DESCRIPTORS,
                1,
                [[pkey, left.record(parent)], [second, right.record(parent)]],
            ]
        )
    manifest_at = arena.end
    (root_id, terms, quads, graphs), families = native_families()
    manifest = arena.put(
        [
            0,
            1,
            root_id,
            terms,
            quads,
            graphs,
            families,
            [required_mask(), root.record(manifest_at)],
        ]
    )
    segment = bytes(arena.data)
    return segment, {
        "pack": 1,
        "manifest_offset": manifest_at,
        "mask": required_mask(),
        "entries": 3 if skew == "upper" else 2,
        "manifest_length": manifest.encoded,
        "manifest_decoded": manifest.decoded,
        "manifest_digest": manifest.digest.hex(),
    }


def scoped_counts() -> tuple[bytes, bytes, dict]:
    """Publish independently fetchable count levels beside an inline native layout."""
    source_bytes = dataset.build_source(
        [
            ("a", "p", "z", None),
            ("b", "q", ("typed", "blue"), None),
            ("a", "q", "z", "g"),
            ("b", "p", "z", "g"),
        ],
        ["empty"],
    )
    selected = dataset.read_source(source_bytes)
    terms = set(selected.empty_graphs)
    for subject, predicate, obj, graph in selected.quads:
        terms.update((subject, predicate, obj))
        if len(graph) == 2:
            terms.add(graph[1])
    dictionary = sorted(terms, key=dataset.term_key)
    ranks = {term: i for i, term in enumerate(dictionary, 1)}
    rows = [
        (ranks[s], ranks[p], ranks[o], ranks[g[1]] if len(g) == 2 else 0)
        for s, p, o, g in selected.quads
    ]
    q = ranks[dataset.iri("q")]
    graph_counts = Counter(row[3] for row in rows if row[3] != 0)
    graph_counts.update({ranks[g]: 0 for g in selected.empty_graphs})
    families = [[0, [3, dictionary]], [1, [3, sorted(graph_counts.items())]]]
    orders = list(range(1, 5))
    for code in orders:
        keys = sorted(tuple(row[i] for i in ORDERS[code]) for row in rows)
        families.append([1 + code, [3, prefix_page(keys)]])

    features = [[1, q], [2, 1], [2, 2]]
    scopes = [[0], [1, 0], *([1, g] for g in sorted(graph_counts))]
    arena = Arena()
    roots = []
    for kind in (3, 4):
        found = []
        for scope in scopes:
            scoped = sorted(
                (g, s, p, o) for s, p, o, g in rows if scope == [0] or g == scope[1]
            )
            total = len(scoped)
            # Each summary level has its own located block.
            sizes = [min(1, total)] if kind == 3 else sorted({min(1, total), total})
            levels = []
            for seen in sizes:
                predicates = Counter(row[2] for row in scoped[:seen])
                tags = Counter(dictionary[row[3] - 1][0] for row in scoped[:seen])
                levels.append(
                    (seen, arena.put(["hits", [predicates[q], tags[1], tags[2]]]))
                )
            found.append((scope, total, levels))
        root_start = arena.end
        entries = [
            [
                scope,
                total,
                features,
                [[seen, loc.record(root_start)] for seen, loc in levels],
            ]
            for scope, total, levels in found
        ]
        roots.append(arena.put(["counts", kind, 1, orders, entries]))
    leaf = arena.end
    page = arena.put(
        [
            TAG_DESCRIPTORS,
            0,
            [
                [primary_key(3, 1), [2, 3, [1, 4, 5], roots[0].record(leaf)]],
                [primary_key(4, 1), [2, 4, [4, 5], roots[1].record(leaf)]],
            ],
        ]
    )
    manifest = arena.put(
        [
            0,
            1,
            selected.dataset_digest,
            len(dictionary),
            len(rows),
            len(graph_counts),
            families,
            [0, page.record(arena.end)],
        ]
    )
    case = {
        "segment": "scoped-counts.bin",
        "source": "counts-source.bin",
        "source_state": selected.state.hex(),
        "dataset": selected.dataset_digest.hex(),
        "variant": 1,
        "audience": 1,
        "manifest_offset": manifest.start,
        "manifest_length": manifest.encoded,
        "manifest_decoded": manifest.decoded,
        "manifest_digest": manifest.digest.hex(),
        "predicate": q,
        "estimated_candidate_graphs": [ranks[dataset.iri("g")]],
        "matching_graphs": [0, ranks[dataset.iri("g")]],
        "whole_predicate_intervals": [[0, 3], [2, 2]],
    }
    return source_bytes, bytes(arena.data), case


POSTINGS_KEY = [SECONDARY, 3, 2, 1]
LABEL_KEY = [PRIMARY, 1, 1]
BINDING = {
    "source": digest("source-state").hex(),
    "variant": 1,
    "audience": 1,
    "dataset": digest("projected-dataset").hex(),
}


def cases() -> list[dict[str, object]]:
    """The expected results of the physical vectors, as the text derives them."""
    stale_source = {**BINDING, "source": digest("earlier-source-state").hex()}
    return [
        {
            "name": "packing-two-leaf",
            "section": "P10 section 8.6, QS-12",
            "note": "a label lookup reads the manifest, root, leaf and payload",
            "segment": "segment.bin",
            "key": LABEL_KEY,
            "height": 2,
            "requests": 4,
            "outcome": "exact",
        },
        {
            "name": "packing-single-leaf",
            "section": "P10 section 8.6, QS-12",
            "note": "the same entries in one leaf read one page fewer",
            "segment": "segment-single-leaf.bin",
            "key": LABEL_KEY,
            "height": 1,
            "requests": 3,
            "outcome": "exact",
        },
        {
            "name": "withheld-catalog",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "with every catalog page withheld, the lookup stops at the root: the "
                "result is incomplete and no payload is read"
            ),
            "segment": "segment.bin",
            "key": LABEL_KEY,
            "withheld": "catalog",
            "requests": 2,
            "withheld_attempts": 1,
            "outcome": "incomplete",
        },
        {
            "name": "core-scan-fallback",
            "section": "P10 section 8.6, QS-14",
            "note": (
                "a core scan reads the manifest only and returns the same rows "
                "with the catalog served or withheld; it issues no catalog request"
            ),
            "segment": "segment.bin",
            "family": 1,
            "withheld": "catalog",
            "requests": 1,
            "outcome": "exact",
        },
        {
            "name": "pruning-assertion-matches",
            "section": "P10 section 8.6, QS-13",
            "note": "the control: an assertion that matches prunes",
            "segment": "segment.bin",
            "binding": BINDING,
            "authority": {"binding": BINDING, "segment": "segment.bin"},
            "outcome": "exact",
            "used": ["D1"],
            "findings": [],
        },
        {
            "name": "stale-binding-manifest",
            "section": "P10 section 8.6, QS-13",
            "note": (
                "an assertion that names the manifest of the other packing does not "
                "match the selected binding; the core result stands"
            ),
            "segment": "segment.bin",
            "binding": BINDING,
            "authority": {"binding": BINDING, "segment": "segment-single-leaf.bin"},
            "outcome": "exact",
            "used": [],
            "findings": ["unverified"],
        },
        {
            "name": "stale-binding-source",
            "section": "P10 section 8.6, QS-13",
            "note": (
                "an assertion for an earlier source state of the same manifest does "
                "not match the selected binding; the core result stands"
            ),
            "segment": "segment.bin",
            "binding": BINDING,
            "authority": {"binding": stale_source, "segment": "segment.bin"},
            "outcome": "exact",
            "used": [],
            "findings": ["unverified"],
        },
        {
            "name": "stale-binding-kind",
            "section": "P10 section 8.6, QS-13",
            "note": (
                "an assertion that names another kind does not match the descriptor; "
                "the core result stands"
            ),
            "segment": "segment.bin",
            "binding": BINDING,
            "authority": {
                "binding": BINDING,
                "segment": "segment.bin",
                "kind": 2,
                "revision": 1,
            },
            "outcome": "exact",
            "used": [],
            "findings": ["unverified"],
        },
        {
            "name": "stale-binding-payload",
            "section": "P10 section 8.6, QS-13",
            "note": (
                "an assertion that names another descriptor payload does not match; "
                "the core result stands"
            ),
            "segment": "segment.bin",
            "binding": BINDING,
            "authority": {
                "binding": BINDING,
                "segment": "segment.bin",
                "payload": "00" * 32,
            },
            "outcome": "exact",
            "used": [],
            "findings": ["unverified"],
        },
        {
            "name": "absence-below-first-minimum",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "a key below the first minimum of the verified root is a verified "
                "absence after the manifest and the root"
            ),
            "segment": "segment.bin",
            "key": [1, 1, 0],
            "requests": 2,
            "outcome": "absent",
        },
        {
            "name": "withheld-payload",
            "section": "P10 section 8.6, QS-14",
            "note": (
                "a withheld descriptor payload leaves the lookup incomplete; the "
                "expected identity is the payload digest the leaf locates"
            ),
            "segment": "segment.bin",
            "key": LABEL_KEY,
            "withheld": "payload",
            "requests": 4,
            "withheld_attempts": 1,
            "outcome": "incomplete",
        },
        {
            "name": "mask-mismatch",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the mask sets the bit of a class that no required descriptor serves; "
                "certification rejects the catalog"
            ),
            "segment": "segment-mask-empty.bin",
            "served": 5,
            "outcome": "failed",
            "failure": "catalog mask",
        },
        {
            "name": "projection-mismatch",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the secondary entries are not the projection of the primary entries "
                "of required descriptors; certification rejects the catalog"
            ),
            "segment": "segment-secondary-missing.bin",
            "outcome": "failed",
            "failure": "catalog projection",
        },
        {
            "name": "clear-bit-with-certificate",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "under a catalog certificate a clear bit settles discovery with no "
                "catalog read; the certificate exists because the catalog certifies"
            ),
            "segment": "segment.bin",
            "served": 5,
            "requests": 1,
            "outcome": "absent",
        },
        {
            "name": "clear-bit-verified-locally",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "without a certificate the reader reads every page of the primary and "
                "secondary entries, certifies the catalog within its limits, and only "
                "then settles a clear bit"
            ),
            "segment": "segment.bin",
            "served": 5,
            "requests": 5,
            "outcome": "absent",
        },
        {
            "name": "clear-bit-uncertified-over-budget",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "when the local verification does not fit the request limit the "
                "discovery is incomplete with the finding certification"
            ),
            "segment": "segment.bin",
            "served": 5,
            "request_limit": 3,
            "outcome": "incomplete",
            "finding": "certification",
        },
        {
            "name": "uncertified-withheld-page",
            "section": "P10 section 8.6, QS-14",
            "note": (
                "without a certificate the pages of the local verification are "
                "deciding extents: a withheld page leaves the discovery incomplete "
                "with the finding withheld"
            ),
            "segment": "segment.bin",
            "served": 5,
            "withheld": "page",
            "requests": 3,
            "withheld_attempts": 1,
            "outcome": "incomplete",
            "finding": "withheld",
        },
        {
            "name": "withheld-page-accelerator-and-required",
            "section": "P10 section 8.6, QS-14",
            "note": (
                "over one catalog and one withheld leaf, an accelerator label lookup "
                "ignores the descriptor with the finding withheld and returns the "
                "core result, and required discovery of class 5 without a "
                "certificate reads that leaf, so it is incomplete with the finding "
                "withheld"
            ),
            "segment": "segment.bin",
            "key": LABEL_KEY,
            "served": 5,
            "withheld": "leaf of the key",
            "accelerator": {
                "outcome": "exact",
                "rows": ["r1", "r2"],
                "findings": ["withheld"],
            },
            "required": {"outcome": "incomplete", "findings": ["withheld"]},
            "outcome": "incomplete",
        },
        {
            "name": "mask-clear-with-secondary",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "the mask is clear while a required descriptor and its secondary "
                "entry serve class 3: no certificate can exist, and local "
                "verification rejects the catalog"
            ),
            "segment": "segment-mask-clear.bin",
            "served": 3,
            "outcome": "failed",
            "failure": "catalog mask",
        },
        {
            "name": "omitted-secondary-with-clear-bit",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "the secondary entries are omitted and the bit is clear: the scan of "
                "the class prefix alone finds nothing, like an empty class, so the "
                "reader must not decide from it; local verification rejects the catalog"
            ),
            "segment": "segment-secondary-omitted-clear.bin",
            "served": 3,
            "prefix_scan_rows": 0,
            "outcome": "failed",
            "failure": "catalog mask",
        },
        {
            "name": "partial-secondary-with-set-bit",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "two required descriptors serve class 3 and one secondary entry "
                "exists: the scan of the class prefix alone finds one descriptor and "
                "hides the other, so the reader must not decide from it; local "
                "verification rejects the catalog"
            ),
            "segment": "segment-secondary-partial.bin",
            "served": 3,
            "prefix_scan_rows": 1,
            "outcome": "failed",
            "failure": "catalog projection",
        },
        {
            "name": "set-bit-with-certificate",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "under a catalog certificate a set bit allows the scan of the class "
                "prefix, which reads only the pages that overlap it"
            ),
            "segment": "segment.bin",
            "served": 3,
            "matches": 1,
            "requests": 4,
            "outcome": "exact",
        },
        {
            "name": "set-bit-uncertified-exact-budget",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "local certification returns the matches it verified, so a limit "
                "equal to the number of pages of the catalog plus the manifest is "
                "sufficient"
            ),
            "segment": "segment.bin",
            "served": 3,
            "request_limit": 5,
            "matches": 1,
            "requests": 5,
            "outcome": "exact",
        },
        {
            "name": "fence-valid-neighbour",
            "section": "P10 section 8.6, QS-12",
            "note": "the control: exact routing certifies and class 3 has one entry",
            "segment": "segment-fence-valid.bin",
            "served": 3,
            "matches": 1,
            "outcome": "exact",
        },
        {
            "name": "fence-child-minimum-raised",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the second child's minimum is raised from the class 3 key to the "
                "class 4 key with its leaf unchanged; entries, mask and digests are "
                "exact, and certification rejects the routing"
            ),
            "segment": "segment-fence-minimum.bin",
            "served": 3,
            "outcome": "failed",
            "failure": "catalog fence",
        },
        {
            "name": "fence-child-minimum-lowered",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the second child's minimum is lowered below the least key of its "
                "leaf while every key stays inside the inherited range; only the "
                "exact-minimum check rejects it"
            ),
            "segment": "segment-fence-lowered.bin",
            "served": 3,
            "outcome": "failed",
            "failure": "catalog fence",
        },
        {
            "name": "fence-key-above-upper",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "a leaf key lies above the minimum of the next sibling: a lookup of "
                "it would route to the sibling and return a false verified absence, "
                "so certification rejects the upper fence"
            ),
            "segment": "segment-fence-upper.bin",
            "served": 3,
            "outcome": "failed",
            "failure": "catalog fence",
        },
        {
            "name": "certificate-of-another-catalog-not-used",
            "section": "P10 section 8.6, QS-11",
            "note": (
                "a certificate is scoped to the exact manifest pin and catalog "
                "digest: one from another catalog is not used, so discovery falls "
                "back to the local traversal, which rejects a catalog the offered "
                "certificate would have trusted"
            ),
            "segment": "segment-mask-clear.bin",
            "certificate_segment": "segment.bin",
            "served": 3,
            "honest_segment": "segment-single-leaf.bin",
            "honest_served": 5,
            "honest_requests": 2,
            "outcome": "failed",
            "failure": "catalog mask",
        },
        {
            "name": "duplicate-full-key",
            "section": "P10 section 8.6, QS-12",
            "note": "a full key written twice is rejected before it enters a map",
            "segment": "segment-fence-duplicate.bin",
            "served": 3,
            "outcome": "failed",
            "failure": "catalog key",
        },
        {
            "name": "catalog-agrees",
            "section": "P10 section 8.6, QS-12",
            "note": "the control: the secondary entry agrees with the primary entry",
            "segment": "segment.bin",
            "outcome": "exact",
        },
        {
            "name": "secondary-length-mismatch",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the secondary entry of the required descriptor gives another decoded "
                "length than the primary entry; certification rejects the catalog"
            ),
            "segment": "segment-secondary-length.bin",
            "outcome": "failed",
            "failure": "catalog identity",
        },
        {
            "name": "secondary-coverage-mismatch",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the secondary entry of the required descriptor gives another coverage "
                "than the primary entry; certification rejects the catalog"
            ),
            "segment": "segment-secondary-coverage.bin",
            "outcome": "failed",
            "failure": "catalog identity",
        },
        {
            "name": "secondary-identity-mismatch",
            "section": "P10 section 8.6, QS-12",
            "note": (
                "the secondary entry of the required descriptor gives another payload "
                "digest than the primary entry; certification rejects the catalog"
            ),
            "segment": "segment-secondary-identity.bin",
            "outcome": "failed",
            "failure": "catalog identity",
        },
    ]


def witnesses() -> dict[str, object]:
    """Hand-derived results of the kind 1 and kind 2 rules, from P10 section 8.6."""
    sigma = "ΟΔΥΣΣΕΥΣ"
    return {
        "name": "snapshot-descriptors/witnesses",
        "status": "derived from the text",
        "section": "P10 section 8.6",
        "note": (
            "Each label witness gives a lexical value and the label and key that the "
            "kind 1 rules produce. Each token witness gives a literal and its tokens "
            "in order. The entry and posting witnesses give the complete payload lists."
        ),
        "labels": [
            {
                "name": "whitespace-collapse-and-trim",
                "input": "  Alice \\t Example  ".replace("\\t", "\t"),
                "label": "Alice Example",
                "key": "alice example",
            },
            {
                "name": "no-break-space-is-white-space",
                "input": "A B",
                "label": "A B",
                "key": "a b",
            },
            {
                "name": "normalization-form-c",
                "input": "Café",
                "label": "Café",
                "key": "café",
            },
            {
                "name": "final-sigma",
                "input": sigma,
                "label": sigma,
                "key": "οδυσσευς",
            },
            {
                "name": "cut-at-512-bytes-on-a-scalar-boundary",
                "input": "a" + "é" * 300,
                "label": "a" + "é" * 255,
                "key": "a" + "é" * 255,
            },
        ],
        "entries": {
            "input": [
                [2, "Zoo"],
                [1, "Alpha"],
                [2, "Alpha"],
                [1, "BOB"],
                [1, "Bob"],
                [1, "bob"],
            ],
            "expected": [
                ["alpha", 1, "Alpha"],
                ["alpha", 2, "Alpha"],
                ["bob", 1, "BOB"],
                ["zoo", 2, "Zoo"],
            ],
            "note": (
                "subject 2 has two keys, and both pairs are present; the three "
                "labels of subject 1 that share a key keep the smallest"
            ),
        },
        "tokens": [
            {
                "name": "non-ascii-runs-numbers-and-short-runs",
                "input": "Ünïcode naïve 日本語 x 42 ½ ΣΑΣ",
                "tokens": [
                    "ünïcode",
                    "naïve",
                    "日本語",
                    "42",
                    "σας",
                ],
            }
        ],
        "postings": {
            "input": [
                [3, "Glucose levels"],
                [1, "Alice likes glucose"],
                [3, "glucose glucose"],
            ],
            "expected": [
                ["alice", [1]],
                ["glucose", [1, 3]],
                ["levels", [3]],
                ["likes", [1]],
            ],
        },
        "scopes": [
            {"scope": [], "covers": True},
            {"scope": [1], "covers": False},
        ],
    }


def _located(distance: int, encoded: int, decoded: int = 10) -> list[object]:
    return ["00" * 32, distance, encoded, decoded]


def shapes() -> dict[str, object]:
    """Pages, references, manifests and bodies that a reader accepts or refuses."""
    ok = _located(100, 50)
    leaf = [[bytes([1, 1, 1]).hex(), [2, 1, [2], ok]]]

    def page(
        name: str, expected: str, children: Sequence[object], **extra: object
    ) -> dict[str, object]:
        case: dict[str, object] = {
            "type": "page",
            "name": name,
            "level": 0,
            "encoded": 300,
            "decoded": 200,
            "parent_offset": 1000,
            "children": children,
            "expected": expected,
        }
        case.update(extra)
        return case

    def key(*parts: int) -> str:
        return bytes(parts).hex()

    sixteen = [[key(1, kind, 1), [2, 1, [2], ok]] for kind in range(1, 17)]
    cases: list[dict[str, object]] = [
        page("leaf-accepted", "ok", leaf),
        page("sixteen-children-accepted", "ok", sixteen),
        page(
            "seventeen-children",
            "structure:children",
            sixteen + [[key(1, 17, 1), [2, 1, [2], ok]]],
        ),
        page("no-children", "structure:children", []),
        page("duplicate-keys", "structure:order", leaf + leaf),
        page(
            "descending-keys",
            "structure:order",
            [[key(1, 2, 1), [2, 1, [2], ok]], [key(1, 1, 1), [2, 1, [2], ok]]],
        ),
        page("key-family-zero", "structure:key", [[key(0, 1, 1), [2, 1, [2], ok]]]),
        page(
            "primary-key-kind-zero", "structure:key", [[key(1, 0, 1), [2, 1, [2], ok]]]
        ),
        page("secondary-class-zero", "structure:key", [[key(2, 0, 2, 1), [1, ok]]]),
        page("secondary-class-65", "structure:key", [[key(2, 65, 2, 1), [1, ok]]]),
        page(
            "secondary-class-64-unsupported",
            "unsupported",
            [[key(2, 64, 2, 1), [1, ok]]],
        ),
        page(
            "serves-descending",
            "structure:serves",
            [[key(1, 1, 1), [2, 1, [3, 2], ok]]],
        ),
        page(
            "serves-repeated", "structure:serves", [[key(1, 1, 1), [2, 1, [2, 2], ok]]]
        ),
        page(
            "serves-class-zero", "structure:serves", [[key(1, 1, 1), [2, 1, [0], ok]]]
        ),
        page("serves-class-65", "structure:serves", [[key(1, 1, 1), [2, 1, [65], ok]]]),
        page("serves-empty", "structure:serves", [[key(1, 1, 1), [2, 1, [], ok]]]),
        page(
            "requirement-not-an-integer",
            "structure:target",
            [[key(1, 1, 1), ["1", 1, [2], ok]]],
        ),
        page(
            "serves-class-7-unsupported",
            "unsupported",
            [[key(1, 1, 1), [2, 1, [7], ok]]],
        ),
        page(
            "primary-target-missing-serves",
            "structure:target",
            [[key(1, 1, 1), [2, 1, ok]]],
        ),
        page(
            "secondary-target-has-primary-shape",
            "structure:target",
            [[key(2, 3, 2, 1), [1, 1, [3], ok]]],
        ),
        page(
            "requirement-unimplemented",
            "unsupported",
            [[key(1, 1, 1), [3, 1, [2], ok]]],
        ),
        page(
            "coverage-unimplemented", "unsupported", [[key(1, 1, 1), [2, 9, [2], ok]]]
        ),
        page("page-at-4096-accepted", "ok", leaf, encoded=4096, decoded=4096),
        page("encoded-above-4096", "structure:size", leaf, encoded=4097),
        page("decoded-above-4096", "structure:size", leaf, decoded=4097),
        page(
            "distance-zero",
            "structure:located",
            [[key(1, 1, 1), [2, 1, [2], _located(0, 50)]]],
        ),
        page(
            "encoded-zero",
            "structure:located",
            [[key(1, 1, 1), [2, 1, [2], _located(100, 0)]]],
        ),
        page(
            "encoded-exceeds-distance",
            "structure:located",
            [[key(1, 1, 1), [2, 1, [2], _located(40, 50)]]],
        ),
        page(
            "distance-before-segment-start",
            "structure:located",
            [[key(1, 1, 1), [2, 1, [2], _located(1001, 50)]]],
        ),
    ]
    for arity, version, expected in (
        (7, 1, "ok"),
        (8, 1, "ok"),
        (6, 1, "structure:arity"),
        (9, 1, "structure:arity"),
        (7, 2, "ok"),
        (8, 2, "ok"),
        (9, 2, "structure:arity"),
    ):
        cases.append(
            {
                "type": "manifest",
                "name": f"manifest-version-{version}-arity-{arity}",
                "version": version,
                "arity": arity,
                "expected": expected,
            }
        )
    cases += [
        {
            "type": "manifest",
            "name": "mask-below-2-64",
            "version": 1,
            "arity": 8,
            "mask": (1 << 64) - 1,
            "expected": "ok",
        },
        {
            "type": "manifest",
            "name": "mask-2-64",
            "version": 1,
            "arity": 8,
            "mask": 1 << 64,
            "expected": "structure:mask",
        },
        {"type": "nesting", "name": "nesting-two", "depth": 2, "expected": "ok"},
        {
            "type": "nesting",
            "name": "nesting-three",
            "depth": 3,
            "expected": "structure:nesting",
        },
        {
            "type": "admit",
            "name": "payload-within-caller-limit",
            "encoded": 500,
            "decoded": 900,
            "caller_decoded": 1000,
            "expected": "ok",
        },
        {
            "type": "admit",
            "name": "payload-above-caller-limit",
            "encoded": 500,
            "decoded": 1001,
            "caller_decoded": 1000,
            "expected": "incomplete",
        },
        {
            "type": "admit",
            "name": "page-above-format-maximum",
            "encoded": 500,
            "decoded": 4097,
            "caller_decoded": 10000,
            "page": True,
            "expected": "structure:size",
        },
    ]
    return {
        "name": "snapshot-descriptors/shapes",
        "status": "derived from the text",
        "section": "P10 section 8.6",
        "note": (
            "Catalog pages, located references, manifests, nesting depths and "
            "admissions with the result that P10 section 8.6 gives. A key or a child "
            "target is hexadecimal where it is a byte string. A refusal before any "
            "read is `structure`, or `incomplete` when only the caller limit is "
            "exceeded."
        ),
        "cases": cases,
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    doc: dict[str, object] = {
        "name": "snapshot-descriptors/physical",
        "status": "derived from the text",
        "section": "P10 section 8.6",
        "note": (
            "A segment written by the publication arena: the header, a label "
            "descriptor (kind 1), a postings descriptor (kind 2), a paged "
            "catalog of role-2 pages (body tag 4) and an eight-field manifest "
            "whose families are the native tiny dataset's six core families. "
            "Two packings are written: "
            "segment.bin with one entry per leaf (height 2) and "
            "segment-single-leaf.bin with all entries in one leaf (height 1). "
            "segment-secondary-length.bin and segment-secondary-identity.bin "
            "give the secondary entry a decoded length and a payload digest "
            "that differ from the primary entry, and segment-secondary-coverage.bin "
            "gives it another coverage. segment-secondary-missing.bin omits "
            "the secondary entries of its required descriptor, and "
            "segment-mask-clear.bin clears the mask bit of a served class, "
            "segment-secondary-omitted-clear.bin omits the secondary entries "
            "and clears the mask, and segment-secondary-partial.bin has two "
            "required descriptors "
            "of class 3 and one secondary entry. segment-fence-valid.bin, "
            "segment-fence-minimum.bin, segment-fence-lowered.bin, "
            "segment-fence-upper.bin and segment-fence-duplicate.bin hold exact "
            "entries with correct digests: the second raises the minimum of the "
            "second child to the class 4 key, and the third repeats a full key. "
            "The cases give the expected results."
        ),
        "cases": cases(),
        "variants": [],
    }
    for name, pack, extra, skew in (
        ("segment.bin", 1, 0, None),
        ("segment-single-leaf.bin", 3, 0, None),
        ("segment-mask-empty.bin", 1, 1 << 4, None),
        ("segment-secondary-length.bin", 1, 0, "length"),
        ("segment-secondary-identity.bin", 1, 0, "identity"),
        ("segment-secondary-coverage.bin", 1, 0, "coverage"),
        ("segment-secondary-missing.bin", 1, 0, "missing"),
        ("segment-mask-clear.bin", 1, 0, "maskclear"),
        ("segment-secondary-omitted-clear.bin", 1, 0, "missingclear"),
        ("segment-secondary-partial.bin", 1, 0, "partial"),
    ):
        segment, info = build(pack, extra, skew)
        (OUT / name).write_bytes(segment)
        variants = doc["variants"]
        assert isinstance(variants, list)
        variants.append({"segment": name, **info, "segment_bytes": len(segment)})
    for name, document in (("witnesses.json", witnesses()), ("shapes.json", shapes())):
        (OUT.parent / name).write_text(
            json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    for name, skew in (
        ("segment-fence-valid.bin", "valid"),
        ("segment-fence-minimum.bin", "minimum"),
        ("segment-fence-duplicate.bin", "duplicate"),
        ("segment-fence-lowered.bin", "lowered"),
        ("segment-fence-upper.bin", "upper"),
    ):
        segment, info = build_fence(skew)
        (OUT / name).write_bytes(segment)
        variants = doc["variants"]
        assert isinstance(variants, list)
        variants.append({"segment": name, **info, "segment_bytes": len(segment)})
    source, segment, counts = scoped_counts()
    (OUT / counts["source"]).write_bytes(source)
    (OUT / counts["segment"]).write_bytes(segment)
    variants = doc["variants"]
    assert isinstance(variants, list)
    variants.append(counts)
    (OUT / "cases.json").write_text(
        json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
