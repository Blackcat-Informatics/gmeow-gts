# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generate the physical vectors of GIP-snapshot-descriptors.md.

The segment is written by the publication Arena, so it begins with the segment
header and every frame names the identifier of the frame before it. It holds a
label descriptor (kind 1), a postings descriptor (kind 2) and a descriptor
catalog body keyed by the complete binding. Each descriptor is located from the
catalog by backward distance, encoded length and decoded length, and each
payload pin is the P1 payload digest of the decoded payload.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _snapshot_publication import Arena  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
LABEL_CAP = 512
ROLE_BLOCK = 2  # the role-2 layout tag of the native layout
TAG_DESCRIPTORS = (
    4  # the body tag of a descriptor catalog (GIP-snapshot-descriptors.md, section 2)
)


def digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


UCD = json.loads(
    (ROOT / "vectors/v2/proposals/snapshot-descriptors/ucd-17.0.0.json").read_text(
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
    """Return the label and its key under section 5 of the descriptor proposal.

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


def label_body() -> list[object]:
    """Kind 1, revision 1: [1, 1, entries], entries sorted by key then subject."""
    labelled = {1: "Alice  Example", 2: "alicia", 3: "Bob", 4: "  Carol   Dodd "}
    entries = []
    for subject, raw in labelled.items():
        label, key = label_form(raw)
        entries.append([key, subject, label])
    entries.sort(key=lambda e: (e[0], e[1]))
    return [1, 1, entries]


def postings_body() -> list[object]:
    """Kind 2, revision 1: [2, 1, scope, postings]; scope [] names the default scope."""
    literals = {1: "Alice Example likes glucose", 3: "glucose levels"}
    index: dict[str, set[int]] = {}
    for subject, text in literals.items():
        for token in tokens(text):
            index.setdefault(token, set()).add(subject)
    postings = [[token, sorted(index[token])] for token in sorted(index)]
    return [2, 1, [], postings]


def binding() -> list[object]:
    """The complete binding: state, variant, audience, dataset, manifest pin."""
    return [
        digest("source-state"),
        1,
        1,
        digest("projected-dataset"),
        digest("layout-manifest"),
    ]


def build() -> tuple[bytes, dict[str, object]]:
    arena = Arena(0)
    label = arena.put(label_body())
    postings = arena.put(postings_body())
    parent = arena.end
    entries = [
        [1, 1, 2, 1, [2], label.record(parent)],
        [2, 1, 2, 2, [3], postings.record(parent)],
    ]
    catalog = arena.put([TAG_DESCRIPTORS, binding(), entries])
    segment = bytes(arena.data)
    cost = {
        "core_only_metadata_bytes": 0,
        "label_lookup_metadata_bytes": catalog.encoded + label.encoded,
        "text_search_metadata_bytes": catalog.encoded + postings.encoded,
        "segment_bytes": len(segment),
        "catalog_bytes": catalog.encoded,
    }
    case: dict[str, object] = {
        "frames": [
            {
                "name": "label",
                "offset": label.start,
                "length": label.encoded,
                "payload_digest": label.digest.hex(),
            },
            {
                "name": "postings",
                "offset": postings.start,
                "length": postings.encoded,
                "payload_digest": postings.digest.hex(),
            },
            {
                "name": "catalog",
                "offset": catalog.start,
                "length": catalog.encoded,
                "payload_digest": catalog.digest.hex(),
            },
        ],
        "cost": cost,
    }
    return segment, case


def main() -> None:
    segment, case = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "segment.bin").write_bytes(segment)
    doc = {
        "name": "snapshot-descriptors/physical",
        "status": "derived from the text; physical proposal vector, not conformance",
        "note": (
            "a segment written by the publication arena: the header, a label "
            "descriptor (kind 1), a postings descriptor (kind 2) and a catalog "
            "body (tag 4) keyed by the binding. Each frame names the identifier "
            "of the frame before it. Payload pins are P1 payload digests. Costs "
            "count "
            "the metadata bytes a query reads."
        ),
        "segment": "segment.bin",
        "case": case,
    }
    (OUT / "cases.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(len(segment), "bytes;", case["cost"])


if __name__ == "__main__":
    main()
