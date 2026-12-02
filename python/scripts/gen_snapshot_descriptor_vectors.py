# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generate the physical vectors of GIP-snapshot-descriptors.md.

The segment holds one label descriptor, one postings descriptor and one catalog body,
each a standalone role-2 snapshot frame whose predecessor is the opener. Each
descriptor's payload pin is the P1 payload digest of its decoded payload. The catalog
locates the descriptors by backward distance and encoded length, as the native layout
does for its own children. The script writes the segment and a case file; the test
regenerates both and checks that they are reproduced exactly.
"""

from __future__ import annotations

import hashlib
import json
import sys
import unicodedata
from pathlib import Path

import cbor2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _snapshot_frames import BLOCK, opener, snapshot_frame  # noqa: E402
from gts.v2.frame import _payload_digest  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
LABEL_CAP = 512


def digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def label_key(label: str) -> tuple[str, str]:
    """Apply the Rete label rules: collapse, trim, cut to 512 bytes, lowercase."""
    collapsed = " ".join(label.split())
    raw = collapsed.encode("utf-8")
    if len(raw) > LABEL_CAP:
        raw = raw[:LABEL_CAP]
        while True:
            try:
                collapsed = raw.decode("utf-8")
                break
            except UnicodeDecodeError:
                raw = raw[:-1]
    return collapsed, unicodedata.normalize("NFC", collapsed.lower())


def tokens(text: str) -> list[str]:
    """Apply the Rete full-text rules: split, lowercase, keep runs of two or more."""
    out, run = [], []
    for ch in text:
        if ch.isalnum():
            run.append(ch.lower())
        else:
            if len(run) >= 2:
                out.append("".join(run))
            run = []
    if len(run) >= 2:
        out.append("".join(run))
    return out


def label_body() -> list[object]:
    labelled = {1: "Alice  Example", 2: "alicia", 3: "Bob", 4: "  Carol   Dodd "}
    entries = []
    for subject, raw in labelled.items():
        label, key = label_key(raw)
        entries.append([key, subject, label])
    entries.sort(key=lambda e: (e[0], e[1]))
    return [1, 1, entries]


def postings_body() -> list[object]:
    literals = {1: "Alice Example likes glucose", 3: "glucose levels"}
    index: dict[str, set[int]] = {}
    for subject, text in literals.items():
        for token in tokens(text):
            index.setdefault(token, set()).add(subject)
    postings = [[token, sorted(index[token])] for token in sorted(index)]
    return [
        2,
        1,
        None,
        postings,
    ]  # the default scope writes no scope block (Rete section 6.3)


def binding() -> list[object]:
    return [
        digest("source-state"),
        1,
        1,
        digest("projected-dataset"),
        digest("layout-manifest"),
    ]


def build() -> tuple[bytes, dict[str, object]]:
    head = opener()
    descriptors = [
        ("label", label_body(), 1, 1, 2),
        ("postings", postings_body(), 2, 1, 2),
    ]
    segment = bytearray(head)
    placed = []
    for name, body, kind, coverage, requirement in descriptors:
        frame = snapshot_frame(head, BLOCK, body)
        payload = cbor2.dumps([BLOCK, body], canonical=True)
        placed.append(
            {
                "name": name,
                "kind": kind,
                "coverage": coverage,
                "requirement": requirement,
                "start": len(segment),
                "frame": frame,
                "payload": payload,
                "body": body,
            }
        )
        segment += frame
    catalog_start = len(segment)
    entries = []
    for p in placed:
        located = [
            _payload_digest(p["payload"]),
            catalog_start - p["start"],
            len(p["frame"]),
            len(p["payload"]),
        ]
        serves = {"label": [2], "postings": [3]}[p["name"]]
        entries.append([p["kind"], 1, p["requirement"], p["coverage"], serves, located])
    catalog_body = [4, binding(), entries]
    catalog = snapshot_frame(head, BLOCK, catalog_body)
    segment += catalog
    cost = {
        "core_only_metadata_bytes": 0,
        "label_lookup_metadata_bytes": len(catalog) + len(placed[0]["frame"]),
        "text_search_metadata_bytes": len(catalog) + len(placed[1]["frame"]),
        "segment_bytes": len(segment),
        "catalog_bytes": len(catalog),
    }
    case = {
        "frames": [
            {
                "name": p["name"],
                "offset": p["start"],
                "length": len(p["frame"]),
                "payload_digest": _payload_digest(p["payload"]).hex(),
            }
            for p in placed
        ]
        + [
            {
                "name": "catalog",
                "offset": catalog_start,
                "length": len(catalog),
                "payload_digest": _payload_digest(
                    cbor2.dumps([BLOCK, catalog_body], canonical=True)
                ).hex(),
            }
        ],
        "cost": cost,
    }
    return bytes(segment), case


def main() -> None:
    segment, case = build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "segment.bin").write_bytes(segment)
    doc = {
        "name": "snapshot-descriptors/physical",
        "status": "derived from the text; physical proposal vector, not conformance",
        "note": (
            "a segment of one label descriptor (kind 1), one postings descriptor "
            "(kind 2) and one catalog body, each a standalone role-2 frame whose "
            "predecessor is the opener. Payload pins are the P1 payload digests. Costs "
            "count the metadata bytes a query reads."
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
