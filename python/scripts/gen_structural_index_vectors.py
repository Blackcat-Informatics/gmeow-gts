# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the conformance vectors of the structural index (P5-18a to P5-18c).

A structural index states the type runs, graph directory, range root and pack
members of its prefix and no statistics and no content digest. The reader checks the
four claims and reports `index_claim_failed` for a false one, and a payload that
carries a statistics field is malformed. The typed `read_result` of every file is the
output of the Python reader, and `--check` compares the recorded files with it.

Usage, from `python/`:

    uv run python scripts/gen_orphan_close_vectors.py          # write
    uv run python scripts/gen_orphan_close_vectors.py --check  # write nothing; exit 1
    if stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2

from gts.v2.content import ContentCapacity, _read_content_raising
from gts.v2.header import Header
from gts.v2.read_encoding import encode_file
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.typed_file import file_result
from gts.v2.writer import SegmentWriter

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
P5 = CORPUS / "P5"
SECTION = "P5-18a"
_NAMES = (
    "structural-index-claims-hold",
    "structural-index-claims-false",
    "structural-index-statistics-malformed",
    "structural-index-unread-by-version-2",
)
_COUNTS = {
    "stored_bytes_per_frame": 67108864,
    "decoded_bytes_per_frame": 67108864,
    "labelling_units": 18446744073709551615,
    "cryptographic_units": 18446744073709551615,
    "labelled_lines": 67108864,
    "decoded_bytes_per_read": 68719476736,
    "items_per_read": 67108864,
    "rebuilt_bytes_per_read": 137438953472,
    "formed_bytes_per_read": 137438953472,
    "labelled_bytes_per_read": 137438953472,
}
_BLOCK: dict[str, int | str] = {**_COUNTS, "access": "whole"}
_CAPACITY = ContentCapacity(
    stored_bytes_per_frame=_COUNTS["stored_bytes_per_frame"],
    decoded_bytes_per_frame=_COUNTS["decoded_bytes_per_frame"],
    labelling_units=_COUNTS["labelling_units"],
    cryptographic_units=_COUNTS["cryptographic_units"],
    labelled_lines=_COUNTS["labelled_lines"],
    decoded_bytes_per_read=_COUNTS["decoded_bytes_per_read"],
    items_per_read=_COUNTS["items_per_read"],
    rebuilt_bytes_per_read=_COUNTS["rebuilt_bytes_per_read"],
    formed_bytes_per_read=_COUNTS["formed_bytes_per_read"],
    labelled_bytes_per_read=_COUNTS["labelled_bytes_per_read"],
)
_CAPACITY_RECORD = [*_COUNTS.values(), 1]
_REGISTRY_VERSION = 3


def _read_hex(raw: bytes, registry: int = _REGISTRY_VERSION) -> str:
    read = _read_content_raising(
        raw, _CAPACITY, first_and_second=False, registry_version=registry
    )
    file = encode_file(file_result(read, raw, _CAPACITY))
    record = [1, registry, [], _CAPACITY_RECORD, [1], [[], []], file]
    return cbor2.dumps(record, canonical=True).hex()


def _case(
    label: str,
    input_file: str,
    raw: bytes,
    registry: int = _REGISTRY_VERSION,
    **extra: object,
) -> dict:
    return {
        "label": label,
        "input_file": input_file,
        "capacity": dict(_BLOCK),
        "read_result": _read_hex(raw, registry),
        **extra,
    }


def _writer() -> SegmentWriter:
    writer = SegmentWriter(Header(registry_version=3), collect_index=True)
    writer.append(1, *encode_terms([IriTerm(b"urn:%d" % i) for i in range(8)]))
    writer.append(*encode_rows([QuadRow(1, 4, 2), QuadRow(1, 5, 2, 7)]))
    writer.append(*encode_rows([QuadRow(2, 4, 1, 7)]))
    writer.commit()
    return writer


def _entry(name: str, note: str, cases: list[dict], files: dict[str, bytes]):
    entry = {
        "name": name,
        "section": SECTION,
        "status": "built and matches",
        "note": note,
        "cases": cases,
    }
    return entry, files


def holds_entry() -> tuple[dict, dict[str, bytes]]:
    writer = _writer()
    writer.append_structural_index()
    raw = writer.to_bytes(offsets=True, locator=True)
    name = _NAMES[0]
    return _entry(
        name,
        "a version 3 segment closed by a structural index, offsets and locator; "
        "its four claims hold and the read reports no finding",
        [_case("holds", f"{name}.bin", raw)],
        {f"{name}.bin": raw},
    )


def _false_frame(label: str) -> tuple[int, bytes, bytes]:
    """Return the frame count, head and payload of an index with one false claim."""
    writer = _writer()
    claims = writer._index_claims
    if claims is None:
        raise SystemExit("the segment writer collects no index claims")
    root = writer._range.root()
    count = root.count - 1
    digest = root.digest
    if label == "head":
        count += 5
    elif label == "range-root":
        digest = bytes(32)
    elif label == "type-runs":
        claims.type_runs.append((4, 1))
    return count, writer.head, claims.structural_payload(digest)


def false_entry() -> tuple[dict, dict[str, bytes]]:
    name = _NAMES[1]
    files: dict[str, bytes] = {}
    cases = []
    for label in ("head", "type-runs", "range-root"):
        writer = _writer()
        count, head, payload = _false_frame(label)
        writer.append(21, [count, head], payload)
        raw = writer.to_bytes(offsets=True, locator=True)
        files[f"{name}.{label}.bin"] = raw
        cases.append(_case(label, f"{name}.{label}.bin", raw))
    return _entry(
        name,
        "a structural index whose head, type runs or range root is false; the "
        "read reports `index_claim_failed` for the claim it checks",
        cases,
        files,
    )


def malformed_entry() -> tuple[dict, dict[str, bytes]]:
    writer = _writer()
    root = writer._range.root().digest
    payload = cbor2.dumps([[[14, 1]], [], [0, 0, 0, []], root, []])
    writer.append(21, [1, writer.head], payload)
    raw = writer.to_bytes(offsets=True, locator=True)
    name = _NAMES[2]
    return _entry(
        name,
        "a structural index payload that carries a statistics field is malformed",
        [_case("malformed", f"{name}.bin", raw)],
        {f"{name}.bin": raw},
    )


def opaque_entry() -> tuple[dict, dict[str, bytes]]:
    writer = _writer()
    writer.append_structural_index()
    raw = writer.to_bytes(offsets=True, locator=True)
    name = _NAMES[3]
    return _entry(
        name,
        "a version 3 file read by a reader of registry version 2, which does not hold "
        "frame type 21: the frame is an unknown type and an uncommitted tail for it",
        [_case("version-2", f"{name}.bin", raw, registry=2)],
        {f"{name}.bin": raw},
    )


def _dump(document: dict) -> str:
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def build() -> tuple[dict[Path, bytes], list[str]]:
    out: dict[Path, bytes] = {}
    rows: list[str] = []
    for factory in (holds_entry, false_entry, malformed_entry, opaque_entry):
        entry, files = factory()
        for name, raw in files.items():
            out[P5 / name] = raw
        out[P5 / f"{entry['name']}.json"] = _dump(entry).encode()
        rows.append(f"| `{entry['name']}` | {entry['status']} | {entry['note']} |")
    return out, rows


def _sums(changed: dict[Path, bytes]) -> bytes:
    entries = {}
    for line in (CORPUS / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        entries[name] = digest
    for file, raw in changed.items():
        entries[file.relative_to(CORPUS).as_posix()] = hashlib.sha256(raw).hexdigest()
    return "".join(f"{entries[name]}  {name}\n" for name in sorted(entries)).encode()


def _index(rows: list[str]) -> bytes:
    lines = (P5 / "INDEX.md").read_text(encoding="utf-8").splitlines()
    kept = [
        line
        for line in lines
        if not line.startswith(("Totals:", *(f"| `{n}` |" for n in _NAMES)))
    ]
    while kept and not kept[-1]:
        kept.pop()
    kept[len(kept) :] = rows
    built = sum(
        1 for ln in kept if ln.startswith("| `") and "| built and matches |" in ln
    )
    derived = sum(
        1 for ln in kept if ln.startswith("| `") and "| derived from the text |" in ln
    )
    kept.extend(
        [
            "",
            f"Totals: built and matches: {built}; derived from the text: {derived} "
            f"({built + derived} entries).",
        ]
    )
    return ("\n".join(kept) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if a file is stale"
    )
    args = parser.parse_args(argv)
    files, rows = build()
    files[P5 / "INDEX.md"] = _index(rows)
    files[CORPUS / "SHA256SUMS"] = _sums(dict(files))
    stale = [p for p, raw in files.items() if not p.is_file() or p.read_bytes() != raw]
    if args.check:
        for path in stale:
            print("stale:", path.relative_to(CORPUS))
        return 1 if stale else 0
    for path in stale:
        path.write_bytes(files[path])
        print("wrote:", path.relative_to(CORPUS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
