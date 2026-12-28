# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the conformance vectors of closing an orphaned segment (P1-86a).

An orphan is a segment whose last frame has no closing item after it, written by a
writer that is gone. A later writer MAY append the closing items of the orphan when its
complete read with access `whole` verifies every claim they state. This script writes
the entry `orphan-closed-by-later-writer` of `vectors/v2/P1`, adds its row to
`INDEX.md` and its digests to `SHA256SUMS`. The rule that a writer appends nothing when
the file is longer than its read is a check inside the writer, which no file and no read
result can show, so it has no entry here. The closing items are computed by the segment
writer from the state it held as it wrote the frames; the typed `read_result` of every
file is the output of the Python reader, and `--check` compares the recorded files with
it.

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
from gts.v2.index_claims import IndexStatistics
from gts.v2.read_encoding import encode_file
from gts.v2.rebuild import unit_digest
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.typed_file import file_result
from gts.v2.writer import SegmentWriter

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
P1 = CORPUS / "P1"
SECTION = "P1-86a"
_NAMES = ("orphan-closed-by-later-writer", "frame-after-closing-items")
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


def _read_hex(raw: bytes) -> str:
    read = _read_content_raising(
        raw, _CAPACITY, first_and_second=False, registry_version=_REGISTRY_VERSION
    )
    file = encode_file(file_result(read, raw, _CAPACITY))
    record = [1, _REGISTRY_VERSION, [], _CAPACITY_RECORD, [1], [[], []], file]
    return cbor2.dumps(record, canonical=True).hex()


def _case(label: str, input_file: str, raw: bytes, **extra: object) -> dict:
    return {
        "label": label,
        "input_file": input_file,
        "capacity": dict(_BLOCK),
        "read_result": _read_hex(raw),
        **extra,
    }


def _closing(writer: SegmentWriter, statistics: IndexStatistics) -> bytes:
    """The closing items in the order of CLOSING A SEGMENT, from the state of a read.

    The content digest is the digest of the fold of the complete read of the orphan.
    """
    before = len(writer.to_bytes())
    read = _read_content_raising(
        writer.to_bytes(),
        _CAPACITY,
        first_and_second=False,
        registry_version=_REGISTRY_VERSION,
    )
    assert read.fold is not None
    digest = read.fold.content_digest
    assert digest is not None
    writer.append_index(statistics, content_digest=digest)
    return writer.to_bytes(offsets=True, locator=True)[before:]


def _quads() -> SegmentWriter:
    writer = SegmentWriter(
        Header(registry_version=_REGISTRY_VERSION), collect_index=True
    )
    writer.append(1, *encode_terms([IriTerm(b"urn:%d" % i) for i in range(8)]))
    writer.append(*encode_rows([QuadRow(1, 4, 2), QuadRow(1, 5, 2, 7)]))
    writer.append(*encode_rows([QuadRow(2, 4, 1, 7)]))
    return writer


def closed_entry() -> tuple[dict, dict[str, bytes]]:
    writer = _quads()
    writer.commit()
    orphan = writer.to_bytes()
    tail = _closing(writer, IndexStatistics(3, 0, 0))
    closed = writer.to_bytes(offsets=True, locator=True)
    assert closed == orphan + tail
    name = _NAMES[0]
    files = {f"{name}.orphan.bin": orphan, f"{name}.closed.bin": closed}
    entry = {
        "name": name,
        "section": SECTION,
        "status": "built and matches",
        "note": (
            "a segment H T Q Q C with no closing item after its last frame, and the "
            "file that is the segment with the closing index, the offsets item and "
            "the locator appended in one call at the offset where the read ended "
            "(P1-86a); the orphan reads as a valid commit with no finding for a "
            "missing closing item, and the closed file reads with its index, "
            "offsets and locator verified"
        ),
        "cases": [
            _case("orphan", f"{name}.orphan.bin", orphan),
            _case("closed", f"{name}.closed.bin", closed),
        ],
    }
    return entry, files


def attempted_entry() -> tuple[dict, dict[str, bytes]]:
    """A frame written after a non-writer's closing items.

    A conforming writer never writes this: after closing items it appends no frame to
    the segment (P1-86a). The frame is the one a writer continuing the orphan would
    write, so the file holds the closed segment followed by that frame. The reader's
    result records how the frame is read in the ordinary frame order.
    """
    writer = _quads()
    writer.commit()
    orphan = writer.to_bytes()
    _closing(writer, IndexStatistics(3, 0, 0))
    closed = writer.to_bytes(offsets=True, locator=True)
    continuing = _quads()
    continuing.commit()
    unit = bytes(32)
    continuing.append(8, [unit_digest(unit)], unit)
    frame = continuing.to_bytes()[len(orphan) :]
    name = _NAMES[1]
    attempted = closed + frame
    files = {f"{name}.attempted.bin": attempted}
    entry = {
        "name": name,
        "section": SECTION,
        "status": "built and matches",
        "note": (
            "a segment closed by a later writer, then one ordinary frame; "
            "no conforming writer appends a frame after closing items "
            "(P1-86a). The reader reads the frame in the ordinary frame order."
        ),
        "cases": [_case("attempted", f"{name}.attempted.bin", attempted)],
    }
    return entry, files


def _dump(document: dict) -> str:
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def build() -> tuple[dict[Path, bytes], list[str]]:
    out: dict[Path, bytes] = {}
    rows: list[str] = []
    for factory in (closed_entry, attempted_entry):
        entry, files = factory()
        for name, raw in files.items():
            out[P1 / name] = raw
        out[P1 / f"{entry['name']}.json"] = _dump(entry).encode()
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
    lines = (P1 / "INDEX.md").read_text(encoding="utf-8").splitlines()
    kept = [
        line
        for line in lines
        if not line.startswith(("Of ", "Totals:", *(f"| `{n}` |" for n in _NAMES)))
    ]
    while kept and not kept[-1]:
        kept.pop()
    # The rows stand directly before those of the nesting generator, which keeps the
    # place of its first row.
    at = next(
        (i for i, line in enumerate(kept) if line.startswith("| `nesting-wire` |")),
        len(kept),
    )
    kept[at:at] = rows
    built = sum(
        1 for ln in kept if ln.startswith("| `") and "| built and matches |" in ln
    )
    derived = sum(
        1 for ln in kept if ln.startswith("| `") and "| derived from the text |" in ln
    )
    kept.extend(
        [
            "",
            f"Of {built + derived} entries, {built} are built and match and "
            f"{derived} are derived from the text.",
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
    files[P1 / "INDEX.md"] = _index(rows)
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
