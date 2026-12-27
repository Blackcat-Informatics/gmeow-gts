# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the vectors of a segment closed by a `structural_index` (P5-18c, P7 3.9).

Two segments hold the same frames. One is closed by an `index`, the other by a
`structural_index` at registry version 3. Each graph and unit target of the query is
read by range under the access `sparse`, and the whole segment is read under the access
`whole` and `forward`. The vectors record the answers of both closings in one file, and
the generator refuses to write when a structural answer differs from its index answer.
The structural segment is also recorded under a registry version 1 opener, where a
sparse read stops at the index.

The recorded `answer`, `ranges` and `charged` of every sparse case and the `read_result`
of every whole and forward case come from the Python reader. `--check` compares the
recorded files with it and writes nothing.

Usage, from `python/`:

    uv run python scripts/gen_structural_sparse_vectors.py          # write
    uv run python scripts/gen_structural_sparse_vectors.py --check
        write nothing; exit 1 if a file is stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2

from _historical import REGISTRY_1, historical_opener
from gts.v2.access import Access
from gts.v2.content import ContentCapacity, _read_content_raising
from gts.v2.header import Header, encode_header
from gts.v2.index_claims import IndexStatistics
from gts.v2.read_encoding import encode_file
from gts.v2.rebuild import unit_digest
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sparse import Query, encode_answer, read_by_range
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.typed_file import file_result
from gts.v2.writer import SegmentWriter

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
P7 = CORPUS / "P7"
NAME = "idx-structural-index"
_REGISTRY_VERSION = 3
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
# The unit of the chunk frame that follows the rows.
_UNIT = b"a unit that the structural index reaches by its digest"
_UNIT_DIGEST = unit_digest(_UNIT)
# The targets of the query: the default graph, a named graph that holds rows (its two
# rows are the second frame), a named graph that holds none, the digest of the chunk
# frame and a digest that no unit has.
_TARGETS: tuple[tuple[str, str, str | bytes | None], ...] = (
    ("default", "graph", None),
    ("named", "graph", "urn:7"),
    ("absent", "graph", "urn:0"),
    ("unit", "unit", _UNIT_DIGEST),
    ("unit-absent", "unit", bytes(32)),
)
_CLOSINGS = ("index", "structural")
_BIN = {closing: f"{NAME}.{closing}.bin" for closing in _CLOSINGS}
V1_BIN = f"{NAME}.v1-header.bin"


def _capacity(access: Access) -> ContentCapacity:
    return ContentCapacity(**_COUNTS, access=access)


def _segment(closing: str) -> bytes:
    """Return the file of the segment closed by `closing` (`index` or `structural`)."""
    writer = SegmentWriter(
        Header(registry_version=_REGISTRY_VERSION), collect_index=True
    )
    writer.append(1, *encode_terms([IriTerm(b"urn:%d" % i) for i in range(8)]))
    writer.append(*encode_rows([QuadRow(1, 4, 2), QuadRow(1, 5, 2, 7)]))
    writer.append(*encode_rows([QuadRow(2, 4, 1, 7)]))
    writer.append(8, [_UNIT_DIGEST], _UNIT)
    writer.commit()
    if closing == "index":
        # The content digest is the digest of the fold of the prefix, which the index
        # states as the whole read checks it (P5 4.3).
        read = _read_content_raising(
            writer.to_bytes(),
            _capacity(Access.WHOLE),
            first_and_second=False,
            registry_version=_REGISTRY_VERSION,
        )
        assert read.fold is not None
        digest = read.fold.content_digest
        assert digest is not None
        writer.append_index(
            IndexStatistics(lines=3, records=0, blank_nodes=0), content_digest=digest
        )
    else:
        writer.append_structural_index()
    return writer.to_bytes(offsets=True, locator=True)


def _sparse_case(
    label: str, file: str, raw: bytes, kind: str, target: str | bytes | None
) -> dict:
    query = Query(len(raw), (kind, target), False)
    capacity = _capacity(Access.SPARSE)
    answer, holder = read_by_range(
        raw, query, capacity, registry_version=_REGISTRY_VERSION
    )
    record = encode_answer(answer, query, capacity, _REGISTRY_VERSION)
    return {
        "label": label,
        "input_file": file,
        "query": {
            "segment_end": len(raw),
            "target": [kind, target.hex() if isinstance(target, bytes) else target],
            "suppression": False,
        },
        "capacity": {**_COUNTS, "access": "sparse"},
        "read": {"registry_version": _REGISTRY_VERSION},
        "ranges": [list(read) for read in holder.ranges],
        "charged": holder.charged,
        "answer": cbor2.dumps(record).hex(),
    }


def _whole_case(label: str, file: str, raw: bytes, access: Access) -> dict:
    capacity = _capacity(access)
    read = _read_content_raising(
        raw, capacity, first_and_second=False, registry_version=_REGISTRY_VERSION
    )
    file_record = encode_file(file_result(read, raw, capacity))
    record = [
        1,
        _REGISTRY_VERSION,
        [],
        [*_COUNTS.values(), access.value],
        [1],
        [[], []],
        file_record,
    ]
    return {
        "label": label,
        "input_file": file,
        "capacity": {**_COUNTS, "access": access.name.lower()},
        "read_result": cbor2.dumps(record, canonical=True).hex(),
    }


def _answers_agree(cases: list[dict]) -> None:
    """Refuse to write when a structural answer differs from its index answer.

    The answer echoes the query, whose `segment_end` is the length of the file, and the
    two files differ in length by the size of their closing payloads. Every other field
    of the answer, its scope and its items, must be equal. The charges and ranges differ
    by those payloads, which the answer does not record.
    """
    by_label = {case["label"]: case for case in cases if "answer" in case}
    for name, _, _ in _TARGETS:
        index = cbor2.loads(bytes.fromhex(by_label[f"index-{name}"]["answer"]))
        structural = cbor2.loads(
            bytes.fromhex(by_label[f"structural-{name}"]["answer"])
        )
        index[2][0] = structural[2][0] = None
        if index != structural:
            raise SystemExit(f"sparse answers differ for the {name} target")


def _v1_header_structural() -> bytes:
    """Return the structural segment with its opener declaring registry version 1.

    The encoder refuses frame type 21 under a version 1 header (P2 9b), so the file is
    the version 3 segment with only its opener replaced; both openers have one length.
    A reader at registry version 3 judges the segment's values against its header's
    version (P1 2.7) and must refuse the index under sparse access (P7 3.9, HEADER).

    Replacing the opener changes the header digest, so the first frame no longer links
    to it. The file serves only the sparse case, which stops at HEADER before any link
    is judged; a whole or forward read of it reports the broken link.
    """
    raw = _segment("structural")
    opener_v3 = encode_header(Header(registry_version=_REGISTRY_VERSION))
    opener_v1 = historical_opener(REGISTRY_1)
    assert raw.startswith(opener_v3) and len(opener_v1) == len(opener_v3)
    return opener_v1 + raw[len(opener_v3) :]


def build() -> tuple[dict[Path, bytes], list[str]]:
    raws = {closing: _segment(closing) for closing in _CLOSINGS}
    cases: list[dict] = []
    for closing in _CLOSINGS:
        file = _BIN[closing]
        for name, kind, target in _TARGETS:
            cases.append(
                _sparse_case(f"{closing}-{name}", file, raws[closing], kind, target)
            )
        for access in (Access.WHOLE, Access.FORWARD):
            cases.append(
                _whole_case(
                    f"{access.name.lower()}-{closing}",
                    file,
                    raws[closing],
                    access,
                )
            )
    _answers_agree(cases)
    v1 = _v1_header_structural()
    cases.append(
        {
            **_sparse_case("structural-v1-header", V1_BIN, v1, "graph", "urn:7"),
            "note": (
                "the structural segment with only its opener replaced by one of "
                "registry version 1: the first frame no longer links to the opener, "
                "so the file is a sparse case only"
            ),
        }
    )
    entry = {
        "name": NAME,
        "section": 'P7, "Reading by range"; P5-18c',
        "status": "built and matches",
        "note": (
            "a segment closed by a structural index and the same segment closed by an "
            "index: each graph and unit target reads by range with the same answer, "
            "both whole and forward reads classify either closing as `not_content` "
            "under P7 1.3, and the "
            "structural segment under a registry version 1 opener stops at the index"
        ),
        "cases": cases,
    }
    out: dict[Path, bytes] = {}
    for closing, raw in raws.items():
        out[P7 / _BIN[closing]] = raw
    out[P7 / V1_BIN] = v1
    out[P7 / f"{NAME}.json"] = (
        json.dumps(entry, indent=1, ensure_ascii=False) + "\n"
    ).encode()
    rows = [f"| `{NAME}` | {entry['status']} | {entry['note']} |"]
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
    lines = (P7 / "INDEX.md").read_text(encoding="utf-8").splitlines()
    kept = [line for line in lines if not line.startswith(("Totals:", f"| `{NAME}` |"))]
    while kept and not kept[-1]:
        kept.pop()
    # The row follows the last row of the table of P7/INDEX.md.
    last = max(i for i, line in enumerate(kept) if line.startswith("| `"))
    kept[last + 1 : last + 1] = rows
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
    files[P7 / "INDEX.md"] = _index(rows)
    files[CORPUS / "SHA256SUMS"] = _sums(dict(files))
    stale = [p for p, raw in files.items() if not p.is_file() or p.read_bytes() != raw]
    if args.check:
        for path in stale:
            print("stale:", path.relative_to(CORPUS))
        return 1 if stale else 0
    for path in stale:
        path.write_bytes(files[path])
        print(f"written {path.relative_to(CORPUS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
