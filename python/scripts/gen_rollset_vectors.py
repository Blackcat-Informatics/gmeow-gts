# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the conformance vectors of the profile PF-rollset (`docs/v2/PF-rollset.md`).

This script writes the directory `vectors/v2/PF-rollset`:

- `rollset-pass`: a catalogue of three members that passes checks 1 to 6, read by a
  reader that implements the profile, and by one that does not (`profile_not_checked`);
- `rollset-check-1-...` to `rollset-check-6-...`: the catalogue with the one change that
  its check needs, each read with exactly that check's `profile_violation`;
- `rollset-holder`: the member files of the catalogue and the outcomes of the holder
  procedure of section 4 (`complete`, `missing`, `replaced`, `rewritten`).

The typed `read_result` of every catalogue is the output of the Python reader. The
script refuses to write when a case does not show what it claims: a case of a check
has exactly that check's finding and no other, the pass has none, and every holder
outcome is the outcome that the holder procedure gives for the recorded files.
`INDEX.md` of the directory and its lines of `SHA256SUMS` are written with them.

Usage, from `python/`:

    uv run python scripts/gen_rollset_vectors.py          # write
    uv run python scripts/gen_rollset_vectors.py --check  # write nothing; 1 if stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2
from blake3 import blake3

from _historical import HistoricalSegmentWriter
from gts.v2._rollset_profile import ROLLSET_CHECKS, ROLLSET_PROFILE
from gts.v2.compaction import Written
from gts.v2.content import ContentCapacity, ContentRead, _fold_content
from gts.v2.findings import FINDING_CODES
from gts.v2.header import Header
from gts.v2.read_result import (
    SECOND_ONLY,
    ReadDeclaration,
    _admit_declaration,
    read_result,
)
from gts.v2.rollset import catalogue_algorithm, entries, member_outcome
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.terms import (
    IriTerm,
    TimeValue,
    TypedValue,
    TypedValueTerm,
    WireTerm,
    encode_terms,
)
from gts.v2.typed_file import file_result

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
DIRECTORY = CORPUS / "PF-rollset"
SECTION = "PF-rollset"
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
_REGISTRY_VERSION = 3
_IMPLEMENTS = ReadDeclaration(
    readers=SECOND_ONLY,
    registry_version=_REGISTRY_VERSION,
    profiles=((ROLLSET_PROFILE, ROLLSET_CHECKS),),
)
_WITHOUT = ReadDeclaration(readers=SECOND_ONLY, registry_version=_REGISTRY_VERSION)

_RS = "https://w3id.org/gts/pf/rollset#"
_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_DATE_TIME = "http://www.w3.org/2001/XMLSchema#dateTime"
_ORDER_PREDICATE = "urn:example:rollset:at"
_BASE_TIME = 1781121600
_MEMBERS = 3
_ENTRIES = 3
_BINDS = ("content", "head", "bytes")

type _Statement = tuple[WireTerm, WireTerm, WireTerm]


def _iri(text: str) -> IriTerm:
    return IriTerm(text.encode())


def _rs(name: str) -> IriTerm:
    return _iri(_RS + name)


def _uint(value: int) -> TypedValueTerm:
    return TypedValueTerm(TypedValue(2, value))


def _octets(value: bytes) -> TypedValueTerm:
    return TypedValueTerm(TypedValue(5, value))


def _time(seconds: int) -> TypedValueTerm:
    return TypedValueTerm(TypedValue(4, TimeValue(seconds, 0)))


def _graph(
    statements: list[_Statement],
    header: Header,
    hidden: tuple[_Statement, ...] = (),
) -> bytes:
    """Write one committed segment holding the statements of the default graph.

    A statement of `hidden` is also in `statements`; a `suppress` frame of the
    segment hides its line (P3 9.2), so it is not in the visible dataset.
    """
    ids: dict[WireTerm, int] = {}
    for statement in statements:
        for term in statement:
            ids.setdefault(term, len(ids))
    # The stored members and catalogues declare registry version 1.
    writer = HistoricalSegmentWriter(header)
    writer.append(1, *encode_terms(list(ids)))
    writer.append(
        *encode_rows([QuadRow(ids[s], ids[p], ids[o]) for s, p, o in statements])
    )
    if hidden:
        # Each entry is `[quad, [s, p, o, absent graph]]`, a term being `[1, id]`.
        entries = [[2, [*([1, ids[term]] for term in line), [1]]] for line in hidden]
        writer.append(7, [len(entries)], cbor2.dumps(entries))
    writer.commit()
    return writer.to_bytes()


def _member_statements(ordinal: int) -> list[_Statement]:
    """The entries of member `ordinal`; the order value of each is its time."""
    return [
        (
            _iri(f"urn:example:rollset:entry:{ordinal}:{i}"),
            _iri(_ORDER_PREDICATE),
            _time(_BASE_TIME + 100 * ordinal + i),
        )
        for i in range(_ENTRIES)
    ]


def _member_file(ordinal: int) -> bytes:
    return _graph(_member_statements(ordinal), Header(registry_version=1))


def _read(raw: bytes, declaration: ReadDeclaration) -> ContentRead:
    admitted = _admit_declaration(declaration, _CAPACITY)
    return _fold_content(raw, admitted, admitted.wire(raw), None)


def _identities(raw: bytes) -> tuple[bytes, bytes, bytes]:
    """The head of the last segment, the content digest and the digest of the bytes."""
    read = _read(raw, _WITHOUT)
    head = read.wire.segments[-1].head
    assert head is not None and read.fold is not None
    assert read.fold.content_digest is not None
    return head, read.fold.content_digest, blake3(raw).digest()


def _catalogue_statements(members: dict[int, bytes]) -> list[_Statement]:
    catalogue, kind = _iri("urn:example:rollset:catalogue"), _iri(_TYPE)
    found: list[_Statement] = [
        (catalogue, kind, _rs("Catalogue")),
        (catalogue, _rs("orderPredicate"), _iri(_ORDER_PREDICATE)),
        (catalogue, _rs("orderDatatype"), _iri(_DATE_TIME)),
    ]
    for ordinal, raw in members.items():
        node = _iri(f"urn:example:rollset:member:{ordinal}")
        head, content, whole = _identities(raw)
        binds = _BINDS[(ordinal - 1) % len(_BINDS)]
        found += [
            (catalogue, _rs("member"), node),
            (node, kind, _rs("Member")),
            (node, _rs("ordinal"), _uint(ordinal)),
            (node, _rs("head"), _octets(head)),
            (node, _rs("fileDigest"), _octets(whole)),
            (node, _rs("entryCount"), _uint(_ENTRIES)),
            (node, _rs("orderMin"), _time(_BASE_TIME + 100 * ordinal)),
            (node, _rs("orderMax"), _time(_BASE_TIME + 100 * ordinal + _ENTRIES - 1)),
            (node, _rs("binds"), _rs(binds)),
        ]
        if binds == "content":
            found.append((node, _rs("contentDigest"), _octets(content)))
        if ordinal > 1:
            found.append(
                (
                    node,
                    _rs("predecessor"),
                    _iri(f"urn:example:rollset:member:{ordinal - 1}"),
                )
            )
    return found


def _member(ordinal: int) -> IriTerm:
    return _iri(f"urn:example:rollset:member:{ordinal}")


def _without(statements: list[_Statement], s: IriTerm, p: str) -> list[_Statement]:
    kept = [row for row in statements if (row[0], row[1]) != (s, _rs(p))]
    assert len(kept) == len(statements) - 1
    return kept


def _replacing(
    statements: list[_Statement], s: IriTerm, p: str, new: WireTerm
) -> list[_Statement]:
    found = [i for i, row in enumerate(statements) if (row[0], row[1]) == (s, _rs(p))]
    assert len(found) == 1
    edited = list(statements)
    edited[found[0]] = (s, _rs(p), new)
    return edited


def _violations(base: list[_Statement]) -> list[tuple[str, int, str, list[_Statement]]]:
    """Each check, the slug of its case, what changes and the statements that result."""
    catalogue = _iri("urn:example:rollset:catalogue")
    return [
        (
            "order-datatype",
            1,
            "the catalogue states no orderDatatype",
            _without(base, catalogue, "orderDatatype"),
        ),
        (
            "file-digest",
            2,
            "member 3 states no fileDigest",
            _without(base, _member(3), "fileDigest"),
        ),
        (
            "ordinal-gap",
            3,
            "member 3 states the ordinal 4, so the ordinals are 1, 2 and 4",
            _replacing(base, _member(3), "ordinal", _uint(4)),
        ),
        (
            "predecessor",
            4,
            "the predecessor of member 3 is member 1",
            _replacing(base, _member(3), "predecessor", _member(1)),
        ),
        (
            "content-digest",
            5,
            "member 1 binds content and states no contentDigest",
            _without(base, _member(1), "contentDigest"),
        ),
        (
            "order-type",
            6,
            "orderMin of member 2 is an integer, not a time",
            _replacing(
                base,
                _member(2),
                "orderMin",
                TypedValueTerm(TypedValue(3, _BASE_TIME + 200)),
            ),
        ),
    ]


def _findings(raw: bytes, declaration: ReadDeclaration) -> list[tuple[int, ...]]:
    """Every finding of the read as `(code, subject kind, profile, check, count)`."""
    read = _read(raw, declaration)
    file = file_result(read, raw, _CAPACITY)
    records = list(file.findings)
    for segment in file.segments:
        records += segment.findings
        for frame in segment.frames:
            records += frame.findings
    return [
        (
            record.code,
            *(record.subject or ()),
            *(() if record.count is None else (record.count,)),
        )
        for record in records
    ]


def _read_hex(raw: bytes, declaration: ReadDeclaration) -> str:
    result = read_result(raw, _CAPACITY, declaration)
    assert isinstance(result, list)
    return cbor2.dumps(result, canonical=True).hex()


def _case(
    label: str,
    input_file: str,
    raw: bytes,
    declaration: ReadDeclaration,
    expected: list[tuple[int, ...]],
    **extra: object,
) -> dict:
    shown = _findings(raw, declaration)
    if shown != expected:
        raise SystemExit(
            f"the case {input_file} ({label or 'only'}) shows {shown}, not {expected}"
        )
    return {
        "label": label,
        "input_file": input_file,
        "capacity": dict(_BLOCK),
        "read_result": _read_hex(raw, declaration),
        **extra,
    }


def _violation(check: int, count: int = 1) -> tuple[int, ...]:
    return (FINDING_CODES["profile_violation"], 4, ROLLSET_PROFILE, check, count)


def _entry(name: str, note: str, cases: list[dict]) -> dict:
    return {
        "name": name,
        "section": SECTION,
        "status": "built and matches",
        "note": note,
        "cases": cases,
    }


def build_files() -> tuple[list[dict], dict[str, bytes]]:
    members = {k: _member_file(k) for k in range(1, _MEMBERS + 1)}
    base = _catalogue_statements(members)
    catalogue_header = Header(registry_version=1, profile=ROLLSET_PROFILE)
    files: dict[str, bytes] = {}
    entries_out: list[dict] = []

    passing = _graph(base, catalogue_header)
    files["rollset-pass.bin"] = passing
    entries_out.append(
        _entry(
            "rollset-pass",
            "a catalogue of three members that passes checks 1 to 6: member 1 binds "
            "content, member 2 binds head and member 3 binds bytes; a reader that "
            "implements the profile at six checks reports no finding, and a reader "
            "that does not reports the one profile_not_checked of PF-rollset 1",
            [
                _case("checks-1-to-6", "rollset-pass.bin", passing, _IMPLEMENTS, []),
                _case(
                    "reader-without-profile",
                    "rollset-pass.bin",
                    passing,
                    _WITHOUT,
                    [(FINDING_CODES["profile_not_checked"], 4, ROLLSET_PROFILE)],
                ),
            ],
        )
    )

    for slug, check, change, statements in _violations(base):
        name = f"rollset-check-{check}-{slug}"
        raw = _graph(statements, catalogue_header)
        files[f"{name}.bin"] = raw
        # Checks 2 to 6 judge one member, so their count is 1; check 1 judges the file.
        entries_out.append(
            _entry(
                name,
                f"the passing catalogue with one change: {change}; exactly the "
                f"finding of check {check} with count 1 (PF-rollset 3)",
                [_case("", f"{name}.bin", raw, _IMPLEMENTS, [_violation(check)])],
            )
        )

    # A second head of member 2 would fail check 2 if it were judged; a `suppress`
    # frame hides its line, and the checks judge the visible dataset (PF-rollset 3).
    extra: _Statement = (_member(2), _rs("head"), _octets(bytes(32)))
    statements = [*base, extra]
    hidden = _graph(statements, catalogue_header, (extra,))
    visible = _graph(statements, catalogue_header)
    name = "rollset-hidden-statement"
    files[f"{name}.hidden.bin"] = hidden
    files[f"{name}.visible.bin"] = visible
    entries_out.append(
        _entry(
            name,
            "the passing catalogue with a second head for member 2: when a suppress "
            "frame hides that statement the checks do not judge it and there is no "
            "finding, and without the frame the member fails check 2 (PF-rollset 3, "
            "the visible dataset)",
            [
                _case("hidden", f"{name}.hidden.bin", hidden, _IMPLEMENTS, []),
                _case(
                    "visible",
                    f"{name}.visible.bin",
                    visible,
                    _IMPLEMENTS,
                    [_violation(2)],
                ),
            ],
        )
    )

    holder, held = _holder_entry(members, base)
    entries_out.append(holder)
    files.update(held)
    return entries_out, files


def _holder_entry(
    members: dict[int, bytes], base: list[_Statement]
) -> tuple[dict, dict[str, bytes]]:
    name = "rollset-holder"
    reads = {k: _read(raw, _WITHOUT) for k, raw in members.items()}
    rewritten = {k: _compacted(read) for k, read in reads.items()}
    foreign = _graph(
        [(_iri("urn:example:rollset:other"), _iri(_ORDER_PREDICATE), _time(0))],
        Header(registry_version=1),
    )
    files = {f"{name}.member-{k}.bin": raw for k, raw in members.items()}
    files |= {f"{name}.member-{k}.rewritten.bin": raw for k, raw in rewritten.items()}
    files[f"{name}.foreign.bin"] = foreign
    files[f"{name}.not-gts.bin"] = b"not a GTS file\n"
    stand = {k: f"{name}.member-{k}.bin" for k in members}
    rewrite = {k: f"{name}.member-{k}.rewritten.bin" for k in members}
    plans: list[tuple[str, str, dict[int, str | None], dict[int, str]]] = [
        (
            "complete",
            "each member file is the file its entry names",
            dict(stand),
            {1: "complete", 2: "complete", 3: "complete"},
        ),
        (
            "missing",
            "no file stands for entry 2; the other entries are judged as they are",
            {**stand, 2: None},
            {1: "complete", 2: "missing", 3: "complete"},
        ),
        (
            "replaced",
            "another file stands for entry 1 (content); a rewrite of the member of "
            "entry 2 (head) and one of entry 3 (bytes) change the identity those "
            "entries bind, so each is replaced",
            {1: f"{name}.foreign.bin", 2: rewrite[2], 3: rewrite[3]},
            {1: "replaced", 2: "replaced", 3: "replaced"},
        ),
        (
            "not-a-file",
            "a file that is not a GTS file stands for entry 2 and has no bound "
            "identity, so the entry is replaced, and the others are judged as they are",
            {**stand, 2: f"{name}.not-gts.bin"},
            {1: "complete", 2: "replaced", 3: "complete"},
        ),
        (
            "rewritten",
            "the member of entry 1 (content) is rewritten to canonical form: its "
            "content digest is the entry's and its bytes are not",
            {**stand, 1: rewrite[1]},
            {1: "rewritten", 2: "complete", 3: "complete"},
        ),
    ]
    raw_catalogue = _graph(base, Header(registry_version=1, profile=ROLLSET_PROFILE))
    parsed = _read(raw_catalogue, _IMPLEMENTS)
    table, algorithm = entries(parsed), catalogue_algorithm(parsed)
    cases = []
    for label, note, standing, outcomes in plans:
        record = []
        for entry in table:
            file = standing[entry.ordinal]
            raw = None if file is None else files.get(file, None)
            got = member_outcome(
                entry,
                raw,
                _CAPACITY,
                hash_algorithm=algorithm,
                registry_version=_REGISTRY_VERSION,
            )
            if got != outcomes[entry.ordinal]:
                raise SystemExit(
                    f"holder case {label}: entry {entry.ordinal} gives {got}, "
                    f"not {outcomes[entry.ordinal]}"
                )
            record.append(
                {"ordinal": entry.ordinal, "member_file": file, "outcome": got}
            )
        cases.append(
            {
                "label": label,
                "input_file": "rollset-pass.bin",
                "note": note,
                "capacity": dict(_BLOCK),
                "read_result": _read_hex(raw_catalogue, _IMPLEMENTS),
                "holder": record,
            }
        )
    return (
        _entry(
            name,
            "the member files of the catalogue of rollset-pass and the outcome of the "
            "holder procedure of PF-rollset 4 for each entry (a holder outcome, not a "
            "finding of a reader): the bound identity is the content digest for "
            "entry 1, the head for entry 2 and the digest of the whole bytes for "
            "entry 3, each computed with blake3_256 of the header of the catalogue",
            cases,
        ),
        files,
    )


def _compacted(read: ContentRead) -> bytes:
    outcome = read.compact().outcome
    assert isinstance(outcome, Written)
    return outcome.file


def _dump(document: dict) -> str:
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def build() -> tuple[dict[Path, bytes], list[dict]]:
    entries_out, files = build_files()
    out: dict[Path, bytes] = {DIRECTORY / name: raw for name, raw in files.items()}
    for entry in entries_out:
        out[DIRECTORY / f"{entry['name']}.json"] = _dump(entry).encode()
    return out, entries_out


def _index(entries_out: list[dict]) -> bytes:
    lines = [
        "# Vectors of PF-rollset",
        "",
        "| vector | outcome | notes |",
        "|---|---|---|",
    ]
    lines += [f"| `{e['name']}` | {e['status']} | {e['note']} |" for e in entries_out]
    lines += [
        "",
        f"Totals: built and matches: {len(entries_out)}; derived from the text: 0 "
        f"({len(entries_out)} entries).",
    ]
    return ("\n".join(lines) + "\n").encode()


def _sums(changed: dict[Path, bytes]) -> bytes:
    entries_map = {}
    for line in (CORPUS / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        entries_map[name] = digest
    for file, raw in changed.items():
        entries_map[file.relative_to(CORPUS).as_posix()] = hashlib.sha256(
            raw
        ).hexdigest()
    return "".join(
        f"{entries_map[name]}  {name}\n" for name in sorted(entries_map)
    ).encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if a file is stale"
    )
    args = parser.parse_args(argv)
    files, entries_out = build()
    files[DIRECTORY / "INDEX.md"] = _index(entries_out)
    files[CORPUS / "SHA256SUMS"] = _sums(dict(files))
    stale = [p for p, raw in files.items() if not p.is_file() or p.read_bytes() != raw]
    if args.check:
        for path in stale:
            print("stale:", path.relative_to(CORPUS))
        return 1 if stale else 0
    DIRECTORY.mkdir(exist_ok=True)
    for path in stale:
        path.write_bytes(files[path])
        print("wrote:", path.relative_to(CORPUS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
