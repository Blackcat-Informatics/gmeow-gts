# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-files: each of the eleven checks fires alone on a tree that otherwise passes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gts.v2.content import ContentCapacity, _fold_content
from gts.v2.header import Header
from gts.v2.read_result import ReadDeclaration, _admit_declaration
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.terms import (
    BlankTerm,
    IriTerm,
    TypedValue,
    TypedValueTerm,
    WireTerm,
    encode_terms,
)
from gts.v2.writer import SegmentWriter

_F = "https://w3id.org/gts/pf/files#"
_RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_SITES = Path(__file__).resolve().parents[2] / "vectors/v2/examples"
_CAPACITY = ContentCapacity()

type _Statement = tuple[WireTerm, WireTerm, WireTerm]


def _iri(text: str) -> IriTerm:
    return IriTerm(text.encode())


def _f(name: str) -> IriTerm:
    return _iri(_F + name)


def _octets(value: bytes) -> TypedValueTerm:
    return TypedValueTerm(TypedValue(5, value))


def _path(node: str, *parts: bytes) -> list[_Statement]:
    """A path list of `parts` for `node`, or `rdf:nil` for no part."""
    if not parts:
        return [(_iri(node), _f("path"), _iri(_RDF + "nil"))]
    names = [BlankTerm(f"{node}-{i}".encode()) for i in range(len(parts))]
    rows: list[_Statement] = [(_iri(node), _f("path"), names[0])]
    for i, part in enumerate(parts):
        rest = names[i + 1] if i + 1 < len(parts) else _iri(_RDF + "nil")
        rows.append((names[i], _iri(_RDF + "first"), _octets(part)))
        rows.append((names[i], _iri(_RDF + "rest"), rest))
    return rows


def _entry(node: str, kind: str, *parts: bytes) -> list[_Statement]:
    return [
        (_iri(node), _iri(_RDF + "type"), _f("Entry")),
        (_iri(node), _f("kind"), _f(kind)),
        *_path(node, *parts),
    ]


def _base() -> list[_Statement]:
    """A tree of `docs/sub` and a link `docs/link`; it passes every check."""
    return [
        *_entry("urn:t:docs", "Directory", b"docs"),
        *_entry("urn:t:sub", "Directory", b"docs", b"sub"),
        *_entry("urn:t:link", "SymbolicLink", b"docs", b"link"),
        (_iri("urn:t:link"), _f("linkTarget"), _octets(b"sub")),
    ]


def _violations(statements: list[_Statement], checks: int = 11) -> list[int]:
    ids: dict[WireTerm, int] = {}
    for statement in statements:
        for term in statement:
            ids.setdefault(term, len(ids))
    writer = SegmentWriter(Header(registry_version=3, profile=5))
    writer.append(1, *encode_terms(list(ids)))
    writer.append(
        *encode_rows([QuadRow(ids[s], ids[p], ids[o]) for s, p, o in statements])
    )
    writer.commit()
    raw = writer.to_bytes()
    declaration = ReadDeclaration(registry_version=3, profiles=((5, checks),))
    admitted = _admit_declaration(declaration, _CAPACITY)
    read = _fold_content(raw, admitted, admitted.wire(raw), None)
    assert all(f.code == "profile_violation" for f in read.findings)
    return [f.subject[2] for f in read.findings if f.subject]


def _with(*extra: _Statement) -> list[_Statement]:
    return [*_base(), *extra]


_LINK = _iri("urn:t:link")
_DOCS = _iri("urn:t:docs")
_CASES = {
    1: [
        *_base(),
        (_iri("urn:t:lost"), _iri(_RDF + "type"), _f("Entry")),
        (_iri("urn:t:lost"), _f("kind"), _f("Directory")),
    ],
    2: [*_base(), *_entry("urn:t:empty", "Directory", b"")],
    3: [*_base(), *_entry("urn:t:twin", "Directory", b"docs")],
    4: [*_base(), *_entry("urn:t:deep", "Directory", b"far", b"deep")],
    5: [
        *_base(),
        (_iri("urn:t:bare"), _iri(_RDF + "type"), _f("Entry")),
        *_path("urn:t:bare", b"docs", b"bare"),
    ],
    6: [*_base(), *_entry("urn:t:file", "RegularFile", b"docs", b"file")],
    7: _with(
        (_DOCS, _f("ownerId"), TypedValueTerm(TypedValue(2, 1))),
        (_DOCS, _f("ownerId"), TypedValueTerm(TypedValue(2, 2))),
    ),
    8: _with((_DOCS, _f("deviceMajor"), TypedValueTerm(TypedValue(2, 1)))),
    9: _with(
        (
            _DOCS,
            _f("modified"),
            _iri("urn:t:noon"),
        )
    ),
    10: [
        *_base(),
        *_entry("urn:t:hard", "HardLink", b"docs", b"hard"),
        (_iri("urn:t:hard"), _f("hardLinkOf"), _DOCS),
    ],
}


def test_a_passing_tree_has_no_finding() -> None:
    assert _violations(_base()) == []


@pytest.mark.parametrize("check", sorted(_CASES))
def test_a_tree_that_breaks_one_condition_fails_that_check_alone(check: int) -> None:
    assert _violations(_CASES[check]) == [check]
    if check > 1:
        assert _violations(_CASES[check], checks=check - 1) == []


def test_non_directory_root_has_no_valid_kind() -> None:
    assert _violations(_entry("urn:t:root", "RegularFile")) == [5]


def test_two_attribute_records_of_one_name_fail_check_eleven() -> None:
    records: list[_Statement] = []
    for index in (0, 1):
        record = BlankTerm(f"attr{index}".encode())
        records += [
            (_DOCS, _f("extendedAttribute"), record),
            (record, _f("attributeName"), _octets(b"user.x")),
            (record, _f("attributeValue"), _octets(bytes([index]))),
        ]
    assert _violations(_with(*records)) == [11]


def test_the_site_releases_pass_all_eleven_checks() -> None:
    sites = json.loads((_SITES / "sites.json").read_bytes())
    declaration = ReadDeclaration(registry_version=3, profiles=((5, 11),))
    for case in sites["cases"]:
        high, low = (bytes.fromhex(part) for part in case["segment_key"])
        sealing = SealingInput((SegmentKey(high, low),))
        admitted = _admit_declaration(declaration, _CAPACITY, sealing_input=sealing)
        raw = (_SITES / case["input_file"]).read_bytes()
        read = _fold_content(raw, admitted, admitted.wire(raw), None)
        assert read.findings == ()
        assert read.checks_run(5) == 11
