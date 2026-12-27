# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-rollset: the recorded catalogue reads, the six checks and the holder procedure."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import cbor2
import pytest

from gts.v2.access import Access, UnsupportedReadCapability
from gts.v2.budget import WorkBudget
from gts.v2.content import ContentCapacity, _fold_content
from gts.v2.findings import FINDING_CODES
from gts.v2.read_result import (
    SECOND_ONLY,
    ReadDeclaration,
    _admit_declaration,
    read_result,
)
from gts.v2.rollset import (
    NoOutcome,
    catalogue_algorithm,
    entries,
    member_outcome,
)
from gts.v2.typed_file import file_result

_ROOT = Path(__file__).resolve().parents[2]
_DIRECTORY = _ROOT / "vectors" / "v2" / "PF-rollset"
_SCRIPT = _ROOT / "python" / "scripts" / "gen_rollset_vectors.py"
sys.path.insert(0, str(_SCRIPT.parent))  # the script imports its sibling helper
_spec = importlib.util.spec_from_file_location("gen_rollset_vectors", _SCRIPT)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

_ENTRIES = sorted(
    path for path in _DIRECTORY.glob("rollset-*.json") if "holder" not in path.name
)
_VIOLATION = FINDING_CODES["profile_violation"]
_NOT_CHECKED = FINDING_CODES["profile_not_checked"]


def _capacity(limits: dict) -> ContentCapacity:
    limits = dict(limits)
    return ContentCapacity(access=Access[limits.pop("access").upper()], **limits)


def _declaration(expected: bytes) -> ReadDeclaration:
    readers, registry, profiles, *_ = cbor2.loads(expected)
    return ReadDeclaration(
        readers=readers,
        registry_version=registry,
        profiles=tuple(map(tuple, profiles)),
    )


def _cases(path: Path) -> list[tuple[dict, bytes]]:
    return [
        (case, (path.parent / case["input_file"]).read_bytes())
        for case in json.loads(path.read_bytes())["cases"]
    ]


@pytest.mark.parametrize("path", _ENTRIES, ids=lambda path: path.stem)
def test_a_catalogue_reads_as_recorded_by_a_reader_of_the_profile(path: Path) -> None:
    for case, raw in _cases(path):
        expected = bytes.fromhex(case["read_result"])
        result = read_result(raw, _capacity(case["capacity"]), _declaration(expected))
        assert cbor2.dumps(result, canonical=True) == expected


def test_each_violation_case_has_exactly_the_finding_of_its_check() -> None:
    seen = []
    for path in _ENTRIES:
        for case, raw in _cases(path):
            declaration = _declaration(bytes.fromhex(case["read_result"]))
            found = gen._findings(raw, declaration)
            if path.stem.startswith("rollset-check-"):
                seen.append(found)
                check = int(path.stem.split("-")[2])
                assert found == [(_VIOLATION, 4, 7, check, 1)]
            elif path.stem == "rollset-hidden-statement":
                assert found == (
                    [] if case["label"] == "hidden" else [(_VIOLATION, 4, 7, 2, 1)]
                )
            elif case["label"] == "checks-1-to-6":
                assert found == []
            else:
                assert found == [(_NOT_CHECKED, 4, 7)]
    assert len(seen) == 6


def test_the_holder_procedure_gives_the_recorded_outcome_for_each_entry() -> None:
    cases = _cases(_DIRECTORY / "rollset-holder.json")
    assert [case["label"] for case, _ in cases] == [
        "complete",
        "missing",
        "replaced",
        "not-a-file",
        "rewritten",
    ]
    for case, raw in cases:
        capacity = _capacity(case["capacity"])
        declaration = _declaration(bytes.fromhex(case["read_result"]))
        read = gen._read(raw, declaration)
        table = entries(read)
        algorithm = catalogue_algorithm(read)
        assert [entry.ordinal for entry in table] == [
            r["ordinal"] for r in case["holder"]
        ]
        for entry, record in zip(table, case["holder"], strict=True):
            file = record["member_file"]
            member = None if file is None else (_DIRECTORY / file).read_bytes()
            assert (
                member_outcome(
                    entry,
                    member,
                    capacity,
                    hash_algorithm=algorithm,
                    registry_version=declaration.registry_version,
                )
                == record["outcome"]
            )


def test_a_rewrite_changes_the_bytes_and_keeps_the_content_digest() -> None:
    original = (_DIRECTORY / "rollset-holder.member-1.bin").read_bytes()
    rewritten = (_DIRECTORY / "rollset-holder.member-1.rewritten.bin").read_bytes()
    assert original != rewritten
    assert gen._identities(original)[1] == gen._identities(rewritten)[1]
    assert gen._identities(original)[0] != gen._identities(rewritten)[0]


def test_only_the_first_failing_check_counts_for_each_member() -> None:
    members = {k: gen._member_file(k) for k in (1, 2, 3)}
    base = gen._catalogue_statements(members)
    # Member 1 fails check 2 and, behind it, check 6; members 2 and 3 fail check 6.
    edited = gen._without(base, gen._member(1), "fileDigest")
    for ordinal, name in ((1, "orderMax"), (2, "orderMin"), (3, "orderMin")):
        edited = gen._replacing(
            edited, gen._member(ordinal), name, gen._uint(gen._BASE_TIME)
        )
    raw = gen._graph(edited, gen.Header(registry_version=1, profile=7))
    assert gen._findings(raw, gen._IMPLEMENTS) == [
        (_VIOLATION, 4, 7, 2, 1),
        (_VIOLATION, 4, 7, 6, 2),
    ]


def test_a_reader_that_states_fewer_checks_runs_only_those() -> None:
    raw = (_DIRECTORY / "rollset-check-6-order-type.bin").read_bytes()
    declaration = ReadDeclaration(
        readers=SECOND_ONLY, registry_version=1, profiles=((7, 5),)
    )
    assert gen._findings(raw, declaration) == []


def test_a_declaration_names_only_the_checks_that_the_engine_runs() -> None:
    capacity = ContentCapacity()
    _admit_declaration(ReadDeclaration(profiles=((7, 6),)), capacity)
    for profiles in (((7, 7),), ((7, 0),), ((8, 1),)):
        with pytest.raises(UnsupportedReadCapability):
            _admit_declaration(ReadDeclaration(profiles=profiles), capacity)


def test_the_access_forward_does_not_run_the_checks_of_the_whole_file() -> None:
    raw = (_DIRECTORY / "rollset-check-1-order-datatype.bin").read_bytes()
    capacity = ContentCapacity(access=Access.FORWARD)
    admitted = _admit_declaration(gen._IMPLEMENTS, capacity)
    read = _fold_content(raw, admitted, admitted.wire(raw), None)
    file = file_result(read, raw, capacity)
    codes = [record.code for segment in file.segments for record in segment.findings]
    assert codes == [_NOT_CHECKED]


def test_the_finding_stands_in_the_last_segment_that_declares_the_profile() -> None:
    first = (_DIRECTORY / "rollset-check-1-order-datatype.bin").read_bytes()
    plain = (_DIRECTORY / "rollset-holder.member-1.bin").read_bytes()
    raw = first + plain
    read = gen._read(raw, gen._IMPLEMENTS)
    file = file_result(read, raw, gen._CAPACITY)
    assert len(file.segments) == 2
    standing = [
        [record.code for record in segment.findings if record.code == _VIOLATION]
        for segment in file.segments
    ]
    assert standing == [[_VIOLATION], []]


def _holder() -> tuple[tuple, int]:
    read = gen._read((_DIRECTORY / "rollset-pass.bin").read_bytes(), gen._IMPLEMENTS)
    return entries(read), catalogue_algorithm(read)


def _member(ordinal: int) -> bytes:
    return (_DIRECTORY / f"rollset-holder.member-{ordinal}.bin").read_bytes()


def test_a_read_that_the_holders_capacity_refuses_gives_no_outcome() -> None:
    table, algorithm = _holder()
    small = ContentCapacity(labelled_lines=1)
    # Entry 1 binds content, entry 2 the head: the count of lines refuses the labelling
    # of an unchanged member, which is not a judgement of the file.
    for entry in table[:2]:
        got = member_outcome(
            entry, _member(entry.ordinal), small, hash_algorithm=algorithm
        )
        assert got == NoOutcome("capacity")
    assert member_outcome(
        table[0], _member(1), ContentCapacity(), hash_algorithm=algorithm
    ) == ("complete")


def test_a_read_that_the_work_budget_or_the_caller_ends_gives_no_outcome() -> None:
    table, algorithm = _holder()
    budget = WorkBudget(0, 0)
    assert member_outcome(
        table[0], _member(1), ContentCapacity(), hash_algorithm=algorithm, budget=budget
    ) == NoOutcome("budget")
    cancelled = WorkBudget(1 << 40, 1 << 40, cancelled=lambda: True)
    assert member_outcome(
        table[0],
        _member(1),
        ContentCapacity(),
        hash_algorithm=algorithm,
        budget=cancelled,
    ) == NoOutcome("cancelled")


def test_a_file_without_a_bound_identity_is_replaced_and_never_raises() -> None:
    table, algorithm = _holder()
    other_hash = (
        _ROOT / "vectors" / "v2" / "P1" / "header-hash-newer.bin"
    ).read_bytes()
    for member in (b"", b"not a GTS file", b"\xa1\x01\x02" * 8, other_hash):
        for entry in table:
            assert (
                member_outcome(
                    entry, member, ContentCapacity(), hash_algorithm=algorithm
                )
                == "replaced"
            )


def test_a_member_is_read_with_the_access_whole_and_the_catalogue_algorithm() -> None:
    table, algorithm = _holder()
    with pytest.raises(ValueError):
        member_outcome(
            table[0],
            _member(1),
            ContentCapacity(access=Access.FORWARD),
            hash_algorithm=algorithm,
        )
    with pytest.raises(ValueError):
        member_outcome(table[0], _member(1), ContentCapacity(), hash_algorithm=9)


def test_a_refusal_of_the_labelled_weight_gives_no_outcome_like_one_of_the_size() -> (
    None
):
    table, algorithm = _holder()
    for entry in table:
        for small in (
            ContentCapacity(labelled_lines=1),
            ContentCapacity(labelled_bytes_per_read=64),
        ):
            assert member_outcome(
                entry, _member(entry.ordinal), small, hash_algorithm=algorithm
            ) == NoOutcome("capacity")


def test_the_fixed_nesting_limit_is_not_a_count_of_the_holders_capacity() -> None:
    table, algorithm = _holder()
    deep = (
        _ROOT
        / "vectors"
        / "v2"
        / "P1"
        / "nesting-wire.array-1025-refused-with-tail.bin"
    ).read_bytes()
    # No resource lifts the limit of P1 6.3a: the read judges the file, so every entry
    # is replaced, a content-bound one included although its digest is absent.
    for entry in table:
        assert (
            member_outcome(
                entry,
                deep,
                ContentCapacity(),
                hash_algorithm=algorithm,
                registry_version=3,
            )
            == "replaced"
        )
