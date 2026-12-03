#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Give the recorded capacities of the v2 corpus the credits of the work budget.

P7 2 states a capacity of eleven fields: the field `cryptographic_units` follows
`labelling_units`. A recorded capacity that predates it has ten fields and a
`labelling_units` of `0`, which no longer means "no limit": a read with the credit `0`
refuses every labelling. This script rewrites every recorded capacity of the corpus to
the eleven-field form with both credits at `2^64 - 1`, the credit that no read of the
corpus can exhaust, and encodes again every recorded `read_result`, `answer` and list of
nested results that carries it. A digest of a forward read that equals the digest of one
of the case's own recorded results in its ten-field form follows that result to its
eleven-field form; any other such digest covers a result that no engine here produces,
and it keeps the value that the ten-field capacity gave it.

The rewrite is a pure substitution inside the capacity record. Each record is decoded,
encoded again unchanged and compared with its own bytes before it is changed, so a
record that does not encode back to itself stops the run. A capacity that already has
eleven fields, or a capacity object that already names `cryptographic_units`, is left
as it is, so a deliberate credit of `0` stays `0` and the script is idempotent: a second
run changes nothing.

    python scripts/migrate_work_budget_capacity.py [--check]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2

from _v2_sums import refresh

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
UINT_MAX = (1 << 64) - 1
READ_RESULT_KEYS = frozenset(
    (
        "read_result",
        "failed_read_result",
        "later_read_result",
        "output_read_result",
        "repaired_copy_read_result",
        "result_hex",
        "whole_read_result",
    )
)
# Statements of a forward read: digests of results that no record of the corpus holds.
DIGEST_KEYS = frozenset(
    ("forward_end_result_sha256", "empty_result_sha256", "result_sha256")
)


def _encode(value: object) -> bytes:
    return cbor2.dumps(value, canonical=True)


def _stable(raw: bytes) -> object:
    value = cbor2.loads(raw)
    if _encode(value) != raw:
        raise ValueError("a recorded record does not encode back to its own bytes")
    return value


def _capacity_record(record: list[object]) -> list[object]:
    if len(record) == 11:
        return record
    if len(record) != 10:
        raise ValueError(f"a capacity record has {len(record)} fields")
    labelling = UINT_MAX if record[2] == 0 else record[2]
    return [*record[:2], labelling, UINT_MAX, *record[3:]]


def _read_result(record: list[object]) -> list[object]:
    if len(record) != 7:
        raise ValueError("a read_result has seven fields")
    return [*record[:3], _capacity_record(record[3]), *record[4:]]  # type: ignore[arg-type]


def _answer(record: list[object]) -> list[object]:
    if len(record) != 7:
        raise ValueError("an answer has seven fields")
    return [record[0], _capacity_record(record[1]), *record[2:]]  # type: ignore[arg-type]


def _is_read_result(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) == 7
        and isinstance(value[3], list)
        and len(value[3]) in (10, 11)
    )


class Migration:
    def __init__(self) -> None:
        self.skipped: list[str] = []

    def hex(self, key: str, text: str) -> str:
        raw = bytes.fromhex(text)
        value = _stable(raw)
        if key == "nested_results":
            assert isinstance(value, list)
            changed: object = [[e[0], e[1], _read_result(e[2])] for e in value]
        elif key == "answer":
            changed = _answer(value)  # type: ignore[arg-type]
        elif _is_read_result(value):
            changed = _read_result(value)  # type: ignore[arg-type]
        else:
            self.skipped.append(key)
            return text
        return _encode(changed).hex()

    def node(self, value: object, key: str | None = None) -> object:
        if isinstance(value, dict):
            if "labelling_units" in value and "access" in value:
                value = self._capacity_object(value)
            return {k: self.node(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.node(v, key) for v in value]
        if isinstance(value, str) and key is not None and len(value) % 2 == 0:
            if key in READ_RESULT_KEYS or key in ("answer", "nested_results"):
                return self.hex(key, value)
        return value

    @staticmethod
    def _capacity_object(value: dict[str, object]) -> dict[str, object]:
        if "cryptographic_units" in value:
            return value
        out: dict[str, object] = {}
        for name, field in value.items():
            if name == "labelling_units":
                out[name] = UINT_MAX if field == 0 else field
                out["cryptographic_units"] = UINT_MAX
            else:
                out[name] = field
        return out


def _layout(original: str, document: object) -> tuple[int, str] | None:
    """Return the indent and the ending that reproduce ``original``, if any."""
    for indent in (1, 2):
        for ending in ("\n", ""):
            if _text(document, indent, ending) == original:
                return indent, ending
    return None


def _text(document: object, indent: int, ending: str) -> str:
    return json.dumps(document, indent=indent, ensure_ascii=False) + ending


def _follow(node: object, old: str, new: str) -> object:
    if isinstance(node, dict):
        return {
            k: new if k in DIGEST_KEYS and v == old else _follow(v, old, new)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_follow(v, old, new) for v in node]
    return node


def _ten_field(record: list[object]) -> list[object] | None:
    """Return the ten-field form that the migration gave ``record``, if it has one."""
    capacity = record[3]
    assert isinstance(capacity, list)
    if len(capacity) != 11 or capacity[3] != UINT_MAX:
        return None
    labelling = 0 if capacity[2] == UINT_MAX else capacity[2]
    return [*record[:3], [*capacity[:2], labelling, *capacity[4:]], *record[4:]]


def _case(migration: Migration, case: object) -> object:
    """Migrate one case, and follow every digest of one of its recorded results.

    A digest follows a recorded result whether or not this run changed it: the digest
    of the ten-field form becomes the digest of the eleven-field form, so a digest
    that an earlier run left behind is refreshed too.
    """
    if not isinstance(case, dict):
        return migration.node(case)
    moved = migration.node(case)
    assert isinstance(moved, dict)
    node: dict[str, object] = moved
    for key in sorted(READ_RESULT_KEYS):
        after = node.get(key)
        if not isinstance(after, str) or len(after) % 2:
            continue
        value = _stable(bytes.fromhex(after))
        if not _is_read_result(value):
            continue
        prior = _ten_field(value)  # type: ignore[arg-type]
        if prior is None:
            continue
        old = hashlib.sha256(_encode(prior)).hexdigest()
        new = hashlib.sha256(bytes.fromhex(after)).hexdigest()
        followed = _follow(node, old, new)
        assert isinstance(followed, dict)
        node = followed
    return node


def migrate(check: bool) -> int:
    changed: dict[str, str] = {}
    for path in sorted(CORPUS.rglob("*.json")):
        relative = path.relative_to(CORPUS).as_posix()
        if relative.startswith("proposals/"):
            continue
        original = path.read_text(encoding="utf-8")
        if not any(f'"{key}"' in original for key in READ_RESULT_KEYS | {"answer"}):
            continue
        document = json.loads(original)
        layout = _layout(original, document)
        if layout is None:
            print(f"not rewritten (own layout): {relative}", file=sys.stderr)
            continue
        migration = Migration()
        if isinstance(document, dict) and isinstance(document.get("cases"), list):
            document["cases"] = [_case(migration, case) for case in document["cases"]]
        else:
            document = migration.node(document)
        text = _text(document, *layout)
        if text != original:
            changed[relative] = text
    if check:
        print(f"{len(changed)} files would change")
        return 1 if changed else 0
    for relative, text in changed.items():
        (CORPUS / relative).write_text(text, encoding="utf-8")
    refresh(changed)
    print(f"{len(changed)} files rewritten")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    return migrate(parser.parse_args().check)


if __name__ == "__main__":
    raise SystemExit(main())
