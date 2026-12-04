#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Migrate and check the two work credits throughout the expanded v2 corpus.

The SHA-256 of each forward result must identify an actual canonical CBOR read_result
record. The supplemental file contains only preimages absent from the other cases.
Use --check to validate the existing corpus. To qualify historical ten-field inputs,
--preimages may supply additional CBOR records in files named <old-sha256>.cbor.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

import cbor2
import zstandard

from gen_p6_read_results import _CAPACITY_ORDER

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
PREIMAGES = Path("P7/forward-result-preimages.bin")
UINT_MAX = (1 << 64) - 1
READ_RESULTS = {
    "read_result",
    "failed_read_result",
    "later_read_result",
    "output_read_result",
    "repaired_copy_read_result",
    "result_hex",
    "whole_read_result",
}
DIGEST_KEYS = {"forward_end_result_sha256", "empty_result_sha256", "result_sha256"}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(value: object) -> bytes:
    return cbor2.dumps(value, canonical=True)


def decode(raw: bytes):
    value = cbor2.loads(raw)
    if encode(value) != raw:
        raise ValueError("record does not round-trip through deterministic CBOR")
    return value


def capacity(fields: list) -> list:
    if len(fields) == 10:
        fields = [*fields[:2], fields[2] or UINT_MAX, UINT_MAX, *fields[3:]]
    if (
        len(fields) != 11
        or any(type(n) is not int or not 0 <= n <= UINT_MAX for n in fields)
        or fields[-1] not in (1, 2, 3)
    ):
        raise ValueError("invalid eleven-field capacity")
    return fields


def read_result(value: list) -> list:
    if len(value) != 7 or not isinstance(value[3], list):
        raise ValueError("invalid read_result")
    return [*value[:3], capacity(value[3]), *value[4:]]


def expanded(path: Path) -> bytes:
    if path.is_file():
        return path.read_bytes()
    with Path(str(path) + ".zst").open("rb") as file:
        with zstandard.ZstdDecompressor().stream_reader(file) as reader:
            return reader.read()


class Migration:
    def __init__(self) -> None:
        self.digests: dict[str, str] = {}
        self.recorded: set[str] = set()
        self.extra: dict[str, bytes] = {}
        self.used: set[str] = set()
        self.detached: dict[Path, bytes] = {}

    def record(
        self, value: list, *, supplemental: bool = False, declared=None
    ) -> bytes:
        moved = read_result(value)
        if declared is not None:
            fields = [declared[name] for name in _CAPACITY_ORDER if name in declared]
            access = ("whole", "forward", "sparse").index(declared["access"]) + 1
            if moved[3] != capacity([*fields, access]):
                raise ValueError(
                    "read_result capacity differs from the declared inputs"
                )
        raw = encode(moved)
        new = digest(raw)
        self.digests[new] = new
        fields = moved[3]
        if fields[3] == UINT_MAX:
            # Recover the former meaning of a zero labelling credit only when it
            # came from the ten-field layout. A new explicit zero is never changed.
            if fields[2] != 0:
                old_fields = [
                    *fields[:2],
                    0 if fields[2] == UINT_MAX else fields[2],
                    *fields[4:],
                ]
                self.digests[digest(encode([*moved[:3], old_fields, *moved[4:]]))] = new
        if supplemental:
            self.extra[new] = raw
        else:
            self.recorded.add(new)
        return raw

    def visit(self, node, parent: Path, key: str = "", declared=None):
        if isinstance(node, dict):
            result = {}
            for name, field in node.items():
                if (
                    name == "labelling_units"
                    and "access" in node
                    and "cryptographic_units" not in node
                ):
                    result[name] = field or UINT_MAX
                    result["cryptographic_units"] = UINT_MAX
                else:
                    expected = (
                        node.get("capacity")
                        if name in ("read_result", "read_result_file")
                        else None
                    )
                    result[name] = self.visit(field, parent, name, expected)
            return result
        if isinstance(node, list):
            return [self.visit(entry, parent, key) for entry in node]
        if not isinstance(node, str):
            return node
        if key == "read_result_file":
            path = parent / node
            data = expanded(path)
            changed = self.record(decode(data), declared=declared)
            if changed != data:
                self.detached[path] = changed
        if key in READ_RESULTS or key in ("nested_results", "answer"):
            data = bytes.fromhex(node)
            value = decode(data)
            if key == "answer":
                if not isinstance(value, list) or len(value) != 7:
                    raise ValueError("invalid answer")
                return encode([value[0], capacity(value[1]), *value[2:]]).hex()
            if key == "nested_results":
                return encode(
                    [
                        [name, depth, decode(self.record(record))]
                        for name, depth, record in value
                    ]
                ).hex()
            if key == "result_hex" and not (
                isinstance(value, list)
                and len(value) == 7
                and isinstance(value[3], list)
            ):
                return (
                    node  # Other parts also give this field to their own typed result.
                )
            return self.record(value, declared=declared).hex()
        return node

    def follow(self, node, path: Path) -> None:
        if isinstance(node, list):
            for entry in node:
                self.follow(entry, path)
        elif isinstance(node, dict):
            for key, value in node.items():
                if key in DIGEST_KEYS:
                    if value not in self.digests:
                        raise ValueError(f"{path}: no read_result with SHA-256 {value}")
                    node[key] = self.digests[value]
                    self.used.add(node[key])
                else:
                    self.follow(value, path)


def serialize(document, original: bytes) -> bytes:
    before = json.loads(original)
    if document == before:
        return original
    for indent in (1, 2):
        ending = "\n" if original.endswith(b"\n") else ""

        def render(value, indent=indent, ending=ending) -> bytes:
            return (
                json.dumps(value, indent=indent, ensure_ascii=False) + ending
            ).encode()

        if render(before) == original:
            return render(document)
    raise ValueError("unrecognized JSON layout")


def migrate(check: bool, preimages: Path | None) -> int:
    entries = {
        name: sha
        for sha, name in (
            line.split("  ", 1)
            for line in (CORPUS / "SHA256SUMS").read_text().splitlines()
        )
    }
    migration = Migration()
    if (CORPUS / PREIMAGES).exists():
        for record in decode((CORPUS / PREIMAGES).read_bytes()):
            migration.record(record, supplemental=True)
    if preimages:
        for file in sorted(preimages.glob("*.cbor")):
            raw = file.read_bytes()
            if digest(raw) != file.stem:
                raise ValueError(f"{file}: name does not match the preimage")
            migration.record(decode(raw), supplemental=True)

    # Resolve all recorded preimages, including results stored in another case,
    # before following the digest references. Keep only JSONs needing the second pass.
    changes: dict[Path, bytes] = {}
    references = {}
    for name in entries:
        if not name.endswith(".json"):
            continue
        path = CORPUS / name
        raw = expanded(path)
        moved = migration.visit(json.loads(raw), path.parent)
        if any(key.encode() in raw for key in DIGEST_KEYS):
            references[path] = (raw, moved)
        else:
            current = serialize(moved, raw)
            if current != raw:
                changes[path] = current

    for path, (raw, doc) in references.items():
        migration.follow(doc, path)
        current = serialize(doc, raw)
        if current != raw:
            changes[path] = current
    changes.update(migration.detached)
    supplemental = migration.used - migration.recorded
    catalog = CORPUS / PREIMAGES
    body = encode([decode(migration.extra[sha]) for sha in sorted(supplemental)])
    if not catalog.exists() or catalog.read_bytes() != body:
        changes[catalog] = body
    if check:
        for path in changes:
            print(f"differs: {path.relative_to(CORPUS)}")
        print(
            f"{len(changes)} changes, {len(migration.used)} distinct forward results, "
            f"{len(supplemental)} supplemental preimages"
        )
        return int(bool(changes))

    table = CORPUS / "PACKED.md"
    rows = table.read_text()
    for path, data in changes.items():
        name = path.relative_to(CORPUS).as_posix()
        sha = entries[name] = digest(data)
        packed = Path(str(path) + ".zst")
        if packed.exists():
            compressed = zstandard.ZstdCompressor(
                level=16, write_checksum=True
            ).compress(data)
            pattern = rf"^\| `{re.escape(name)}` \| .*\|$"
            row = f"| `{name}` | {len(data)} | {len(compressed)} | `{sha}` |"
            rows, count = re.subn(pattern, row, rows, flags=re.MULTILINE)
            if count != 1:
                raise ValueError(f"{name}: missing or repeated packed table entry")
            packed.write_bytes(compressed)
        else:
            path.write_bytes(data)
    table.write_text(rows)
    (CORPUS / "SHA256SUMS").write_text(
        "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
    )
    print(f"{len(changes)} files changed, {len(supplemental)} supplemental preimages")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--preimages", type=Path)
    args = parser.parse_args()
    raise SystemExit(migrate(args.check, args.preimages))
