# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Inventory GTS v2 cases and compare recorded reader outputs across engines."""

from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "vectors" / "v2"
PRIMARY = ("read_result", "answer", "read_stopped")
COMPANIONS = (
    "nested_results",
    "stream_points",
    "items_plain",
    "lines_plain",
    "blob_set_plain",
    "fold_lines",
    "ranges",
    "charged",
)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate field {key!r}")
        result[key] = value
    return result


def manifest(root):
    raw = (root / "SHA256SUMS").read_bytes()
    files = {}
    for line in raw.decode().splitlines():
        digest, name = line.split("  ", 1)
        if not re.fullmatch("[0-9a-f]{64}", digest) or name in files:
            raise ValueError(f"invalid or repeated manifest entry {name!r}")
        if (
            not name
            or name.startswith("/")
            or posixpath.normpath(name) != name
            or ".." in name.split("/")
        ):
            raise ValueError(f"invalid manifest path {name!r}")
        files[name] = digest
    return hashlib.sha256(raw).hexdigest(), files


def description(path, digest):
    if path.is_file():
        raw = path.read_bytes()
    else:
        raw = subprocess.check_output(["zstd", "-dc", str(path) + ".zst"])
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{path}: description checksum mismatch")
    return json.loads(raw, object_pairs_hook=unique_object)


def plan(root, entry=None):
    """Return the comparison jobs and an accounting of everything outside them."""
    revision, files = manifest(root)
    counts = defaultdict(Counter)
    jobs = {}
    for name, digest in files.items():
        if not name.endswith(".json") or (entry is not None and name != entry):
            continue
        part = name.split("/")[0]
        doc = description(root / name, digest)
        cases = doc.get("cases") if isinstance(doc, dict) else None
        if not isinstance(cases, list) or not cases:
            counts[part]["other_documents"] += 1
            continue
        for index, case in enumerate(cases):
            ident = f"{name}#{index}"
            if not isinstance(case, dict) or not any(k in case for k in PRIMARY):
                counts[part]["other_cases"] += 1
                continue
            if part == "P9":
                counts[part]["conversion_and_delegation"] += 1
                continue
            access = case.get("capacity", {}).get("access")
            if not access or "input_file" not in case:
                counts[part]["indirect_inputs"] += 1
                continue
            path = posixpath.normpath(posixpath.join(part, case["input_file"]))
            if path not in files:
                raise ValueError(f"{ident}: unlisted input {path}")
            primary = [k for k in PRIMARY if k in case]
            if len(primary) != 1 or access not in ("whole", "forward", "sparse"):
                raise ValueError(f"{ident}: ambiguous result or access")
            field = primary[0]
            if (
                not isinstance(case[field], str)
                or len(case[field]) % 2
                or not re.fullmatch("[0-9a-f]+", case[field])
            ):
                raise ValueError(f"{ident}: invalid {field} encoding")
            fields = [field] + [k for k in COMPANIONS if k in case]
            # P5 uses "values" for proof inputs, P7 uses it for delivered unit bytes.
            if access == "sparse" and "values" in case:
                fields.append("values")
            job = {
                "id": ident,
                "suite_sha256": revision,
                "input_file": path,
                "input_sha256": files[path],
                "access": access,
                "fields": fields,
            }
            jobs[ident] = (job, {k: case[k] for k in fields})
            counts[part]["stopped" if field == "read_stopped" else access] += 1
    if not jobs:
        raise ValueError("no comparable records selected")
    return jobs, dict(counts)


def compare(jobs, lines):
    """Check a complete selection. A missing or failed observation cannot pass."""
    remaining = dict(jobs)
    failures = 0
    for number, line in enumerate(lines, 1):
        try:
            row = json.loads(line, object_pairs_hook=unique_object)
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from error
        ident = row.get("id") if isinstance(row, dict) else None
        if not isinstance(ident, str) or ident not in remaining:
            raise ValueError(f"line {number}: unexpected or repeated case {ident!r}")
        job, expected = remaining.pop(ident)
        wanted = {k: job[k] for k in ("id", "suite_sha256", "input_sha256")}
        wanted.update(expected)
        different = sorted(set(wanted) ^ set(row))
        # JSON booleans and numbers are distinct even when Python compares them equal.
        for key in sorted(wanted.keys() & row.keys()):
            if json.dumps(row[key], sort_keys=True) != json.dumps(
                wanted[key], sort_keys=True
            ):
                different.append(key)
        if different:
            print(f"{ident}: mismatch in {', '.join(different)}", file=sys.stderr)
            failures += 1
    if remaining:
        print(
            f"{len(remaining)} missing, first {next(iter(remaining))}", file=sys.stderr
        )
    matched = len(jobs) - failures - len(remaining)
    print(f"Matched {matched} of {len(jobs)} selected records")
    return matched == len(jobs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--entry", help="select one manifest JSON path, relative to vectors/v2"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--list", action="store_true", help="print comparison jobs as JSON Lines"
    )
    mode.add_argument(
        "--compare", type=Path, help="check observed JSON Lines against the selection"
    )
    args = parser.parse_args()
    try:
        jobs, counts = plan(ROOT, args.entry)
        if args.list:
            for job, _ in jobs.values():
                print(json.dumps(job))
        elif args.compare:
            with args.compare.open(encoding="utf-8") as lines:
                return 0 if compare(jobs, lines) else 1
        else:
            print(
                json.dumps({"selected_records": len(jobs), "parts": counts}, indent=2)
            )
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
