# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Verify GTS v2 corpus inputs and compare engine observations."""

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

from v2_cases import DELEGATED, OUTPUT_FILES, SUPPORT, observations
from v2_inputs import Corpus

ROOT = Path(__file__).resolve().parents[1] / "vectors" / "v2"


def invalid_constant(value):
    raise ValueError(f"nonfinite number {value}")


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
    return json.loads(
        raw, object_pairs_hook=unique_object, parse_constant=invalid_constant
    )


def comparison_scope(case, expected, binding, corpus):
    """Keep a historical reader observation and all its companions together."""
    versions = set()
    read = case.get("read")
    if isinstance(read, dict) and "registry_version" in read:
        versions.add(read["registry_version"])
    for key in ("reader_registry_version", "reader_registry"):
        if key in case:
            versions.add(case[key])

    # P7 encodes a seven-field record. The reader claim and registry use
    # one-byte integers. A sparse answer starts with the registry instead.
    def record(prefix):
        if len(prefix) != 3 or prefix[0] != 0x87 or prefix[1] not in (1, 2):
            raise ValueError(f"{binding['input_file']}: invalid read record")
        return prefix[2]

    for key, value in expected.items():
        if key.endswith("read_result"):
            versions.add(record(bytes.fromhex(value[:6])))
    if "answer" in expected:
        answer = bytes.fromhex(expected["answer"][:4])
        if len(answer) != 2 or answer[0] != 0x87:
            raise ValueError(f"{binding['input_file']}: invalid sparse answer")
        versions.add(answer[1])
    if "read_result_file" in binding["references"]:
        versions.add(record(corpus.read(binding["references"]["read_result_file"])[:3]))
    result = expected.get("result")
    if isinstance(result, dict):
        if "readers" in result and "registry_version" in result:
            versions.add(result["registry_version"])
        for event in result.get("work_at_boundaries", []):
            if "read_result" not in event:
                continue
            raw = bytes.fromhex(event["read_result"])
            versions.add(record(raw[:3]))
            digests = {
                point["result_sha256"]
                for point in expected["stream_points"]
                if point["at"] == event["at"] and not point["end"]
            }
            if digests != {hashlib.sha256(raw).hexdigest()}:
                raise ValueError(
                    f"{binding['input_file']}: stream point digest mismatch"
                )
    if len(versions) > 1:
        raise ValueError(f"{binding['input_file']}: inconsistent reader registries")
    if isinstance(result, dict):
        for reading in result.get("readings", []):
            if "reader_registry_version" in reading:
                versions.add(reading["reader_registry_version"])
    if "stream_points" in expected and not versions:
        raise ValueError(f"{binding['input_file']}: missing stream reader registry")
    if not versions <= {1, 2, 3}:
        raise ValueError(f"{binding['input_file']}: unrecognized reader registry")
    return "historical" if versions & {1, 2} else "current"


def plan(root, entry=None, *, inputs=None, verify=False):
    """Enumerate one description or the complete versioned suite."""
    revision, files = manifest(root)
    corpus = Corpus(root, files, inputs)
    dependencies = set()
    if verify and entry:
        # These suites share snapshots, trust stores and operation material across rows.
        for prefix in ("P8/snapshot-recipient/", "P10/", "P11/", "P12/"):
            if entry.startswith(prefix):
                dependencies.update(path for path in files if path.startswith(prefix))
    counts = defaultdict(Counter)
    jobs = {}
    sources = {}
    if not entry or entry == "P11/negative.json":
        path = "P11/manifest.json"
        sources = {c["name"]: c for c in description(root / path, files[path])["cases"]}
    for name, digest in files.items():
        if not name.endswith(".json") or (entry is not None and name != entry):
            continue
        part = name.split("/")[0]
        doc = description(root / name, digest)
        if name in SUPPORT:
            counts[part]["support"] += 1
            continue
        counts[part]["descriptions"] += 1
        before = len(jobs)
        for index, case, expected in observations(name, doc):
            ident = f"{name}#{index}"
            binding = corpus.bind(name, doc, case, sources, verify)
            if verify and entry:
                dependencies.update(
                    {binding["input_file"], *binding["references"].values()}
                )
            for field in OUTPUT_FILES:
                if field in binding["references"]:
                    expected[field.removesuffix("_file") + "_sha256"] = files[
                        binding["references"][field]
                    ]
            if (
                not expected
                or ident in jobs
                or expected.keys() & {"id", "suite_sha256", "input_sha256"}
            ):
                raise ValueError(f"{ident}: missing observations or duplicate job")
            access = case.get("capacity", {}).get(
                "access", "record" if "read_result" in case else "operation"
            )
            if name == "P7/admission.json":
                access = case.get("mode", access)
            if "outcome" in case.get("compaction", {}):
                expected["compaction_outcome"] = case["compaction"]["outcome"]
            fields = list(expected)
            if ident in DELEGATED:
                fields.append("first_generation_result")
            job = {
                "id": ident,
                "suite_sha256": revision,
                **binding,
                "access": access,
                "scope": comparison_scope(case, expected, binding, corpus),
                "fields": fields,
            }
            jobs[ident] = (job, expected)
            counts[part]["jobs"] += 1
        if before == len(jobs):
            raise ValueError(f"{name}: empty description")
    if not jobs:
        raise ValueError("no comparable records selected")
    if entry is None:
        check_coverage(root, revision, counts, jobs)
    if verify:
        corpus.verify(dependencies if entry else None)
    return jobs, dict(counts)


def schedule_digest(jobs):
    schedule = [
        [key, job["scope"], job["access"], sorted(job["fields"])]
        for key, (job, _) in sorted(jobs.items())
    ]
    return hashlib.sha256(
        json.dumps(schedule, separators=(",", ":")).encode()
    ).hexdigest()


def check_coverage(root, revision, counts, jobs):
    coverage = json.loads(
        (root.parents[1] / "docs/v2/SUITE.json").read_text(),
        object_pairs_hook=unique_object,
        parse_constant=invalid_constant,
    )
    if coverage["suite_sha256"] != revision or coverage["parts"] != counts:
        raise ValueError("suite revision or part counts disagree with SUITE.json")
    if coverage["schedule_sha256"] != schedule_digest(jobs):
        raise ValueError(
            "job selection, access or result fields disagree with SUITE.json"
        )
    for part in counts:
        witness = coverage["witnesses"][part]
        if not witness.startswith(part + "/") or witness not in jobs:
            raise ValueError(f"{part}: missing witness {witness}")
    if coverage["witnesses"]["L1"] not in jobs:
        raise ValueError("missing L1 witness")


def delegated_result(record, first):
    """Encode the implementation's separate S1 result in the fixed P9 envelope."""
    if not isinstance(first, str) or not re.fullmatch("(?:[0-9a-f]{2})+", first):
        raise ValueError("invalid first_generation_result")
    size = len(first) // 2
    if size < 24:
        head = bytes([64 + size])
    else:
        width = next(i for i in (1, 2, 4, 8) if size < 256**i)
        head = bytes([88 + width.bit_length() - 1]) + size.to_bytes(width, "big")
    # Both fixtures end in [1, bstr] with a one-byte length argument.
    raw = bytes.fromhex(record)
    if raw[85:88] != bytes.fromhex("820158") or raw[88] != len(raw) - 89:
        raise ValueError("unexpected P9 delegation envelope")
    return raw[:87].hex() + head.hex() + first


def comparisons(jobs, lines):
    """Yield each observed job and its differing fields, then the missing jobs."""
    remaining = dict(jobs)
    for number, line in enumerate(lines, 1):
        try:
            row = json.loads(
                line, object_pairs_hook=unique_object, parse_constant=invalid_constant
            )
        except ValueError as error:
            raise ValueError(f"line {number}: {error}") from error
        ident = row.get("id") if isinstance(row, dict) else None
        if not isinstance(ident, str) or ident not in remaining:
            raise ValueError(f"line {number}: unexpected or repeated case {ident!r}")
        job, expected = remaining.pop(ident)
        wanted = {k: job[k] for k in ("id", "suite_sha256", "input_sha256")}
        wanted.update(expected)
        if ident in DELEGATED:
            first = row.get("first_generation_result")
            wanted["first_generation_result"] = first
            wanted["read_result"] = delegated_result(expected["read_result"], first)
        different = sorted(set(wanted) ^ set(row))
        # JSON booleans and numbers are distinct even when Python compares them equal.
        for key in sorted(wanted.keys() & row.keys()):
            if json.dumps(row[key], sort_keys=True) != json.dumps(
                wanted[key], sort_keys=True
            ):
                different.append(key)
        yield ident, different
    for ident in remaining:
        yield ident, None


def compare(jobs, lines):
    """Check a complete selection. A missing or failed observation cannot pass."""
    remaining = []
    failures = 0
    for ident, different in comparisons(jobs, lines):
        if different is None:
            remaining.append(ident)
        elif different:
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
    mode.add_argument(
        "--verify",
        action="store_true",
        help="authenticate expanded files and derived inputs",
    )
    parser.add_argument(
        "--inputs", type=Path, help="archive extraction directory containing vectors/v2"
    )
    mode.add_argument(
        "--input", help="write the authenticated primary bytes of one job ID to stdout"
    )
    parser.add_argument(
        "--scope",
        choices=("current", "historical", "all"),
        default="all",
        help="select registry 3 comparisons, historical controls or the entire inventory",
    )
    args = parser.parse_args()
    if args.input is not None:
        if args.entry is not None:
            parser.error("--input already identifies its entry")
        args.entry = args.input.rpartition("#")[0]
    try:
        jobs, counts = plan(
            ROOT,
            args.entry,
            inputs=args.inputs,
            verify=args.verify or bool(args.compare),
        )
        if args.scope != "all":
            jobs = {k: v for k, v in jobs.items() if v[0]["scope"] == args.scope}
            if not jobs:
                raise ValueError(f"no {args.scope} comparisons selected")
            counts = Counter(key.split("/")[0] for key in jobs)
            counts = {part: {"jobs": count} for part, count in counts.items()}
        if args.input is not None:
            if args.input not in jobs:
                raise ValueError("unknown job ID")
            job, _ = jobs[args.input]
            corpus = Corpus(ROOT, manifest(ROOT)[1], args.inputs)
            data = corpus.derive(job["input_file"], job.get("recipe", {}))
            if hashlib.sha256(data).hexdigest() != job["input_sha256"]:
                raise ValueError("job input checksum mismatch")
            sys.stdout.buffer.write(data)
        elif args.list:
            for job, _ in jobs.values():
                print(json.dumps(job))
        elif args.compare:
            print(
                f"Selection {args.entry or 'full suite'} ({args.scope}) at {manifest(ROOT)[0]}"
            )
            with args.compare.open(encoding="utf-8") as lines:
                return 0 if compare(jobs, lines) else 1
        else:
            print(
                json.dumps(
                    {
                        "suite_sha256": manifest(ROOT)[0],
                        "entry": args.entry,
                        "scope": args.scope,
                        "verified": args.verify,
                        "selected_records": len(jobs),
                        "parts": counts,
                    },
                    indent=2,
                )
            )
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
