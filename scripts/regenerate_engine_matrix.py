#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Regenerate docs/GTS-ENGINE-MATRIX.md from the observers the gate can run.

usage: regenerate_engine_matrix.py WORK_DIR [--check] [--inputs EXPANDED_CORPUS]

The run writes the work lists of scripts/v2_read_work.py and observes every read job through
each engine the gate can run:

- the Rust core through the C ABI and the eight C ABI wrappers, by scripts/check_wrapper_v2.py
  over the gate's jobs, which leave out the costly jobs listed in that script (COSTLY); each
  wrapper must equal the Rust C ABI observation, and the costly jobs read `not run` for these
  nine engines;
- Python, by scripts/observe_python_reads.py for the reads and scripts/observe_python_operations.py
  for the P10, P11 and P12 operation jobs;
- Go, by `go run ./cmd/observereads` for the reads and `go run ./cmd/observeoperations` for the
  P10, P11 and P12 operation jobs;
- TypeScript, by ts/tools/observe_reads.mjs.

Kotlin and Smalltalk are not run by the gate: Kotlin needs a JVM and Gradle, and Smalltalk is run
by hand. Neither writes observations here, so every job of both reads `not run`.

The report of scripts/report_v2_matrix.py is written to the committed table. With --check the
table is not written; the exit status is 1 when the regenerated table differs from the committed
one, and the difference is printed as a unified diff. A mismatch between an engine and the
vectors is a measurement, not a failure of this run. A failure of an observer, or a wrapper that
differs from the Rust C ABI, is a failure.
"""

import argparse
import difflib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import report_v2_matrix as matrix
from count_ts_reads import first_generation, provision, provision_inputs, run

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "docs" / "GTS-ENGINE-MATRIX.md"
WRAPPERS = ("cpp", "dotnet", "julia", "lua", "php", "r", "ruby", "swift")


def timed(label, action):
    started = time.monotonic()
    action()
    print(f"{label}: {time.monotonic() - started:.1f} s", flush=True)


def write_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")


def jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def with_binding(rows, work):
    """Give each row the suite and input digests of its work-list line, and its first generation.

    The C ABI observers, wrappers included, write the job `id` and the observed fields only; the
    digests are the work list's own columns for the job the observer was given.
    """
    binding = {}
    for line in (work / "work.tsv").read_text(encoding="utf-8").splitlines():
        if line:
            ident, revision, digest, *_ = line.split("\t")
            binding[ident] = {"suite_sha256": revision, "input_sha256": digest}
    return [first_generation({"id": row["id"], **binding[row["id"]], **row}) for row in rows]


def observe_python(work, inputs, results):
    reads = subprocess.run(
        [sys.executable, str(ROOT / "scripts/observe_python_reads.py"),
         "--work", str(work / "work.tsv"), "--inputs", str(inputs)],
        check=True, capture_output=True, text=True,
    ).stdout
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/observe_python_operations.py"),
         "--inputs", str(inputs)],
        check=True, capture_output=True, text=True,
    )
    operations = done.stdout
    # The jobs the Python implementation cannot compute, each with its reason.
    (work / "python-not-run.txt").write_text(done.stderr, encoding="utf-8")
    print(f"python operations: {len(done.stderr.splitlines())} jobs not run, "
          f"listed in {work / 'python-not-run.txt'}")
    path = results / "python" / "observations.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(reads + operations, encoding="utf-8")


def observe_go(work, inputs, results):
    target = results / "go" / "observations.jsonl"
    target.parent.mkdir(parents=True, exist_ok=True)
    environment = {
        **os.environ,
        "CGO_ENABLED": "1",
        "PKG_CONFIG_PATH": provision()["PKG_CONFIG_PATH"],
    }
    run(["go", "run", "-tags", "zstdref", "./cmd/observereads", str(work / "work.tsv"),
         str(target)], cwd=ROOT / "go", env=environment)
    plan = work / "plan.jsonl"
    with plan.open("w", encoding="utf-8") as stream:
        run([sys.executable, str(ROOT / "scripts/check_v2_conformance.py"), "--list",
             "--inputs", str(inputs)], stdout=stream)
    done = subprocess.run(
        ["go", "run", "./cmd/observeoperations", str(plan), str(ROOT / "vectors/v2"), str(inputs)],
        cwd=ROOT / "go", env=environment, check=True, capture_output=True, text=True,
    )
    # The jobs the Go engine cannot compute, each with its reason.
    (work / "go-not-run.txt").write_text(done.stderr, encoding="utf-8")
    print(f"go operations: {len(done.stderr.splitlines())} jobs not run, "
          f"listed in {work / 'go-not-run.txt'}")
    with target.open("a", encoding="utf-8") as stream:
        stream.write(done.stdout)


def observe_typescript(work, results):
    environment = {**os.environ, "GTS_ZSTD_REFERENCE": provision()["GTS_ZSTD_REFERENCE"]}
    run(["npm", "ci"], cwd=ROOT / "ts", stdout=subprocess.DEVNULL)
    run(["npm", "run", "build"], cwd=ROOT / "ts", stdout=subprocess.DEVNULL)
    raw = work / "typescript.observed.jsonl"
    run(["node", str(ROOT / "ts/tools/observe_reads.mjs"), str(work / "work.tsv"), str(raw)],
        env=environment)
    write_rows(results / "typescript" / "observations.jsonl",
               (first_generation(row) for row in jsonl(raw)))


def render(results):
    stream = io.StringIO()
    matrix.report(results, stream, markdown=True)
    return stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="work directory to create or refresh")
    parser.add_argument("--check", action="store_true",
                        help="fail when the regenerated table differs from the committed one")
    parser.add_argument("--inputs", type=Path,
                        help="expanded corpus directory (default: fetched and cached)")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    inputs = args.inputs or provision_inputs()
    results = work / "results"

    # Each directory is rewritten whole, so an earlier run's rows never remain.
    for name in ("rust", "python", "go", "typescript", *WRAPPERS):
        stale = results / name / "observations.jsonl"
        if stale.exists():
            stale.unlink()

    timed("wrappers and the Rust C ABI", lambda: run(
        [sys.executable, str(ROOT / "scripts/check_wrapper_v2.py"),
         "--inputs", str(inputs), str(work)]))
    for name in ("rust", *WRAPPERS):
        write_rows(results / name / "observations.jsonl",
                   with_binding(jsonl(work / f"{name}.reads.jsonl"), work))
    timed("python", lambda: observe_python(work, inputs, results))
    timed("go", lambda: observe_go(work, inputs, results))
    timed("typescript", lambda: observe_typescript(work, results))

    table = render(results)
    if args.check:
        committed = TABLE.read_text(encoding="utf-8")
        if table != committed:
            sys.stdout.writelines(difflib.unified_diff(
                committed.splitlines(keepends=True), table.splitlines(keepends=True),
                "docs/GTS-ENGINE-MATRIX.md", "regenerated"))
            print("regenerate with: just engine-matrix", file=sys.stderr)
            return 1
        print("the committed engine matrix equals the regenerated one")
        return 0
    TABLE.write_text(table, encoding="utf-8")
    print(f"wrote {TABLE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
