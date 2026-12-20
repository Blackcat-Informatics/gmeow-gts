#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Count the shared v2 read vectors the TypeScript engine matches, in one run.

usage: count_ts_reads.py WORK_DIR [--inputs EXPANDED_CORPUS]

The run provisions the reference encoder (scripts/zstd-reference.sh) and, unless --inputs names an
extraction, the external corpus inputs: the release archive is checked against its pinned digest and
extracted into a cache keyed by that digest. It builds the engine, writes the work list
(scripts/v2_read_work.py), reads every job through the engine
(ts/tools/observe_reads.mjs), copies the first-generation bytes out of each observed read result
(P9-3, which the comparison requires as its own field), and compares each observation with the
vector's expectation. It prints one line, `Matched N of M`, and names every unmatched job on
standard error. The exit status is 0 only when every job matches.

The work list holds whole and forward reads whose only expected field is `read_result`. It does
not hold jobs that need additional read inputs, jobs that compare other fields, or the jobs the
Python adapter does not take; the count says nothing about those.
Needs the Python packages of python/ (cbor2) and Node.js.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import cbor2
import check_v2_conformance as suite

ROOT = Path(__file__).resolve().parent.parent

# The external corpus inputs (P4 and P7 inputs too large for the repository), as CI fetches them.
INPUTS_URL = (
    "https://github.com/Blackcat-Informatics/gmeow-gts/releases/download/"
    "corpus-v2-inputs-2/gts-v2-corpus-absent-inputs.tar.zst"
)
INPUTS_SHA256 = "1dcae001e4d8fe6d68223d2c015b1b531f2ae7eb28644fcfa546f1b997ae6250"


def provision_inputs():
    """Return the expanded corpus inputs, fetched once into the cache by their pinned digest."""
    cache = Path(
        os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")
    ) / "gts" / "v2-inputs" / INPUTS_SHA256
    if (cache / "vectors").is_dir():
        return cache
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / "archive.tar.zst"
    if not archive.exists():
        run(["curl", "--fail", "--location", "--retry", "3", "--silent", "--show-error",
             "--output", str(archive) + ".part", INPUTS_URL])
        os.replace(str(archive) + ".part", archive)
    digest = subprocess.run(
        ["sha256sum", str(archive)], check=True, capture_output=True, text=True
    ).stdout.split()[0]
    if digest != INPUTS_SHA256:
        archive.unlink()
        sys.exit(f"count_ts_reads: {archive} does not match the pinned digest")
    shell = f"zstd -dc --long=27 {archive} | tar -x -C {cache}"
    run(["sh", "-c", shell])
    return cache


def run(command, **kwargs):
    done = subprocess.run(command, check=False, **kwargs)
    if done.returncode != 0:
        sys.exit(f"count_ts_reads: {' '.join(map(str, command))} exited {done.returncode}")
    return done


def provision():
    out = run(
        [str(ROOT / "scripts" / "zstd-reference.sh")], stdout=subprocess.PIPE, text=True
    ).stdout
    return dict(line.split("=", 1) for line in out.splitlines())


def first_generation(row):
    """Add the first-generation bytes of a read result that holds a converted file (P9-3)."""
    if "read_result" in row:
        file = cbor2.loads(bytes.fromhex(row["read_result"]))[6]
        if file[0] == 1:
            row["first_generation_result"] = file[1].hex()
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="work directory to create or refresh")
    parser.add_argument(
        "--inputs", type=Path, help="expanded corpus directory (default: fetched and cached)"
    )
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)

    environment = {**os.environ, "GTS_ZSTD_REFERENCE": provision()["GTS_ZSTD_REFERENCE"]}
    run(["npm", "run", "build"], cwd=ROOT / "ts", stdout=subprocess.DEVNULL)
    inputs = args.inputs or provision_inputs()
    reader = [sys.executable, str(ROOT / "scripts" / "v2_read_work.py"), str(work)]
    run(reader + ["--inputs", str(inputs)])
    observed = work / "observed.jsonl"
    run(
        ["node", str(ROOT / "ts" / "tools" / "observe_reads.mjs"), str(work / "work.tsv"), str(observed)],
        env=environment,
    )

    wanted = {line.split("\t")[0] for line in (work / "work.tsv").open(encoding="utf-8")}
    jobs, _ = suite.plan(suite.ROOT)
    jobs = {ident: job for ident, job in jobs.items() if ident in wanted}
    lines = [
        json.dumps(first_generation(json.loads(line)), separators=(",", ":"))
        for line in observed.open(encoding="utf-8")
        if line.strip()
    ]
    unmatched = set(jobs)
    for ident, different in suite.comparisons(jobs, lines):
        if different == []:
            unmatched.discard(ident)
    for ident in sorted(unmatched):
        print(f"unmatched: {ident}", file=sys.stderr)
    print(f"Matched {len(jobs) - len(unmatched)} of {len(jobs)}")
    return 1 if unmatched else 0


if __name__ == "__main__":
    sys.exit(main())
