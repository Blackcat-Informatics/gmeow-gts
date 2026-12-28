# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Report every specification line, including lines with no executable witness."""

import argparse
import contextlib
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

import check_crypto

HERE = Path(__file__).resolve().parent


def tests():
    run = subprocess.run(
        ["blood", "test", "--release", "--json"],
        cwd=HERE,
        stdout=subprocess.PIPE,
        check=True,
    )
    result = json.loads(run.stdout)
    choices = result["choices"]
    if not (
        result["release"]
        and result["ok"]
        and len(choices) == result["passed"] == result["picked"] > 0
    ):
        raise SystemExit("Incomplete Blood test run")
    passed = set()
    for choice in choices:
        name = choice["name"]
        if (
            name in passed
            or not choice["cases"]
            or not choice["cached"]
            and choice["observation"]["stop"] != "Complete"
        ):
            raise SystemExit(f"Missing or ambiguous Blood evidence for {name}")
        passed.add(name)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "checkout", type=Path, help="checkout containing the governing specification"
    )
    parser.add_argument(
        "--inventory",
        action="store_true",
        help="allow unmapped lines in a development report",
    )
    parser.add_argument(
        "--observer", type=Path, help="run shared cryptographic vectors"
    )
    args = parser.parse_args()
    docs = args.checkout / "docs"
    roster = json.loads((docs / "documentation-roster.json").read_bytes())
    paths = [
        docs / "GTS-SPEC.md",
        *(docs / "v2" / f"{p}.md" for p in roster["normative_parts"]),
    ]
    sources = {p.stem: p.read_text().splitlines() for p in paths}
    passed = tests()
    if args.observer:
        with contextlib.redirect_stdout(sys.stderr):
            passed.update(check_crypto.check(args.checkout, args.observer))
    witnesses = defaultdict(list)
    for row in json.loads((HERE / "line_witnesses.json").read_bytes()):
        part, start, end, digest, test = row
        lines = sources[part]
        if not 1 <= start <= end <= len(lines):
            raise SystemExit(f"Invalid witness {row}")
        excerpt = "\n".join(lines[start - 1 : end]).encode()
        if hashlib.sha256(excerpt).hexdigest() != digest:
            raise SystemExit(
                f"Review changed text at {part} lines {start} through {end} against {test}"
            )
        if not args.observer and test.endswith(".json"):
            continue
        if test not in passed:
            raise SystemExit(f"Missing test for {row}")
        for line in range(start, end + 1):
            witnesses[part, line].append(test)
    out = csv.writer(sys.stdout)
    out.writerow(("source", "line", "status", "passing_tests", "text"))
    counts = Counter()
    for part, lines in sources.items():
        for n, line in enumerate(lines, 1):
            evidence = witnesses[part, n]
            status = "witnessed" if evidence else "unmapped"
            if not line.strip():
                status = "blank"
            counts[status] += 1
            out.writerow((part, n, status, " | ".join(evidence), line))
    print(dict(counts), file=sys.stderr)
    if counts["unmapped"] and not args.inventory:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
