# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Report observed v2 job matches and worked fixture tests for each language."""

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree

import check_v2_conformance as suite

DOCS = suite.ROOT.parents[1] / "docs"
NOT_RUN = "not run"


def fixture_cases():
    # A number can occur under more than one catalogue section.
    document = (DOCS / "v2/FIXTURES.md").read_text(encoding="utf-8")
    cases = {}
    section = None
    for line in document.splitlines():
        if match := re.match(r"## (\d+)\.", line):
            section = match[1]
        if match := re.match(r"### (FX-\d+) (.+)", line):
            key = f"{section}-{match[1]}"
            if not section or key in cases:
                raise ValueError(f"ambiguous fixture heading {line!r}")
            cases[key] = match[2]
    if not cases:
        raise ValueError("empty fixture catalogue")
    return cases


def fixture_pin():
    """Bind fixture reports to the catalogue, example bytes and core corpus."""
    core, _ = suite.manifest(suite.ROOT)
    directory = suite.ROOT / "examples"
    examples, files = suite.manifest(directory)
    for name, digest in files.items():
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name}: example checksum mismatch")
    catalogue = (DOCS / "v2/FIXTURES.md").read_bytes()
    return hashlib.sha256(bytes.fromhex(core + examples) + catalogue).hexdigest()


def outcome(test):
    labels = {test.get(key, "").lower() for key in ("status", "result")}
    if test.find("error") is not None or "error" in labels:
        return "errors"
    if test.find("failure") is not None or labels & {"failed", "failure"}:
        return "failures"
    if (
        labels & {"disabled", "notrun", "suppressed"}
        or test.find("disabled") is not None
    ):
        return "disabled"
    if test.find("skipped") is not None or labels & {"skipped", "ignored"}:
        return "skipped"
    if labels - {"", "run", "completed", "passed", "success"}:
        raise ValueError(f"unknown test outcome {labels}")
    return "passed"


def fixture_result(report, language, revision):
    """Count runner results. Even a clean sample makes no full fixture claim."""
    root = ElementTree.parse(report).getroot()
    expected = f"{language}/{report.stem}/{revision}"
    suites = list(root.iter("testsuite"))
    if not suites or any(s.get("name") != expected for s in suites):
        raise ValueError(f"{report}: expected suite name {expected}")
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError(f"{report}: expected JUnit report")
    for node in root.iter():
        if node.tag not in ("testsuite", "testsuites"):
            continue
        counts = Counter(outcome(t) for t in node.iter("testcase"))
        if not counts:
            raise ValueError(f"{report}: no test cases")
        if (
            counts["errors"]
            or counts["failures"]
            or any(int(node.get(key, "0")) > 0 for key in ("errors", "failures"))
        ):
            return "failed"
        counts["tests"] = counts.total()
        for key in ("tests", "skipped", "disabled", "errors", "failures"):
            if key in node.attrib and int(node.get(key)) != counts[key]:
                raise ValueError(f"{report}: inconsistent {key} count")
        if node is root:
            totals = counts
    if any(next(root.iter(tag), None) is not None for tag in ("error", "failure")):
        return "failed"
    skipped = totals["disabled"] + totals["skipped"]
    return f"{totals['passed']} passed, {skipped} skipped"


def report(directory, stream):
    roster = json.loads((DOCS / "documentation-roster.json").read_bytes())
    languages = roster["independent_engines"] + roster["derived_wrappers"]
    jobs, counts = suite.plan(suite.ROOT)
    revision = suite.manifest(suite.ROOT)[0]
    fixtures = fixture_cases()
    pin = fixture_pin()
    results = {}
    for sub in sorted(directory.iterdir()):
        if not sub.is_dir() or sub.name not in languages:
            raise ValueError(f"unknown implementation directory {sub}")
        observed = {}
        for path in sorted(sub.iterdir()):
            if path.name == "observations.jsonl":
                with path.open(encoding="utf-8") as lines:
                    for ident, different in suite.comparisons(jobs, lines):
                        if different is None:
                            continue
                        observed[ident] = "mismatch" if different else "matched"
            elif path.suffix == ".xml" and path.stem in fixtures:
                observed[path.stem] = fixture_result(path, sub.name, pin)
            else:
                raise ValueError(f"unrecognized report {path}")
        if not observed:
            raise ValueError(f"{sub}: no observations")
        results[sub.name] = observed
    if not results:
        raise ValueError(f"{directory}: no language reports")

    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["suite_sha256", "fixture_pin", "selection", "case", *languages])
    for part in counts:
        totals = []
        for name in languages:
            runs = Counter(
                value
                for key, value in results.get(name, {}).items()
                if key.startswith(part + "/")
            )
            totals.append(
                f"{runs['matched']} matched, {runs['mismatch']} mismatched, "
                f"{counts[part]['jobs'] - runs.total()} not run"
            )
        writer.writerow([revision, pin, "suite", part, *totals])
    for kind, entries in (("job", jobs), ("fixture", fixtures)):
        for key in entries:
            label = key if kind == "job" else f"{key} {fixtures[key]}"
            cells = [results.get(name, {}).get(key, NOT_RUN) for name in languages]
            writer.writerow([revision, pin, kind, label, *cells])
    return not any(
        value in ("failed", "mismatch")
        for language in results.values()
        for value in language.values()
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "directory", type=Path, nargs="?", help="language directories for one revision"
    )
    mode.add_argument(
        "--fixture-pin",
        action="store_true",
        help="print the digest for fixture suite names",
    )
    args = parser.parse_args()
    try:
        if args.fixture_pin:
            print(fixture_pin())
            sys.exit(0)
        sys.exit(0 if report(args.directory, sys.stdout) else 1)
    except (ValueError, OSError, ElementTree.ParseError) as error:
        parser.error(str(error))
