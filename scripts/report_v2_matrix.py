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


def selection_ids(path):
    """Read job IDs, one per line or as the first column of a tab-separated table."""
    ids = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        ident = line.split("\t", 1)[0]
        if ident in ids:
            raise ValueError(f"{path}: repeated selection {ident!r}")
        ids.add(ident)
    if not ids:
        raise ValueError(f"{path}: empty selection")
    return ids


def select(jobs, ids):
    """Keep the selected jobs. An unknown ID is an error, never a silent drop."""
    unknown = sorted(ids - set(jobs))
    if unknown:
        raise ValueError(f"selection names unknown job {unknown[0]!r}")
    return {key: jobs[key] for key in jobs if key in ids}


def observe(jobs, universe, lines, name):
    """Give each observed job a verdict, and the first differing field of a mismatch.

    Rows for suite jobs outside the selection are ignored. A row that the checker
    cannot interpret is a mismatch whose cause records the error, so one malformed
    row does not stop the report for the other jobs.
    """
    verdicts = {}
    causes = {}
    for number, line in enumerate(lines, 1):
        try:
            row = json.loads(
                line,
                object_pairs_hook=suite.unique_object,
                parse_constant=suite.invalid_constant,
            )
        except ValueError as error:
            raise ValueError(f"{name} line {number}: {error}") from error
        ident = row.get("id") if isinstance(row, dict) else None
        if not isinstance(ident, str) or ident not in universe:
            raise ValueError(f"{name} line {number}: unexpected case {ident!r}")
        if ident not in jobs:
            continue
        if ident in verdicts:
            raise ValueError(f"{name} line {number}: repeated case {ident!r}")
        try:
            ((_, different),) = suite.comparisons({ident: jobs[ident]}, [line])
        except ValueError as error:
            verdicts[ident] = "mismatch"
            causes[ident] = f"malformed: {error}"
            continue
        if different:
            verdicts[ident] = "mismatch"
            causes[ident] = different[0]
        else:
            verdicts[ident] = "matched"
    return verdicts, causes


def read_results(directory, languages, jobs, universe, fixtures, pin):
    """Read every language directory into verdicts, causes and fixture outcomes."""
    results = {}
    causes = {}
    for sub in sorted(directory.iterdir()):
        if not sub.is_dir() or sub.name not in languages:
            raise ValueError(f"unknown implementation directory {sub}")
        observed = {}
        for path in sorted(sub.iterdir()):
            if path.name == "observations.jsonl":
                with path.open(encoding="utf-8") as lines:
                    verdicts, reasons = observe(jobs, universe, lines, sub.name)
                observed.update(verdicts)
                causes[sub.name] = reasons
            elif path.suffix == ".xml" and path.stem in fixtures:
                observed[path.stem] = fixture_result(path, sub.name, pin)
            else:
                raise ValueError(f"unrecognized report {path}")
        if not observed:
            raise ValueError(f"{sub}: no observations")
        results[sub.name] = observed
    if not results:
        raise ValueError(f"{directory}: no language reports")
    return results, causes


# Row labels for engines whose observations measure less than the engine's own API.
ROW_LABELS = {"rust": "rust (core through the C ABI)"}


def write_markdown(stream, languages, jobs, results, causes, revision, pin, selection):
    """Write one row per engine and suite part. Measured state only; no acceptance claim."""
    parts = sorted({key.split("/")[0] for key in jobs})
    print(
        "<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. "
        "<paudley@blackcatinformatics.ca> -->",
        file=stream,
    )
    print(
        "<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->",
        file=stream,
    )
    print(file=stream)
    print("# GTS v2 engine matrix", file=stream)
    print(file=stream)
    print(
        f"Measured state of each engine against the v2 suite parts, restricted to "
        f"the {len(jobs)} records of a selection whose sorted job IDs have SHA-256 digest `{selection}`. "
        "Unmatched records are the mismatched records plus the records with no "
        "observation (not run). A cell reads `not measured` when no observations "
        "were supplied for that engine. This table records measured state and does "
        "not state that the suite is accepted. Worked fixtures appear only in the "
        "CSV report. The `rust` row measures the core through the C ABI, not the Rust "
        "crate's own public API, which has no whole-corpus run.",
        file=stream,
    )
    print(file=stream)
    print(f"Suite revision `{revision}`. Fixture pin `{pin}`.", file=stream)
    print(file=stream)
    print(
        "| Engine | Suite | Selected | Matched | Unmatched | Unmatched by cause |",
        file=stream,
    )
    print("| --- | --- | ---: | ---: | ---: | --- |", file=stream)
    for name in languages:
        label = ROW_LABELS.get(name, name)
        for part in parts:
            keys = [key for key in jobs if key.split("/")[0] == part]
            total = len(keys)
            if name not in results:
                print(
                    f"| {label} | {part} | {total} | not measured | not measured | not measured |",
                    file=stream,
                )
                continue
            verdict = results[name]
            matched = sum(1 for key in keys if verdict.get(key) == "matched")
            mismatched = sum(1 for key in keys if verdict.get(key) == "mismatch")
            not_run = total - matched - mismatched
            tally = Counter(
                causes.get(name, {}).get(key, NOT_RUN)
                for key in keys
                if verdict.get(key) == "mismatch"
            )
            if not_run:
                tally[NOT_RUN] = not_run
            detail = (
                "; ".join(f"{cause} {count}" for cause, count in tally.most_common())
                or "none"
            )
            print(
                f"| {label} | {part} | {total} | {matched} | {total - matched} | {detail} |",
                file=stream,
            )


def report(directory, stream, selection=None, markdown=False):
    roster = json.loads((DOCS / "documentation-roster.json").read_bytes())
    languages = roster["independent_engines"] + roster["derived_wrappers"]
    universe, _ = suite.plan(suite.ROOT)
    ids = selection or set(universe)
    jobs = select(universe, ids)
    revision = suite.manifest(suite.ROOT)[0]
    fixtures = fixture_cases()
    pin = fixture_pin()
    results, causes = read_results(directory, languages, jobs, universe, fixtures, pin)
    selection_digest = hashlib.sha256(
        "".join(f"{ident}\n" for ident in sorted(ids)).encode()
    ).hexdigest()
    counts = Counter(key.split("/")[0] for key in jobs)

    if markdown:
        write_markdown(
            stream, languages, jobs, results, causes, revision, pin, selection_digest
        )
        return not any(
            value == "mismatch"
            for language in results.values()
            for value in language.values()
        )

    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["suite_sha256", "fixture_pin", "selection", "case", *languages])
    for part in sorted(counts):
        totals = []
        for name in languages:
            runs = Counter(
                value
                for key, value in results.get(name, {}).items()
                if key.startswith(part + "/")
            )
            totals.append(
                f"{runs['matched']} matched, {runs['mismatch']} mismatched, "
                f"{counts[part] - runs.total()} not run"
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
    parser.add_argument(
        "--selection",
        type=Path,
        help="restrict the report to the job IDs in this file, one per line or as the "
        "first tab-separated column",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="write the per-engine, per-suite table in Markdown instead of CSV",
    )
    args = parser.parse_args()
    try:
        if args.fixture_pin:
            print(fixture_pin())
            sys.exit(0)
        selected = selection_ids(args.selection) if args.selection else None
        sys.exit(
            0
            if report(
                args.directory, sys.stdout, selection=selected, markdown=args.markdown
            )
            else 1
        )
    except (ValueError, OSError, ElementTree.ParseError) as error:
        parser.error(str(error))
