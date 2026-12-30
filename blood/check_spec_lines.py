# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Report every specification line, including lines with no executable witness."""

import argparse
import contextlib
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import check_crypto

HERE = Path(__file__).resolve().parent

# Evidence that exists only when the paired whole reads run.
PAIRED_EVIDENCE = ("Blood paired reader claims", "Blood PF-dist consumer decisions")
# A corpus read that matches only when the reader declares both generations.
# A witness names that declaration, because the corpus does not state it.
BOTH_READERS = "first_and_second "


def tests(checkout):
    # The extraction test requires the tree cases of the corpus that governs the checkout.
    cases = checkout.resolve() / "vectors/v2/PF-files/safe-extraction.json"
    run = subprocess.run(
        ["blood", "test", "--release", "--json"],
        cwd=HERE,
        env={**os.environ, "GTS_EXTRACTION_CASES": str(cases)},
        stdout=subprocess.PIPE,
        check=False,
    )
    if run.returncode:
        sys.stderr.buffer.write(run.stdout)
        run.check_returncode()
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


def check_printed_examples(checkout, observations):
    """Compare Blood's rendered records with the bytes in P1, P2 and the profiles."""
    source = (checkout / "docs/v2/P2.md").read_text()
    section = source.split("## 10. Worked examples", 1)[1]
    wire = (checkout / "docs/v2/P1.md").read_text()
    for line in observations:
        if "P1/preimage-identity.json#" in line:
            row = json.loads(line)
            data = bytes.fromhex(row["result"]["preimage"])
            if len(data) != 109 or data[35:43] != bytes.fromhex(
                "0e f4 f4 82 03 58 20 00"
            ):
                raise SystemExit("P1 commit preimage has different fields or length")
            continue
        if "P1/resync-marker.json#" in line:
            result = json.loads(line)["result"]
            block = wire.split("H_ctx(header, 81 05) =", 1)[1].split("\n")[:3]
            for key, text in zip(("output", "marker", "pattern"), block, strict=True):
                printed = text.split("=")[-1].split("(")[0]
                if bytes.fromhex(printed).hex() != result[key]:
                    raise SystemExit(f"P1 prints a different {key}")
            continue
        if "P1/resync-writer-fits.json#" in line:
            result = json.loads(line)["result"]
            sizes = result["sizes"]
            fixed = result["fixed_part"]
            defects = 53 * sizes["observed_defect"]
            used = fixed + defects + sizes["torn_tail"] + sizes["filler"]
            arithmetic = (
                f"{fixed} + 53 * {sizes['observed_defect']} + "
                f"{sizes['torn_tail']} + {sizes['filler']} = {used}"
            )
            if arithmetic not in wire or f"At least `{4096 - used}` bytes" not in wire:
                raise SystemExit("P1 mark budget disagrees with the measured widths")
            continue
        if "P1/hctx-" in line:
            result = json.loads(line)["result"]
            if "context" in result:
                pair = f"| `{result['context']}` | `{result['spelling']}` |"
                if pair not in wire or pair not in source:
                    raise SystemExit(f"Missing or inconsistent context row {pair}")
            continue
        if "PF-stream/pf-example-bytes.json#" in line:
            row = json.loads(line)
            part = {"0": "PF-stream", "1": "PF-container"}[row["id"].split("#")[1]]
            profile = (checkout / "docs/v2" / f"{part}.md").read_text()
            (printed,) = re.findall(r"`(87 18 2e(?: [0-9a-f]{2})+)`", profile)
            data = bytes.fromhex(printed)
            if data.hex() != row["encoded_hex"] or len(data) != row["length"]:
                raise SystemExit(f"{part} example prints different bytes")
            continue
        if "P2/registry__example__" not in line:
            continue
        row = json.loads(line)
        example = row["id"].split("__")[-1].split(".")[0]
        if example == "6":
            continue
        paragraph = section.split(f"Example {example}.", 1)[1].split("\n\n", 1)[0]
        chunks = re.findall(r"`([0-9a-f]{2}(?: [0-9a-f]{2})+)`", paragraph)
        if example == "3" and "followed by six times" in paragraph:
            head, absent = chunks
            printed = head + (" " + absent) * 6
        else:
            (printed,) = chunks
        if bytes.fromhex(printed).hex() != row["result"]["printed"]:
            raise SystemExit(f"P2 example {example} prints different bytes")


def corpus_groups(keys, schedule):
    """Expand inclusive ranges into the exact jobs that must all pass."""
    groups = {}
    for key in keys:
        entry, suffix = key.rsplit("#", 1)
        if ".." not in suffix:
            groups[key] = (key,)
            continue
        match = re.fullmatch(r"(0|[1-9][0-9]*)\.\.(0|[1-9][0-9]*)", suffix)
        if not match:
            raise SystemExit(f"Invalid corpus range {key}")
        start, end = map(int, match.groups())
        if not start < end or end - start + 1 > len(schedule):
            raise SystemExit(f"Invalid corpus range {key}")
        groups[key] = tuple(f"{entry}#{i}" for i in range(start, end + 1))
    return groups


def observe_jobs(args, invocations):
    scratch = HERE.parent / ".stage"
    scratch.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=scratch) as stream:
        for job in invocations:
            print(json.dumps(job), file=stream)
        stream.flush()
        run = subprocess.run(
            [args.observer.resolve(), args.expanded, "--jobs", stream.name],
            text=True,
            stdout=subprocess.PIPE,
            check=True,
        )
    return run.stdout.splitlines()


def reader_pairs(root, schedule):
    """Select by operation and missing input, independently of result bytes."""
    for key, (job, _) in schedule.items():
        if job["scope"] != "current" or job["access"] != "whole":
            continue
        if "read_result" not in job["fields"]:
            continue
        path, number = key.rsplit("#", 1)
        # A first-generation input changes the variant and delegation,
        # not just the declaration. Its P9 comparison runs separately.
        if path in {
            "P9/reader__mixed.json",
            "P9/reader__first-and-second.json",
            "P9/reader__second-only.json",
        }:
            continue
        case = json.loads((root / path).read_bytes())["cases"][int(number)]
        if "readers" not in case.get("read", {}):
            yield key


def check_distributions(args, suite, jobs):
    """Compare the PF-dist consumer decision beside each selected record."""
    checks = {}
    for name, verdict in (
        ("decoded-size", "refuted"),
        ("inconclusive-not-implemented-decoded-size", "inconclusive"),
        ("inconclusive-total", "inconclusive"),
        ("not-canonical", "refuted"),
    ):
        key = f"PF-dist/dist-{name}.json#0"
        job, expected = jobs[key]
        if job["fields"] != ["read_result"]:
            raise SystemExit(f"Review distribution fields for {key}")
        checks[key] = (
            dict(job, readers="first_and_second", fields=["read_result", "distribution"]),
            dict(expected, distribution=verdict),
        )
    rows = observe_jobs(args, (job for job, _ in checks.values()))
    for key, different in suite.comparisons(checks, rows):
        if different != []:
            raise SystemExit(f"Distribution mismatch for {key} ({different})")
    print(f"PF-dist consumer decisions {len(checks)}", file=sys.stderr)


def check_reader_pairs(args, suite, schedule, root, exact_ids):
    """Check both readers without supplying an inferred corpus default."""
    jobs = {key: schedule[key] for key in reader_pairs(root, schedule)}
    if not jobs:
        raise SystemExit("No paired reader invocations")
    reports = []
    matches = Counter()
    for claim in ("second_only", "first_and_second"):
        lines = observe_jobs(
            args, (dict(job, readers=claim) for job, _ in jobs.values())
        )
        comparisons = dict(suite.comparisons(jobs, lines))
        rows = {row["id"]: row for row in map(json.loads, lines)}
        for key, different in comparisons.items():
            if different is None:
                raise SystemExit(f"Missing {claim} observation for {key}")
            if not different:
                matches[claim] += 1
        reports.append((comparisons, rows))
    if not all(matches.values()) or len(matches) != 2:
        raise SystemExit("Missing exact observation for a reader claim")
    conditional = {
        key: row
        for key, row in schedule.items()
        if row[0]["scope"] == "current" and key not in exact_ids
    }
    missing = conditional.keys() - jobs.keys()
    if missing:
        raise SystemExit(f"Uncompared current jobs {sorted(missing)}")
    if conditional:
        ordinary = observe_jobs(args, (job for job, _ in conditional.values()))
        for key, different in suite.comparisons(conditional, ordinary):
            if different != ["read_result"] or reports[1][0][key] != []:
                raise SystemExit(f"Review conditional reader evidence for {key}")
        for line in ordinary:
            row = json.loads(line)
            key = row["id"]
            if row != reports[0][1][key]:
                raise SystemExit(f"Unexpected ordinary invocation for {key}")
            print(f"{key} matches only with first_and_second", file=sys.stderr)
    for key in jobs:
        if sum(diff[key] == [] for diff, _ in reports) != 1:
            raise SystemExit(f"Expected one exact reader observation for {key}")
        records = []
        for tag, (_, rows) in enumerate(reports, 1):
            row = rows[key]
            encoded = row.pop("read_result")
            data = bytes.fromhex(encoded)
            if data[:2] != bytes((0x87, tag)):
                raise SystemExit(f"Incorrect reader claim for {key}")
            # The two worked reads also publish a second copy of the record.
            duplicate = key in {
                "P7/read__minimal.json#0",
                "P7/read__damaged-and-healed.json#0",
            }
            if duplicate and row.pop("result") != {"result_hex": encoded}:
                raise SystemExit(f"Different duplicate read result for {key}")
            records.append((data[2:], json.dumps(row, sort_keys=True)))
        if records[0] != records[1]:
            raise SystemExit(f"Reader selection changed another field for {key}")
    print(
        f"Paired Blood reads {len(jobs)}, exact by selector {dict(matches)}",
        file=sys.stderr,
    )
    print(f"Conditional reader matches {len(conditional)}", file=sys.stderr)
    return {BOTH_READERS + key for key in conditional}


# P7 4.5 and the P2 finding and reason registries. Each stopped result
# consists entirely of its tag, finding and optional reason.
STOPS = {
    "formed-refused": "8302148202185a",
    "held": "830218198101",
    "rebuild-refused": "83021482021859",
    "refused-weight": "8302181a8202185b",
    "refused": "8302181a82021820",
}


def read_only_cases():
    """Identify the observation missing from each scheduled read."""
    for name in STOPS:
        yield f"P7/canonical__compaction__{name}.json#0", "compaction_result"
    for name in ("held", "hidden", "refused-width", "segments", "term-places"):
        yield f"P7/read__content-order-{name}.json#0", "fold delivery"
    yield "P3/project__order.json#0", "fold delivery and projected set"
    yield "P3/project__round-trip-idempotent.json#0", "projection after import"
    yield "P3/state-selector-compaction.json#0", "resolution after compaction"
    for name in ("file-detached-frame", "file-missing-segment", "without-payload"):
        yield f"P5/proof-{name}.json#0", "proof comparison"
    yield "P5/proof-file-detached-frame.json#1", "proof comparison"
    for suffix in ("canonical", "refused"):
        yield f"PF-container/container-listing-order-{suffix}.json#0", "listing order"
    for suffix in ("", "-refused"):
        yield f"PF-files/files-set-order{suffix}.json#0", "set delivery"


def check_compaction(args, suite, schedule):
    """Exercise compaction separately from the scheduled read or conversion."""
    extra = {}
    for name, stop in STOPS.items():
        key = f"P7/canonical__compaction__{name}.json#0"
        job, expected = schedule[key]
        extra[key] = (
            dict(job, fields=[*job["fields"], "compaction_result"]),
            dict(expected, compaction_result=stop),
        )
    key = "P9/convert__compaction-equal.json#0"
    job, expected = schedule[key]
    if job["fields"] != ["result"]:
        raise SystemExit(f"Review scheduled observations for {key}")
    (conversion,) = expected["result"]["conversions"]
    extra[key] = (
        dict(job, fields=["result", "recompacted"]),
        dict(expected, recompacted=conversion["result"]["hex"]),
    )
    lines = observe_jobs(args, (job for job, _ in extra.values()))
    for key, different in suite.comparisons(extra, lines):
        if different != []:
            raise SystemExit(f"Local compaction mismatch for {key} ({different})")
    print(f"Local Blood compaction stops {len(STOPS)}", file=sys.stderr)
    print("P9 conversion matched the separate Blood recompaction", file=sys.stderr)
    return {f"Local P7 compaction stop {name}" for name in STOPS} | {
        "Local P9 recompaction"
    }


def corpus_tests(args, keys):
    """Replay only named current jobs and check every scheduled field."""
    root = args.checkout.resolve() / "vectors/v2"
    sys.path.insert(0, str(root.parents[1] / "scripts"))
    import check_v2_conformance as suite

    if (root / "SHA256SUMS").read_bytes() != (
        args.expanded / "SHA256SUMS"
    ).read_bytes():
        raise SystemExit("Expanded corpus belongs to another revision")
    schedule, _ = suite.plan(root)
    groups = corpus_groups(keys, schedule)
    ids = {key for members in groups.values() for key in members}
    limited = dict(read_only_cases())
    for key in limited:
        if key not in schedule or schedule[key][0]["fields"] != ["read_result"]:
            raise SystemExit(f"Review scheduled observations for {key}")
    ids.update(limited)
    jobs = {
        key: row
        for key, row in schedule.items()
        if key in ids and row[0]["scope"] == "current"
    }
    if jobs.keys() != ids:
        raise SystemExit(f"Missing current jobs {ids - jobs.keys()}")
    conditional = set()
    if args.reader_pairs:
        conditional = check_reader_pairs(args, suite, schedule, root, ids)
        check_distributions(args, suite, schedule)
    lines = observe_jobs(args, (job for job, _ in jobs.values()))
    check_printed_examples(args.checkout, lines)
    for key, different in suite.comparisons(jobs, lines):
        if different != []:
            raise SystemExit(f"No exact Blood observation for {key} ({different})")
    print(f"Exact Blood corpus jobs {len(jobs)}", file=sys.stderr)
    for key, missing in limited.items():
        print(f"{key} matched read_result only, excludes {missing}", file=sys.stderr)
    passed = set(groups) | check_compaction(args, suite, schedule)
    if args.reader_pairs:
        passed.update(PAIRED_EVIDENCE, conditional)
    return passed


def outline_lines(observer, docs, sources):
    """Keep navigation checks separate from evidence about engine behavior."""
    if not observer:
        return set(), {}, set()
    run = subprocess.run(
        [observer.resolve(), docs, "--outline", *sources],
        text=True,
        stdout=subprocess.PIPE,
        check=True,
    )
    expected = {
        (part, n)
        for part, lines in sources.items()
        for n, line in enumerate(lines, 1)
        if line.startswith("#")
    }
    for part, lines in sources.items():
        expected.update(((part, 1), (part, 2)))
        if part.startswith("PF-"):
            expected.add((part, 6))
            start = lines.index(
                "It depends on these parts, cited by part and section title:"
            )
            stop = lines.index("", start + 2)
            expected.add((part, start + 1))
            expected.update((part, n + 1) for n in range(start + 2, stop))
        fenced = False
        for n, line in enumerate(lines, 1):
            if line.startswith("```"):
                expected.add((part, n))
                fenced = not fenced
            elif not fenced and re.fullmatch(r"\|(?: *:?-{3}:? *\|)+", line):
                expected.update(((part, n - 1), (part, n)))
    index = sources["GTS-SPEC"]
    start = index.index("## Normative documents")
    end = index.index("## Informative documents", start)
    links = []
    for n, line in enumerate(index[start:end], start + 1):
        match = re.fullmatch(r"\| \[([^]]+)\]\(v2/\1\.md\) \| .+ \|", line)
        if match:
            links.append(match[1])
            expected.add(("GTS-SPEC", n))
    if links != list(sources)[1:]:
        raise SystemExit("Normative links disagree with the documentation roster")
    # Match declarations independently of the Blood parser, including the
    # five P10 namespaces. A reference alone never counts as a declaration.
    namespaces = [re.escape(p) for p in sources if p not in ("GTS-SPEC", "P10")]
    namespaces.extend(("QS", "QSA", "QE", "QD", "QT"))
    name = rf"(?:{'|'.join(namespaces)})-[0-9]+[a-z]?"
    declaration = re.compile(rf"(?:\*\*({name})\.\*\*|^\d+\. `({name})`)")
    reference = re.compile(rf"\b{name}\b")
    expected_names = {}
    cited = set()
    for part, lines in sources.items():
        for n, line in enumerate(lines, 1):
            cited.update(reference.findall(line))
            for match in declaration.finditer(line):
                if (part, n) in expected_names:
                    raise SystemExit(f"Multiple requirement declarations at {part}:{n}")
                expected_names[part, n] = match[1] or match[2]
    found = set()
    requirements = {}
    declared = set()
    labels = set()
    check = re.compile(r"\| \d+ \| `[a-z]+(?:_[a-z]+)+` \|")
    expected_labels = {
        (part, n)
        for part, lines in sources.items()
        if part.startswith("PF-")
        for n, line in enumerate(lines, 1)
        if check.fullmatch(line)
    }
    for row in run.stdout.splitlines():
        if row.startswith("label "):
            _, part, number = row.split()
            labels.add((part, int(number)))
            continue
        if row.startswith("requirement "):
            _, part, number, label = row.split()
            key = part, int(number)
            if label in declared or expected_names.get(key) != label:
                raise SystemExit(f"Unexpected Blood requirement declaration {row}")
            declared.add(label)
            requirements[key] = label
            continue
        part, number = row.split()
        key = part, int(number)
        if key in found or key not in expected:
            raise SystemExit(f"Unexpected Blood outline entry {row}")
        found.add(key)
    if found != expected:
        raise SystemExit(f"Missing Blood outline entries {sorted(expected - found)}")
    if requirements != expected_names or cited != declared:
        raise SystemExit(f"Unresolved requirement names {sorted(cited - declared)}")
    if labels != expected_labels:
        raise SystemExit(f"Unchecked labels {sorted(labels ^ expected_labels)}")
    print(f"Unique Blood requirement declarations {len(declared)}", file=sys.stderr)
    print(f"Blood profile check labels {len(labels)}", file=sys.stderr)
    return found, requirements, labels


def reasoned_lines(path, status, sources):
    """Read lines that no engine run can witness, each with its reason.

    An editorial line states no rule. An author line states a duty that only
    an author, a claimant or a process can meet. Neither counts as witnessed.
    """
    reasons = {}
    for part, start, end, digest, reason in json.loads(path.read_bytes()):
        lines = sources[part]
        if not 1 <= start <= end <= len(lines):
            raise SystemExit(f"Invalid {status} row {part}:{start}-{end}")
        excerpt = "\n".join(lines[start - 1 : end]).encode()
        if hashlib.sha256(excerpt).hexdigest() != digest:
            raise SystemExit(f"Review changed {status} text at {part} {start}-{end}")
        for line in range(start, end + 1):
            if (part, line) in reasons:
                raise SystemExit(f"Repeated {status} line {part}:{line}")
            reasons[part, line] = reason
    return reasons


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "checkout", type=Path, help="checkout containing the governing specification"
    )
    parser.add_argument(
        "--inventory",
        action="store_true",
        help="allow unmapped lines and conflicts in a development report",
    )
    parser.add_argument(
        "--observer", type=Path, help="run shared cryptographic vectors"
    )
    parser.add_argument("--expanded", type=Path, help="expanded v2 corpus directory")
    parser.add_argument(
        "--reader-pairs",
        action="store_true",
        help="exercise both generation selectors on whole reads without a selector on current-generation inputs",
    )
    args = parser.parse_args()
    if args.reader_pairs and not args.expanded:
        parser.error("--reader-pairs requires --expanded")
    if args.expanded and not args.observer:
        parser.error("--expanded requires --observer")
    docs = args.checkout / "docs"
    roster = json.loads((docs / "documentation-roster.json").read_bytes())
    paths = [
        docs / "GTS-SPEC.md",
        *(docs / "v2" / f"{p}.md" for p in roster["normative_parts"]),
    ]
    sources = {p.stem: p.read_text().splitlines() for p in paths}
    structure, requirements, labels = outline_lines(args.observer, docs, sources)
    passed = tests(args.checkout)
    if args.observer:
        with contextlib.redirect_stdout(sys.stderr):
            passed.update(check_crypto.check(args.checkout, args.observer))
    rows = json.loads((HERE / "line_witnesses.json").read_bytes())
    unwitnessed = {
        status: reasoned_lines(HERE / f"{status}_lines.json", status, sources)
        for status in ("editorial", "author")
    }
    keys = {
        row[-1]
        for row in rows
        if ".json#" in row[-1] and not row[-1].startswith(BOTH_READERS)
    }
    if args.expanded and keys:
        passed.update(corpus_tests(args, keys))
    conflicts = {}
    witnesses = defaultdict(list)
    for key in labels:
        witnesses[key].append("Blood profile check labels")
    for row in rows:
        part, start, end, digest, test = row
        lines = sources[part]
        if not 1 <= start <= end <= len(lines):
            raise SystemExit(f"Invalid witness {row}")
        excerpt = "\n".join(lines[start - 1 : end]).encode()
        if hashlib.sha256(excerpt).hexdigest() != digest:
            raise SystemExit(
                f"Review changed text at {part} lines {start} through {end} against {test}"
            )
        if not args.expanded and (
            test in keys
            or test.startswith(("Local P7 compaction stop ", "Local P9 recompaction"))
        ):
            continue
        if not args.reader_pairs and (
            test in PAIRED_EVIDENCE or test.startswith(BOTH_READERS)
        ):
            continue
        if not args.observer and test.endswith(".json"):
            continue
        counterexample = test.startswith("conflict: ")
        test = test.removeprefix("conflict: ")
        if test not in passed:
            raise SystemExit(f"Missing test for {row}")
        for line in range(start, end + 1):
            if counterexample:
                conflicts[part, line] = test
            else:
                witnesses[part, line].append(test)
    out = csv.writer(sys.stdout)
    out.writerow(("source", "line", "status", "passing_tests", "text", "requirement"))
    counts = Counter()
    for part, lines in sources.items():
        for n, line in enumerate(lines, 1):
            evidence = witnesses[part, n]
            status = "witnessed" if evidence else "unmapped"
            if (part, n) in structure:
                if not evidence:
                    status = "structure"
                evidence.append("Blood specification outline")
            for reasoned, reasons in unwitnessed.items():
                if (part, n) not in reasons:
                    continue
                if evidence or (part, n) in conflicts or (part, n) in structure:
                    raise SystemExit(
                        f"{reasoned} line has other evidence at {part}:{n}"
                    )
                if line.strip():
                    status = reasoned
                    evidence.append(f"{reasoned}: {reasons[part, n]}")
            if (part, n) in conflicts:
                test = conflicts[part, n]
                if evidence or not line.strip():
                    raise SystemExit(
                        f"Conflicting coverage classifications at {part}:{n}"
                    )
                status = "conflict"
                print(f"{part}:{n} contradicted by {test}", file=sys.stderr)
            if not line.strip():
                status = "blank"
            counts[status] += 1
            out.writerow(
                (
                    part,
                    n,
                    status,
                    " | ".join(evidence),
                    line,
                    requirements.get((part, n), ""),
                )
            )
    print(dict(counts), file=sys.stderr)
    if (counts["unmapped"] or counts["conflict"]) and not args.inventory:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
