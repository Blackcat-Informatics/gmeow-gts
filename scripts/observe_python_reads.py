# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Run whole-file v2 examples with no additional read inputs through Python.

usage: observe_python_reads.py ENTRY... [--inputs EXPANDED_CORPUS]
       observe_python_reads.py --work WORK_TSV [--inputs EXPANDED_CORPUS]

With entries, every job of each named description is read. With --work, the jobs are those of
the work list written by scripts/v2_read_work.py; its sixth column marks the rows whose expected
fields also hold the profile report `result`, which the observer then emits.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2
import check_v2_conformance as suite
from v2_inputs import Corpus
from v2_read_work import profile_only

sys.path.insert(0, str(suite.ROOT.parents[1] / "python/src"))

from gts.v2.access import Access, UnsupportedReadCapability
from gts.v2.content import ContentCapacity
from gts.v2.findings import FINDING_CODES
from gts.v2.read_result import ReadDeclaration, read_result

# The P2 subject kind of a profile (`subject_kind` tag 4), and the finding code of
# `profile_violation`.
SUBJECT_PROFILE = 4
PROFILE_VIOLATION = FINDING_CODES["profile_violation"]


def profile_finding(value):
    """Return `(check, count)` when `value` is an encoded profile_violation finding, else None.

    A finding is the P7 record `[code, reason, subject, position, offset, length, count]`, each
    optional field either `[1]` (absent) or `[2, value]`. A profile subject is
    `[4, profile, check]`, and its check is `[2, number]` or `[1]`.
    """
    if not (isinstance(value, list) and len(value) == 7 and value[0] == PROFILE_VIOLATION):
        return None
    subject = value[2]
    if not (
        isinstance(subject, list)
        and len(subject) == 2
        and subject[0] == 2
        and isinstance(subject[1], list)
        and len(subject[1]) == 3
        and subject[1][0] == SUBJECT_PROFILE
    ):
        return None
    check = subject[1][2]
    if not (isinstance(check, list) and len(check) == 2 and check[0] == 2):
        raise ValueError("profile_violation finding without a check number")
    count = 0 if value[6] == [1] else value[6][1]
    return check[1], count


def profile_report(result):
    """Return the profile report of an encoded read: each failed check with its summed count.

    Every profile_violation finding in the record contributes its count to its check. The checks
    are listed in ascending order, and the core list is empty.
    """
    failed = {}

    def visit(value):
        if not isinstance(value, list):
            return
        found = profile_finding(value)
        if found is not None:
            check, count = found
            failed[check] = failed.get(check, 0) + count
        for child in value:
            visit(child)

    visit(result)
    return {"profile": [[check, failed[check]] for check in sorted(failed)], "core": []}


def observe_job(ident, job, expected, cases, corpus, revision, profile, holds):
    """Return the observed row of one job; `profile` adds the profile report `result`.

    `holds` is whether the reader holds the P7 4.4 reference encoder. The caller has selected
    the job. This checks only that it names a case with no additional read inputs.
    """
    index = ident.rpartition("#")[2]
    if not index.isdecimal():
        raise ValueError(f"{ident}: requires a different operation or companion")
    if profile != ("result" in expected):
        raise ValueError(f"{ident}: work list profile column disagrees with the expected fields")
    case = cases[int(index)]
    # The first six fields are declaration and capacity inputs. The
    # engine computes the file result from the independently read bytes.
    readers, registry, profiles, _, marks, keys, _ = cbor2.loads(
        bytes.fromhex(case["read_result"])
    )
    if case.get("read") or marks != [1] or keys != [[], []]:
        raise ValueError(f"{ident}: additional read inputs required")
    declaration = ReadDeclaration(
        readers=readers,
        registry_version=registry,
        profiles=tuple(map(tuple, profiles)),
    )
    limits = dict(case["capacity"])
    access = Access[limits.pop("access").upper()]
    capacity = ContentCapacity(access=access, **limits)
    data = corpus.read(job["input_file"])
    result = read_result(data, capacity, declaration, holds_reference_encoder=holds)
    if not isinstance(result, list):
        raise TypeError(f"{ident}: stopped before a complete read")
    row = {
        "id": ident,
        "suite_sha256": revision,
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "read_result": cbor2.dumps(result, canonical=True).hex(),
    }
    if profile:
        row["result"] = profile_report(result)
    # The first-generation reader's own result, which the checker substitutes into a first_and_second envelope.
    if result[6][0] == 1:
        row["first_generation_result"] = result[6][1].hex()
    return row


def observe(entry, inputs=None):
    jobs, _ = suite.plan(suite.ROOT, entry, inputs=inputs, verify=True)
    revision, files = suite.manifest(suite.ROOT)
    corpus = Corpus(suite.ROOT, files, inputs)
    cases = suite.description(suite.ROOT / entry, files[entry])["cases"]
    for ident, (job, expected) in jobs.items():
        if (
            job["access"] != "whole"
            or "recipe" in job
            or "read_result" not in expected
            or set(expected) != {"read_result"}
        ):
            raise ValueError(f"{ident}: requires a different operation or companion")
        yield observe_job(ident, job, expected, cases, corpus, revision, False, False)


def observe_work(work, inputs=None):
    """Observe the jobs of a work list written by scripts/v2_read_work.py, in its order."""
    jobs, _ = suite.plan(suite.ROOT, inputs=inputs)
    revision, files = suite.manifest(suite.ROOT)
    corpus = Corpus(suite.ROOT, files, inputs)
    cases = {}
    for line in work.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != 6 or fields[5] not in ("", "profile"):
            raise ValueError(f"{work}: a work line is not in the work list format")
        ident = fields[0]
        if ident not in jobs:
            raise ValueError(f"{ident}: not a job of the suite")
        job, expected = jobs[ident]
        names = set(expected)
        if job["access"] not in ("whole", "forward") or "recipe" in job or not (
            names == {"read_result"}
            or (names == {"read_result", "result"} and profile_only(expected["result"]))
        ):
            raise ValueError(f"{ident}: not a job of the work list selection")
        entry = ident.rpartition("#")[0]
        if entry not in cases:
            cases[entry] = suite.description(suite.ROOT / entry, files[entry])["cases"]
        holds = json.loads(fields[4])["holds_reference_encoder"]
        yield observe_job(
            ident,
            job,
            expected,
            cases[entry],
            corpus,
            revision,
            fields[5] == "profile",
            holds,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("entries", nargs="*", help="selected whole-file descriptions")
    parser.add_argument("--work", type=Path, help="work list of scripts/v2_read_work.py")
    parser.add_argument("--inputs", type=Path, help="expanded corpus directory")
    args = parser.parse_args()
    if bool(args.work) == bool(args.entries):
        parser.error("name either description entries or --work")
    try:
        if args.work:
            observations = observe_work(args.work, args.inputs)
        else:
            observations = (
                observation
                for name in args.entries
                for observation in observe(name, args.inputs)
            )
        rows = [json.dumps(observation) for observation in observations]
        for row in rows:
            print(row)
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        UnsupportedReadCapability,
    ) as error:
        parser.error(str(error))
