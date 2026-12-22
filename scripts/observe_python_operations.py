# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Observe the P10, P11 and P12 jobs of the v2 suite through the Python implementation.

usage: observe_python_operations.py [--entry DESCRIPTION] [--inputs EXPANDED_CORPUS]

Writes one observation per job as JSON Lines on standard output: the job's `id`,
`suite_sha256` and `input_sha256` and the value of each field the job compares, computed by
the `gts` package (see scripts/python_operations). A job the implementation cannot compute
writes no observation; standard error lists it with the reason, and the matrix reports it as
not run.
"""

import argparse
import json
import sys
from pathlib import Path

import check_v2_conformance as suite
from python_operations import NotComputed, registry
from v2_inputs import Corpus

sys.path.insert(0, str(suite.ROOT.parents[1] / "python/src"))

PARTS = ("P10", "P11", "P12")


def observe(entry=None, inputs=None, skipped=None):
    """Yield the observation row of each computable job; record the others in `skipped`."""
    jobs, _ = suite.plan(suite.ROOT, entry, inputs=inputs)
    revision, files = suite.manifest(suite.ROOT)
    corpus = Corpus(suite.ROOT, files, inputs)
    compute = registry()
    docs = {}
    for ident, (job, expected) in jobs.items():
        name = ident.rpartition("#")[0]
        if name.split("/")[0] not in PARTS:
            continue
        if name not in docs:
            docs[name] = suite.description(suite.ROOT / name, files[name])
        try:
            if name not in compute:
                raise NotComputed("no Python observer for this description")
            fields = compute[name](job, expected, docs[name], corpus)
            if set(fields) != set(job["fields"]):
                raise ValueError(f"{ident}: observed fields differ from the job's fields")
        except NotComputed as reason:
            if skipped is not None:
                skipped[ident] = str(reason)
            continue
        yield {
            "id": ident,
            "suite_sha256": revision,
            "input_sha256": job["input_sha256"],
            **fields,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entry", help="one description path relative to vectors/v2")
    parser.add_argument("--inputs", type=Path, help="expanded corpus directory")
    args = parser.parse_args()
    skipped = {}
    try:
        for row in observe(args.entry, args.inputs, skipped):
            print(json.dumps(row, separators=(",", ":")))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    for ident, reason in skipped.items():
        print(f"not run: {ident}: {reason}", file=sys.stderr)
