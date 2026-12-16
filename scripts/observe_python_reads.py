# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Run whole-file v2 examples with no additional read inputs through Python."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2
import check_v2_conformance as suite
from v2_inputs import Corpus

sys.path.insert(0, str(suite.ROOT.parents[1] / "python/src"))

from gts.v2.access import Access, UnsupportedReadCapability
from gts.v2.content import ContentCapacity
from gts.v2.read_result import ReadDeclaration, read_result


def observe(entry, inputs=None):
    jobs, _ = suite.plan(suite.ROOT, entry, inputs=inputs, verify=True)
    revision, files = suite.manifest(suite.ROOT)
    corpus = Corpus(suite.ROOT, files, inputs)
    cases = suite.description(suite.ROOT / entry, files[entry])["cases"]
    for ident, (job, fields) in jobs.items():
        index = ident.rpartition("#")[2]
        if (
            job["access"] != "whole"
            or not index.isdecimal()
            or "recipe" in job
            or "read_result" not in fields
            or set(fields) - {"read_result", "result"}
            or ("result" in fields and set(fields["result"]) != {"result_hex"})
        ):
            raise ValueError(f"{ident}: requires a different operation or companion")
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
        result = read_result(data, capacity, declaration)
        if not isinstance(result, list):
            raise TypeError(f"{ident}: stopped before a complete read")
        encoded = cbor2.dumps(result, canonical=True).hex()
        row = {
            "id": ident,
            "suite_sha256": revision,
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "read_result": encoded,
        }
        if "result" in fields:
            row["result"] = {"result_hex": encoded}
        yield row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("entries", nargs="+", help="selected whole-file descriptions")
    parser.add_argument("--inputs", type=Path, help="expanded corpus directory")
    args = parser.parse_args()
    try:
        rows = [
            json.dumps(observation)
            for name in args.entries
            for observation in observe(name, args.inputs)
        ]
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
