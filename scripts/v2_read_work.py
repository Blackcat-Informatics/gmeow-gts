# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write the work list that the wrapper read runners consume.

Each selected job is a whole or forward read whose only expected field is `read_result`, with
no additional read inputs. The work list is tab-separated, one job per line:

    id, suite_sha256, input_sha256, input path, read declaration (compact JSON)

The input path names a copy of the authenticated input bytes, stored by digest under the work
directory. The declaration is the input to `gts_v2_read_result`. Jobs outside this selection are
counted on standard error and are not written.
"""

import argparse
import hashlib
import json
import platform
import sys
from collections import Counter
from pathlib import Path

import cbor2
import check_v2_conformance as suite
from v2_inputs import Corpus


def profile_only(result):
    """Whether a `result` expectation is a profile report with no core findings.

    The TypeScript observer projects only profile checks, so the core list must be empty.
    """
    return (
        isinstance(result, dict)
        and set(result) == {"profile", "core"}
        and result["core"] == []
    )


def selected(job, expected):
    fields = set(expected)
    return (
        job["access"] in ("whole", "forward")
        and (
            fields == {"read_result"}
            or (fields == {"read_result", "result"} and profile_only(expected["result"]))
        )
        and "recipe" not in job
    )


def declaration(case, note):
    """The declaration of one case, or a reason it needs more than the input bytes."""
    readers, registry, profiles, _, marks, keys, _ = cbor2.loads(
        bytes.fromhex(case["read_result"])
    )
    if case.get("read") or marks != [1] or keys != [[], []]:
        raise ValueError("additional read inputs required")
    limits = dict(case["capacity"])
    access = limits.pop("access")
    top = {
        name: limits.pop(name)
        for name in ("cryptographic_units", "rebuilt_bytes_per_read", "formed_bytes_per_read")
    }
    return {
        "readers": readers,
        "registry_version": registry,
        "profiles": [list(pair) for pair in profiles],
        "holds_reference_encoder": holds_reference_encoder(note),
        **top,
        "capacity": {"access": access, **limits},
    }


NO_ENCODER_NOTES = (
    "no reference encoder held",
    "holds no reference encoder",
    "reader that does not hold it",
)


def holds_reference_encoder(note):
    """Whether the reader holds the P7 4.4 reference encoder for a case with this note.

    The C ABI reader holds it on x86-64, where it links the pinned libzstd 1.5.7 and
    refuses any other version; this is the machine rule of python/src/gts/v2/_zstd.py. A
    case whose vector note states that the reader holds no encoder is declared without
    it, because the vector then describes that reader.
    """
    if any(phrase in note.lower() for phrase in NO_ENCODER_NOTES):
        return False
    return platform.machine().lower() in ("x86_64", "amd64")


def work(inputs, out):
    revision, files = suite.manifest(suite.ROOT)
    corpus = Corpus(suite.ROOT, files, inputs)
    jobs, _ = suite.plan(suite.ROOT)
    tally = Counter()
    store = out / "inputs"
    store.mkdir(parents=True, exist_ok=True)
    lines = []
    cases_by_entry = {}
    notes = {}
    for ident, (job, expected) in sorted(jobs.items()):
        if not selected(job, expected):
            tally["not selected"] += 1
            continue
        entry, _, index = ident.rpartition("#")
        if entry not in cases_by_entry:
            described = suite.description(suite.ROOT / entry, files[entry])
            cases_by_entry[entry] = described["cases"]
            notes[entry] = described.get("note", "")
        try:
            decl = declaration(cases_by_entry[entry][int(index)], notes[entry])
        except ValueError as error:
            tally[str(error)] += 1
            continue
        data = corpus.read(job["input_file"])
        digest = hashlib.sha256(data).hexdigest()
        path = store / digest
        if not path.exists():
            path.write_bytes(data)
        lines.append(
            "\t".join(
                [
                    ident,
                    revision,
                    digest,
                    str(path.resolve()),
                    json.dumps(decl, sort_keys=True, separators=(",", ":")),
                    "profile" if "result" in expected else "",
                ]
            )
        )
    (out / "work.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for reason, count in sorted(tally.items()):
        print(f"{count} {reason}", file=sys.stderr)
    print(f"{len(lines)} jobs written to {out / 'work.tsv'}", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="work directory to create or refresh")
    parser.add_argument("--inputs", type=Path, help="expanded corpus directory")
    args = parser.parse_args()
    try:
        work(args.inputs, args.out)
    except (ValueError, OSError, KeyError) as error:
        parser.error(str(error))
