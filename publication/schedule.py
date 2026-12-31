# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0


"""Export the pinned upstream schedule and its exact expected values."""

import hashlib
import json
from pathlib import Path

from check_v2_conformance import ROOT, Corpus, manifest, plan


def export():
    jobs, _ = plan(ROOT, inputs=Path.cwd(), verify=True)
    corpus = Corpus(ROOT, manifest(ROOT)[1], Path.cwd())
    derived = Path("derived")
    derived.mkdir()
    folder = Path("expectations")
    folder.mkdir()
    with Path("schedule.jsonl").open("w", encoding="utf-8", newline="\n") as schedule:
        for index, key in enumerate(sorted(jobs)):
            job, expected = jobs[key]
            path = folder / str(index)
            path.write_bytes(json.dumps(expected, sort_keys=True).encode("ascii"))
            record = dict(job, expectation=str(path))
            if "recipe" in job:
                data = corpus.derive(job["input_file"], job["recipe"])
                if hashlib.sha256(data).hexdigest() != job["input_sha256"]:
                    raise ValueError(f"input mismatch for {key}")
                destination = derived / str(index)
                destination.write_bytes(data)
                record["derived"] = str(destination)
            schedule.write(json.dumps(record, sort_keys=True) + "\n")


if __name__ == "__main__":
    export()
