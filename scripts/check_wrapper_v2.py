#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Run the shared v2 vectors through each C ABI wrapper and compare it with the Rust C ABI.

usage: check_wrapper_v2.py WORK_DIR [WRAPPER ...] [--all] [--inputs EXPANDED_CORPUS]

The run writes the work lists of scripts/v2_read_work.py: the read jobs (`work.tsv`) and the
compaction jobs (`compact.tsv`). The Rust C ABI observer (rust/capi/examples/observe_reads.rs)
runs every job once and is the reference. Each compaction it writes must have the SHA-256 digest
that vectors/v2/SHA256SUMS lists for the case's output file.

Each named wrapper builds with `WRAPPER/scripts/observe_v2.sh build`, then runs the same jobs
through its binding with `WRAPPER/scripts/observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV
COMPACTIONS_JSONL`; the time reported is that of the run. The run writes one JSON line per job, in work-list
order: `{"id", "read_result"}` (hex) or `{"id", "error"}` (the C ABI error code) for a read, and
`{"id", "output"}` (hex) or `{"id", "error"}` for a compaction. A wrapper passes when every line
equals the reference line for the same job, byte for byte. With no wrapper named, all eight run.

Without --all the run leaves out the jobs in COSTLY (reads over 5 ms and compactions over 50 ms in
the unoptimized C ABI library, and the one-million-row compaction), so that each wrapper's run stays
under about 5 s alone on the development host. With --all every job runs (`just test-wrappers-v2-all`).

The run also prints how many read jobs the reference matches against the vector expectations.
That count is information: the comparison of the engine with the vectors belongs to the engine.
The exit status is 0 only when the reference compactions match their digests and every wrapper
matches the reference.
Needs the Python packages of python/ (cbor2), cargo and each named wrapper's toolchain.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import check_v2_conformance as suite
from count_ts_reads import first_generation, provision_inputs
from v2_read_work import work as write_work

ROOT = Path(__file__).resolve().parent.parent

WRAPPERS = ("cpp", "dotnet", "julia", "lua", "php", "r", "ruby", "swift")

# The jobs held out of the gate: each read that takes over 5 ms, each compaction that takes over
# 50 ms in the unoptimized C ABI library on the development host, and the one-million-row
# compaction. Measured per job, one process each.
COSTLY = frozenset(
    {
        "P1/resync-crash-in-item.json#3",
        "P1/resync-flood-false-offsets.json#0",
        "P1/resync-isolation-undelimitable.json#1",
        "P2/finding__labelling_refused__refusal_limit.json#1",
        "P2/registry__profile__checks-prefix.json#0",
        "P3/doubt-lost-header-recovery.json#0",
        "P3/doubt-lost-header-recovery.json#1",
        "P3/fold-values-union.json#2",
        "P3/terms-datatype-text-equals-generated.json#0",
        "P3/terms-formed-copy.json#0",
        "P3/terms-formed-suffix-free.json#0",
        "P4/canon-value-region-literals.json#0",
        "P4/canon-value-region-typed-octets.json#0",
        "P4/rebuild-charge-declared.json#0",
        "P4/rebuild-charge-not-charged.json#0",
        "P4/rebuild-charge-value-term.json#0",
        "P4/rebuild-charge-witness.json#0",
        "P4/rebuild-first-verified.json#0",
        "P4/rebuild-missing-damaged.json#0",
        "P4/rebuild-missing.json#0",
        "P4/rebuild-ok.json#0",
        "P4/rebuild-other-segment.json#0",
        "P4/rebuild-unaffected.json#0",
        "P4/rebuild-value-first-verified.json#0",
        "P5/parity-placement.json#0",
        "P5/parity-placement.json#1",
        "P5/parity-stale-equal.json#0",
        "P5/parity-stale-equal.json#1",
        "P5/parity-stale-geometry.json#0",
        "P5/parity-stale-geometry.json#1",
        "P5/parity-unexplained-two-stripes.json#0",
        "P5/parity-unexplained.json#0",
        "P5/recover-a.json#0",
        "P5/recover-b.json#0",
        "P5/recover-b.json#1",
        "P5/recover-chain-independent.json#0",
        "P5/recover-predecessor.json#0",
        "P5/recover-scan-walk.json#0",
        "P5/recover-straddle-propagate.json#0",
        "P5/tail-live.json#0",
        "P7/canonical__compaction__keyed-source.json#0",
        "P7/canonical__constants__rows.json#0",
        "P7/canonical__constants__terms-budget.json#0",
        "P7/canonical__constants__terms-budget.json#1",
        "P7/canonical__constants__terms-budget.json#2",
        "P7/canonical__constants__threshold.json#0",
        "P7/canonical__constants__threshold.json#1",
        "P7/canonical__constants__threshold.json#2",
        "P7/canonical__constants__threshold.json#3",
        "P7/canonical__constants__threshold.json#4",
        "P7/canonical__constants__threshold.json#5",
        "P7/read__capacity__formed.json#0",
        "P7/read__capacity__minimum.json#0",
        "P7/read__capacity__rebuilt-at-capacity.json#0",
        "P7/read__capacity__rebuilt-declared.json#0",
        "P7/read__content-digest__value-elsewhere.json#0",
        "P7/read__resume.json#0",
        "P7/stream-parity-late-transparency.json#0",
        "P7/stream-parity-late-transparency.json#1",
        "PF-container/container-blank-graph-mentioned.json#0",
        "PF-container/container-blank-shared.json#0",
        "PF-container/container-blob-external.json#0",
        "PF-container/container-blob-unchecked.json#0",
        "PF-container/container-chain-fork.json#0",
        "PF-container/container-chain-two-first.json#0",
        "PF-container/container-current-latest.json#0",
        "PF-container/container-current-undefined-duplicate.json#0",
        "PF-container/container-current-undefined-two-exports.json#0",
        "PF-container/container-dangling-auxiliary.json#0",
        "PF-container/container-dangling-containment.json#0",
        "PF-container/container-entity-tag-empty.json#0",
        "PF-container/container-export-after-resync.json#0",
        "PF-container/container-export-after-resync.json#1",
        "PF-container/container-export-complete-text.json#0",
        "PF-container/container-export-early.json#0",
        "PF-container/container-export-root.json#0",
        "PF-container/container-export-two-segments-lineage.json#0",
        "PF-container/container-export-unbound.json#0",
        "PF-container/container-graph-orphan.json#0",
        "PF-container/container-graph-shared.json#0",
        "PF-container/container-kind-absent-graph.json#0",
        "PF-container/container-kind-nonrdf-unbound.json#0",
        "PF-container/container-late-blob-binding.json#0",
        "PF-container/container-late-content.json#0",
        "PF-container/container-late-empty-graph.json#0",
        "PF-container/container-late-graph-line.json#0",
        "PF-container/container-late-property.json#0",
        "PF-container/container-late-reifier.json#0",
        "PF-container/container-listing-order-canonical.json#0",
        "PF-container/container-media-type-hex-text.json#0",
        "PF-container/container-media-type-text.json#0",
        "PF-container/container-observation-duplicate.json#0",
        "PF-container/container-observation-relation.json#0",
        "PF-container/container-observation-status-text.json#0",
        "PF-container/container-observation-status-typed.json#0",
        "PF-container/container-observation-time.json#0",
        "PF-container/container-octets-non-utf8.json#0",
        "PF-container/container-outside-root-mutual.json#0",
        "PF-container/container-outside-root.json#0",
        "PF-container/container-pass-blank-graph.json#0",
        "PF-container/container-pass-export-metadata-after-commit.json#0",
        "PF-container/container-pass.json#0",
        "PF-container/container-suppress.json#0",
        "PF-container/container-tombstone-unlisted.json#0",
        "PF-dist/dist-decoded-size-pass.json#0",
        "PF-dist/dist-inconclusive-rebuilt.json#0",
        "PF-dist/dist-stored-size.json#0",
        "PF-dist/dist-verified-storage-differs.json#0",
        "PF-files/files-entry-order-refused.json#0",
        "PF-files/files-hide-link-target.json#0",
        "PF-files/files-hide-record-owner.json#0",
        "PF-files/files-missing-parent.json#0",
        "PF-files/files-pass-appended.json#0",
        "PF-files/files-pass.json#0",
        "PF-files/files-two-segments.json#0",
        "PF-files/files-value-octets-as-text.json#0",
        "PF-files/files-value-octets-properties.json#0",
        "PF-rollset/rollset-hidden-statement.json#0",
        "PF-stream/stream-concat-two.json#0",
        "PF-stream/stream-interval-boundary.json#0",
        "PF-stream/stream-interval.json#0",
        "PF-stream/stream-stream-read.json#0",
    }
)


def run(command, **kwargs):
    done = subprocess.run(command, check=False, **kwargs)
    if done.returncode != 0:
        sys.exit(f"check_wrapper_v2: {' '.join(map(str, command))} exited {done.returncode}")
    return done


def select(source, target, every):
    """Copy the lines of the work list `source` to `target`, without COSTLY unless `every`."""
    lines = [
        line
        for line in source.read_text(encoding="utf-8").splitlines()
        if line and (every or line.split("\t", 1)[0] not in COSTLY)
    ]
    target.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return lines


def observations(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def projected(row, field):
    """The fields of an observation that a wrapper must reproduce."""
    return {key: row[key] for key in ("id", field, "error") if key in row}


def vector_count(reads, jobs):
    """How many reference read observations match their vector expectations."""
    wanted = {row["id"] for row in reads}
    jobs = {ident: job for ident, job in jobs.items() if ident in wanted}
    lines = [json.dumps(first_generation(dict(row)), separators=(",", ":")) for row in reads]
    matched = sum(1 for _, different in suite.comparisons(jobs, lines) if different == [])
    return matched, len(jobs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="work directory to create or refresh")
    parser.add_argument("wrappers", nargs="*", metavar="WRAPPER", help=", ".join(WRAPPERS))
    parser.add_argument("--all", action="store_true", help="also run the costly jobs")
    parser.add_argument(
        "--inputs", type=Path, help="expanded corpus directory (default: fetched and cached)"
    )
    args = parser.parse_args()
    unknown = sorted(set(args.wrappers) - set(WRAPPERS))
    if unknown:
        parser.error(f"unknown wrapper: {', '.join(unknown)}")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    write_work(args.inputs or provision_inputs(), work)
    reads = select(work / "work.tsv", work / "reads.tsv", args.all)
    compactions = select(work / "compact.tsv", work / "compactions.tsv", args.all)
    lists = [work / "reads.tsv", None, work / "compactions.tsv", None]

    def observe(name, command):
        out = [lists[0], work / f"{name}.reads.jsonl", lists[2], work / f"{name}.compactions.jsonl"]
        started = time.monotonic()
        run([*command, *map(str, out)])
        elapsed = time.monotonic() - started
        return observations(out[1]), observations(out[3]), elapsed

    run(
        ["cargo", "build", "--locked", "--quiet", "--manifest-path",
         str(ROOT / "rust/capi/Cargo.toml"), "--example", "observe_reads"]
    )
    reference = observe("rust", [str(ROOT / "rust/target/debug/examples/observe_reads")])
    failed = False
    expected = {line.split("\t")[0]: line.split("\t")[2] for line in compactions}
    for row in reference[1]:
        digest = hashlib.sha256(bytes.fromhex(row["output"])).hexdigest() if "output" in row else None
        if digest != expected[row["id"]]:
            failed = True
            print(f"rust: {row['id']}: the canonical file differs from the listed output",
                  file=sys.stderr)
    jobs, _ = suite.plan(suite.ROOT)
    matched, total = vector_count(reference[0], jobs)
    print(f"rust: {len(reads)} reads, {len(compactions)} compactions in {reference[2]:.1f} s; "
          f"vector expectations matched {matched} of {total}")

    for wrapper in args.wrappers or WRAPPERS:
        script = str(ROOT / wrapper / "scripts" / "observe_v2.sh")
        run(["bash", script, "build"])
        got_reads, got_compactions, elapsed = observe(wrapper, ["bash", script, "run"])
        differing = [
            want["id"]
            for field, wanted, got in (
                ("read_result", reference[0], got_reads),
                ("output", reference[1], got_compactions),
            )
            for want, have in zip(wanted, got + [None] * (len(wanted) - len(got)), strict=False)
            if have is None or projected(want, field) != projected(have, field)
        ]
        extra = len(got_reads) - len(reference[0]) + len(got_compactions) - len(reference[1])
        if differing or extra > 0:
            failed = True
            for ident in differing:
                print(f"{wrapper}: {ident}: differs from the Rust C ABI", file=sys.stderr)
            if extra > 0:
                print(f"{wrapper}: {extra} observations beyond the work lists", file=sys.stderr)
        print(f"{wrapper}: {'differs' if differing or extra > 0 else 'matches'} "
              f"in {elapsed:.1f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
