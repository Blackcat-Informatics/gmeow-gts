<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->
# Contributing to gmeow-gts

This repository publishes the [GTS v2 specification](docs/GTS-SPEC.md), its [conformance corpus](vectors/v2/README.md), and reference software. Issues and pull requests are welcome.

## Ways to contribute

- **Report a bug or request a feature** — open an issue with a minimal reproduction
  (ideally a `.gts` file or a failing conformance vector).
- **Fix a bug or add a feature** — open a pull request against `main`.
- **Improve the spec or docs** — corrections and clarifications to
  [`docs/GTS-SPEC.md`](./docs/GTS-SPEC.md) and the per-engine guides are very welcome.

## Spec governance

Changes to the wire grammar, hash or signature preimages, fold, conformance claims and standard
profiles follow the [GTS Improvement Proposal process](docs/GTS-GOVERNANCE.md).

## The conformance corpus

For a v2 format change, update the affected normative part and its [conformance cases](vectors/v2/README.md).
Record input, capacity and expected typed result. Consult the [fixture catalogue](docs/v2/FIXTURES.md)
before adding a new case. The published engines use a separate corpus. For changes to those engines,
regenerate their fixtures with `just check-vectors` and check engine agreement on the affected behavior.

### Inspect ordinary locators

The [locator description](scripts/v2_locator.toml) and its
[evaluator](scripts/check_v2_locator.py) exercise [P1 §2.6](docs/v2/P1.md#26-the-locator)
on five authenticated whole-read jobs. Run from the repository root.

```sh
uv run --project python --locked python scripts/check_v2_locator.py
uv run --project python --locked pytest python/tests/test_v2_locator.py
```

Each JSON line identifies the specification commit, suite, input, registry, access
and rules. Byte spans are absolute and exclude the end. Within each segment,
`position` counts all top-level items from the opener. For a locator, `distance_span`
includes the integer head and `argument_bytes` counts only its argument. Compare
`target` with `selected`, the last eligible frame start in that segment. An invalid
distance can have no target. The suffix probe returns a `candidate` or null.
Only a forward walk can set `confirmed`. The torn sample illustrates why.

The comparison checks segment extents, frame positions, spans and types, and
ordered segment and file findings against the typed read records. The description
supplies separate expectations for suffix probes, which the records omit.
A mismatch exits unsuccessfully. These non-normative checks cover the selected
locator rules only. They make no whole-reader conformance claim.

## Development

Install the repository hook with `pre-commit install`. Run `just precommit` to check the staged files.
Run `just check` for repository hygiene, Rust lints, benchmark compilation, census, workplan and
dependency audits. The Rust checks use Clippy, rustfmt, cargo-deny, cargo-audit and, on Linux,
the cargo-raf-census version pinned in `rust/Cargo.toml`. The hooks require Python 3.13 and the
cargo-raf-workplan version pinned there. A commit that adds or renames a Rust test binds it in the capability
document under `docs/capabilities/` whose behavior it judges; the hook fails until it does.

Run `just merge-check` to run the `check` recipe, the `contracts` and `interop` checks, the five engine suites of `just test` and the wrapper smoke tests. It requires Cargo,
Go, Node.js and npm, uv, a C++17 compiler, Gradle with JDK 21 and Docker for the container suites.
Install the DuckDB CLI for the Rust database cases and put an OpenSSL executable that supports
both P11 signature algorithms on `PATH`. CI provisions OpenSSL 4.1.1. To use the same provider,
run `pixi exec --channel conda-forge --spec "openssl=4.1.1" -- just merge-check`.
A failing command stops the gate and returns a nonzero exit status.

### Dependency guidance for coding agents

Crates can ship guidance that coding agents read. The `raf-skills.ttl` files in `rust` and
`rust/fuzz` record the client directories and every approved guide by package, name and digest.
Neither workspace has a direct locked dependency that offers guidance, so both files hold the
client directories only.

Use cargo-raf-census 0.12.0 for this setup, installed in a directory of its own. The version on
`PATH` stays the one pinned in `rust/Cargo.toml`, which has no `discovery-skills` command and runs
the checks, hooks and receipts. Run the following on Linux from the repository root.

```bash
cargo install --locked --version '=0.12.0' --root "$PWD/.stage/raf-setup" cargo-raf-census
census="$PWD/.stage/raf-setup/bin/cargo-raf-census"
parent="gmeow-gts=$PWD/rust"
cargo fetch --locked --manifest-path rust/Cargo.toml
cargo fetch --locked --manifest-path rust/fuzz/Cargo.toml
"$census" discovery-skills --workspace rust
"$census" discovery-skills --workspace rust/fuzz --local "$parent"
"$census" discovery-skills --workspace rust --sync
"$census" discovery-skills --workspace rust/fuzz --local "$parent" --sync
```

The first two `discovery-skills` commands list the guidance of the direct locked dependencies. The
fuzz workspace depends on the parent crate by path and needs the `--local` grant. The `--sync`
commands write `.agents/skills` and `.claude/skills` in each workspace. Git ignores these copies.
A second sync changes no file.

Repeat the discovery after a change to either `Cargo.lock`. Before approving a guide, read it and
each of its references with `--dependency PACKAGE --open DIGEST`, then record the exact package,
name and digest in that workspace's `raf-skills.ttl`. Remove the approval of a guide that is no
longer offered. Sync refuses an approval that matches no offer.

Sync always installs `raf-discovery`, which is part of Census and explains how to search for
guidance. It is not guidance from a dependency and needs no approval. Its command names
`cargo raf-census`; run the setup executable in its place. Installed files show only that the copies
exist. Reload the client and check its skill list to see whether it uses them.

### Language coverage

Use the [conformance handbook](docs/GTS-CONFORMANCE.md) and the same pinned corpus for
all fourteen languages. Each reader and writer must pass every applicable shared vector
and worked fixture, including all assigned frame and storage forms and all eleven
`files` checks. Report missing capabilities and failed or unrun cases separately.
Run each language through its own public interface. The C ABI wrappers share Rust
code, so agreement between wrappers cannot establish independent implementation.

The six independent engines are Rust, Go, TypeScript, Python, Kotlin and Smalltalk.
Their test commands follow.

```bash
cd rust   && cargo test                              # unit + CLI + conformance
cd go     && go test ./...                            # unit + conformance
cd ts     && npm ci && npm test                       # compiles, runs against vectors/
cd python && uv sync --extra rdf && uv run pytest     # reference + conformance
cd kotlin && gradle test                             # JVM unit + conformance
eval "$(scripts/zstd-reference.sh | sed 's/^/export /')" && \
  docker build --build-context "zstdref=${GTS_ZSTD_PREFIX}" -t gmeow-gts-smalltalk smalltalk && \
  docker run --rm -v "$PWD:/workspace" --entrypoint /bin/sh gmeow-gts-smalltalk -lc \
  'sh /workspace/smalltalk/scripts/run-tests.sh'      # Pharo bootstrap tests
```

The storage profile's checks need the reference encoder, libzstd 1.5.7 (P7 section 4.4).
`scripts/zstd-reference.sh` builds it from its release archive, checked against a pinned
digest, and prints the settings that select it. For Go, export `PKG_CONFIG_PATH` from that
output and run `CGO_ENABLED=1 go test -tags zstdref ./...`. For TypeScript, export
`GTS_ZSTD_REFERENCE`. Without the encoder, those engines report `encoder_not_held` and claim
no storage case.

One command counts the shared read vectors the TypeScript engine matches, with the reference
encoder and the first-generation step included, and names every unmatched job:

```bash
cd python && uv run python ../scripts/count_ts_reads.py ../.stage/count-ts
```

It covers the work list of `scripts/v2_read_work.py`: whole and forward reads whose only
expected field is `read_result`. It does not cover jobs that need other read inputs or compare
other fields.

`just merge-check` runs thirteen of the fourteen languages: Rust, Go, TypeScript, Python and Kotlin
through their own suites, and the eight C ABI wrappers through their smoke tests. It does not run
Smalltalk. The gate allows no test over ten seconds, and the Smalltalk canonical corpus alone takes
minutes inside a Pharo container. The hosted CI job `smalltalk` runs the suite on every merge. A
change that touches `smalltalk/` or the vectors also runs it by hand, with the Smalltalk command
above, before its merge, and the pull request states the pass count.

The observers write the observations that the comparison below reads. Each runs one engine over the
work list of `scripts/v2_read_work.py` and emits `first_generation_result` for a first-generation
read. Each stops before a read it cannot make as declared: the Go observer built without
`-tags zstdref` and the TypeScript observer without `GTS_ZSTD_REFERENCE` exit 2 and write no output.

```bash
cd go && CGO_ENABLED=1 go run -tags zstdref ./cmd/observereads WORK_TSV OBSERVATIONS_JSONL
node ts/tools/observe_reads.mjs WORK_TSV OBSERVATIONS_JSONL
python scripts/observe_python_reads.py --work WORK_TSV > OBSERVATIONS_JSONL
```

The Kotlin observer is `kotlin/src/test/kotlin/ca/blackcatinformatics/gts/tools/ObserveReads.kt`,
run through Gradle. The Smalltalk observer is `smalltalk/scripts/observe_reads.st`, run in the
Smalltalk container as its header describes. The gate does not run any observer.

The Kotlin default `gradle test` leaves out the cases tagged `heavy`. Their inputs
exceed one JVM array (2 GiB) and each takes tens of seconds. Run them by hand with
`cd kotlin && gradle heavyTest` whenever a change touches the large-value or weight
path: rebuilt values, labelling weight, wide frame fields or the first-generation
report. A heavy case keeps its expected values unchanged, because shrinking its
input would stop it crossing the array bound it exists to prove.

The other checks the gate does not run are the wrapper v2 jobs held out of it
(`just test-wrappers-v2-all`), the Kotlin `heavyTest` cases above and the one-million-row
compaction, which runs by hand with `cargo test --test v2_compaction_vectors -- --ignored` in `rust`. A change that touches what
one of them proves states that it ran.

The eight C ABI wrappers are C++ (`cpp`), .NET (`dotnet`), Julia (`julia`), Lua
(`lua`), PHP (`php`), R (`r`), Ruby (`ruby`) and Swift (`swift`). Run
`just test-wrappers` from the repository root or run `bash cpp/scripts/smoke.sh`
with the relevant directory name. The Linux Rust job runs each wrapper script.
These scripts exercise the [shared smoke inputs](scripts/wrapper_smoke_matrix.sh).
A smoke pass establishes only the operations and inputs it exercises.
Record v2 results separately for each language, including the wrapper calls.

### Compare language results

Create a fresh directory under `.stage/` for each revision of the code and corpus.
Within it, use one directory per tested language, named by the
[roster](docs/documentation-roster.json). Store the handbook's JSON Lines in
`observations.jsonl`. Use the Python project environment for the following
whole-file comparison from the repository root.

```sh
mkdir -p .stage/results/python
python scripts/observe_python_reads.py P7/read__minimal.json P7/read__empty.json > .stage/results/python/observations.jsonl
python scripts/report_v2_matrix.py .stage/results > .stage/results.csv
```

The Python adapter handles whole reads with no extra read inputs and a complete
encoded result. It refuses other operations. Supply a language's own observations
for its column. For a worked fixture, save the runner's JUnit XML alongside the
observations as `SECTION-FX-NNN.xml`, using the numbered section of the
[fixture catalogue](docs/v2/FIXTURES.md) to distinguish repeated numbers.
Set the JUnit suite name to `LANGUAGE/SECTION-FX-NNN/SHA256`, using the
output of `python scripts/report_v2_matrix.py --fixture-pin` for the digest.
This command checks the example files and binds the report to their manifest,
the core corpus manifest and the fixture catalogue. Include only tests of that
fixture. Supply JUnit test cases with explicit skip or disabled markers and
consistent counts on each suite.

The CSV reports matches and mismatches per job, totals per part and actual
test counts per fixture. Missing evidence appears as `not run`. A mismatch
or failed test exits 1. A malformed report exits 2. A successful report may
cover only a subset. Use the handbook's full comparison for qualification.

The comparison covers all fourteen languages in the roster: the independent engines
Rust, Go, TypeScript, Python, Kotlin and Smalltalk, and the derived C ABI wrappers C++,
.NET, Julia, Lua, PHP, R, Ruby and Swift. The
[engine matrix](docs/GTS-ENGINE-MATRIX.md) reports, for each engine and each suite
part, the jobs matched, the jobs unmatched and the causes of the unmatched jobs. It covers
every job that `scripts/check_v2_conformance.py --list` plans, P10, P11 and P12 included, and
has a row for every engine and suite part. A job with no observation counts as unmatched with
the cause `not run`; an engine with no observations has every job `not run`. No row is written
by hand: `just engine-matrix` regenerates the table with `scripts/regenerate_engine_matrix.py`,
and `just check-engine-matrix`, part of `just merge-check`, regenerates it and fails when it
differs from the committed file.

The regeneration runs these observers:

- The Rust core through the C ABI and the eight wrappers, through `scripts/check_wrapper_v2.py`
  over the read jobs it runs (below). The `rust` row measures the core through the C ABI, not
  the Rust crate's own API. The jobs the gate holds out of the wrapper run read `not run` in
  these nine rows.
- Python: `scripts/observe_python_reads.py` for the reads and `scripts/observe_python_operations.py`
  for the P10, P11 and P12 operation jobs. The operation observer computes each job's fields
  through the public functions of the `gts` package, with the logic of the Python tests. A job
  whose fields the package cannot compute writes no observation, and the table reads `not run`
  for it; the observer lists each such job and its reason on standard error.
- Go: `go run ./cmd/observereads` for the reads and `go run ./cmd/observeoperations` for the P10
  and P12 operation jobs it supports: the snapshot locator, the working-state handoff pair, and
  part of the state publications and operations. It writes no observation for any other operation
  job, lists each with its reason on standard error, and the table reads `not run` for it.
- TypeScript: `ts/tools/observe_reads.mjs`, as `scripts/count_ts_reads.py` runs it.

Kotlin and Smalltalk write no observations in the gate. Kotlin has no whole-corpus observer, and
Smalltalk's observer (`smalltalk/scripts/observe_reads.st`) is run by hand. Every job of both
reads `not run` in the committed table, and the table claims nothing for them. The worked
fixtures appear only in the CSV report. A mismatch between an engine and the vectors is a
measurement and does not fail the regeneration; a failing observer or a wrapper that differs
from the Rust C ABI does. The P1 `read_result` counts that no engine matches are measured and
stated as they are.

`just merge-check` runs each independent engine's own test suite except Smalltalk's, and each
wrapper's smoke test. It also runs `just check-engine-matrix`, whose wrapper step is `just test-wrappers-v2` and which runs the read jobs that take 5 ms
or less and the compaction jobs that take 50 ms or less through each of the eight C ABI wrappers.
Each wrapper's observations must equal the Rust C ABI's observations for the same jobs, byte for
byte, and each compaction the gate runs must match its digest in `vectors/v2/SHA256SUMS`. The
`v2_compaction_vectors` test checks the twenty compaction digests in the Rust crate; the one-million-row
case among them is `#[ignore]` and runs by hand. `scripts/check_wrapper_v2.py` runs
the comparison over the work list that `scripts/v2_read_work.py` writes. The number of read jobs
that match the vectors' expectations is reported, not asserted, while the disagreements recorded
on the conformance issue remain open. The jobs held out of the gate (reads over 5 ms, compactions
over 50 ms, and the one-million-row compaction) run by hand with `just test-wrappers-v2-all`.

Wrapper run times on the development host, measured alone, against the gate's budget of 10 s per
wrapper. The Rust reference takes 2.5 to 3 s on the gate's jobs. Each wrapper adds its own runtime and, where no
toolchain is installed on the host, its container start.

| Wrapper | Seconds | Notes |
| --- | --- | --- |
| Swift | 2.3 | Statically linked observer, no container. |
| C++ | 1.6 | Native observer built with `-O2`. |
| Lua | 2.3 | Local `luajit` when present. |
| .NET | 3.6 | Run in its container. |
| Julia | 3.6 | Threaded observer, run in its container. |
| R | 5.5 | Run in its container. |
| Ruby | 8.4 | Run in its container; container start under load dominates. |
| PHP | 9.0 | Run in its container; container start under load dominates. |

These times were measured while the host was under load, and re-measurement on an idle host is
required before a change to a wrapper's runtime is accepted.

## Before you open a pull request

- Run the relevant engine's test suite (above) and make sure it is green.
- Run repo-wide hygiene: `pre-commit run --all-files` (formatting, SPDX headers,
  YAML/Markdown/shell, secret scanning).
- Per-language gates: `cargo fmt --check` + `cargo clippy`, `go vet` + `golangci-lint`,
  `npm run lint`, `ruff check` + `mypy`.
- Every eligible first-party source file must carry an SPDX `MIT OR Apache-2.0 OR MulanPSL-2.0` license header.
- Keep changes focused; describe **what** changed and **why** in the PR description.

## Licensing of contributions

Contributions intentionally submitted for inclusion in eligible first-party implementation
code, build and packaging tooling, GTS specifications, and frozen conformance test vectors
are accepted under **MIT OR Apache-2.0 OR MulanPSL-2.0**. Contributions to other documentation
retain that document's declared grant unless explicitly stated otherwise. The project CLA
separately governs permission for proprietary/commercial relicensing.

For context, contributions to **GMEOW tooling/code** elsewhere in the project (the
[`gmeow-ontology`](https://github.com/Blackcat-Informatics/gmeow-ontology) repository) are
accepted under **AGPL-3.0-only** and, under the project CLA, under terms that permit Blackcat
Informatics® Inc. to relicense them under separate proprietary/commercial terms. gmeow-gts is
the deliberately permissive, dependency-light engine layer, so it carries the permissive
`MIT OR Apache-2.0 OR MulanPSL-2.0` terms rather than AGPL.

By submitting a contribution you agree to its applicable grant described above. For the
dual-licensing reservation to extend to your contribution, you agree to license it to
Blackcat Informatics® Inc. under terms that permit relicensing, including under proprietary
terms.

Contributions are subject to the Blackcat Informatics® Inc.
[Individual Contributor License Agreement v2.0](https://gist.github.com/paudley/9dc0e45e79ad668b4c74b6c55a93e710).

Every pull request into `main` must pass CLA Assistant’s `license/cla` check.
This includes documentation changes and small fixes. If CLA Assistant asks
you to sign, follow the link on the pull request and sign in with GitHub.

Your signature covers contributions to Blackcat-Informatics repositories
whose contribution guides refer to this agreement when you submit your work.

Contributors are responsible for the provenance and licensing of everything they submit,
regardless of the tools, methods or assistance used in its creation.

See [`LICENSING.md`](./LICENSING.md) for the full licensing scheme.

## Releases

Package versions and the specification revision are independent. Keep installation snippets and
manifests in sync with `scripts/check-versions.sh`. For API deprecation, see
[governance §5.1](docs/GTS-GOVERNANCE.md#51-deprecation-policy).

## Conduct

Be respectful and constructive. Harassment and abuse are not tolerated.
