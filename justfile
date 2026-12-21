# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Developer shortcuts across the six engines and eight language wrappers. Run `just` to list recipes.
# Requires the per-engine toolchains: cargo, go, node/npm, uv, Gradle/JDK, and Docker.

set shell := ["bash", "-cu"]

# List available recipes.
default:
    @just --list

# --- tests ----------------------------------------------------------------- #

# Run every merge-gated engine's test suite. The Smalltalk suite is run by hand:
# `just test-smalltalk`, before a merge that touches smalltalk/ or the vectors.
test: test-rust test-go test-ts test-py test-kotlin

test-rust: census-receipt
    duckdb --version
    cd rust && cargo test --workspace --locked
    cd rust && cargo test --workspace --all-features --locked

# Run the checks and behavioral tests for a merge, in order.
merge-check: check contracts test test-wrappers check-engine-matrix sealed-ab-second-reader interop

# Exercise every C ABI wrapper with the same smoke cases as the Linux job.
test-wrappers:
    #!/usr/bin/env bash
    set -euo pipefail
    for wrapper in cpp dotnet julia lua php r ruby swift; do
        bash "$wrapper/scripts/smoke.sh"
    done

# Leaves out the jobs that are costly unoptimized; the compactions must match their listed digests.
# Run the shared v2 vectors through every C ABI wrapper and compare each job with the Rust C ABI.
test-wrappers-v2:
    cd python && uv run python ../scripts/check_wrapper_v2.py "{{justfile_directory()}}/.stage/wrappers-v2"

# Write the sealed A/B fixture with the Rust reader, then read it with the Python engine and
# compare each sealed frame's outcome with the Rust reader's.
sealed-ab-second-reader:
    cd rust && cargo test --locked --test v2_sealed_ab -- --ignored write_sealed_ab_fixture
    cd python && uv run python scripts/check_sealed_ab.py "{{justfile_directory()}}/.stage/sealed-ab"

# Regenerate docs/GTS-ENGINE-MATRIX.md from every observer the gate can run, and fail when it
# differs from the committed table. It runs the wrapper comparison of test-wrappers-v2 over the
# same jobs, so this recipe replaces test-wrappers-v2 in the merge gate.
check-engine-matrix:
    cd python && uv run python ../scripts/regenerate_engine_matrix.py --check "{{justfile_directory()}}/.stage/engine-matrix"

# Write the regenerated table over the committed one.
engine-matrix:
    cd python && uv run python ../scripts/regenerate_engine_matrix.py "{{justfile_directory()}}/.stage/engine-matrix"

# The same comparison over every job, the costly ones included; run by hand.
test-wrappers-v2-all:
    cd python && uv run python ../scripts/check_wrapper_v2.py --all "{{justfile_directory()}}/.stage/wrappers-v2-all"

# Run all repository hygiene and Rust static checks.
check: check-files clippy-all bench-build census workplan audit-rust

# Run the commit checks on the staged files.
precommit: installed-hook
    pre-commit run

[private]
installed-hook:
    #!/usr/bin/env bash
    set -eu
    hook="$(git rev-parse --path-format=absolute --git-path hooks/pre-commit)"
    if [[ ! -f "$hook" || ! -x "$hook" ]] || ! grep -Fq 'hook-impl --config=.pre-commit-config.yaml --hook-type=pre-commit' "$hook"; then
        echo 'Install the repository commit hook with pre-commit install.' >&2
        exit 1
    fi

[private]
check-files: installed-hook
    pre-commit run --all-files

# Compile the streaming sink benchmark used by the reader memory measurement.
bench-build:
    cargo build --locked --manifest-path rust/Cargo.toml --example streaming_sink_bench

# Audit the committed dependency graph of each Rust workspace.
audit-rust:
    cargo audit --file rust/Cargo.lock
    cargo audit --file rust/fuzz/Cargo.lock

# Declared Rust gate: format, lint, test and dependency bans for the whole
# workspace, under the locked graph. CI runs the feature lanes separately.
check-rust:
    cd rust && cargo fmt --check
    just clippy-all
    just census-receipt
    cd rust && cargo test --workspace --locked
    scripts/rust-deny.sh

# Capture the production Clippy receipt that the census test reads. The capture is
# native Linux only; other platforms skip it and the receipt cases do not compile.
[linux]
census-receipt:
    scripts/rust-census.sh

[macos]
census-receipt:
    @echo "census receipt: native Linux only, not captured"

[windows]
census-receipt:
    @echo "census receipt: native Linux only, not captured"

# Census gate: capture the production Clippy receipt, then check the helper ledger
# and debt record. Not in the commit hook; the workspace test also runs the census
# test, so `check-rust` captures the receipt first.
census: census-receipt
    cargo raf-census --workspace "{{justfile_directory()}}/rust" check --lint-evidence "{{justfile_directory()}}/.stage/census/production.ttl"
    cd rust && cargo test --locked --test census
    RAF_CENSUS_LINT_EVIDENCE="{{justfile_directory()}}/.stage/census/production.ttl" cargo raf-census --workspace "{{justfile_directory()}}/rust" debt --write
    git diff --exit-code -- rust/census-debt.ttl

# Workplan gate: capability documents and changes in progress against the sources, and
# the debt record of their orphan lines. Not in the commit hook; `check-rust` runs it.
workplan:
    cargo raf-workplan --root "{{justfile_directory()}}" debt --write
    git diff --exit-code -- work/debt/default.md
    cargo raf-workplan --root "{{justfile_directory()}}" check

test-go:
    cd go && CGO_ENABLED=0 go test ./...

test-ts:
    cd ts && npm ci && npm test

test-py:
    cd python && uv sync --extra rdf && uv run pytest

# Gradle runs in the image that CI uses, so the host needs Docker and no Gradle install.
test-kotlin: absent-inputs
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GRADLE_USER_HOME=/tmp/gradle -e GTS_V2_ABSENT_INPUTS=/workspace/.stage/profile-inputs -v "{{justfile_directory()}}:/workspace" -w /workspace/kotlin gradle:jdk21 gradle test --no-daemon

# The profile inputs that vectors/v2/ABSENT.md lists, fetched and verified as CI does.
absent-inputs:
    #!/usr/bin/env bash
    set -euo pipefail
    target=.stage/profile-inputs
    if [ -d "$target/vectors/v2/PF-dist" ] && [ -d "$target/vectors/v2/PF-stream" ]; then exit 0; fi
    archive=.stage/gts-v2-corpus-absent-inputs.tar.zst
    curl --fail --location --retry 3 --retry-all-errors --output "$archive" \
      https://github.com/Blackcat-Informatics/gmeow-gts/releases/download/corpus-v2-inputs-2/gts-v2-corpus-absent-inputs.tar.zst
    echo "1dcae001e4d8fe6d68223d2c015b1b531f2ae7eb28644fcfa546f1b997ae6250  $archive" | sha256sum --check
    mkdir -p "$target"
    zstd -dc --long=27 "$archive" | tar -xC "$target" --wildcards 'vectors/v2/PF-dist/*' 'vectors/v2/PF-stream/*'

test-smalltalk:
    #!/usr/bin/env bash
    set -eu
    eval "$(scripts/zstd-reference.sh | sed 's/^/export /')"
    image="$(docker build --quiet --build-context "zstdref=${GTS_ZSTD_PREFIX}" smalltalk)"
    docker run --rm -v "{{justfile_directory()}}:/workspace" --entrypoint /bin/sh "$image" /workspace/smalltalk/scripts/run-tests.sh

# --- lint / format --------------------------------------------------------- #

# Run every engine's lint + the repo-wide pre-commit hooks.
lint: check-quality-budget go-lint py-mypy
    cd rust && cargo fmt --check
    just clippy-all
    cd ts && npm run lint
    cd python && uv run ruff check .
    cd kotlin && gradle detekt
    pre-commit run --all-files

# Production Rust lints on library and binary targets: the census lint command,
# also run by the commit hook.
clippy:
    scripts/rust-clippy.sh

# Rust lints on every target of the workspace and of the nested fuzz workspace,
# both under their locked graphs.
clippy-all:
    cd rust && cargo clippy --workspace --all-targets --locked -- -D warnings
    cd rust/fuzz && cargo clippy --all-targets --locked -- -D warnings

# Fail if production-code quality budgets regress.
check-quality-budget:
    python scripts/check_quality_budget.py

# Lint the Go engine: vet and golangci-lint.
go-lint:
    cd go && go vet ./... && golangci-lint run ./...

# Type-check the Python engine with mypy.
py-mypy:
    cd python && uv run mypy

# Run the repository contract scripts that CI's "Repository contracts" step runs.
contracts:
    python scripts/check_cli_parity.py
    python scripts/check_api_parity.py
    python scripts/check_advanced_contract.py
    python scripts/check_ecosystem_contract.py
    python scripts/check_rust_wasm_dependency_audit.py
    python scripts/check_security_contract.py
    python scripts/check_crypto_deferrals.py
    python scripts/check_quality_budget.py
    python scripts/check_vector_manifest.py
    python scripts/check_vector_manifest.py --self-test
    python scripts/check_v2_conformance.py
    python scripts/test_v2_conformance.py

# Auto-format every engine.
fmt:
    cd rust && cargo fmt
    cd go && gofmt -w .
    cd ts && npm run format
    cd python && uv run ruff format . && uv run ruff check --fix .

# --- conformance & interop ------------------------------------------------- #

# Regenerate the frozen conformance corpus from the Python reference.
gen-vectors:
    cd python && uv run python scripts/gen_vectors.py

# Fail if the committed corpus is not reproducible from the reference.
check-vectors: gen-vectors
    git diff --exit-code vectors

# Fail if vector manifest metadata or validator self-tests drift.
check-vector-manifest:
    python scripts/check_vector_manifest.py --self-test

# Inventory v2 records and exercise comparison failures without invoking an engine.
check-v2-conformance:
    python3 scripts/check_v2_conformance.py
    python3 scripts/test_v2_conformance.py

# Fail if the CLI parity contract drifts from implementation or README docs.
check-cli-parity:
    python scripts/check_cli_parity.py

# Fail if the API parity declaration drifts from implementation or docs.
check-api-parity:
    python scripts/check_api_parity.py

# Fail if deferred advanced verbs become public without being tiered.
check-advanced-contract:
    python scripts/check_advanced_contract.py

# Fail if ecosystem integration docs drift from current APIs and deferrals.
check-ecosystem-contract:
    python scripts/check_ecosystem_contract.py

# Fail if security/trust policy docs drift from current APIs and deferrals.
check-security-contract:
    python scripts/check_security_contract.py

# Fail if deferred multi-recipient COSE/ECDH policy and descriptors drift.
check-crypto-deferrals:
    python scripts/check_crypto_deferrals.py

# Fail if localized docs drift from source metadata and protected literals.
check-i18n:
    python scripts/check_i18n_docs.py

# Live cross-engine interoperability check (each engine reads every other's output).
interop:
    bash scripts/interop.sh

# Run the release benchmark suite and write JSON/Markdown reports under dist/benchmarks/.
bench-release engines="rust,python,go,ts,smalltalk,kotlin" iterations="3":
    python scripts/bench_release_suite.py --engines "{{engines}}" --iterations "{{iterations}}"

# Verify package version metadata and versioned documentation snippets.
check-versions:
    bash scripts/check-versions.sh

# Verify a published release family from public registries and attestations.
verify-release version visual_hashing_version extra_args="":
    python scripts/verify_release.py --version "{{version}}" --visual-hashing-version "{{visual_hashing_version}}" {{extra_args}}

# Verify core release artifacts plus C ABI wrapper ecosystem package surfaces.
verify-wrapper-release version visual_hashing_version extra_args="":
    python scripts/verify_release.py --version "{{version}}" --visual-hashing-version "{{visual_hashing_version}}" --include-wrapper-packages {{extra_args}}

# Write a deterministic release verification plan without live registry access.
verify-release-dry-run version visual_hashing_version extra_args="":
    python scripts/verify_release.py --version "{{version}}" --visual-hashing-version "{{visual_hashing_version}}" --dry-run {{extra_args}}

# Write a deterministic wrapper-aware release verification plan.
verify-wrapper-release-dry-run version visual_hashing_version extra_args="":
    python scripts/verify_release.py --version "{{version}}" --visual-hashing-version "{{visual_hashing_version}}" --include-wrapper-packages --dry-run {{extra_args}}

# --- fuzzing --------------------------------------------------------------- #

# Fuzz the Rust reader (needs nightly + cargo-fuzz). Pass a duration, e.g. `just fuzz-rust 300`.
fuzz-rust seconds="60":
    cd rust && cargo +nightly fuzz run read -- -max_total_time={{seconds}}

# Fuzz the Go reader. Pass a duration, e.g. `just fuzz-go 5m`.
fuzz-go duration="60s":
    cd go && CGO_ENABLED=0 go test -run='^$' -fuzz=FuzzRead -fuzztime={{duration}} ./reader

# Run the Python property suite. Pass examples, e.g. `just property-py 300`.
property-py examples="40":
    cd python && GTS_PROPERTY_EXAMPLES={{examples}} uv run pytest tests/test_properties.py

# Run the TypeScript property suite. Pass runs and seed, e.g. `just property-ts 500 20260623`.
property-ts runs="50" seed="20260623":
    cd ts && GTS_PROPERTY_RUNS={{runs}} GTS_PROPERTY_SEED={{seed}} npm run test:property

# --- supply chain ---------------------------------------------------------- #

# Scan every lockfile for known vulnerabilities (needs osv-scanner).
audit:
    osv-scanner scan source --recursive .

# --- wasm ------------------------------------------------------------------ #

# Build the Rust library for wasm32 (backs the "wasm-friendly" claim).
wasm:
    rustup target add wasm32-unknown-unknown
    cd rust && cargo build --locked --lib --target wasm32-unknown-unknown
