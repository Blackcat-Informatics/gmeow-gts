<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# GTS — Go engine

The [GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md) defines the current format. The Go implementation is one of **six interoperable full engines** (Rust, Python, Go, TypeScript, Smalltalk/Pharo, Kotlin/JVM) in the released family. The interoperability suite exercises all six `gts` binaries.

## Install

```bash
go install go.blackcatinformatics.ca/gts/cmd/gts@v1.0.0-rc.1
```

The module path is `go.blackcatinformatics.ca/gts`. Releases are tagged in the
`gmeow-gts` repository with the module subdirectory prefix, e.g. `go/v1.0.0`.

## Binary releases

Pre-built 1.0-line binaries for Linux, macOS, and Windows are published to GitHub Releases
when a `go/v*` tag is pushed. See the
[releases page](https://github.com/Blackcat-Informatics/gmeow-gts/releases).

## Build and test

```bash
cd go
go build ./...
go vet ./...
golangci-lint run ./...
go test ./...        # unit + conformance against ../vectors/
```

## Format and conformance

`gts from-nq` writes committed v2 RDF segments. `gts fold` reads supported v2 RDF
terms and emits N-Quads. `gts verify` checks v2 frame envelopes, links, decoded
payload integrity, offsets and locator claims, and each commit's count and root. It reports committed and
uncommitted ordinary frame counts for each segment. The wire reader resumes at
valid resync openers after framing loss and reports the skipped bytes.

RDF and archive semantics, index payload claims, parity checks and repair,
cross-segment lineage, and signature authentication require separate support.
The `--key` option is unavailable for v2 files.

Use `v2.ReadWhole(ctx, data, capacity, inputs)` for ordinary signature verification
and content-fold labelling under the two P7 work credits. A completed read returns
its `ReadResult` and the credits spent. A budget refusal or cancellation returns
a `*v2.ReadStopped` error, its preceding credit totals and an empty result.
`v2.Convert` shares one credit allowance across source labelling, compaction and
the independent whole read of the canonical candidate. `v2.ConvertReads` accepts
a repeatable source and compares both readings before admission.

For an input arriving in chunks, set `capacity.Access = v2.AccessForward` and
call `v2.NewForwardReader(ctx, capacity, inputs)`. Pass the returned history to
`Feed`. Use `FeedTo` to observe every successful boundary inside a chunk and
`Point(true, history)` to inspect a declared end. After a budget stop,
`history.Latest()` owns the last successful observation and `reader.Spent()`
reports completed debits, including work before the stop.

Every segment opener that the writers emit, a resync opener included, declares
registry 3. `v2.DefaultReadCapacity()` declares a registry 1 reader, which
reports `unsupported_registry_version` for such a segment. Read writer output
with `v2.ReaderCapacity()`.

Use `v2.NewStructuralSegmentWriter` for a segment with a structural index. Call
`AppendStructuralIndex` after the final commit and before offsets or a locator.
The writer derives type runs, graph ranges, the range root and pack members
from the ordinary frames. Call `Finish` to obtain the completed segment.
Offsets, a locator, `Finish` and `Resync` require the structural index first.
`Bytes` can snapshot an unfinished prefix.

Whole reads check all four structural claims. Forward reads check the count,
head and range root and deliver the other claims as unverified arrivals.
The forward interface accepts registry declarations 1 through 3. It returns
an error matching `errors.ErrUnsupported` for higher declarations, unsupported
profile claims, parity checks (R8 and R10) and registry 3 frame types other
than structural indexes, state pages and executables when declared by both
reader and segment. Earlier handovers remain available. A header profile receives `profile_not_checked`.
Forward stream-profile checks (R21) and snapshot-locator checks remain open.
The Go engine has no sparse read interface.

Use the [v2 reader requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P7.md) and the [v2 conformance corpus](https://github.com/Blackcat-Informatics/gmeow-gts/tree/main/vectors/v2) when implementing the current format.

## Composite signing

`v2.NewCompositeKey` uses hedged ML-DSA signing and obtains fresh randomness for
each signature. Use `v2.NewDeterministicCompositeKey` only when a caller
explicitly requires byte-reproducible vectors or controlled deterministic
signing. A hedged-signing failure never falls back to deterministic signing. The
hedging randomness comes from the Go runtime's CSPRNG; if the operating system's
randomness fails, the process terminates irrecoverably and no error is returned to
the caller (P6-30). A frame whose signing fails is not written.

## Operation inventory

Use `v2.InspectOperation` with an independently admitted release identifier,
an exact operation IRI, `DefaultReadCapacity()` with `RegistryVersion` set
to 3, and `DefaultFrozenLimits()`. Supply one clear segment ending in that
commit, with direct P4 blobs and P3 bindings. Inspect the returned descriptor
identifier, declared runtime, ABI, parameters, grants and limits. Check
`Available` on each asset separately. Missing code and unfamiliar runtimes
remain inspectable. The inspector never loads a VM, parses a guest program,
authorizes an invocation or checks the state schema for execution.

The `go-inspect-direct-1` meter charges input bytes before the independent
P7 read. In frame order it charges decoded descriptor bytes before parsing,
and decoded blob bytes, hash input and one P4 derivation before naming each
blob. It then charges each binding and the code, definition, schema and
layout references in order. A refused charge returns only meter data and
the error.

## Working state

Use `v2.RecoverState` and `v2.PublishState` on an existing working file.
Read the [storage, authority and recovery requirements](STATE.md) before
supplying a storage adapter or a private key.

## Published snapshots

The whole and forward readers judge the dedicated close of a P10
publication and report its pin. The [publication reading
design](SNAPSHOT.md) states the checks and where each outcome is reported.

## Frozen observations

Use `v2.VerifyFrozen` for direct P4 observations, optionally in one P8 sealed pack.
The [verification guide](FROZEN.md) describes the required independent
inputs, per-statement judgments, supported view and operation limits.

## License

See the repository’s [licensing terms](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/LICENSING.md) for the package and its documentation.
