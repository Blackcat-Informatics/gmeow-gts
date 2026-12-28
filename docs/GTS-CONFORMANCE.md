<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GTS v2 conformance handbook

The [specification](GTS-SPEC.md) defines the contract. Use this handbook to produce a
comparison another implementation can repeat. A passing sample describes only the sample.

## State the claim first

Record the six fields of [P7 §5](v2/P7.md#5-conformance) in order. Include the reader
generation choice, registry 3 implemented in full, ordered profile checks, complete
capacity, canonical writing claim and reference encoder availability. Identify the published specification revision and its corpus alongside
the claim. Registry 3 under [P2 §9](v2/P2.md#9-registry-3-and-profiles) includes all assignments in that revision and all
three accesses. A lower declared capacity changes where a reader refuses work.

Report projection, committed publication, derivation, query evidence and freshness separately
under P7 §5.2. Keep P12 assertions separate by operation under P7 §5.3 and
[P12 §8](v2/P12.md#8-claims). For example, a verifier can check an observation without
executing its program. Include independent results from two implementations for P12 claims.

Until signed publication, identify the exact specification commit and report comparisons without claiming conformance.
For registry version 3 include [unit substring selection](v2/P7.md#39b-unit-substring-selection).
Compare whole and forward checks, the occurrence, decision, index and signer, and
the target-body bytes read during selection. Require a verified exclusion with zero
such bytes. Compare exact scan offsets separately, including matches across joins.

For registry 3 compare [source selection](v2/P7.md#39c-source-occurrence-selection)
for every family, including signed omissions, residual postings and
both encodings. Compare collection probes with individual decisions.
For a [paged snapshot claim](v2/P10.md#87-paged-query-descriptors)
identify the supported kinds and revisions and test withheld pages,
shard mappings and equality with the unaccelerated solution bag.

## Select the inputs

1. Identify the specification commit and retain the matching [manifest](../vectors/v2/SHA256SUMS).
   Check each expanded file by SHA-256. The [packed inputs](../vectors/v2/PACKED.md) and
   [release archive](../vectors/v2/ABSENT.md) have separate retrieval instructions.
2. Find the suite index and case. Resolve local filenames against the suite. Apply
   the recorded cut, edit or supplied observations exactly. Keep the source unchanged.
3. Distinguish a complete recorded read, a derived operation judgment and a negative
   mutation. Read the case note before deciding which outputs to compare. A missing
   binary dependency leaves a case unrun. It cannot count as a pass.
4. Give both programs the same bytes, declaration, capacity, marks, key inputs, sealing
   inputs, profile inputs and simulated failure. Match the reference encoder setting.
   Retain the cancellation point when cancellation is part of a case.
5. Record what each program actually returned, including lengths and evidence sent beside
   the main result. Review the first difference against the normative section before
   proposing a fixture correction.

## Choose the comparison

| Operation | Compare at the same inputs | A useful counterexample |
|---|---|---|
| Whole | Encoded report, fold, L1 statistics and applicable profile records | Two reports agree but one omits a binding. |
| Forward | Stream point at the same exclusive boundary and end flag, plus ordered arrivals | A structural index reports a nonexistent content claim. |
| Sparse | Answer at the stated length and query, plus delivered items | A sealed range becomes an empty result. |
| Bundle | Nested order, qualified names, depths, child records and remaining capacities | A parsed key cache resets the child’s cryptographic allowance. |
| Stop | Budget resource and stage or the prescribed cancellation observation | An external process timeout is reported as a budget refusal. |
| Canonical writer | Reopened structure and labelling. Compare exact bytes only under the applicable encoder claim. | Two valid hedged signatures differ. |
| Snapshot | Binding, physical extents where specified, rows, multiplicity, evidence and bounds | A partial scan becomes an exact zero. |
| State | Selected image, decisions, affected bytes, post-crash status and effect count | A cached decision is treated as durable. |

[P7-10](v2/P7.md) governs comparison. Preserve typed values where no encoding is specified.
For a read stopped by the host outside P7, record the host failure separately.
Never turn an out-of-memory termination into a format finding.

## Compare recorded results

The [suite index](v2/SUITE.json) binds the expanded manifest,
counts by part and one witness per part, including L1 under P3. The full
inventory contains 5,034 jobs across 2,204 descriptions. Three supporting
documents supply authority and recipient materials and Unicode data.
They contribute no passes. Examples and proposal directories have separate
manifests. Use the same checkout for the specification, suite and adapter inputs.

The inventory includes historical comparisons. Classify a recorded read by
its reader declaration under [P2 §3](v2/P2.md#3-registry-versions). A read
declaring 3 belongs to the current comparison even if its input contains
only version 1 segments. Keep reads declaring 1 or 2 in a separate historical
report. Never ask a current engine to reproduce a lower reader declaration.

Use `--scope current` for the 4,397 jobs without an earlier reader requirement,
including operations independent of a reader declaration. Use `--scope historical`
to inspect the 637 historical controls. The default `all` includes both for auditing
the inventory. A job stays together with its delivery points, nested reads and
other outputs. A historical declaration in any required reading keeps the whole
job historical. A file header alone never selects the comparison scope.
The scope is a property of the job, never an engine setting.

Report gaps by part. For example, every PF-container job requires a historical
reader. A successful current comparison supplies no PF-container evidence.

For each historical case identify the corresponding registry 3 run on the
same bytes with the same capacity, keys, marks, profile checks and access.
Compare the full observation including nested results, delivery points and
companion outputs. Record a missing counterpart as a coverage gap. Neither
a historical match nor a full inventory check closes that gap.

Run the [checker](../scripts/check_v2_conformance.py) from the repository
root with Python 3.11 or later and the `zstd` command. Follow the
[archive instructions](../vectors/v2/ABSENT.md) to download and authenticate
the archive. Extract it under `.stage/expanded` so that the directory
contains `vectors/v2`. Omit `--inputs` if the expanded files are already
in the checkout.

```sh
python3 scripts/check_v2_conformance.py --verify --inputs .stage/expanded
python3 scripts/check_v2_conformance.py --scope current --list > .stage/jobs.jsonl
python3 scripts/check_v2_conformance.py --input 'P11/negative.json#0' > .stage/negative.gts
```

The first command checks every expanded SHA-256, nested manifest in the
inventory and derived input. The second lists current jobs. The third
shows how to obtain one job's primary bytes. Run an adapter for the engine
under test on the selected jobs. Use the part indexes for the operation,
parameters, caller grants, limits, mutations and order of events. Record
the engine revision and implementation claim alongside the observations.
Then run the comparison, which repeats input verification.

```sh
python3 scripts/check_v2_conformance.py --scope current --compare .stage/observed.jsonl --inputs .stage/expanded
```

For a focused run add the same `--entry P7/read__sealed-snapshot.json`
to listing and comparison. This limits verification to the selected
description, file references and shared material for the relevant operation
suite. Only the unfiltered run authenticates the entire corpus.
The default command inventories the suite without requiring the archive.
The repository contract job and `just check-v2-conformance` exercise
selection, comparison and rejection using stored controls. CI also checks
the expanded corpus. These checks provide no engine result.

### Job and observation format

Each line is one UTF-8 JSON object. Parse integers without rounding.
Inputs and observed outputs use the case's representation. Keep the order
of arrays, including repeated stream points. Use lowercase hexadecimal for
encoded records.

| Job field | How to run it |
|---|---|
| `id` | Split at the last `#`. Open that path under `vectors/v2`. A numeric suffix selects a zero-based row in `cases`. A trailing access selects a separate run. For grouped cases use the group and row below. |
| `scope` | Run `current` jobs against the implementation. Keep `historical` controls in their own report. |
| `suite_sha256` | Pin the raw [manifest](../vectors/v2/SHA256SUMS) with SHA-256. |
| `input_file`, `input_sha256` | Expand the named source, apply any recipe and measure the SHA-256 of the resulting bytes. Where the description supplies the operation instead of a single file, hash the description itself. |
| `references` | Resolve these additional paths from the corpus root. Use output files only for comparison. Load shared material and nested inputs from the suite index. |
| `recipe` | Concatenate half-open byte slices in order, append hex bytes or the replacement carrier, overwrite each patch at its byte offset in order and truncate to the given length. Apply only supplied steps. |
| `access` | Use the stated access, recover the implicit declaration from the encoded `record`, or run the named `operation` according to the [corpus instructions](../vectors/v2/README.md). |
| `fields` | Produce all named observations. For example, compare the ordered ranges and charge alongside a sparse answer. |

Return exactly `id`, `suite_sha256`, the measured `input_sha256` and the
fields named by the job at the top level. The minimal P7 case returns
those identifiers, `read_result` and `result` with the same bytes under `result_hex`. For generated files return the
SHA-256 of the actual expanded bytes under the file field with `_file`
replaced by `_sha256`. For compaction return `compaction_outcome` from
the operation. For a P9 delegated read, also run the implementation's
first-generation reader independently on the same bytes. Return its
encoded bytes as `first_generation_result`. The checker compares the
enclosing record with these bytes embedded unchanged under P9-3.

### Working state comparisons

Use the [P12 index](../vectors/v2/P12/INDEX.md) for grants, metering and checks.
For handoff, read the primary source and the referenced successor independently.
The suffix `pair` uses the unmodified inputs. A `controls/i` suffix applies edit
`i` to a fresh pair. A source witness cannot make the successor current.

For state evidence, a numeric row selects the publication, boundary or control
at that position. The `proofs/i` and `incremental/i` suffixes select page proofs
and tree updates. The latter use the initial and first published states. For
interrupted writes, hash the actual output and compare the recovered state.
Treat a receipt as input to verification and compare its computed pin.

### Grouped operations

The [field map](../scripts/v2_cases.py) gives the result names for each
form. For positional rows the output fields correspond in order to the
last columns of the row. For example, `derivations/0` returns `integrity`,
`derivation` and `reason` from the first authority derivation.

| Description | Selection and observation |
|---|---|
| P8 recipient | Select a source, output candidate, private query, visibility reuse or cache row. Apply the key and release policy tables. |
| P10 authority and budget | Select a row within the named authority group in `cases`. For the budget table use `columns` and return the last five values. |
| P10 descriptor witnesses | Select the named group and row. Row zero identifies each single entries or postings object. |
| P10 native layout | Use the certification, query or lookup row. For `graph_scoped` use its nested queries. Return the observed lookup fields inside `lookup_result`. For `layout` return the named layout structures. |
| P10 shards | Compare each scenario separately. For `inventory` include the join's `projected_rows` alongside the named inventories and blank queries. |
| P10 publication | Use each discovery key as its own result field. For locator suffixes run both accesses. |
| P11 | Check successful certification, including `valid` set to true and the named facts. For a negative case apply its source and mutations before reporting `expect` from the observed judgment. |

### What a match establishes

Row order is free. Missing or different observations exit 1. Invalid
reports, repeated or unknown identifiers, an empty selection and unreadable
suite data exit 2. Only a complete match exits 0 in comparison mode.
Record unsupported, failed and unrun operations separately and omit their
observations so the comparison fails. Never substitute an expected value.

The checker compares submitted observations. It cannot attest which bytes
an engine consumed. A full match covers every recorded assertion, including
partial operation judgments. Keep independent evidence for unrecorded
deliveries, writer behavior, implementation claims and application decisions.
A final forward record alone establishes no intermediate arrival.

## Compare one change at a time

| Shared cases | Difference to isolate | Expected boundary |
|---|---|---|
| [Wire depth](../vectors/v2/P1/nesting-wire.json) and [payload depth](../vectors/v2/P1/nesting-payload.json) | Compare `array-1025-refused-with-tail` with `plain-1025-refused`. | The wire refusal gives `not_read` and an absent file digest. The payload refusal affects one frame. The file can still end at a valid commit and have a digest for a partial fold. Check `left_out` before comparing content. |
| [Trusted](../vectors/v2/P6/auth-commit-valid.json) and [untrusted](../vectors/v2/P6/auth-untrusted.json) | Keep the public key available and change trust. | Both signatures verify. Only the trusted case ends at an authenticated commit. |
| [Signature floor](../vectors/v2/P7/admission.json) | Replace algorithm 0 with 1 at the indicated byte under a newer header. | Both codes are below 2. Report the malformed field and produce no signature result for it. |
| [Sealed snapshot](../vectors/v2/P7/read__sealed-snapshot.json) | Keep the publication fixed. Vary the segment key. Use the historical version 2 records only for comparison. | Without the key, three frames remain unopened. With the key, a version 3 reader folds all three outer frames. Version 2 stops the fold at the first unknown critical inner type after checking its payload. |

For the snapshot comparison, inspect the generic P7 result before requesting any P10
operation. The version 2 keyed read leaves four frames out of the fold.
The three sealed frames and the subsequent commit are opaque. R13 still verifies
the commit, so the file ends at a valid commit. Both keyless reads leave three
frames out. The version 3 keyed read leaves none out. All four reads have the
same empty content digest. A successful query through a separate interface cannot establish the generic
reader's fold states or visibility counts.

## Example of a failed comparison

In [bundle-read-order](../vectors/v2/PF-bundle/work.json), start with 1,914 labelling
units. The outer file uses 1,230. Child capacities are 684, 660 and 24.
The last child spends the remaining 24. With 1,913 units the final debit fails.
The expected stop is `[1,0,4]`. Compare the child diagnostic outside the stop value.
Return no outer or nested result on that path.

If the first child instead starts with 1,914, examine the transition from outer closing
to child entry. If only the second child differs, compare the first child's debits.
If the capacities agree but the result differs, compare the serialized field order,
integer widths and nested names before interpreting the fold.

## Publish reproducible evidence

Use the [record forms](companion/records.md) and [evidence register](v2/GUIDE-adoption.md#3-the-evidence-register).
Include checked, failed, unsupported and unrun counts separately. Name the dependencies
shared by the compared programs. Distinguish direct tests from results inherited through
a wrapper. Publish the smallest distributable reproduction with public test keys.
Use the [private disclosure process](../SECURITY.md) for sensitive findings.
