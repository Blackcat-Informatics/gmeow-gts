<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GTS v2 conformance handbook

The [specification](GTS-SPEC.md) defines the contract. Use this handbook to produce a
comparison another implementation can repeat. A passing sample describes only the sample.

## State the claim first

Record the six fields of [P7 §5](v2/P7.md#5-conformance) in order. Include the reader
generation choice, highest registry implemented in full, ordered profile checks, complete
capacity, canonical writing claim and reference encoder availability. Choose a published registry
version under [P2 §9](v2/P2.md#9-registry-version-2-and-profiles). A registry claim includes all earlier assignments and all
three accesses. A lower declared capacity changes where a reader refuses work.

Report projection, committed publication, derivation, query evidence and freshness separately
under P7 §5.2. Keep P12 assertions separate by operation under P7 §5.3 and
[P12 §8](v2/P12.md#8-claims). For example, a verifier can check an observation without
executing its program. Include independent results from two implementations for P12 claims.

Before publication, identify the exact review commit and report comparisons without claiming conformance.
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

## Compare one change at a time

| Shared cases | Difference to isolate | Expected boundary |
|---|---|---|
| [Wire depth](../vectors/v2/P1/nesting-wire.json) and [payload depth](../vectors/v2/P1/nesting-payload.json) | Compare `array-1025-refused-with-tail` with `plain-1025-refused`. | The wire refusal gives `not_read` and an absent file digest. The payload refusal affects one frame. The file can still end at a valid commit and have a digest for a partial fold. Check `left_out` before comparing content. |
| [Trusted](../vectors/v2/P6/auth-commit-valid.json) and [untrusted](../vectors/v2/P6/auth-untrusted.json) | Keep the public key available and change trust. | Both signatures verify. Only the trusted case ends at an authenticated commit. |
| [Signature floor](../vectors/v2/P7/admission.json) | Replace algorithm 0 with 1 at the indicated byte under a newer header. | Both codes are below 2. Report the malformed field and produce no signature result for it. |
| [Sealed snapshot](../vectors/v2/P7/admission.json) | Keep the publication fixed. Vary the segment key and reader registry. | Without the key, three frames remain unopened. With the key, a version 3 reader folds all three outer frames. Version 2 stops the fold at the first unknown critical inner type after checking its payload. |

For the snapshot comparison, inspect the generic P7 result before requesting any P10
operation. A successful query through a separate interface cannot establish the generic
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
