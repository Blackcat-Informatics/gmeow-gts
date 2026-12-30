<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Publish registry version 3 with generation 2

**Decision status** — `accepted`. This decision fixes the registry boundary for
conformance claims in document version 2.0 under [governance](../GTS-GOVERNANCE.md).

## Registry assignments

Use exactly the [P2 §9b assignments](../v2/P2.md#9b-registry-version-3) and
their §9a log with generation 2, including the [unit substring index](GIP-string-index.md)
and the six [source index families](GIP-source-index.md).
Complete the substring review and [filter comparison](GIP-query-acceleration.md#filter-comparison-before-publication)
before publication. Review all source postings, covered intervals and
reader plans. P10-local descriptors have a separate capability claim. Preserve all earlier codes, labels and meanings.
Apply [P7 §5](../v2/P7.md#5-conformance) in full to registry 3. Snapshot evidence and working state
operations remain separate claims. Each publication fixes the complete set of assignments for that revision.

Only an accepted proposal can reopen registry 3. Close it in the same change. Allocate codes in landing
order, resolve any collision in the later change and update the tables, references, log and affected cases
together. Preserve existing assignments and log entries. Each addition, withdrawal or retirement becomes
binding on publication of the first specification revision containing its log entry. Identify the revision
and corpus with the claim so that independent implementations compare the same contract.

## Implementation target and output

Use registry 3 for the complete implementation claim and every new opener under
[P2-15](../v2/P2.md#3-registry-versions). Selecting a minimum version per segment
would give equivalent writer calls different compatibility and canonical targets.
One fixed opener also lets a streaming writer choose storage without anticipating
later frames. Keep assignment introduction versions for checking historical inputs.
Preserve each historical prefix when appending. New canonical files, compactions
and conversions use 3 even for an empty fold. Recompute all dependent identifiers,
roots, signatures, proofs and seals. Never transfer an exact-byte claim across that
change. No change to the hash functions, preimage grammar or header shape is needed.

Compare historical canonical input against its original construction. Test a mixed
append, ordinary and resync openers, clear and sealed output, conversion, canonical
idempotence and a future header. Compare all recorded reader results under registry
3 and separate historical comparisons from the current conformance schedule.
Only claim conformance against a published revision after qualification. Remove obsolete registry settings from
unreleased interfaces and follow the governance policy for released APIs.

## Reader decisions at the version boundary

Use the [cross-part controls](../../vectors/v2/P7/admission.json) alongside the
[complete read examples](../GTS-CONFORMANCE.md#compare-one-change-at-a-time).

- Apply registry lower bounds before handling unknown codes. Algorithms 0 and 1
  fail the P6 field check even under a newer header. Keep the original P2 assignments.
- Apply the P1 nesting limit by reader version. A wire refusal ends the read.
  A decoded payload refusal leaves the remaining framing available.
- For the [sealed snapshot](GIP-snapshot-recipient.md), apply P8 §§6.6–6.8 and 7.2.
  Reject a known snapshot under a version 2 header and reject reference storage
  inside a seal. A reader recognizing the snapshot rejects compression before
  decoding. A reader encountering an unknown inner type under a newer header
  checks the payload before stopping the fold. A successful opening contributes
  no snapshot authority.
- Distinguish P6 coverage of ordinary frames from P11 certification of the exact
  byte prefix. Preserve the access restrictions and claimed profile check counts
  of P7 §§3.7 and 6.

These judgments use existing findings and change no preimage, cipher, wire layout
or profile number. Compare generic reader results independently of higher-level
operations. Require security review of admission and failure precedence alongside
the key access and disclosure checks.

## Compatibility and review

Assignments keep their values. New output can differ from earlier drafts. The two query index proposals add optional
frames, mandatory reader support and shared corpus cases. Existing files require no conversion. Retain the archived
reader contract for draft files with standalone Ed25519. Recheck the X-Wing publication
record at release under P2 §9. Closure grants no trust in a signer, a snapshot, a
runtime or an external standard.

For each of Rust, Python, Go, TypeScript, Kotlin and Smalltalk, compare the declared
reader version and capacities against the [corpus](../../vectors/v2/README.md).
Exercise version boundaries for P1 references, nesting, P5 indexes, substring probes, source selection and summaries,
P8 sealed snapshots and the P10 through P12 carriers. Compare all three accesses
where applicable. Keep older-reader outcomes and check unsupported values under
P2 §7. Only an implementation meeting all P7 prerequisites can claim
version 3.
