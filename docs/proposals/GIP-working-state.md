<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Working state, executable descriptions and frozen observations

**Decision** Accepted for the generation 2 specification, registry version 3.

This core proposal joins three operations on the same release. A field update
changes bytes in a bounded working area. An authorized invocation can request
such an update. An observation preserves one generation for later verification.
[P12](../v2/P12.md) defines the records, failure outcomes and separate claims.
[P1](../v2/P1.md) and [P2](../v2/P2.md) assign the two carriers. Neither
introduces a signature preimage, profile code or new kind of P3 referent.

## State pages

An append log retains every edit and grows with the number of writes. A sidecar
requires a second object and an atomic association with its release. Two slots
per coordinate and two decisions bound recovery work and preserve one
complete selection during a write. A bitmap costs at most 512 bytes per
decision. Replacing only changed pages avoids rewriting an entire image
for one bit. Validation still reads every selected page. A separate flush
and verification prevents an uncertain retry from acknowledging cached bytes.
Transparent pages leave ordinary identifiers and [P5](../v2/P5.md) coverage
stable. Generic readers cannot attest the current values from that coverage.

An attacker can replace clear values, suppress a decision or replay an older
file. Private slots bind their coordinates and definition and reserve space
for padding and authentication. Fresh per-write randomness separates retries
after a crash. The host protects counters, keys and locks independently. File
length, page geometry and access patterns remain observable. A separate
witness is necessary to establish freshness. An exact-byte certification
precludes an in-place update within its prefix.

## Execution and evidence

An ordinary descriptor binds one release operation to its contract without
duplicating the program. An implicit ABI would leave units and rights to
host conventions. Inspection is inert. Explicit Wasm and Lua invocations
have separate claims, a bounded transaction and no ambient authority. A
signature on mutable bytes would cease to verify after an edit. A direct
signature on a statement about a frozen image retains the exact scope,
purpose, audience, policy and outcome. The verifier checks the grant independently. These
operations require no header profile or change to an existing profile.

## Compatibility and qualification

Older readers apply the unknown noncritical frame rules. A transparent page
is outside the fold. An opaque ordinary descriptor can make a commit's
state unavailable. Read revision 1 pages using their whole-bank directory. Write revision 2
only. A revision 1 validation statement lacks the required signed purpose
and audience. Preserve it for historical signature checks. Initialize
a new working segment from a pinned image and migrate through a frozen
manifest whenever the definition changes. Preserve original signed bytes
through export.

Use the [operation cases](../../vectors/v2/P12/INDEX.md) for reader outcomes,
bit isolation, interrupted writes, resource exhaustion, confidential updates,
guest refusal and historical verification. Qualify whole, forward and sparse
behavior across maintained engines. Before an implementation claim require
expert security review, measured storage and recovery costs, and independent
results under [P7](../v2/P7.md) and P12 §8 for the exact specification and
corpus revision. Report runtime builds and both guest results for execution.
The allocation conveys no package capability or release qualification.
