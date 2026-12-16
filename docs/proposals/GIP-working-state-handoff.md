<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Verifying a checkpoint and handoff between two working files

**Decision status** — `proposed`. This proposal adds a worked conformance case for
[P12 §§2–4, 7–8](../v2/P12.md) and [P7 §5.3](../v2/P7.md#53-working-state-and-observation-assertions).
It defines no new wire value,
profile, reader requirement or implementation claim.

A host can grow immutable history and retain private state at one pathname by preparing a
second file. A valid old image can be stale, and two valid files can be independent instances.
A verifier needs evidence for the relationship as well as each file. Keeping a separate log
is also possible. Appending through a writable terminal segment would violate P12-4.

## Verification procedure

Apply [P12 §10](../v2/P12.md#10-checkpoint-and-handoff) to the following pair.
Use the same rules for the control cases and report the first failed check.

## Worked pair

Use these logical inputs for [FX-113](../v2/FIXTURES.md#fx-113-checkpoint-and-handoff).
The [byte fixtures and oracle](../../vectors/v2/P12/working-state-handoff/INDEX.md)
fix one physical packing. Other packings require independently admitted pins.
Use private protection, synthetic keys and fresh distinct salts throughout. Set A to 32
octets `41` in hexadecimal and B to 32 octets `42`. Use the public synthetic key of
the [P12 suite](../../vectors/v2/P12/INDEX.md) under separate grants for the
embedded observation and for the two publisher signatures. Independently
admit the two releases and their synthetic publisher. For a byte string `x`, write `U(x)`
for the P4 unit digest, and `pin(x)` for `[[1,U(x)], length(x)]`.

The pending signed record R is [the signed carrier](../../vectors/v2/P12/validation.gts) sha256:87fe4f798c95a967b1e866e23ed42937033d8b96938bfac6822f33fae0bea074.
It has 5832 bytes. Verify the embedded signature under its original grant. Use `pin(R)` as
the external record identity. The signed observation's own freshness is independent of A.
The draft D consists of the five ASCII bytes `proposed`.

| property | source | candidate |
|---|---|---|
| instance, epoch, selected generation | A, 7, 14 | A, 8, 0 |
| field 1, record | `bytes`, width 46656 bits | `object`, width 256 bits |
| field 2, draft | `bytes`, width 40 bits | `bytes`, width 40 bits |
| single page, in field order | R followed by D, 5837 bytes | U(R) followed by D, 37 bytes |
| image unit digest | `58e281dbf453a6455f9717cd526382efa494fb8957b9bcedeedeba2da49e893b` | `5dad5cb3cfbc87256104e29e6a0b10ecbcd6302212e06d80096dcbdb7dcd03dc` |
| data slot, decision slot | 5968 bytes, 336 bytes | 336 bytes, 336 bytes |

Both fields are required single values, unit `one`, stride equal to width, packed from
bit zero without gaps. Admit the epoch 7 definition against its epoch 6 predecessor
and migration pins. Start epoch 7 with R and five zero bytes. Set field 2 to D in the
first transaction. Publish thirteen more decisions with the same value, distinct
nonzero invocation identifiers and consecutive expected generations. Decision zero
then holds generation 14 and decision one holds 13. Both select bank one for the page
last written at generation 1. Freeze with absent graph state and projection. Denote
the resulting manifest by M. The supplied head is `[A,7,14,pin(M)]`.

The mapping publishes R once under `urn:handoff:record` as a complete immutable
asset, replaces field 1 with its digest and copies field 2 exactly. Preserve the
full record bytes and pin. Store the new initial image I and migration
`[pin(old definition),pin(M),pin(I)]` before binding the new definition and committing
the successor release. Do not include the old working segment. Initialization produces
two identical logical copies of I and two decision selections `00`. Distinct salts
make equality of ciphertext unnecessary. The expected result is a verified mapping
and initialization from a current source. The candidate remains of unknown currency
until separately witnessed.

## Meter and controls

For both files use registry 3, `whole`, `second_only`, no profiles or marks, the P7
minimum sizes and counts and 1,000,000,000 units per work credit. Admit only the required
keys and check the complete authorized view. Apply P7 independently to each underlying
read. Use the following P12-2 ceilings for each operation and record its meter revision.

| input bytes | decoded bytes | pages | fields | references | bytes hashed | cryptographic operations | bytes written | recovery bytes |
|---|---|---|---|---|---|---|---|---|
| 1048576 | 4194304 | 64 | 128 | 256 | 16777216 | 1024 | 1048576 | 1048576 |

For the verification pass, charge in procedure order, including all repeated work.
Report the actual totals on every exit, with the first refused resource and requested
total on failure. Compare the following subcounts separately from implementation
overhead. The source selection reads two decision payloads and one selected page twice,
for 13280 protected payload bytes and six successful opens. Checking both candidate
banks adds 1344 protected payload bytes and four opens. Count derivations and
authentication work separately. Initialization consumes four encryption reservations.
The verification pass writes zero working bytes and invokes no guest. Report production
of frozen objects separately. Include framing, hashing, copy and repeated access costs
in the applicable totals. Do not infer total cost from these payload counts.

Vary one fact per case. Rebuild dependent outer encodings and commitments for an inner
contradiction. Keep the independently admitted comparison inputs fixed unless named.

| change | expected evidence and disposition |
|---|---|
| Substitute another manifest at equal coordinates | `invalid` pin comparison |
| Use epoch 9 or change the instance to B at epoch 8 | `invalid` continuation |
| Supply a head at generation 15 | Source `stale` despite successful recovery |
| Supply a head at generation 13 or omit it | Source `unknown`, no currency assertion |
| Hide R from the authorized view, omit it, or deny its fetch | Respectively `opaque`, `incomplete` or `unavailable` |
| Alter D and recompute the successor pins, or omit the mapping | Refuse the application mapping even with valid local images |
| Damage only bank one's initial page or one decision | Initialization fails even if local recovery succeeds |
| Fail the source durability barrier | `indeterminate`, no export |
| Attempt a write in a certified prefix | `denied`, zero changed bytes |
| Reuse the old secret or lose counter evidence | Refuse key reuse. Unknown allowance gives `capacity` before use |
| Set the source operation's cryptographic allowance to zero | `capacity` at the first unit charge, requested total 1, no image |
| Create B from the admitted frozen image at epoch and generation zero, without migration, using a fresh secret | Valid independent clone, no continuation of A |

## Compatibility and qualification

All existing bytes, packages, profiles, reader outcomes and corpus expectations remain
unchanged. No conversion of existing files is needed. A new live append layout would
require separate evidence and review. Compare the same pair and mutations first in two
independent validators, then publish the inputs for Rust, Python, Go, TypeScript, Kotlin
and Smalltalk with their supported P12-17 operations and measured charges. Report any
unavailable operation explicitly. This example alone establishes no implementation claim.
