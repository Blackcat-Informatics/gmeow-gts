<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Hedged ML-DSA signing: failure of the randomness source

**Decision status** — `accepted`. Change class: core (writer requirement of P6-30, the signing rule of P6 section 5).
The composite construction, the verification procedure and the byte format are not changed.

## Summary

P6-28 makes hedged ML-DSA the default composite signing mode. P6-30 requires a writer whose signing fails to write no
signature and to report the failure to its caller, and forbids a deterministic retry. This GIP admits one platform outcome into
P6-30: when the randomness source of hedged signing is an approved platform CSPRNG that either fills the requested output in
full or terminates the process irrecoverably on failure, that process-fatal outcome is the hard failure of hedged signing. It is
not presented to the caller as a reported or recovered error.

## Motivation

The Go reference writer draws the hedging randomness of `crypto/mldsa` from the Go runtime's CSPRNG. That source reads the
operating system's randomness through `crypto/internal/sysrand`, which fills the buffer entirely or terminates the process. The
library's `Sign` method returns no error for this failure, so a writer cannot return it to its caller. P6-30 as written required a
caller-visible error that the platform cannot produce, and the engine's documentation claimed one it does not produce. This GIP
states the platform outcome as the normative rule and removes the claim.

## Non-goals

- Changing P6-28: hedged signing stays the default, deterministic signing stays an explicit writer configuration, and no
  writer infers the mode from a key, file, reader input, environment variable or random-source failure.
- Permitting any retry, any deterministic fallback, or any partial output after a randomness failure.
- Adding a subprocess or signer-service transport to the reference engine. Deployments that require service continuity isolate
  signing behind an external signing service or hardware security module.
- Changing the outcome of any source that does not meet the condition of the amendment. Such a source keeps the rule of P6-30
  unchanged.

## Normative change

P6-30 gains the following sentences after its statement that a deterministic retry is forbidden. The only exception is a
randomness source that is an approved platform CSPRNG explicitly guaranteeing either that it fills the requested output in full or
that it irrecoverably terminates the process on failure. For such a source, a randomness failure MAY be the process-fatal hard
failure of hedged signing. That outcome is not a failure reported to the caller and MUST NOT be described as one. The writer's
documentation MUST state that the process terminates. The writer MUST still write no signature for that frame, and MUST NOT
substitute deterministic signing or partial output.

The condition is on the source, not on the writer. A writer whose randomness comes from any other source keeps the caller-visible
report of P6-30.

## Compatibility

Files, signatures, verification results and the composite byte format are unchanged. Readers are unaffected. The change alters
only the documented failure behaviour of writers whose randomness source meets the condition.

## Conformance vectors

No corpus change. A failing writer writes no bytes under P6-30 in either form of the rule, and the corpus contains no randomness
failure case. The existing tests of the reference engine are retained: the generic returned-error test that writes nothing, and
the hedged-versus-deterministic tests.

## Affected engines and implementation plan

The Go reference engine (`go/v2`) is the production composite writer. Its documentation states the platform outcome and does not
claim caller-visible recovery. The other engines verify both signing forms and need no change to their readers. A future
composite writer that uses a source outside the condition reports the failure to its caller.

## Security and privacy considerations

Threat model: a fault or loss of the operating system's randomness must not produce a signature that a verifier would accept,
nor a signature under a deterministic mode the writer did not select. The amendment preserves both. A writer that terminates
cannot write a signature for the frame, so an availability failure is the only consequence. Deployments that require the signer
to continue after a randomness failure isolate signing behind an external service or hardware security module, which is outside
this format. Failure diagnostics are the termination message of the platform source, which contains no input content and no key
material.

## Migration and milestone

Writers that meet the condition update their documentation in the same change as this amendment. No other writer changes.

## Alternatives considered

- **A caller-visible error from the Go entropy path.** Not available. `crypto/mldsa` `Sign` draws its randomness internally and
  returns no error for a source failure, and a pre-check of the entropy source does not prove that the later internal read succeeds.
- **An isolated signing worker in the reference engine.** Rejected for this engine. It adds a subprocess transport and key-custody
  requirements that the reference implementation does not carry.
- **Deterministic fallback after a randomness failure.** Rejected. It is the substitution P6-28 forbids, and it removes the
  defence in depth that hedging provides.
