<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Hedged ML-DSA signing: failure of the randomness source

**Decision status** — `accepted`; P6-30 and the P6 signing-randomness rationale carry the amended text. Change class: core (writer requirement of P6-30, the signing rule of P6 section 5).
The composite construction, the verification procedure and the byte format are not changed.

## Summary

P6-28 makes hedged ML-DSA the default composite signing mode. P6-30 requires a writer whose signing fails to write no
signature and to report the failure to its caller, and forbids a deterministic retry. This GIP admits one platform outcome into
P6-30: when the randomness source of hedged signing is an approved platform CSPRNG that either fills the requested output in
full or terminates the process irrecoverably on failure, that process-fatal outcome is the hard failure of hedged signing. It is
not presented to the caller as a reported or recovered error.

## Motivation

The Go reference writer draws the hedging randomness of `crypto/mldsa` from the Go runtime's CSPRNG. In non-FIPS mode that source
reads operating-system randomness through `crypto/internal/sysrand`; in FIPS 140 mode it is an SP 800-90A DRBG that reads the same
source as additional input and as its seed. Both paths fill the buffer entirely or terminate the process. The library's `Sign`
method returns no error for this failure, so a writer cannot return it to its caller.

The caller-visible alternative was to inject an entropy source whose failure is returned as an error. In the review that
prompted this text, no recoverable provider was qualified for this engine. Go 1.27.4 exposes no entry point for `crypto/mldsa`
that accepts such a source, and the evaluated APIs did not establish a qualified recoverable path. A pre-check of an entropy
source does not prove that the later internal read succeeds, so it cannot substitute for a returned error. This GIP therefore
states the platform outcome as the normative rule. This is a bounded observation about this engine and this review, not a
general statement about the ecosystem.

## Non-goals

- Changing P6-28: hedged signing stays the default, deterministic signing stays an explicit writer configuration, and no
  writer infers the mode from a key, file, reader input, environment variable or random-source failure.
- Permitting any retry, any deterministic fallback, or any signature for the frame whose signing failed.
- Adding a subprocess or signer-service transport to the reference engine. Deployments that require service continuity isolate
  signing behind an external signing service or hardware security module.
- Changing the outcome of any source that does not meet the condition of the amendment. Such a source keeps the rule of P6-30
  unchanged.

## Normative change

P6-30 gains the following sentences after its statement that a deterministic retry is forbidden. The only exception is a
randomness source that is an approved platform CSPRNG explicitly guaranteeing either that it fills the requested output in full or
that it irrecoverably terminates the process on failure. For such a source, a randomness failure MAY be the process-fatal hard
failure of hedged signing. That outcome is not a failure reported to the caller and MUST NOT be described as one. The exception is
permitted only when the writer has completed signing and self-verification of a frame before it emits any byte of that frame.
Termination then leaves the output at the last completely emitted frame. The writer's documentation MUST state that the process
terminates.

The condition is on the source, not on the writer. A writer whose randomness comes from any other source keeps the caller-visible
report of P6-30.

## Compatibility

Files, signatures, verification results and the composite byte format are unchanged. Readers are unaffected. The change alters
only the documented failure behaviour of writers whose randomness source meets the condition.

## Conformance vectors and tests

No corpus change. A corpus input cannot force an operating-system CSPRNG failure, so no vector can exercise the process-fatal
outcome, and the corpus contains no randomness-failure case. The conformance evidence is:

- the retained generic no-write test of the Go engine (`TestWriterBoundarySigningFailureWritesNothing`), which checks that a
  returned signing error writes no bytes and is not retried in deterministic mode;
- the retained hedged-versus-deterministic tests (`TestHedgedMLDSASignatureVerifies`,
  `TestHedgedMLDSASignWithZeroRndMatchesLibrary` and the related tests), which check that the hedged and deterministic modes
  both verify and that the deterministic mode is byte exact;
- the source-contract evidence of the Go toolchain: `crypto/internal/sysrand.Read` fills its buffer or terminates the process,
  and `crypto/internal/fips140/mldsa` `Sign` draws its randomness through `drbg.Read`. This evidence is the contract of the
  toolchain, not a test of this engine.

## Affected engines and implementation plan

The Go reference engine (`go/v2`) is the production composite writer. Its documentation states the process-fatal outcome and does not
claim caller-visible recovery. The other engines verify both signing forms and need no change to their readers. A future composite
writer that uses a source outside the condition reports the failure to its caller.

## Security and privacy considerations

Threat model: a fault or loss of the operating system's randomness must not produce a signature that a verifier would accept, nor a
signature under a deterministic mode the writer did not select. The amendment preserves both. Non-goals are listed above.

Resource-budget impact on the normal path: none. The operations are those of P6-28 and P6-29 unchanged: one fresh 32-byte randomizer
per composite signature and one self-verification before emission. The reader does no additional work, and the verification
procedure and its limits are unchanged.

Failure path: a randomness failure under the exception terminates the process. It loses the process and the in-progress operation,
that is, the signing call, the frame being built, and any work the caller has not yet persisted. The output keeps the last completely
emitted frame, and no signature is written for the frame in progress. This is a loss of the process and its in-progress work, not
only of availability.

Reader outcomes: none change. A reader sees the same bytes as before the amendment, and a file written before termination ends at
a complete frame.

Failure diagnostics: the format guarantees no caller-visible diagnostic for this outcome. Any diagnostic is platform-defined. For the
reviewed Go toolchain, termination emits an implementation-specific runtime diagnostic. That diagnostic is not part of conformance
and is not a safe logging contract: this text makes no guarantee that it omits input content or key material.

Disclosure and release coordination: no vulnerability is fixed, and no integrity property changes, so no security advisory is
required. The Go engine's changelog and documentation state the termination behaviour in the release that carries this text. The
standards-review record in `ietf/README.md` states the same behaviour.

Deployments that require the signer to continue after a randomness failure isolate signing behind an external service or hardware
security module, which is outside this format.

## Migration and milestone

Writers that meet the condition update their documentation in the same change as this amendment. No other writer changes.

## Alternatives considered

- **A caller-visible error from the Go entropy path.** Rejected. It is the preferred recoverable path, and the review did not
  qualify a provider for it: Go 1.27.4 exposes no entry point that accepts an entropy source for `crypto/mldsa`. A pre-check of
  an entropy source does not prove that the later internal read succeeds.
- **An isolated signing worker in the reference engine.** Rejected for this engine. It adds a subprocess transport and key-custody
  requirements that the reference implementation does not carry.
- **Deterministic fallback after a randomness failure.** Rejected. It is the substitution P6-28 forbids, and it removes the
  defence in depth that hedging provides.
