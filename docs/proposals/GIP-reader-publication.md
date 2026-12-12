<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Deterministic reading and recoverable publication

**Decision** Accepted for the generation 2 review text, registry version 3.

This core change covers [appended runs](../v2/P1.md), [reader
results](../v2/P7.md), [sealing](../v2/P8.md), [certification](../v2/P11.md)
and [working state](GIP-working-state.md). It keeps the generation,
frame codes, P3 fold, P6 subject, P7 stop variants and profile numbers.
Use the exact specification commit and matching corpus when comparing
implementations. Registry version 3 remains open.

## Reading

An index can disclose graph names and pack membership even without a
content digest. Apply P8-28 to both closing indexes and use P5 §4.1a
for structural claims. Reporting absent claims would fabricate values.
Require P7 §3.8 arrival order, P7 §8 coverage and P5 parity and tail
rules under both [stream](../v2/PF-stream.md) and
[evidence](../v2/PF-evidence.md). The dedicated fresh runs of P1 §2.1a
preserve the opener used by a signature and the boundary of a local state.

[P11 §1.1](../v2/P11.md) limits generic certification work to bounded
structural checks. Evidence evaluation requires explicit trust inputs.
[PF-bundle §4](../v2/PF-bundle.md) prevents a tree of distinct nested
files from multiplying a verifier's work allowance. Child capacities
reflect all prior costs. The diagnostic for a stopped child preserves
the identity of the failing operation without extending a registry tag.
A normal child result cannot represent a stop.

## Publication

A failed directory exchange can leave either name pointing to the new
tree. [PF-files §7.5](../v2/PF-files.md) requires positive evidence
before reporting either replacement or restoration. Both trees survive
an indeterminate result. Recovery requires independent authority.

[P12](../v2/P12.md) bounds the directory and recovery scan, keeps keys
and counters outside the file and separates durable publication from
replay. A recovery-only request makes no external effect. It needs no
host invocation log and cannot prove a decision after its evidence is
lost. Migrating through a verified image preserves the original release.
Revision 2 statements bind their intended use and audience. Private
delivery protects the entire original carrier. Clear state remains
vulnerable to malicious replacement. Currency requires an external witness.

## Compatibility and qualification

Use the [fixture catalogue](../v2/FIXTURES.md) and the
[operation corpus](../../vectors/v2/P12/INDEX.md). Compare nested
capacities, exact forward arrivals and terminal outcomes. Keep the
positive neighboring cases for each refusal. The host operations and
typed diagnostics require explicit API support. No package version or
implementation claim follows from this review text.

Qualify the maintained readers independently on the applicable registry
and access modes before release. Compare exact working bytes, durability
failures, runtime results and signed observations in two implementations.
Report actual host I/O, meter versions, counter protection and security
review separately. Keep older readers' unknown-frame behavior and
revision 1 recovery covered.
