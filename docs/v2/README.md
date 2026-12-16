<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2

The [GTS v2 specification](../GTS-SPEC.md) lists all twenty normative parts and their review status.
Start with [model and wire](P1.md) to read the bytes or [canonical form and reading](P7.md) to compare reader results.
See [working state](P12.md) for fixed-size clear or encrypted updates, explicit
invocation and verification of signed observations.

Registry 3 is the only implementation and writer target. Interpret each historical
opener under its own version. [P2 §3](P2.md#3-registry-versions) governs this distinction.

Registry version `2` is intentionally forward-looking. Its X-Wing suite pins the exact pre-standard revision
`draft-connolly-cfrg-xwing-kem-11`; this gives implementations stable bytes and parameters without claiming that the external
document completed the IETF standards process. [P2](P2.md) defines the lifecycle when a final specification is published or the
pinned suite is withdrawn.

## Informative documents

The [adoption companion](../companion/README.md) includes a [wire walkthrough](../companion/wire.md),
[worked examples](../companion/examples.md) and [evidence forms](../companion/records.md).

The [application guide](GUIDE-applications.md) explains which results a caller needs. The
[migration guide](GUIDE-migration.md) covers conversion. The [adoption guide](GUIDE-adoption.md)
and [fixture catalogue](FIXTURES.md) accompany the [conformance corpus](../../vectors/v2/README.md).
