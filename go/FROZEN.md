<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Verifying a frozen observation

Use `v2.VerifyFrozen(ctx, carrier, request)` to check an immutable
[P12 observation](../docs/v2/P12.md) against a separately admitted release.
Preserve the original bytes, including the opening headers, predecessor chain,
signature records and commits. A repacked file needs its own evidence unless
it carries those original bytes intact.

## Independent inputs

Populate `v2.FrozenRequest` from the host's admission records.

- Set `Subject` to the admitted release commit, definition, instance, epoch,
  generation, schema, layout, image and manifest. Each pin includes the P4
  algorithm 1 digest and length. Never learn the expected pins from the
  untrusted carrier.
- Set `Scope` to the exact field ranges, optional predicate, purpose, audience,
  policy pin and version. Set `PolicyIRI` to its release binding. Supply the
  exact `RequiredEvidence` set in ascending order of encoded pins, even for
  evidence already available elsewhere in the release.
- Pass public verification keys in `HeldKeys` and independently trusted P6
  key identifiers in `TrustedKeys`. Supply the exact authorized role and scope
  for each signer, state instance and epoch in `Grants`. Supply a trusted
  `EvaluatedAt` instant in the grant's half-open validity interval.
- Supply a separately trusted `Current` head when available. Set
  `RequireCurrent` to require equality. Use `Missing` to record hidden
  dependencies as `opaque` and failed retrievals as `unavailable`.
- Set `Capacity` and `Limits` explicitly. Start with `v2.DefaultReadCapacity()`
  and `v2.DefaultFrozenLimits()` for the [P12 examples](../vectors/v2/P12/INDEX.md).

Check the error before reading any judgments. The verifier preserves statement
order and reports the signed outcome independently of signature validity.
An unsigned manifest gives an image judgment and absent attestation.
A valid historical statement can be accepted for its original scope while
freshness is stale. Requiring current status rejects that same observation.
The claimed time belongs to the signer. A local verification instant proves
no independent upper bound.

## Private delivery

Set `Capacity.RegistryVersion` to 3 and supply `Delivery` with the
independently admitted audience, recipient key and P4 pin of the complete
original carrier. Include any certification suffix in the pin. Bind the
recipient key to the audience independently of the file. The outer segment
must contain a keys frame, a sealed pack containing one blob, a sealed
member index and a final valid commit in that order.

The verifier checks the audience, opens the outer carrier, verifies the
entire member and reads its bytes once as a direct carrier. A missing
recipient key or different audience gives an opaque observation with only
the admitted member listed as missing. The inner signature requires its
own public key, trust and grant. Nested delivery is unsupported.

## Admitted view

The release ends at the first segment's final valid commit. It uses direct
IRI-to-blob bindings, simple term references and clear blob frames. Later
segments carry the frozen manifest and statements. Each statement needs its
own matching direct composite signature and a later covering commit.
The verifier checks numeric, enum, byte and object fields, page containment,
presence maps, overlap and unused bits. It checks the signed outcome without
running the policy.

This view supports epoch zero. It cannot validate migration, suppression,
arbitrary graph referents, projections, execution, transitions
or P11 timestamps. A certification carrier gives `unsupported` for independent
time. The signed claimed instant and local evaluation instant remain separate. Unsupported dependencies prevent acceptance. Requiring
independent time always prevents acceptance in this view. No general
standalone validation or state runtime claim follows from these checks.

## Meter

The `go-frozen-direct-1` meter checks input length before the P7 whole read.
P7 charges its own cryptographic and labelling credits and reports them
in `WholeRead`. The direct verifier counts every release binding, each
decoded direct blob's byte length, its P4 hash message length and one digest
derivation in carrier order. It then charges each asset lookup, page and
schema field and every element of each distinct checked image. It caps
each metadata record at 1 MiB and each statement list at 1024 entries.
Parsing uses bounded record cursors. Missing pins are sorted per statement.
The `go-frozen-private-1` meter charges outer input bytes before opening.
It then charges one member reference, the member length as input, decoded
bytes and hash input, and one P4 derivation. The inner read follows the
direct schedule using the remaining item, decoded, formed, rebuilt and
labelled byte allowances and shared cryptographic and labelling credits.
The verifier performs no publication, recovery, external fetch or execution.
`FrozenCapacity` identifies a refused debit. The report retains the limits
and completed debits and returns no affirmative result after a stop.
