<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Recovering and publishing state in Go

Use `v2.RecoverState` on an existing [P12](../docs/v2/P12.md) working
file. It reads revision 1 or 2, checks both decisions and verifies the
pages selected by the greatest intact decision. Damage to a selected page
fails recovery. A verified image describes this local file. Establish
currency separately and clear the returned image after use.

## Admit the file

Supply `StateAdmission` from independent evidence. Bind the release digest,
epoch-zero instance, definition pin and byte length of the immutable prefix.
The direct path expects one clear release segment followed by the dedicated
state segment. It supports clear and private slots. Initialization, migration,
wrapped releases, execution and external witnesses are outside this API.

Start with `DefaultReadCapacity()` for the prefix and `DefaultFrozenLimits()`
for logical validation. Set explicit `RecoveryBytes`, `WrittenBytes` and
`ProtectionOperations` allowances. Include the initial file read, rereads
and verification after publication. The `go-state-direct-1` report separates
prefix work and logical work from recovery reads, reserved slot bytes,
mutable field bytes written and protection operations. Measure physical
storage traffic separately.

## Provide storage and keys

Implement `StateStorage.LockState` over a stable file identity. Hold a shared
lock for recovery and an exclusive lock for publication through
`StateFile.Close`. Coordinate every access path, including replacement and
truncation. Mark certified files with `Certified` to prevent publication.

An interrupted write must leave bytes outside its target field intact.
`Sync` must durably order all preceding writes, including pending writes
from an earlier attempt. Subsequent reads must observe durable bytes.
Verify these properties for the storage stack before enabling publication.
Return a lock error if any guarantee is unavailable.

For private slots, provision a fresh secret for the instance epoch outside
the file. Supply its ID and secret in `StateKey` with a durable, atomic
`StateCounters` ledger shared across all copies and holders of the secret.
Reserve writes irrevocably before use against the per-secret limit of
2³². Reserve a possible failure before each authenticated open against the
limit of 1,024. Return the reservation only on successful verification.
Refuse reservations when the remaining allowance is unknown. Restoring a
file snapshot must never roll back the ledger.

## Publish a change

Use `v2.PublishState` for revision 2. Supply an independently authenticated
`StateGrant` with actor, audience and a write mask covering exactly the
logical image. Grant only the bits needed by the request. Bind the same
actor and audience, release and definition in `StateUpdate`. Include the
expected generation and a unique nonzero invocation. Sort changes by field
ID and element index with no duplicate targets. A nil value clears an
optional element.

Keep the original request until the outcome is known. On `indeterminate`,
retry that exact request with `RecoveryOnly` set. This takes the exclusive
lock, synchronizes storage and checks durable evidence without writing.
If the evidence remains insufficient, preserve the indeterminate outcome.
An invocation bound to a different request yields `conflict`.
