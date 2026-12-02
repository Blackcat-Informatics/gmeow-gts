<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for recipient-confined snapshot queries

**Decision status** — `accepted`. Registry version 3 assigns the sealed inner type `snapshot`. A publisher seals the native
snapshot blocks of one audience and a recipient answers queries by range against a state whose complete projection needs sealed
content. The contract is [P8 §6.8 to §6.10 and §10.3](../v2/P8.md#68-the-sealed-snapshot-inner-type); the code is assigned in
[P2 §9b](../v2/P2.md#9b-registry-version-3). The snapshot design of [queryable snapshots](GIP-queryable-snapshots.md) is
unchanged for public audiences.

## Security and interoperability

The threat model includes an unintended holder of the publication key, a mirror that serves adaptive range requests, a
reader whose source access is partial, a stale or revoked access decision, and a cache shared between principals. A key holder
can decrypt issued bytes without any source key, so the disclosure check belongs to the publisher and cannot be repaired by a
reader. The reader's own check establishes that its complete source read equals the pinned projection. Opening a seal
authenticates bytes and proves possession of a key; certification and authority are separate and each comes from the caller's
own selection.

The design adds no cipher, key derivation or wrap suite and no second root grammar. It reuses the P8 key table, key input,
cipher, padding and commitment, and the P10 native layout with a six-field located reference. A dedicated segment under one key
context has a fixed setup of two ranges that a reader can verify without opening a sealed block. A delegated query reads four
ranges cold and three with an admitted setup in the conformance cases.

The residual leaks are those of P8 §10.2 plus the access pattern: the serving party sees requested offsets and timing, and an
untrusted mirror cannot promise access-pattern privacy. A publication that carries wrapped keys inside the file is not part of
this layout revision, because the setup check requires a key table with no recipient entry and the key reaches its holders by
the channel that delivers the bootstrap.

The [conformance cases](../../vectors/v2/P8/snapshot-recipient/INDEX.md) cover an earlier public state, two partially
overlapping source grants, a later hidden suppression, a complete recipient and a keyless mirror, and they check the authorized
range and clear observations separately.
