<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Working files in Python

Use [P12](../docs/v2/P12.md) for the format and the
[publication cases](../vectors/v2/P12/publication.json) for byte comparisons.
The direct adapter accepts an offline epoch-zero release with one segment.
It recovers both page revisions and publishes revision 2.

## Host duties

1. Independently admit the release identifier and definition pin. Pass the
   immutable prefix, whole-read capacity and element ceiling to
   `state_recovery.admit_layout`. For private slots supply `state_slots.Protection`
   with an independent, nonrollbackable ledger per secret. Reserve encryptions
   and possible authentication failures atomically across all clients. Retain
   reservations after failure. Python cannot guarantee erasure of secret copies.
2. Persist `state_publication.initial_bytes` in a new file. Flush and verify
   the entire file before exposing it. Keep the release and any historical
   evidence immutable. Private slots conceal only the mutable payloads.
3. Use `state_file.StateFile` only for a controlled POSIX directory with
   cooperating clients, stable file identity, isolated writes and durable
   barriers. Confirm these properties in `supports_publication`. Reject
   unauthorized or P11-protected ranges in `allowed`. An advisory lock
   cannot exclude a noncooperating writer.
4. Call `publish` with the exact encoded request. Under the lock, authenticate
   the actor, audience, expected head and every permitted field and presence
   mask in `authorize`. For invocations bind `dispatch` to that same request
   and enforce its grants. A guest may return only a staged image.
5. On `Indeterminate`, retry only with identical bytes and
   `recovery_only=True`. A missing decision gives no authority to repeat a
   guest. Compare the recovered generation and image with an independent
   trusted head before asserting currency.
6. Check disclosure authority before calling `freeze_blobs`. Persist the
   returned image and manifest as immutable P4 blobs in that order. Bind
   subsequent statements to this manifest. The direct manifest omits graph
   state and projection.

## Publication costs

For the 132-byte crate image, changing exposure from 44 to 46 touches two
logical bytes. The adapter writes one inactive page and one decision.
The table measures a successful update after release admission, including
the initial snapshot and both readbacks. All sizes are bytes.

| Protection | File | Reserved mutable bytes | Written | Read | Hashed | Primitive calls |
|---|---:|---:|---:|---:|---:|---:|
| Clear | 3,216 | 954 | 337 | 9,648 | 3,369 | 27 |
| Private | 4,716 | 2,400 | 800 | 14,148 | 20,636 | 87 |

The publication meter, revision 1, charges request hashing, recovery,
slot preparation, writes and verification in that order. It reserves the
remaining write and readback costs before the first overwrite. Give each
operation a fresh `Meter` with explicit `Resources`. Underlying P7 reads,
asset admission, guest work, storage amplification and persistence of frozen
blobs are separate. These counts measure adapter requests. Physical media
traffic and power-loss behaviour depend on the storage system.
