<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Updating a shipment record

A cold-chain monitor records 44 minutes of exposure. The next reading is 46.
A laboratory accepts at most 45. The earlier passing statement still verifies.
Can it release the shipment now?

Follow [the P12 examples](../../vectors/v2/P12/INDEX.md) and
[publication cases](../../vectors/v2/P12/publication.json). The downloadable files use
epoch zero. The separate logical migration exercise starts at epoch one.
The keys and repeated salts in the examples are public test inputs.

## Find the value

Each of 32 records takes four bytes. The unsigned exposure follows two temperature
bytes. For index 7, multiply 7 by 4 and add 2. Logical bytes 30 and 31 therefore
change from `2c 00` to `2e 00` in little-endian order. These are offsets into the
image. A file offset would also depend on framing, the selected slot and protection.

The first page holds 64 logical bytes. The second holds 68, including the presence map.
Both decisions initially select bank zero for both pages. Verify the immutable
release, definition, field permissions, audience and expected generation. Preserve
every bit outside the permitted update.

## Price one update

| Revision 2 storage | Page zero slot | Page one slot | Decision slot | Reserved | Written |
|---|---:|---:|---:|---:|---:|
| Clear | 72 | 76 | 137 | 954 | 337 |
| Private | 336 | 336 | 336 | 2,400 | 800 |

Slot lengths exclude the two 32-byte P1 fields per slot. Add 64 for each changed
slot. Clear storage writes 72 + 64 for the page and 137 + 64 for the decision.
Both copies of all three slots are reserved. The private plaintext rounds up to a
multiple of 256 before adding 32 bytes of salt, 16 of tag and 32 of commitment.
An oversized value needs a different admitted layout. Spare padding is unavailable
to the field.

These are mutable byte counts. Measure physical I/O separately. Charge the entire
132-byte logical image, the one selection byte and two 32-byte identifiers for
the directory, slot and identity hashes and all verification work under [P12 §§1–4](../v2/P12.md).

## Publish and recover

1. Require a stable identity, cooperating locks, durable ordered barriers and isolation
   of interrupted writes. Refuse mutation inside a P11-certified prefix. Recover and
   reverify the prior selection under lock after a successful barrier.
2. Stage the logical change. Write page zero in bank one with generation one.
   Flush and verify it before writing the opposite decision. Page one stays in bank zero.
3. Decision one now selects `01` in hexadecimal. Its low bit chooses bank one for
   coordinate zero. Bind the selected identifiers in coordinate order and the entire image.
   Flush the decision and verify the recovered publication under lock before acknowledging it.
4. Compare [clear before](../../vectors/v2/P12/clear-0.gts) with [clear after](../../vectors/v2/P12/clear-1.gts)
   and [private before](../../vectors/v2/P12/private-0.gts) with [private after](../../vectors/v2/P12/private-1.gts).
   Only the addressed page and decision slots and their digest and identifier fields can change.
   The terminal commit remains identical within each pair.

| Fault or next request | Expected decision |
|---|---|
| Crash after the page write, before the decision | The old decision still selects the original image. |
| Acknowledgement lost | Use recovery-only mode with the original request. Require a new barrier and verified matching publication. |
| Matching publication survives restart | Report committed and its generation. Deliver no guest output or effects on retry. |
| Evidence lost or barrier still failing | Retain `indeterminate` and the underlying diagnostic. Never dispatch the invocation again. |
| A selected older page is damaged | Report `invalid` for selection. Substituting the other copy would invent a state. |
| Fresh request changes no bytes | Publish a new decision. Only 201 mutable bytes change in the clear example's write accounting. |
| A revision 1 file needs another update | Recover and freeze the verified selection, then migrate into a separate revision 2 file. |

## Verify a page or a transaction

The [working state evidence cases](../../vectors/v2/proposals/working-state-evidence/INDEX.md)
include a proof for each page of the updated shipment. Start from an
independently trusted decision. The directory comprises one selection
byte and two identifiers. Page zero comes from bank one. The presence map
remains in bank zero on page one. To interpret temperature at index 7,
verify both pages under the same decision. Exposure at index 7 needs only
page zero. Neither check establishes that a shipment is current.

Two other files reach the same frozen image through different requests.
Compare their signed receipts. Only the receipt naming the requested
invocation and digest can attest that transaction. A receipt conveys
no permission to release the shipment.

## Manage the private key

Reserve the whole transaction's encryption allowance atomically across holders of the
secret. Consume reservations even after interruption. Before each open reserve a possible
failure and release it only on verified success. The limits are 2^32 encryptions and
1,024 failed opens per secret. Keep the counters outside storage that can be rolled back.

An unknown encryption count blocks writing. If opens remain authorized, freeze the verified
image and rotate into a new epoch with fresh key material. An unknown failed-open count
blocks further opens. Restore from independent verified immutable evidence.
An independent writable clone needs a new instance, secret and counters.
Compare with an external head to detect rollback even when every private slot verifies.

## Run the same change as an operation

Read a descriptor without running it. Pin the release, operation, code, allowed runtime,
feature set, meter, grants, input and observations. Expose only authorized transfers.
Charge decoding, compilation and initialization even with a warm cache. A malformed
transfer traps. A denied access terminates the operation. Discard tentative state on failure.

For the common operation, compare Wasm and Lua runs on independent copies.
Both produce `2e00`, the same image and no intents. Test a second calculation
with operands −7 and 3. Wasm signed division gives −2 with remainder −1.
Lua integer floor division gives −3 with remainder 2. Require exact fuel agreement
only for identical replay contexts. The corpus supplies judgments. Supply the guest programs separately.

Release output and intents only on a confirmed commit. Deduplicate committed intents
by release, invocation and ordinal. Record delivery separately. A successful local update
cannot prove that an external recipient acted.

## Decide whether to release the shipment

Freeze under a lock that excludes writers through the barrier and verification.
Pin the logical image and manifest. Check [the signed statement](../../vectors/v2/P12/validation.gts)
with [the test public key](../../vectors/v2/P12/validator.bin) and the independent grants
in the suite. Its purpose is `accept cargo`. Its audience is the 32-byte value made
of repeated hexadecimal `43`. Check the direct signature and its covering commit.

**Withhold release.** The statement passes at 44 minutes. It is stale against the
generation-one head, and the updated 46 minutes exceeds the limit. Changing the
request to `release cargo` independently fails scope even though the original
signature verifies. A revision 1 statement lacks these scope fields. Retain it for
historical inspection. For private delivery preserve the complete signed carrier
inside the recipient-sealed package and verify it again after opening.
