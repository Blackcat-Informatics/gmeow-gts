// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The caller key-input schedule of a v2 read (P7 section 2.2, tag 9), with the
//! validation of the sealing input (P8 section 4.4) that it performs under its debits.
//!
//! Every access makes these debits before it reads a byte of the file. The lists
//! are scanned, ordered and (for held keys and recipient keys) hashed or derived in
//! the order the schedule states, and each debit is made before the work it measures.

import { encodeCanonical } from "./browser_wire.js";
import { contextHash } from "./v2_integrity.js";
import { xwingPublicKey } from "./v2_xwing.js";
import { WireVerifier, headSize, type HeldKey } from "./v2_verifier_keys.js";
import {
    PRIMITIVE,
    STAGE,
    scanCharge,
    sortCharge,
    primitiveCharge,
    type WorkBudget,
} from "./v2_budget.js";

/** `hpke_base_xwing`, the one key-wrap suite of registry version 2 (P8 9.1). */
export const HPKE_BASE_XWING = 1n;

/** One `segment_keys` entry of the sealing input: `[key_id, segment_key]` (P8 4.4). */
export interface SegmentKeyEntry {
    keyId: Uint8Array;
    segmentKey: Uint8Array;
}

/** One `recipient_keys` entry of the sealing input: `[suite, recipient_key_id, seed]` (P8 4.4). */
export interface RecipientKeyEntry {
    suite: bigint;
    recipientKeyId: Uint8Array;
    seed: Uint8Array;
}

/** The sealing input of P8 4.4; a read of registry version 1 has none. */
export interface SealingInput {
    segmentKeys: readonly SegmentKeyEntry[];
    recipientKeys: readonly RecipientKeyEntry[];
}

/** The caller's typed key inputs as offered, before any canonical form (P6 3.3, P8 4.4). */
export interface CallerKeyInput {
    trustedKeys: readonly Uint8Array[];
    heldKeys: readonly HeldKey[];
    sealingInput?: SealingInput;
}

/** A held key of the canonical set, with the identifier its tag-9 charge computed. */
export interface CanonicalHeldKey {
    key: HeldKey;
    /** Absent for an algorithm the reader does not perform; such a key verifies nothing. */
    identifier?: Uint8Array;
}

/** The reasons of `sealing_input_refused` (P2, `sealing_refusal_reason`). */
export type SealingRefusalReason =
    | "duplicate_segment_key"
    | "duplicate_recipient_key"
    | "recipient_key_mismatch";

/** The outcome of the schedule: the validated canonical inputs, or the refusal of the sealing input. */
export type KeyInputOutcome =
    | {
          tag: "validated";
          verifier: WireVerifier;
          trustedKeys: Uint8Array[];
          heldKeys: CanonicalHeldKey[];
          segmentKeys: SegmentKeyEntry[];
          recipientKeys: RecipientKeyEntry[];
      }
    | {
          tag: "sealing_input_refused";
          reason: SealingRefusalReason;
          index: number;
      };

/** `H_ctx(recipient_key_id, E([suite, public_key]))` (P8 3.3, 4.4). */
export function recipientKeyIdentifier(
    suite: bigint,
    publicKey: Uint8Array,
): Uint8Array {
    return contextHash(
        "gts2 recipient key id",
        encodeCanonical([suite, publicKey]),
    );
}

function bytesCompare(left: Uint8Array, right: Uint8Array): number {
    const n = Math.min(left.length, right.length);
    for (let i = 0; i < n; i++) {
        if (left[i] !== right[i]) return left[i] - right[i];
    }
    return left.length - right.length;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return bytesCompare(left, right) === 0;
}

/** P7 2.2 pays for each scan before copying and for ordering before
 * indexing. The caller order is retained for the P8 duplicate checks.
 */
function admitList<T>(
    budget: WorkBudget,
    entries: readonly T[],
    sizeOf: (entry: T) => bigint,
): void {
    const sizes: bigint[] = [];
    for (const entry of entries) {
        const size = sizeOf(entry);
        budget.debit(STAGE.keyInputValidation, scanCharge(size));
        sizes.push(size);
    }
    budget.debit(STAGE.keyInputValidation, sortCharge(sizes));
}

function byteStringSize(bytes: Uint8Array): bigint {
    const size = BigInt(bytes.length);
    return headSize(size) + size;
}

/**
 * Runs the caller key-input schedule of P7 section 2.2 and judges the sealing input of
 * P8 section 4.4, in the order of the schedule: `trusted_keys`, `held_keys`,
 * `segment_keys`, then `recipient_keys`.
 *
 * Each scan, ordering, identifier and derivation is debited before it runs. A debit that
 * the budget cannot cover throws `BudgetExhausted` or `ReadCancelled` from `WorkBudget`.
 * A sealing input that is not valid returns `sealing_input_refused` and makes no later
 * debit. The lists are returned in canonical form (P6 3.3): sorted by encoding and without
 * repeats, except for the sealing entries, which are invalid when they repeat.
 *
 */
export function scheduleKeyInput(
    input: CallerKeyInput,
    budget: WorkBudget,
): KeyInputOutcome {
    const verifier = new WireVerifier(
        input.heldKeys,
        { trustedKeys: input.trustedKeys },
        1n,
        budget,
    );
    const { trustedKeys, heldKeys } = verifier;
    // sealing input: segment_keys, then recipient_keys, judged in caller order.
    const sealing = input.sealingInput ?? {
        segmentKeys: [],
        recipientKeys: [],
    };
    admitList(
        budget,
        sealing.segmentKeys,
        (entry) =>
            1n + byteStringSize(entry.keyId) + byteStringSize(entry.segmentKey),
    );
    const seenSegments = new Set<string>();
    for (const [index, entry] of sealing.segmentKeys.entries()) {
        const key = Buffer.from(entry.keyId).toString("hex");
        if (seenSegments.has(key)) {
            return {
                tag: "sealing_input_refused",
                reason: "duplicate_segment_key",
                index,
            };
        }
        seenSegments.add(key);
    }

    admitList(
        budget,
        sealing.recipientKeys,
        (entry) =>
            1n +
            headSize(entry.suite) +
            byteStringSize(entry.recipientKeyId) +
            byteStringSize(entry.seed),
    );
    const seenRecipients = new Set<string>();
    for (const [index, entry] of sealing.recipientKeys.entries()) {
        const key =
            String(entry.suite) +
            "/" +
            Buffer.from(entry.recipientKeyId).toString("hex");
        if (seenRecipients.has(key)) {
            return {
                tag: "sealing_input_refused",
                reason: "duplicate_recipient_key",
                index,
            };
        }
        seenRecipients.add(key);
        if (entry.suite !== HPKE_BASE_XWING) {
            return {
                tag: "sealing_input_refused",
                reason: "recipient_key_mismatch",
                index,
            };
        }
        budget.debit(
            STAGE.keyInputValidation,
            primitiveCharge(PRIMITIVE.xwingDerivation, entry.seed.length),
        );
        const publicKey = xwingPublicKey(entry.seed);
        if (
            !sameBytes(
                recipientKeyIdentifier(entry.suite, publicKey),
                entry.recipientKeyId,
            )
        ) {
            return {
                tag: "sealing_input_refused",
                reason: "recipient_key_mismatch",
                index,
            };
        }
    }

    return {
        tag: "validated",
        verifier,
        trustedKeys,
        heldKeys,
        segmentKeys: [...sealing.segmentKeys],
        recipientKeys: [...sealing.recipientKeys],
    };
}
