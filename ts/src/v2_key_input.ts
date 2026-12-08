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
import {
    ED25519_ALGORITHM,
    COMPOSITE_ALGORITHM,
    heldKeyIdentifier,
    type HeldKey,
} from "./v2_signature.js";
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
    identifier: Uint8Array | undefined;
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

/** The scan of one list: each entry debits its scan charge before it is inspected. */
function scanList<T>(
    budget: WorkBudget,
    entries: readonly T[],
    encode: (entry: T) => Uint8Array,
): number[] {
    const sizes: number[] = [];
    for (const entry of entries) {
        const size = encode(entry).length;
        budget.debit(
            "cryptographic",
            STAGE.keyInputValidation,
            scanCharge(size),
        );
        sizes.push(size);
    }
    return sizes;
}

/** Charges the ordering of a list of `m` entries and returns its sorted, deduplicated encodings. */
function orderList<T>(
    budget: WorkBudget,
    entries: readonly T[],
    sizes: readonly number[],
    encode: (entry: T) => Uint8Array,
): { encoding: Uint8Array; entry: T }[] {
    budget.debit("cryptographic", STAGE.keyInputValidation, sortCharge(sizes));
    const sorted = entries
        .map((entry) => ({ encoding: encode(entry), entry }))
        .sort((a, b) => bytesCompare(a.encoding, b.encoding));
    return sorted.filter(
        (item, index) =>
            index === 0 ||
            !sameBytes(sorted[index - 1].encoding, item.encoding),
    );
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
    // trusted_keys: scan and order; identifiers need no primitive charge.
    const trustedSizes = scanList(budget, input.trustedKeys, (k) =>
        encodeCanonical(k),
    );
    const trustedKeys = orderList(
        budget,
        input.trustedKeys,
        trustedSizes,
        (k) => encodeCanonical(k),
    ).map((item) => item.entry);

    // held_keys: scan and order, then one identifier per canonical key.
    const heldEncode = (k: HeldKey) =>
        encodeCanonical([k.keyId, k.algorithm, k.publicKey]);
    const heldSizes = scanList(budget, input.heldKeys, heldEncode);
    const heldOrdered = orderList(
        budget,
        input.heldKeys,
        heldSizes,
        heldEncode,
    );
    const heldKeys: CanonicalHeldKey[] = heldOrdered.map(({ entry: key }) => {
        const constant =
            key.algorithm === ED25519_ALGORITHM
                ? PRIMITIVE.ed25519Identifier
                : key.algorithm === COMPOSITE_ALGORITHM
                  ? PRIMITIVE.mldsa65Ed25519Identifier
                  : undefined;
        if (constant === undefined) return { key, identifier: undefined };
        budget.debit(
            "cryptographic",
            STAGE.keyInputValidation,
            primitiveCharge(constant, key.publicKey.length),
        );
        return {
            key,
            identifier: heldKeyIdentifier(key.algorithm, key.publicKey),
        };
    });

    // sealing input: segment_keys, then recipient_keys, judged in caller order.
    const sealing = input.sealingInput ?? {
        segmentKeys: [],
        recipientKeys: [],
    };
    const segmentEncode = (e: SegmentKeyEntry) =>
        encodeCanonical([e.keyId, e.segmentKey]);
    const segmentSizes = scanList(budget, sealing.segmentKeys, segmentEncode);
    orderList(budget, sealing.segmentKeys, segmentSizes, segmentEncode);
    const seenSegments: Uint8Array[] = [];
    for (const [index, entry] of sealing.segmentKeys.entries()) {
        if (seenSegments.some((id) => sameBytes(id, entry.keyId))) {
            return {
                tag: "sealing_input_refused",
                reason: "duplicate_segment_key",
                index,
            };
        }
        seenSegments.push(entry.keyId);
    }

    const recipientEncode = (e: RecipientKeyEntry) =>
        encodeCanonical([e.suite, e.recipientKeyId, e.seed]);
    const recipientSizes = scanList(
        budget,
        sealing.recipientKeys,
        recipientEncode,
    );
    orderList(budget, sealing.recipientKeys, recipientSizes, recipientEncode);
    const seenRecipients: RecipientKeyEntry[] = [];
    for (const [index, entry] of sealing.recipientKeys.entries()) {
        if (
            seenRecipients.some(
                (earlier) =>
                    earlier.suite === entry.suite &&
                    sameBytes(earlier.recipientKeyId, entry.recipientKeyId),
            )
        ) {
            return {
                tag: "sealing_input_refused",
                reason: "duplicate_recipient_key",
                index,
            };
        }
        seenRecipients.push(entry);
        if (entry.suite !== HPKE_BASE_XWING) {
            return {
                tag: "sealing_input_refused",
                reason: "recipient_key_mismatch",
                index,
            };
        }
        budget.debit(
            "cryptographic",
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
        trustedKeys,
        heldKeys,
        segmentKeys: [...sealing.segmentKeys],
        recipientKeys: [...sealing.recipientKeys],
    };
}
