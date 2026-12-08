// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The cryptographic part of a whole read of a file that holds sealed frames (P7 section 2.2,
//! tags 1, 2, 5 and 9): the caller key-input schedule, the key resolution and the openings of
//! every segment, then the signature verifications of every segment.
//!
//! This is the sealed counterpart of `walkCryptographic`, which refuses a file with sealed
//! frames. It charges no labelling, so it needs a labelling credit at its maximum, as that walk
//! does. The phases follow P7 section 3 and the event sequence of P7 2.2 for access `whole`: the
//! openings (phase `R11`) of all segments run before the signatures (phase `R20`).

import { DEFAULT_CAPACITY, type ReadCapacity } from "./v2_payload.js";
import { readWire, type WireFrame } from "./v2_segment.js";
import {
    BudgetExhausted,
    PRIMITIVE,
    ReadCancelled,
    STAGE,
    UINT_MAX,
    primitiveCharge,
    type WorkBudget,
} from "./v2_budget.js";
import { scheduleKeyInput, type CallerKeyInput } from "./v2_key_input.js";
import {
    openSealedSegment,
    type SealedReadState,
} from "./v2_sealed_segment.js";
import type { CryptographicWalk } from "./v2_crypto_walk.js";
import {
    COMPOSITE_ALGORITHM,
    ED25519_ALGORITHM,
    type SignatureResult,
} from "./v2_signature.js";

/** The reasons of a signature that the reader does not verify, so that it debits nothing (P6 6.2). */
const UNCHARGED_REASONS = new Set<string>([
    "unknown_signature_algorithm",
    "key_not_held",
    "key_mismatch",
    "value_length",
]);

function chargedSignatures(frame: WireFrame): SignatureResult[] {
    return frame.signatures.filter(
        (s) => s.reason === undefined || !UNCHARGED_REASONS.has(s.reason),
    );
}

/**
 * Walks the cryptographic charges of a whole read of `data`, with the sealed frames of
 * registry version 2 opened under the caller's `input` (P7 2.2).
 *
 * A failed debit or an observed signal ends the walk with its `read_stopped`, and a sealing
 * input that is not valid returns `sealing_input_refused` before any byte is read (P8 4.4).
 * `read` carries the failed openings of the read (P8-37) and is shared across segments.
 *
 * @throws RangeError when the labelling credit is not at its maximum.
 */
export function walkSealedCryptographic(
    data: Uint8Array,
    input: CallerKeyInput,
    budget: WorkBudget,
    capacity: ReadCapacity = DEFAULT_CAPACITY,
    read: SealedReadState = { failedOpenings: new Map() },
): CryptographicWalk {
    if (budget.remaining("labelling") !== UINT_MAX) {
        throw new RangeError(
            "the cryptographic walk charges no labelling; its labelling credit must be at its maximum",
        );
    }
    try {
        const schedule = scheduleKeyInput(input, budget);
        if (schedule.tag === "sealing_input_refused") {
            return {
                tag: "sealing_input_refused",
                reason: schedule.reason,
                index: schedule.index,
            };
        }
        const wire = readWire(
            data,
            capacity,
            schedule.heldKeys.map((h) => h.key),
        );
        const sealing = {
            segmentKeys: schedule.segmentKeys,
            recipientKeys: schedule.recipientKeys,
        };
        const decodedLimit = capacity.decodedBytesPerFrame;
        for (const segment of wire.segments) {
            openSealedSegment({
                segment,
                sealing,
                budget,
                read,
                decodedLimit,
            });
        }
        for (const segment of wire.segments) {
            for (const frame of segment.frames) {
                for (const signature of chargedSignatures(frame)) {
                    const constant =
                        signature.algorithm === ED25519_ALGORITHM
                            ? PRIMITIVE.ed25519Verification
                            : signature.algorithm === COMPOSITE_ALGORITHM
                              ? PRIMITIVE.mldsa65Ed25519Verification
                              : undefined;
                    if (constant === undefined) {
                        throw new Error(
                            "a charged signature has an algorithm without a constant",
                        );
                    }
                    budget.debit(
                        "cryptographic",
                        STAGE.signatureVerification,
                        primitiveCharge(constant, 32n),
                    );
                }
            }
        }
        return { tag: "walked", remaining: budget.remaining("cryptographic") };
    } catch (error) {
        if (error instanceof BudgetExhausted || error instanceof ReadCancelled) {
            return { tag: "stopped", stopped: error.stopped() };
        }
        throw error;
    }
}
