// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The cryptographic part of a whole read in the access order of P7 section 2.2 (tags 9
//! and 5): the caller key-input schedule, then the signature verifications of every
//! segment in file order.
//!
//! This walk charges no labelling (tags 3, 4 and 6). It is therefore defined only for a
//! labelling credit at its maximum, where no labelling debit can fail and no stop depends on
//! the labelling charges. A file that holds a `keys` frame (17) or a `sealed` frame (18) is
//! refused, because the walk does not yet open sealed frames (tags 1 and 2).

import { DEFAULT_CAPACITY, type ReadCapacity } from "./v2_payload.js";
import { readWire } from "./v2_segment.js";
import {
    BudgetExhausted,
    ReadCancelled,
    UINT_MAX,
    type ReadStopped,
    type WorkBudget,
} from "./v2_budget.js";
import {
    scheduleKeyInput,
    type CallerKeyInput,
    type SealingRefusalReason,
} from "./v2_key_input.js";

/** The frame types whose charges the walk does not yet make (P8 3.1): `keys` 17 and `sealed` 18. */
const SEALED_FRAME_TYPES = new Set<bigint>([17n, 18n]);

/** The outcome of the cryptographic walk of a read. */
export type CryptographicWalk =
    | { tag: "stopped"; stopped: ReadStopped }
    | {
          tag: "sealing_input_refused";
          reason: SealingRefusalReason;
          index: number;
      }
    | { tag: "walked"; remaining: bigint };

/**
 * Walks the cryptographic charges of a whole read of `data` with the budget `budget`.
 *
 * The key-input schedule runs first (P7 tag 9). Then `readWire` debits one tag-5 charge for each
 * signature that the production verifier reaches (P6 6.2, step 6), in the closing-phase order of
 * P7 section 2.2. A failed debit or an observed signal ends the walk with its `read_stopped`; a
 * walk that makes every debit returns the remaining credit.
 *
 * @throws RangeError when the labelling credit is not at its maximum (see module note).
 * @throws Error when the file holds a sealed frame or a keys frame, which this walk does not
 *   yet charge. The refusal follows the signature debits of the closing phase.
 */
export function walkCryptographic(
    data: Uint8Array,
    input: CallerKeyInput,
    budget: WorkBudget,
    capacity: ReadCapacity = DEFAULT_CAPACITY,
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
            budget,
        );
        for (const segment of wire.segments) {
            for (const frame of segment.frames) {
                if (
                    frame.frameType !== undefined &&
                    SEALED_FRAME_TYPES.has(frame.frameType)
                ) {
                    throw new Error(
                        "the cryptographic walk does not yet charge keys or sealed frames (P8 tags 1 and 2)",
                    );
                }
            }
        }
        return { tag: "walked", remaining: budget.remaining("cryptographic") };
    } catch (error) {
        if (
            error instanceof BudgetExhausted ||
            error instanceof ReadCancelled
        ) {
            return { tag: "stopped", stopped: error.stopped() };
        }
        throw error;
    }
}
