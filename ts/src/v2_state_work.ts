// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P12-2 ceilings of one handoff verification pass and the charges made against them.

import { StateCapacity } from "./v2_state_image.js";
import { Meter } from "./v2_state_slots.js";

/** The P12-2 ceilings of one verification pass. */
export interface HandoffLimits {
    inputBytes: number;
    decodedBytes: number;
    pages: number;
    fields: number;
    references: number;
    bytesHashed: number;
    cryptographicOperations: number;
    bytesWritten: number;
    recoveryBytes: number;
}

export const DEFAULT_HANDOFF_LIMITS: HandoffLimits = {
    inputBytes: 1048576,
    decodedBytes: 4194304,
    pages: 64,
    fields: 128,
    references: 256,
    bytesHashed: 16777216,
    cryptographicOperations: 1024,
    bytesWritten: 1048576,
    recoveryBytes: 1048576,
};

type Counted =
    "inputBytes" | "decodedBytes" | "pages" | "fields" | "references";

/** Charge in procedure order. A refused charge throws `StateCapacity`. */
export class Work {
    readonly meter: Meter;
    inputBytes = 0;
    decodedBytes = 0;
    pages = 0;
    fields = 0;
    references = 0;

    constructor(readonly limits: HandoffLimits = DEFAULT_HANDOFF_LIMITS) {
        this.meter = new Meter({
            read: limits.recoveryBytes,
            write: limits.bytesWritten,
            hashed: limits.bytesHashed,
            crypto: limits.cryptographicOperations,
        });
    }

    debit(resource: Counted, count: number): void {
        const total = this[resource] + count;
        if (total > this.limits[resource])
            throw new StateCapacity(resource, total);
        this[resource] = total;
    }

    totals(): Record<string, number> {
        const meter = this.meter;
        return {
            input_bytes: this.inputBytes,
            decoded_bytes: this.decodedBytes,
            pages: this.pages,
            fields: this.fields,
            references: this.references,
            bytes_hashed: meter.hashed,
            cryptographic_operations: meter.crypto,
            bytes_written: meter.write,
            recovery_bytes: meter.read,
        };
    }
}
