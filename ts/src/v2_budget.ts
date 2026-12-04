// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/** P7 section 2.2 defines two credits and the observation points for cancellation. */
export type BudgetResource = "labelling" | "cryptographic";
export type LabellingStage = 3n | 4n | 6n | 7n | 8n;
type WorkStage = LabellingStage | 1n | 2n | 5n | 9n;

/** The largest value of a credit: an unsigned 64-bit integer. */
export const UINT_MAX = (1n << 64n) - 1n;

/** `R(k)`: the number of rounds of a merge sort of `k` items (L1, "The work budget"). */
export function sortRounds(items: number): number {
    if (!Number.isSafeInteger(items) || items < 0) {
        throw new RangeError("a sort count must be a non-negative integer");
    }
    // ceil(log2 k) is the bit length of k - 1 for k >= 2, computed exactly.
    return items >= 2 ? (items - 1).toString(2).length : 0;
}

/** The budget refusal of one failed debit: the resource of its credit and its stage tag. */
export class BudgetExhausted extends Error {
    readonly resource: BudgetResource;
    readonly stage: WorkStage;

    constructor(resource: BudgetResource, stage: WorkStage) {
        super(`work budget exhausted: ${resource} credit at stage ${stage}`);
        this.name = "BudgetExhausted";
        this.resource = resource;
        this.stage = stage;
    }
}

/** The caller's signal was observed at an observation point, so the read ends with `cancelled`. */
export class ReadCancelled extends Error {
    constructor() {
        super("the read was cancelled by its caller");
        this.name = "ReadCancelled";
    }
}

function checkCredit(credit: unknown, name: string): bigint {
    if (typeof credit !== "bigint" || credit < 0n || credit > UINT_MAX) {
        throw new RangeError(`${name} must be an unsigned 64-bit integer`);
    }
    return credit;
}

/**
 * The two credits of one read and the debits made against them (P7 section 2.2).
 *
 * `cancelled` is the caller's signal. It is observed immediately before every
 * debit, and it stops the read with `ReadCancelled` before that debit is made. A
 * failed debit leaves the remaining value unchanged and throws `BudgetExhausted`;
 * a successful debit subtracts its charge. A charge of zero never fails.
 */
export class WorkBudget {
    readonly #remaining: Record<BudgetResource, bigint>;
    readonly #cancelled: (() => boolean) | undefined;

    /**
     * @throws RangeError when a credit is not an unsigned 64-bit integer.
     */
    constructor(
        labellingUnits: bigint,
        cryptographicUnits: bigint,
        options: { cancelled?: () => boolean } = {},
    ) {
        this.#remaining = {
            labelling: checkCredit(labellingUnits, "labelling credit"),
            cryptographic: checkCredit(
                cryptographicUnits,
                "cryptographic credit",
            ),
        };
        this.#cancelled = options.cancelled;
    }

    /** The remaining value of one credit. */
    remaining(resource: BudgetResource): bigint {
        return this.#remaining[resource];
    }

    /**
     * Observes the caller's signal at a stage boundary.
     *
     * @throws ReadCancelled when the signal is set.
     */
    boundary(): void {
        if (this.#cancelled !== undefined && this.#cancelled()) {
            throw new ReadCancelled();
        }
    }

    /**
     * Debits `units` of one credit before the operation that they measure.
     *
     * @throws ReadCancelled when the caller's signal is observed first.
     * @throws BudgetExhausted when `units` exceeds the remaining value.
     * @throws RangeError when `units` is negative or has the wrong type.
     */
    debit(stage: WorkStage, units: bigint): void {
        this.boundary();
        if (typeof units !== "bigint" || units < 0n) {
            throw new RangeError("a charge must be a nonnegative bigint");
        }
        const resource =
            stage === 1n || stage === 2n || stage === 5n || stage === 9n
                ? "cryptographic"
                : "labelling";
        if (units > this.#remaining[resource]) {
            throw new BudgetExhausted(resource, stage);
        }
        this.#remaining[resource] -= units;
    }
}
