// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The work budget of a v2 read (P7 section 2.2): two credits, checked debits
//! and the typed stops `budget` and `cancelled`.
//!
//! A read holds one remaining value for each credit. Every metered operation is
//! debited before it starts. A debit that its credit cannot cover stops the read
//! with `BudgetExhausted`; a caller signal observed at an observation point stops
//! it with `ReadCancelled`. Neither is a result of the read.

/** The resources of the two credits, in the code order of `budget_resource` (P2). */
export const BUDGET_RESOURCE = ["labelling", "cryptographic"] as const;
export type BudgetResource = (typeof BUDGET_RESOURCE)[number];

/** The largest value of a credit or of a charge: an unsigned 64-bit integer. */
export const UINT_MAX = (1n << 64n) - 1n;

/** The stage tags of the table "STAGE TAGS" of P7 section 2.2. */
export const STAGE = {
    sealedKeyResolution: 1n,
    sealedOpening: 2n,
    ownFoldLabelling: 3n,
    foldLabelling: 4n,
    signatureVerification: 5n,
    canonicalCheck: 6n,
    converterLabelling: 7n,
    converterCompaction: 8n,
    keyInputValidation: 9n,
} as const;

/** `read_stopped` (P7 section 1.1): the result of a read that a debit or the signal ended. */
export type ReadStopped =
    | { tag: "budget"; resource: BudgetResource; stage: bigint }
    | { tag: "cancelled" };

/**
 * A primitive cryptographic charge of the form `base + perBlock * ceil(n / 8)`
 * (P7 section 2.2, CRYPTOGRAPHIC CONSTANTS).
 */
export interface PrimitiveConstant {
    readonly base: bigint;
    readonly perBlock: bigint;
}

/** The rows of the cryptographic constants of P7 section 2.2, by operation. */
export const PRIMITIVE = {
    /** Tag 1, `hpke_base_xwing`: unwrap of one recipient entry. */
    unwrap: { base: 32n, perBlock: 1n },
    /** Tag 2, `aes256_gcm_siv`: opening of one sealed frame. */
    opening: { base: 8n, perBlock: 1n },
    /** Tag 5, `ed25519`: verification of one signature. */
    ed25519Verification: { base: 16n, perBlock: 1n },
    /** Tag 5, `mldsa65_ed25519`: verification of one signature. */
    mldsa65Ed25519Verification: { base: 64n, perBlock: 1n },
    /** Tag 9, `ed25519`: identifier of one held verification key. */
    ed25519Identifier: { base: 8n, perBlock: 1n },
    /** Tag 9, `mldsa65_ed25519`: identifier of one held verification key. */
    mldsa65Ed25519Identifier: { base: 64n, perBlock: 1n },
    /** Tag 9, `hpke_base_xwing`: derivation and identifier of one recipient key. */
    xwingDerivation: { base: 64n, perBlock: 1n },
} as const satisfies Record<string, PrimitiveConstant>;

/** `ceil(n / 8)` for a length `n` of bytes. */
export function blocks(length: number | bigint): bigint {
    const n = BigInt(length);
    return (n + 7n) / 8n;
}

/** The charge `base + perBlock * ceil(n / 8)` of a primitive constant for an operand of `length` bytes. */
export function primitiveCharge(
    constant: PrimitiveConstant,
    length: number | bigint,
): bigint {
    return constant.base + constant.perBlock * blocks(length);
}

/** `R(k)`: the number of rounds of a merge sort of `k` items (L1, "The work budget"). */
export function sortRounds(items: number): number {
    if (!Number.isSafeInteger(items) || items < 0) {
        throw new RangeError("a sort count must be a non-negative integer");
    }
    // ceil(log2 k) is the bit length of k - 1 for k >= 2, computed exactly.
    return items >= 2 ? (items - 1).toString(2).length : 0;
}

/**
 * The charge of a merge sort of items of the given logical sizes: `R(k) · Σ (1 + ceil(k_i / 8))`
 * (L1, THE SORT BOUND). The sizes are fixed before the sort starts.
 */
export function sortCharge(logicalSizes: readonly (number | bigint)[]): bigint {
    const total = logicalSizes.reduce<bigint>(
        (sum, size) => sum + 1n + blocks(size),
        0n,
    );
    return BigInt(sortRounds(logicalSizes.length)) * total;
}

/** The scan charge `1 + ceil(k / 8)` of one caller input entry of logical size `k` (P7 2.2, tag 9). */
export function scanCharge(logicalSize: number | bigint): bigint {
    return 1n + blocks(logicalSize);
}

/** The budget refusal of one failed debit: the resource of its credit and its stage tag. */
export class BudgetExhausted extends Error {
    readonly resource: BudgetResource;
    readonly stage: bigint;

    constructor(resource: BudgetResource, stage: bigint) {
        super(`work budget exhausted: ${resource} credit at stage ${stage}`);
        this.name = "BudgetExhausted";
        this.resource = resource;
        this.stage = stage;
    }

    /** The `read_stopped` that this refusal ends the read with. */
    stopped(): ReadStopped {
        return { tag: "budget", resource: this.resource, stage: this.stage };
    }
}

/** The caller's signal was observed at an observation point, so the read ends with `cancelled`. */
export class ReadCancelled extends Error {
    constructor() {
        super("the read was cancelled by its caller");
        this.name = "ReadCancelled";
    }

    /** The `read_stopped` that the cancellation ends the read with. */
    stopped(): ReadStopped {
        return { tag: "cancelled" };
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
     * @throws RangeError when `units` is not a non-negative unsigned 64-bit integer.
     */
    debit(resource: BudgetResource, stage: bigint, units: bigint): void {
        this.boundary();
        if (typeof units !== "bigint" || units < 0n || units > UINT_MAX) {
            throw new RangeError("a charge must be an unsigned 64-bit integer");
        }
        if (units > this.#remaining[resource]) {
            throw new BudgetExhausted(resource, stage);
        }
        this.#remaining[resource] -= units;
    }
}
