// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
    BudgetExhausted,
    PRIMITIVE,
    STAGE,
    UINT_MAX,
    WorkBudget,
    primitiveCharge,
    type BudgetResource,
} from "../src/v2_budget.js";
import { readWire, type WireRead } from "../src/v2_segment.js";
import {
    COMPOSITE_ALGORITHM,
    type HeldKey,
    type SignatureResult,
} from "../src/v2_signature.js";

const P6 = new URL("../../../vectors/v2/P6/", import.meta.url);
const bytes = (name: string): Uint8Array =>
    new Uint8Array(readFileSync(new URL(name, P6)));

const signer = JSON.parse(
    readFileSync(new URL("sign-composite-reproduce.json", P6), "utf8"),
).cases[0];
const heldKey: HeldKey = {
    keyId: Uint8Array.from(Buffer.from(signer.signer.key_id, "hex")),
    algorithm: COMPOSITE_ALGORITHM,
    publicKey: bytes(signer.public_key_file),
};

/** The debit that a budget was asked to make: its credit, its stage tag and the charge. */
type Debit = [BudgetResource, bigint, bigint];

/** A budget that records every debit it is asked to make, in order, before it makes it. */
class RecordingBudget extends WorkBudget {
    readonly debits: Debit[] = [];

    override debit(
        resource: BudgetResource,
        stage: bigint,
        units: bigint,
    ): void {
        this.debits.push([resource, stage, units]);
        super.debit(resource, stage, units);
    }
}

/** The signature results of a read, in segment, frame and signature order. */
function resultsOf(read: WireRead): SignatureResult[] {
    return read.segments.flatMap((segment) =>
        segment.frames.flatMap((frame) => frame.signatures),
    );
}

/** The charge of one verification of a composite signature (P7 section 2.2, tag 5). */
const COMPOSITE_CHARGE = primitiveCharge(
    PRIMITIVE.mldsa65Ed25519Verification,
    32n,
);

/** The debit that P7 section 2.2 gives one eligible composite verification. */
const COMPOSITE_DEBIT: Debit = [
    "cryptographic",
    STAGE.signatureVerification,
    COMPOSITE_CHARGE,
];

/** Two segments: the first holds two valid composite records, the second one valid composite record. */
const TWO_SEGMENTS = Uint8Array.from([
    ...bytes("composite-hedged.both.bin"),
    ...bytes("composite-honest.bin"),
]);

test("readWire debits one composite verification for each eligible signature, in file order", () => {
    const budget = new RecordingBudget(UINT_MAX, UINT_MAX);
    const read = readWire(TWO_SEGMENTS, undefined, [heldKey], budget);
    assert.equal(read.stop, undefined);
    assert.deepEqual(
        resultsOf(read).map((result) => [result.status, result.reason]),
        [
            ["valid", undefined],
            ["valid", undefined],
            ["valid", undefined],
        ],
    );
    assert.deepEqual(budget.debits, [
        COMPOSITE_DEBIT,
        COMPOSITE_DEBIT,
        COMPOSITE_DEBIT,
    ]);
});

test("the credit of exactly the eligible charges completes, and one unit less stops at the last debit", () => {
    const total = COMPOSITE_CHARGE * 3n;
    const exact = new RecordingBudget(UINT_MAX, total);
    readWire(TWO_SEGMENTS, undefined, [heldKey], exact);
    assert.equal(exact.remaining("cryptographic"), 0n);

    const short = new RecordingBudget(UINT_MAX, total - 1n);
    assert.throws(
        () => readWire(TWO_SEGMENTS, undefined, [heldKey], short),
        (error: unknown) =>
            error instanceof BudgetExhausted &&
            error.resource === "cryptographic" &&
            error.stage === STAGE.signatureVerification,
    );
    // The failed debit is the third and last eligible verification; nothing follows it.
    assert.equal(short.debits.length, 3);
});

test("a signature whose key is not held is not verified and debits nothing", () => {
    const budget = new RecordingBudget(UINT_MAX, 0n);
    const read = readWire(bytes("composite-honest.bin"), undefined, [], budget);
    assert.equal(read.stop, undefined);
    assert.deepEqual(
        resultsOf(read).map((result) => result.reason),
        ["key_not_held"],
    );
    assert.deepEqual(budget.debits, []);
    assert.equal(budget.remaining("cryptographic"), 0n);
});
