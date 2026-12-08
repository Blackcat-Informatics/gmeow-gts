// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import {
    BudgetExhausted,
    PRIMITIVE,
    ReadCancelled,
    STAGE,
    UINT_MAX,
    WorkBudget,
    primitiveCharge,
    scanCharge,
    sortCharge,
    sortRounds,
} from "../src/v2_budget.js";
import { decodeReadStopped, encodeReadStopped } from "../src/v2_read_result.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));

interface BudgetCase {
    name: string;
    label: string;
    capacity: { labelling_units: string; cryptographic_units: string };
    read_stopped?: string;
    result?: Record<string, number>;
}

const budgetCases: BudgetCase[] = readdirSync(P7)
    .filter(
        (name) => name.startsWith("read__budget__") && name.endsWith(".json"),
    )
    .sort()
    .flatMap((name) => {
        const entry = JSON.parse(readFileSync(new URL(name, P7), "utf8"));
        return (entry.cases as BudgetCase[]).map((c) => ({
            ...c,
            name: entry.name,
        }));
    });

function caseOf(entry: string, label: string): BudgetCase {
    const found = budgetCases.find(
        (c) => c.name === entry && c.label === label,
    );
    assert.ok(found, `${entry} ${label} is in the corpus`);
    return found;
}

test("every recorded read_stopped of the budget entries decodes and encodes back to its bytes", () => {
    const stopped = budgetCases.filter((c) => c.read_stopped !== undefined);
    assert.ok(
        stopped.length > 0,
        "the corpus holds recorded read_stopped values",
    );
    for (const c of stopped) {
        const bytes = hex(c.read_stopped as string);
        const value = decodeReadStopped(bytes);
        assert.deepEqual(
            encodeReadStopped(value),
            bytes,
            `${c.name} ${c.label}`,
        );
    }
});

test("the recorded budget stop at the second signature is cryptographic at stage 5", () => {
    const c = caseOf("read/budget/sealed-example", "credit-199");
    assert.deepEqual(decodeReadStopped(hex(c.read_stopped as string)), {
        tag: "budget",
        resource: "cryptographic",
        stage: 5n,
    });
});

test("the recorded cancellation decodes to cancelled and no budget", () => {
    const c = caseOf("read/budget/cancelled", "signal-observed");
    assert.deepEqual(decodeReadStopped(hex(c.read_stopped as string)), {
        tag: "cancelled",
    });
});

test("a read_stopped with an unknown variant, resource, or trailing bytes is refused", () => {
    assert.throws(() => decodeReadStopped(hex("8103")), RangeError); // variant 3
    assert.throws(() => decodeReadStopped(hex("83010203")), RangeError); // resource 2
    assert.throws(() => decodeReadStopped(hex("820200")), RangeError); // cancelled with a field
    assert.throws(() => decodeReadStopped(hex("810200"))); // trailing data
});

test("a credit is an unsigned 64-bit integer: zero and the maximum are admitted, outside values refused", () => {
    assert.doesNotThrow(() => new WorkBudget(0n, 0n));
    assert.doesNotThrow(() => new WorkBudget(UINT_MAX, UINT_MAX));
    assert.throws(() => new WorkBudget(UINT_MAX + 1n, 0n), RangeError);
    assert.throws(() => new WorkBudget(0n, -1n), RangeError);
    assert.throws(() => new WorkBudget(1 as unknown as bigint, 0n), RangeError);
});

test("a debit equal to the remaining credit succeeds, one above it stops at that stage", () => {
    const budget = new WorkBudget(5n, 0n);
    budget.debit("labelling", STAGE.foldLabelling, 5n);
    assert.equal(budget.remaining("labelling"), 0n);
    assert.throws(
        () => budget.debit("labelling", STAGE.foldLabelling, 1n),
        (error: unknown) =>
            error instanceof BudgetExhausted &&
            error.resource === "labelling" &&
            error.stage === STAGE.foldLabelling &&
            error.stopped().tag === "budget",
    );
    assert.equal(
        budget.remaining("labelling"),
        0n,
        "a failed debit changes nothing",
    );
});

test("a zero charge never fails, even with a zero credit", () => {
    const budget = new WorkBudget(0n, 0n);
    assert.doesNotThrow(() =>
        budget.debit("cryptographic", STAGE.signatureVerification, 0n),
    );
});

test("a signal observed before a debit ends the read as cancelled, even where the debit would also fail", () => {
    let signalled = false;
    const budget = new WorkBudget(0n, 0n, { cancelled: () => signalled });
    signalled = true;
    assert.throws(
        () => budget.debit("cryptographic", STAGE.signatureVerification, 20n),
        (error: unknown) =>
            error instanceof ReadCancelled &&
            !(error instanceof BudgetExhausted) &&
            error.stopped().tag === "cancelled",
    );
    assert.equal(
        budget.remaining("cryptographic"),
        0n,
        "no debit is made after the signal",
    );
});

test("the sort rounds are ceil(log2 k) for k of at least two and zero below", () => {
    assert.deepEqual(
        [0, 1, 2, 3, 4, 5, 8, 9].map(sortRounds),
        [0, 0, 1, 2, 2, 3, 3, 4],
    );
});

test("the worked cryptographic credit of P7 2.2 debits 200 in total and stops the second signature at 199", () => {
    const expected = caseOf("read/budget/sealed-example", "credit-200");
    // The debits of the worked example, in event order: the scan and the identifier of the
    // held key, the scan and the derivation of the recipient key, the unwrap, the opening,
    // and the two verifications of 32-byte messages.
    const debits = [
        { tag: STAGE.keyInputValidation, units: scanCharge(70n) },
        {
            tag: STAGE.keyInputValidation,
            units: primitiveCharge(PRIMITIVE.ed25519Identifier, 32n),
        },
        { tag: STAGE.keyInputValidation, units: scanCharge(70n) },
        {
            tag: STAGE.keyInputValidation,
            units: primitiveCharge(PRIMITIVE.xwingDerivation, 32n),
        },
        {
            tag: STAGE.sealedKeyResolution,
            units: primitiveCharge(PRIMITIVE.unwrap, 48n),
        },
        {
            tag: STAGE.sealedOpening,
            units: primitiveCharge(PRIMITIVE.opening, 112n),
        },
        {
            tag: STAGE.signatureVerification,
            units: primitiveCharge(PRIMITIVE.ed25519Verification, 32n),
        },
        {
            tag: STAGE.signatureVerification,
            units: primitiveCharge(PRIMITIVE.ed25519Verification, 32n),
        },
    ];
    assert.deepEqual(
        debits.map((d) => d.units),
        [10n, 12n, 10n, 68n, 38n, 22n, 20n, 20n],
    );
    const total = debits.reduce((sum, d) => sum + d.units, 0n);
    assert.equal(total, BigInt(expected.result?.cryptographic_total ?? -1));

    const run = (credit: bigint) => {
        const budget = new WorkBudget(UINT_MAX, credit);
        for (const d of debits) budget.debit("cryptographic", d.tag, d.units);
        return budget.remaining("cryptographic");
    };
    assert.equal(run(200n), 0n);
    assert.throws(
        () => run(199n),
        (error: unknown) => {
            if (!(error instanceof BudgetExhausted)) return false;
            return (
                error.resource === "cryptographic" &&
                error.stage === STAGE.signatureVerification
            );
        },
    );
});

test("a duplicate held key costs its two scans, the sort of the pair and one identifier, as the corpus records", () => {
    const expected = caseOf("read/budget/signature", "held-twice-credit-52");
    const duplicatePair =
        scanCharge(70n) * 2n +
        sortCharge([70n, 70n]) +
        primitiveCharge(PRIMITIVE.ed25519Identifier, 32n);
    assert.equal(duplicatePair, 52n);
    assert.equal(
        duplicatePair,
        BigInt(expected.result?.cryptographic_key_input ?? -1),
    );
});
