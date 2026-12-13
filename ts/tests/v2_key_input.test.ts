// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { BudgetExhausted, UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { scheduleKeyInput, type CallerKeyInput } from "../src/v2_key_input.js";
import type { HeldKey } from "../src/v2_signature.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));

interface RecordedCase {
    label: string;
    capacity: { cryptographic_units: string };
    read: {
        trusted_keys: string[];
        held_keys: [string, number, string][];
    };
    read_stopped?: string;
    result?: { cryptographic_key_input?: number };
}

function signatureCase(label: string): RecordedCase {
    const entry = JSON.parse(
        readFileSync(new URL("read__budget__signature.json", P7), "utf8"),
    );
    const found = (entry.cases as RecordedCase[]).find(
        (c) => c.label === label,
    );
    assert.ok(found, `read/budget/signature ${label} is in the corpus`);
    return found;
}

/** The caller input of a recorded case, with its keys as the schedule offers them. */
function inputOf(c: RecordedCase): CallerKeyInput {
    return {
        trustedKeys: c.read.trusted_keys.map(hex),
        heldKeys: c.read.held_keys.map(
            ([keyId, algorithm, publicKey]): HeldKey => ({
                keyId: hex(keyId),
                algorithm: BigInt(algorithm),
                publicKey: hex(publicKey),
            }),
        ),
    };
}

test("the key inputs of the recorded signature cases cost the recorded key-input totals", () => {
    for (const label of [
        "trusted-and-held-credit-640",
        "held-only-credit-634",
        "held-twice-credit-1396",
    ]) {
        const c = signatureCase(label);
        const total = BigInt(c.result?.cryptographic_key_input ?? -1);
        const budget = new WorkBudget(UINT_MAX, total);
        const outcome = scheduleKeyInput(inputOf(c), budget);
        assert.equal(outcome.tag, "validated", label);
        assert.equal(
            budget.remaining("cryptographic"),
            0n,
            `${label} spends its key input exactly`,
        );
    }
});

test("the duplicate held key is one canonical key with one identifier", () => {
    const c = signatureCase("held-twice-credit-1396");
    const budget = new WorkBudget(UINT_MAX, UINT_MAX);
    const outcome = scheduleKeyInput(inputOf(c), budget);
    assert.equal(outcome.tag, "validated");
    if (outcome.tag !== "validated") return;
    assert.equal(outcome.heldKeys.length, 1);
    assert.ok(outcome.heldKeys[0].identifier !== undefined);
});

test("the trusted and held key inputs stop at stage 9 when the credit cannot cover their scans and identifiers", () => {
    for (const label of [
        "trusted-and-held-credit-0",
        "trusted-and-held-credit-571",
    ]) {
        const c = signatureCase(label);
        const budget = new WorkBudget(
            UINT_MAX,
            BigInt(c.capacity.cryptographic_units),
        );
        assert.throws(
            () => scheduleKeyInput(inputOf(c), budget),
            (error: unknown) =>
                error instanceof BudgetExhausted &&
                error.resource === "cryptographic" &&
                error.stage === 9n,
            label,
        );
    }
});

test("a caller key input completes at exactly its total and stops one unit below it", () => {
    const c = signatureCase("trusted-and-held-credit-640");
    assert.throws(
        () => scheduleKeyInput(inputOf(c), new WorkBudget(UINT_MAX, 571n)),
        (error: unknown) =>
            error instanceof BudgetExhausted && error.stage === 9n,
    );
    assert.doesNotThrow(() =>
        scheduleKeyInput(inputOf(c), new WorkBudget(UINT_MAX, 572n)),
    );
});

test("a zero credit still ends the schedule at its first debit, before any byte is read", () => {
    const c = signatureCase("held-only-credit-633");
    assert.throws(
        () => scheduleKeyInput(inputOf(c), new WorkBudget(UINT_MAX, 0n)),
        (error: unknown) =>
            error instanceof BudgetExhausted && error.stage === 9n,
    );
});

test("a duplicate segment key is refused at its index and no recipient entry is scanned", () => {
    const entry = {
        keyId: new Uint8Array(32).fill(7),
        segmentKey: new Uint8Array(32).fill(9),
    };
    const recipient = {
        suite: 1n,
        recipientKeyId: new Uint8Array(32).fill(3),
        seed: new Uint8Array(32).fill(5),
    };
    // Two segment entries of 69 bytes: a scan of 10 each, and the ordering of two items: R(2) · 20.
    const budget = new WorkBudget(UINT_MAX, 1000n);
    const outcome = scheduleKeyInput(
        {
            trustedKeys: [],
            heldKeys: [],
            sealingInput: {
                segmentKeys: [entry, entry],
                recipientKeys: [recipient],
            },
        },
        budget,
    );
    assert.deepEqual(outcome, {
        tag: "sealing_input_refused",
        reason: "duplicate_segment_key",
        index: 1,
    });
    assert.equal(budget.remaining("cryptographic"), 1000n - 40n);
});

test("a recipient suite the registry does not define is refused without a key derivation", () => {
    const budget = new WorkBudget(UINT_MAX, UINT_MAX);
    const outcome = scheduleKeyInput(
        {
            trustedKeys: [],
            heldKeys: [],
            sealingInput: {
                segmentKeys: [],
                recipientKeys: [
                    {
                        suite: 2n,
                        recipientKeyId: new Uint8Array(32),
                        seed: new Uint8Array(32),
                    },
                ],
            },
        },
        budget,
    );
    assert.deepEqual(outcome, {
        tag: "sealing_input_refused",
        reason: "recipient_key_mismatch",
        index: 0,
    });
});
