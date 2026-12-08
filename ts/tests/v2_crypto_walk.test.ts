// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import {
    walkCryptographic,
    type CryptographicWalk,
} from "../src/v2_crypto_walk.js";
import { decodeReadStopped, encodeReadStopped } from "../src/v2_read_result.js";
import type { CallerKeyInput } from "../src/v2_key_input.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));

interface Case {
    label: string;
    input_file: string;
    capacity: { labelling_units: number; cryptographic_units: number };
    read?: {
        trusted_keys: string[];
        held_keys: [string, number, string][];
        signal?: string;
    };
    read_stopped?: string;
    result?: { cryptographic_total?: number };
}

/** A recorded credit: the maximum is recorded as a value beyond the exact integers of JSON. */
const credit = (value: number): bigint =>
    value >= Number.MAX_SAFE_INTEGER ? UINT_MAX : BigInt(value);

const ENTRIES = [
    "read__budget__signature.json",
    "read__budget__signatures-repeated.json",
    "read__budget__cancelled.json",
];

function casesOf(file: string): { entry: string; c: Case }[] {
    const entry = JSON.parse(readFileSync(new URL(file, P7), "utf8"));
    return (entry.cases as Case[]).map((c) => ({ entry: entry.name, c }));
}

function inputOf(c: Case): CallerKeyInput {
    const trusted = c.read?.trusted_keys ?? [];
    const held = c.read?.held_keys ?? [];
    return {
        trustedKeys: trusted.map(hex),
        heldKeys: held.map(([keyId, algorithm, publicKey]) => ({
            keyId: hex(keyId),
            algorithm: BigInt(algorithm),
            publicKey: hex(publicKey),
        })),
    };
}

function walkOf(c: Case): CryptographicWalk {
    const data = Uint8Array.from(readFileSync(new URL(c.input_file, P7)));
    // A signal observed at the first observation point is a signal that is set from the start.
    const signalled = c.read?.signal !== undefined;
    const budget = new WorkBudget(
        credit(c.capacity.labelling_units),
        credit(c.capacity.cryptographic_units),
        { cancelled: () => signalled },
    );
    return walkCryptographic(data, inputOf(c), budget);
}

for (const file of ENTRIES) {
    for (const { entry, c } of casesOf(file)) {
        if (c.read_stopped !== undefined) {
            test(`${entry} ${c.label} stops as recorded through the cryptographic walk`, () => {
                const outcome = walkOf(c);
                assert.equal(outcome.tag, "stopped");
                if (outcome.tag !== "stopped") return;
                assert.deepEqual(
                    encodeReadStopped(outcome.stopped),
                    hex(c.read_stopped as string),
                );
                assert.deepEqual(
                    decodeReadStopped(hex(c.read_stopped as string)),
                    outcome.stopped,
                );
            });
        } else if (c.result?.cryptographic_total !== undefined) {
            test(`${entry} ${c.label} completes the cryptographic charges with the recorded remainder`, () => {
                const outcome = walkOf(c);
                assert.equal(outcome.tag, "walked");
                if (outcome.tag !== "walked") return;
                assert.equal(
                    credit(c.capacity.cryptographic_units) - outcome.remaining,
                    BigInt(c.result?.cryptographic_total as number),
                );
            });
        }
    }
}
