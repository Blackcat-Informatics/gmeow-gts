// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { scheduleKeyInput } from "../src/v2_key_input.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));

interface SealedRead {
    trusted_keys: string[];
    held_keys: [string, number, string][];
    sealing_input: {
        segment_keys: unknown[];
        recipient_keys: {
            suite: number;
            recipient_key_id: string;
            seed: string;
        }[];
    };
}

test("the sealed example's key inputs validate and cost the recorded 100 units", () => {
    const entry = JSON.parse(
        readFileSync(new URL("read__budget__sealed-example.json", P7), "utf8"),
    );
    const read: SealedRead = entry.cases.find(
        (c: { label: string }) => c.label === "credit-200",
    ).read;
    const budget = new WorkBudget(UINT_MAX, 100n);
    const outcome = scheduleKeyInput(
        {
            trustedKeys: read.trusted_keys.map(hex),
            heldKeys: read.held_keys.map(([keyId, algorithm, publicKey]) => ({
                keyId: hex(keyId),
                algorithm: BigInt(algorithm),
                publicKey: hex(publicKey),
            })),
            sealingInput: {
                segmentKeys: [],
                recipientKeys: read.sealing_input.recipient_keys.map((r) => ({
                    suite: BigInt(r.suite),
                    recipientKeyId: hex(r.recipient_key_id),
                    seed: hex(r.seed),
                })),
            },
        },
        budget,
    );
    assert.equal(outcome.tag, "validated");
    assert.equal(budget.remaining("cryptographic"), 0n);
});
