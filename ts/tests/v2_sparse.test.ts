// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { zstdDecompressSync } from "node:zlib";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { readAnswer, encodeAnswer, type SparseRead } from "../src/v2_sparse.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);

/** The read by range of the corpus case `label` of the file `name` (P7 3.9): its capacity, query and budget. */
function readByRange(name: string, label: string): SparseRead {
    const entry = JSON.parse(readFileSync(new URL(name, P7), "utf8"));
    const c = entry.cases.find(
        (item: { label: string }) => item.label === label,
    );
    const cap = c.capacity;
    const file = new URL(c.input_file, P7);
    const credit = (value: number): bigint =>
        value >= Number.MAX_SAFE_INTEGER ? UINT_MAX : BigInt(value);
    return {
        registryVersion: BigInt(c.read.registry_version),
        data: existsSync(file)
            ? readFileSync(file)
            : zstdDecompressSync(
                  readFileSync(new URL(c.input_file + ".zst", P7)),
              ),
        capacity: {
            storedBytesPerFrame: BigInt(cap.stored_bytes_per_frame),
            decodedBytesPerFrame: BigInt(cap.decoded_bytes_per_frame),
            labellingUnits: credit(cap.labelling_units),
            cryptographicUnits: credit(cap.cryptographic_units),
            labelledLines: BigInt(cap.labelled_lines),
            decodedBytesPerRead: BigInt(cap.decoded_bytes_per_read),
            itemsPerRead: BigInt(cap.items_per_read),
            rebuiltBytesPerRead: BigInt(cap.rebuilt_bytes_per_read),
            formedBytesPerRead: BigInt(cap.formed_bytes_per_read),
            labelledBytesPerRead: BigInt(cap.labelled_bytes_per_read),
            access: "sparse",
        },
        query: {
            segmentEnd: c.query.segment_end,
            target:
                c.query.target[0] === "unit"
                    ? {
                          kind: "unit",
                          digest: Buffer.from(c.query.target[1], "hex"),
                      }
                    : { kind: "graph", graph: c.query.target[1] ?? undefined },
            suppression: c.query.suppression,
        },
        failedRead: c.read.read_failure,
        budget: new WorkBudget(
            credit(cap.labelling_units),
            credit(cap.cryptographic_units),
        ),
    };
}

for (const name of readdirSync(P7).filter(
    (name) => name.startsWith("idx-") && name.endsWith(".json"),
)) {
    const entry = JSON.parse(readFileSync(new URL(name, P7), "utf8"));
    for (const c of entry.cases) {
        if (!c.query) continue;
        test(`P7 ${name} ${c.label} answer and range charges`, () => {
            const result = readAnswer(readByRange(name, c.label));
            assert.equal(result.tag, "answer");
            assert.equal(
                Buffer.from(encodeAnswer(result.answer)).toString("hex"),
                c.answer,
            );
            assert.deepEqual(result.reads.ranges, c.ranges);
            assert.equal(result.reads.charged, BigInt(c.charged));
        });
    }
}

test("readAnswer answers a read by range with the visibility of its rows (P7 3.9)", () => {
    const outcome = readAnswer(readByRange("idx-suppress.json", "true"));
    assert.equal(outcome.tag, "answer");
    if (outcome.tag !== "answer") return;
    assert.equal(outcome.answer.outcome, "answered");
    assert.deepEqual(
        outcome.answer.items.map((item) => item.visibility),
        ["hidden", "visible"],
    );
});

test("readAnswer refuses a read by range whose access is not sparse (P7 3.9)", () => {
    const read = readByRange("idx-suppress.json", "true");
    assert.throws(
        () =>
            readAnswer({
                ...read,
                capacity: { ...read.capacity, access: "whole" },
            }),
        RangeError,
    );
});
