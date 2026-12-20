// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import {
    bundleFailures,
    spend,
    type NestedRead,
    type NestedTerm,
    type ReadNested,
    type Usage,
} from "../src/v2_nested.js";
import type { Capacity, ReadResult } from "../src/v2_read_result.js";

const NONE: Usage = {
    items: 0n,
    decodedBytes: 0n,
    rebuiltBytes: 0n,
    formedBytes: 0n,
    labelledBytes: 0n,
    labellingUnits: 0n,
    cryptographicUnits: 0n,
};

const CAPACITY = {
    storedBytesPerFrame: 100n,
    decodedBytesPerFrame: 100n,
    labellingUnits: 100n,
    labelledLines: 100n,
    decodedBytesPerRead: 100n,
    rebuiltBytesPerRead: 100n,
    formedBytesPerRead: 100n,
    labelledBytesPerRead: 100n,
    cryptographicUnits: 100n,
    itemsPerRead: 100n,
    access: "whole",
} as Capacity;

/** A readable nested-file term whose blob is named by `byte`. */
function term(byte: number): NestedTerm {
    return {
        kind: "readable",
        key: byte.toString(16).padStart(2, "0"),
        name: [1n, Uint8Array.of(byte)],
        bytes: () => Uint8Array.of(byte),
    };
}

/** The result that a nested read of the test completes, named by the failures it was given. */
function completed(failures: ReadonlyMap<number, bigint>): ReadResult {
    return [...failures] as unknown as ReadResult;
}

/** A nested read that gives `terms` and the stated flags, by the first byte of its blob. */
function reading(
    files: Record<number, Partial<NestedRead> & { terms?: NestedTerm[] }>,
    seen: number[] = [],
): ReadNested {
    return (bytes) => {
        seen.push(bytes[0]);
        return {
            notAFile: false,
            limited: false,
            terms: [],
            usage: NONE,
            finish: completed,
            ...files[bytes[0]],
        };
    };
}

test("a nested file that is no file fails check 4 and a chain past the depth fails check 5", () => {
    const { failures: failed } = bundleFailures(
        [term(1), term(2)],
        NONE,
        CAPACITY,
        5,
        reading({
            1: { notAFile: true },
            2: { terms: [term(3)] },
            3: { terms: [term(4)] },
            4: { terms: [term(5)] },
            5: { terms: [term(6)] },
        }),
    );
    assert.deepEqual(
        [...failed],
        [
            [4, 1n],
            [5, 1n],
        ],
    );
});

test("a blob bound at several depths is read once, at the smallest depth, in ascending name order", () => {
    const seen: number[] = [];
    const { failures: failed } = bundleFailures(
        [term(9), term(2)],
        NONE,
        CAPACITY,
        5,
        reading({ 9: { terms: [term(2), term(7)] } }, seen),
    );
    assert.deepEqual(seen, [2, 9, 7]);
    assert.equal(failed.size, 0);
});

test("a capacity-limited read holds back check 4 for its own term and the terms above it", () => {
    const { failures: failed } = bundleFailures(
        [term(1), term(3)],
        NONE,
        CAPACITY,
        5,
        reading({
            1: { notAFile: true, limited: true },
            3: { terms: [term(4)] },
            4: { notAFile: true, limited: true },
        }),
    );
    assert.equal(failed.size, 0);
});

test("a nested read takes what the reads before it left of the shared allowance", () => {
    const left: bigint[] = [];
    bundleFailures(
        [term(1), term(2)],
        { ...NONE, items: 10n },
        CAPACITY,
        5,
        (bytes, allowance) => {
            left.push(allowance.items);
            return {
                notAFile: false,
                limited: false,
                terms: [],
                usage: { ...NONE, items: BigInt(bytes[0]) * 20n },
                finish: completed,
            };
        },
    );
    assert.deepEqual(left, [90n, 70n]);
    assert.equal(
        spend({ ...NONE, items: 5n }, { ...NONE, items: 9n }).items,
        0n,
    );
});

test("each nested read is delivered in the order of the reads and completed with the failures of its own terms", () => {
    const { failures, nested } = bundleFailures(
        [term(9), term(2)],
        NONE,
        CAPACITY,
        5,
        reading({ 9: { terms: [term(7)] }, 7: { notAFile: true } }),
    );
    assert.deepEqual(
        nested.map((one) => [one.name[1][0], one.depth]),
        [
            [2, 1],
            [9, 1],
            [7, 2],
        ],
    );
    // The file 9 holds the term 7 that fails check 4; the outer file holds the terms 9 and 2.
    assert.deepEqual(nested[1].result, [[4, 1n]]);
    assert.deepEqual(nested[0].result, []);
    assert.equal(failures.size, 0);
});
