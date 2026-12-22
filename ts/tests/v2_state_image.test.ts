// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 layout arithmetic beyond 64 unsigned bits and the ceilings of P12 section 1.

import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeCanonical } from "../src/browser_wire.js";
import {
    decodeRecord,
    FIELDS,
    InvalidState,
    PAGES,
    StateCapacity,
    StateOverflow,
    validateImage,
    type Tree,
} from "../src/v2_state_image.js";

const TOP = (1n << 64n) - 1n;

function little(value: bigint): Tree {
    const raw = new Uint8Array(8);
    new DataView(raw.buffer).setBigInt64(0, value, true);
    return [2n, raw];
}

const SCHEMA: Tree[] = [
    [
        1n,
        "temperature",
        "0.1 Cel",
        "int",
        32n,
        little(-32768n),
        little(32767n),
        [1n],
    ],
    [2n, "exposure", "min", "uint", 32n, little(0n), little(65535n), [1n]],
];
const PLACEMENT: Tree[] = [
    [1n, 0n, 16n, 32n, [2n, 1024n]],
    [2n, 16n, 16n, 32n, [1n]],
];

function validate(
    placement = PLACEMENT,
    pages: bigint[] = [64n, 68n],
    schema = SCHEMA,
) {
    return validateImage(
        new Uint8Array(Number(pages.reduce((sum, size) => sum + size, 0n))),
        pages,
        encodeCanonical(schema),
        encodeCanonical(placement),
        () => new Uint8Array(),
        new Set(),
        64,
        () => {},
    );
}

test("the crate layout is admitted", () => {
    assert.deepEqual([...validate().keys()], [1, 2]);
});

for (const [name, exposure] of [
    ["stride", [2n, 16n, 16n, TOP, [1n]]],
    ["start", [2n, TOP, 16n, 32n, [1n]]],
    ["presence", [2n, 16n, 16n, 32n, [2n, TOP]]],
    ["last bit", [2n, TOP - 14n - 31n * 16n, 16n, 16n, [1n]]],
] as [string, Tree][]) {
    test(`a ${name} beyond 64 bits is an overflow`, () => {
        assert.throws(() => validate([PLACEMENT[0], exposure]), StateOverflow);
    });
}

function isPlainInvalid(error: unknown): boolean {
    return error instanceof InvalidState && !(error instanceof StateOverflow);
}

test("a last bit at the top of the range is outside the extent", () => {
    const exposure = [2n, TOP - 15n - 31n * 16n, 16n, 16n, [1n]];
    assert.throws(() => validate([PLACEMENT[0], exposure]), isPlainInvalid);
});

test("a stride that is not in whole bytes is invalid for a byte field", () => {
    const schema: Tree[] = [[1n, "key", "one", "bytes", 2n, [1n], [1n], [1n]]];
    const placement: Tree[] = [[1n, 0n, 16n, TOP, [1n]]];
    assert.throws(() => validate(placement, [64n], schema), isPlainInvalid);
});

for (const [resource, requested, run] of [
    ["pages", 4097, () => validate(PLACEMENT, Array(4097).fill(1n))],
    ["page_bytes", 65537, () => validate(PLACEMENT, [65537n])],
    [
        "fields",
        4097,
        () =>
            validate(
                PLACEMENT.slice(0, 1),
                undefined,
                Array(4097).fill(SCHEMA[0]),
            ),
    ],
] as [string, number, () => unknown][]) {
    test(`a ${resource} count above its ceiling is a capacity`, () => {
        assert.throws(
            run,
            (error) =>
                error instanceof StateCapacity &&
                error.resource === resource &&
                error.requested === requested,
        );
    });
}

function refuses(resource: string, requested: number) {
    return (error: unknown) =>
        error instanceof StateCapacity &&
        error.resource === resource &&
        error.requested === requested;
}

for (const limited of [FIELDS, PAGES]) {
    test(`a list of ${limited.resource} above its ceiling is refused before its entries`, () => {
        const before =
            limited.member === undefined ? [] : [0x8a, ...Array(7).fill(0)];
        // The first entry of the list is itself invalid.
        const raw = (count: number) =>
            Uint8Array.from([
                ...before,
                0x99,
                count >> 8,
                count & 0xff,
                ...Array(count).fill(0xff),
            ]);
        assert.throws(
            () => decodeRecord(raw(4097), limited),
            refuses(limited.resource, 4097),
        );
        assert.throws(() => decodeRecord(raw(4096), limited), InvalidState);
    });
}

test("a record above one mebibyte is a capacity", () => {
    const size = 1 << 20;
    const raw = new Uint8Array(size);
    raw.set([0x81, 0x5a]);
    new DataView(raw.buffer).setUint32(2, size - 6);
    assert.equal(decodeRecord(raw).length, 1);
    assert.throws(
        () => decodeRecord(new Uint8Array(size + 1)),
        refuses("record_bytes", size + 1),
    );
});
