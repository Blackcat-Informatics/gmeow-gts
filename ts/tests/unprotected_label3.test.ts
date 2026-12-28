// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
//
// Unprotected header label 3 must be text or an unsigned integer (S1 §9.2). The float check
// scans the raw COSE bytes, so a deep unrelated value must neither hide a float label 3 nor
// make a valid integer label 3 fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { parse } from "../src/cose.js";

const KID = Buffer.from("test-kid");

/** A definite-length CBOR byte string header plus contents. */
function bstr(bytes: Uint8Array): number[] {
    return [0x40 + bytes.length, ...bytes];
}

/** `depth` nested one-element arrays, ending in the integer 0. */
function nested(depth: number): number[] {
    return [...new Array<number>(depth).fill(0x81), 0x00];
}

/**
 * COSE_Sign1 = [protected, unprotected, null, signature], with protected {1: -8} (EdDSA),
 * an unprotected map {99: deep, 3: label3, 4: kid} and an empty signature.
 */
function sign1(deepDepth: number, label3: number[]): Uint8Array {
    const protectedMap = bstr(Uint8Array.from([0xa1, 0x01, 0x27]));
    const unprotected = [
        0xa3,
        0x18, 0x63, ...nested(deepDepth),
        0x03, ...label3,
        0x04, ...bstr(KID),
    ];
    return Uint8Array.from([0x84, ...protectedMap, ...unprotected, 0xf6, 0x40]);
}

const FLOAT_ZERO = [0xf9, 0x00, 0x00]; // half-precision 0.0
const UINT_ZERO = [0x00];              // unsigned integer 0

test("a float label 3 is rejected even behind a deep unrelated value", () => {
    // 65 nesting levels exceed the old 64-level limit, where the scan failed and the float passed.
    assert.equal(parse(sign1(65, FLOAT_ZERO)), null);
});

test("an unsigned integer label 3 behind the same deep value is still accepted", () => {
    const parsed = parse(sign1(65, UINT_ZERO));
    assert.ok(parsed !== null, "valid integer label 3 must parse");
    assert.equal(new TextDecoder().decode(parsed.signature), "");
    assert.equal(parsed.kid, "test-kid");
});

test("a tag-2 bignum label 3 is rejected: it is not an untagged unsigned integer", () => {
    // c2 (tag 2) 49 (bstr, 9 bytes) 01 00..00: the bignum 2^64 as tagged bytes.
    const bignum = [0xc2, 0x49, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    assert.equal(parse(sign1(0, bignum)), null);
});
