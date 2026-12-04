// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
    COMPOSITE_ALGORITHM,
    heldKeyIdentifier,
    signatureSubject,
    verifySignature,
    type HeldKey,
    type SignatureRecord,
} from "../src/v2_signature.js";

const P6 = new URL("../../../vectors/v2/P6/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));
const bytes = (name: string): Uint8Array =>
    new Uint8Array(readFileSync(new URL(name, P6)));

const sign = JSON.parse(
    readFileSync(new URL("sign-composite-reproduce.json", P6), "utf8"),
);
const signer = sign.cases[0];
const publicKey = bytes(signer.public_key_file);
const value = bytes(signer.value_file);
const keyId = hex(signer.signer.key_id);
const h0 = hex(signer.subject_fields.header_identifier);
const frameIdentifier = hex(signer.subject_fields.frame_identifier);

const heldKey: HeldKey = { keyId, algorithm: COMPOSITE_ALGORITHM, publicKey };
const record: SignatureRecord = {
    algorithm: COMPOSITE_ALGORITHM,
    keyId,
    value,
};

function withByte(source: Uint8Array, index: number): Uint8Array {
    const copy = new Uint8Array(source);
    copy[index] ^= 0x01;
    return copy;
}

test("the composite key identifier and subject match the reproduction vector", () => {
    assert.deepEqual(heldKeyIdentifier(COMPOSITE_ALGORITHM, publicKey), keyId);
    assert.equal(
        Buffer.from(signatureSubject(record, h0, frameIdentifier)).toString(
            "hex",
        ),
        signer.result.message,
    );
});

test("a composite signature verifies under its held key", () => {
    assert.deepEqual(verifySignature(record, h0, frameIdentifier, [heldKey]), {
        status: "valid",
        algorithm: COMPOSITE_ALGORITHM,
        keyId,
    });
});

test("damage to either half of a composite value is refused by that half", () => {
    const mldsaHalf = verifySignature(
        { ...record, value: withByte(value, 0) },
        h0,
        frameIdentifier,
        [heldKey],
    );
    assert.equal(mldsaHalf.status, "invalid");
    assert.equal(mldsaHalf.reason, "composite_post_quantum_failed");

    const ed25519Half = verifySignature(
        { ...record, value: withByte(value, value.length - 1) },
        h0,
        frameIdentifier,
        [heldKey],
    );
    assert.equal(ed25519Half.status, "invalid");
    assert.equal(ed25519Half.reason, "composite_classical_failed");
});

test("a composite value is refused under a different subject", () => {
    const other = verifySignature(record, h0, new Uint8Array(32), [heldKey]);
    assert.equal(other.status, "invalid");
    assert.equal(other.reason, "composite_classical_failed");
});

test("a composite signature is unverified without its key and invalid for a mismatched key", () => {
    const absent = verifySignature(record, h0, frameIdentifier, []);
    assert.equal(absent.status, "unverified");
    assert.equal(absent.reason, "key_not_held");

    const mismatched = verifySignature(record, h0, frameIdentifier, [
        { ...heldKey, publicKey: withByte(publicKey, 0) },
    ]);
    assert.equal(mismatched.status, "invalid");
    assert.equal(mismatched.reason, "key_mismatch");
});

test("the composite refuses a noncanonical scalar in its Ed25519 component", () => {
    const altered = new Uint8Array(value);
    altered.set(
        hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        altered.length - 32,
    );
    const result = verifySignature(
        { ...record, value: altered },
        h0,
        frameIdentifier,
        [heldKey],
    );
    assert.equal(result.reason, "composite_classical_failed");
});
