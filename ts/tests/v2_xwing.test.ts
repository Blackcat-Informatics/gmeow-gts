// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
    xwingDecapsulate,
    xwingEncapsulate,
    xwingPublicKey,
} from "../src/v2_xwing.js";
import { recipientKeyIdentifier } from "../src/v2_key_input.js";

const P8 = new URL("../../../vectors/v2/P8/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

interface XWingCase {
    seed: string;
    eseed: string;
    pk: string;
    ct: string;
    ss: string;
    recipient_key_id: string;
}

const [kat]: XWingCase[] = JSON.parse(
    readFileSync(new URL("xwing-kat.json", P8), "utf8"),
).cases;

test("the X-Wing key of the draft's first vector is derived from its seed", () => {
    assert.equal(toHex(xwingPublicKey(hex(kat.seed))), kat.pk);
});

test("the X-Wing encapsulation of the draft's first vector gives its ciphertext and shared secret", () => {
    const { ciphertext, sharedSecret } = xwingEncapsulate(
        hex(kat.pk),
        hex(kat.eseed),
    );
    assert.equal(toHex(ciphertext), kat.ct);
    assert.equal(toHex(sharedSecret), kat.ss);
});

test("the X-Wing decapsulation of the draft's ciphertext recovers its shared secret", () => {
    assert.equal(toHex(xwingDecapsulate(hex(kat.seed), hex(kat.ct))), kat.ss);
});

test("the recipient key identifier of the vector is H_ctx of suite 1 and its public key (P8 9.2)", () => {
    assert.equal(
        toHex(recipientKeyIdentifier(1n, hex(kat.pk))),
        kat.recipient_key_id,
    );
});
