// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { Dictionary } from "../src/v2_content.js";

const MAX = (1n << 64n) - 1n;

test("a reservation too large to hold moves the base of the next term to its end (P3 2.1)", () => {
    const dictionary = new Dictionary();
    dictionary.reserveGap(MAX, 1);
    assert.equal(dictionary.reserved, MAX);
    dictionary.push(1, { kind: "iri", text: "a" });
    assert.equal(dictionary.reserved, MAX + 1n);
    assert.equal(dictionary.slot(MAX), 0);
    assert.equal(dictionary.valueOf(MAX, 0).kind, "iri");
});

test("an id inside a gap has the kind of its run and no definition", () => {
    const dictionary = new Dictionary();
    dictionary.reserveGap(1n << 40n, 2);
    dictionary.reserveGap(1n << 41n, 3);
    assert.equal(dictionary.kindOf(0n), 2);
    assert.equal(dictionary.kindOf((1n << 40n) - 1n), 2);
    assert.equal(dictionary.kindOf(1n << 40n), 3);
    assert.ok(dictionary.slot(5n) < 0);
    assert.equal(dictionary.definitions[dictionary.slot(5n)], undefined);
});
