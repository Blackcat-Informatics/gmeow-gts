// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { zstdDecompressSync } from "node:zlib";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { readAnswer, encodeAnswer, type SparseRead } from "../src/v2_sparse.js";
import { contextHash } from "../src/v2_integrity.js";
import { V2SegmentWriter } from "../src/v2_writer.js";
import { mustEncode } from "../src/wire.js";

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

/** The body that both chunk frames hold: 40 bytes, so its stored form has a one-byte length head. */
const UNIT_BODY = Uint8Array.from({ length: 40 }, (_, index) => index);

/**
 * A segment of two chunk frames that hold the same unit and a structural index, closed with its
 * offsets item and locator. `second` writes the item of the second chunk frame from its plain
 * item; the identity of a frame does not depend on its storage, so the chain is unchanged.
 */
function chunkSegment(second: (plain: Uint8Array) => Uint8Array): Uint8Array {
    const writer = new V2SegmentWriter({ structuralIndex: true });
    const content = mustEncode([contextHash("gts2 unit", UNIT_BODY)]);
    const ends = [writer.bytes().length];
    writer.append(8, content, UNIT_BODY);
    ends.push(writer.bytes().length);
    writer.append(8, content, UNIT_BODY);
    ends.push(writer.bytes().length);
    writer.appendStructuralIndex();
    ends.push(writer.bytes().length);
    const closed = writer.bytes();
    const items = ends.map((end, index) =>
        closed.subarray(index === 0 ? 0 : ends[index - 1], end),
    );
    items[2] = second(items[2]);
    const sizes = items.map((item) => item.length);
    const offsets = mustEncode([4, sizes]);
    const locator = Buffer.alloc(11);
    locator.set([0x82, 3, 0x1b]);
    locator.writeBigUInt64BE(BigInt(sizes[3] + offsets.length), 3);
    return Buffer.concat([...items, offsets, locator]);
}

/** The item of a chunk frame whose storage is `[3, target]` and whose payload is empty (P1 3.1a). */
function referenceTo(target: number): (plain: Uint8Array) => Uint8Array {
    return (plain) => {
        const direct = Buffer.concat([
            mustEncode([1]),
            Buffer.from([0x58, UNIT_BODY.length]),
            UNIT_BODY,
        ]);
        const at = Buffer.from(plain).indexOf(direct);
        assert.ok(at > 0, "the plain storage and payload stand in the item");
        return Buffer.concat([
            plain.subarray(0, at),
            mustEncode([3, target]),
            Buffer.from([0x40]),
            plain.subarray(at + direct.length),
        ]);
    };
}

/** A read by range of the unit that the two chunk frames hold, over `data`. */
function unitRead(data: Uint8Array): SparseRead {
    const base = readByRange("idx-suppress.json", "true");
    return {
        ...base,
        data,
        query: {
            segmentEnd: data.length,
            target: {
                kind: "unit",
                digest: contextHash("gts2 unit", UNIT_BODY),
            },
            suppression: false,
        },
        failedRead: undefined,
        budget: new WorkBudget(
            base.capacity.labellingUnits,
            base.capacity.cryptographicUnits,
        ),
    };
}

test("a stored_reference chunk frame answers as its direct target does (P7 3.9 REFERENCE LOOKUP)", () => {
    const direct = readAnswer(unitRead(chunkSegment((plain) => plain)));
    const referring = readAnswer(unitRead(chunkSegment(referenceTo(0))));
    assert.equal(direct.tag, "answer");
    assert.equal(referring.tag, "answer");
    if (direct.tag !== "answer" || referring.tag !== "answer") return;
    assert.equal(referring.answer.outcome, "answered");
    assert.deepEqual(
        referring.answer.items.map((item) => item.position),
        direct.answer.items.map((item) => item.position),
    );
    assert.deepEqual(
        referring.answer.items.map((item) => item.position),
        [1, 2],
    );
});

test("a stored_reference that is not an earlier covered position gives unknown with payload (P7 3.9 REFERENCE LOOKUP)", () => {
    for (const target of [1, 2, 7]) {
        const outcome = readAnswer(unitRead(chunkSegment(referenceTo(target))));
        assert.equal(outcome.tag, "answer");
        if (outcome.tag !== "answer") return;
        assert.equal(outcome.answer.outcome, "unknown", `target ${target}`);
        assert.equal(outcome.answer.reason, "payload", `target ${target}`);
    }
});
