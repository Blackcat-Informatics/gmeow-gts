// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The R11 admission of the frames that registry version 3 adds and that fold no content (P7 R11):
//! the reason of the first violation, the opaque fold state and the `not_content` state of a frame
//! that holds.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import cbor from "cbor";
import { WorkBudget } from "../src/v2_budget.js";
import { contextHash } from "../src/v2_integrity.js";
import { readWhole } from "../src/v2_read.js";
import { V2Range } from "../src/v2_range.js";
import { readWire } from "../src/v2_segment.js";
import { encodePlainFrame } from "../src/v2_writer.js";
import { mustEncode } from "../src/wire.js";

const VECTORS = new URL("../../../vectors/v2/", import.meta.url);
const MAX = (1n << 64n) - 1n;
const capacity = {
    storedBytesPerFrame: 1n << 26n,
    decodedBytesPerFrame: 1n << 26n,
    labellingUnits: MAX,
    labelledLines: 1n << 26n,
    decodedBytesPerRead: 1n << 36n,
    rebuiltBytesPerRead: 1n << 37n,
    formedBytesPerRead: 1n << 37n,
    labelledBytesPerRead: 1n << 37n,
    cryptographicUnits: MAX,
    itemsPerRead: 1n << 26n,
    access: "whole" as const,
};

interface Built {
    type: number;
    content: Uint8Array;
    payload: Uint8Array;
}

/** A segment under the minimal registry 3 header: the frames, then a commit over all of them. */
function segment(frames: readonly Built[], commitCount?: bigint): Uint8Array {
    const header = mustEncode([1, 2, 3, 1, [1], [1], [1]]);
    let head = contextHash("gts2 header", header);
    const range = new V2Range();
    range.push(head);
    const items: Uint8Array[] = [header];
    for (const frame of frames) {
        const built = encodePlainFrame(
            head,
            frame.type,
            frame.content,
            frame.payload,
        );
        items.push(built.item);
        head = built.identifier;
        range.push(head);
    }
    const count = commitCount ?? range.leafCount - 1n;
    items.push(
        encodePlainFrame(
            head,
            14,
            mustEncode([count, range.root()]),
            new Uint8Array(),
        ).item,
    );
    return Buffer.concat(items);
}

/** What the read gives for the frame at `position` of the segment `ordinal`. */
function judged(data: Uint8Array, position: number, ordinal = 0) {
    const outcome = readWhole({
        readers: "second_only",
        registryVersion: 3n,
        data,
        capacity,
        input: { trustedKeys: [], heldKeys: [] },
        budget: new WorkBudget(
            capacity.labellingUnits,
            capacity.cryptographicUnits,
        ),
    });
    assert.equal(outcome.tag, "read_result");
    if (
        outcome.tag !== "read_result" ||
        outcome.result.file.tag !== "second_generation"
    ) {
        throw new Error("a second-generation read result");
    }
    const frame = outcome.result.file.segments[ordinal].frames.find(
        (item) => item.position === BigInt(position),
    );
    assert.ok(frame, "the frame is in the result");
    return {
        fold: frame.fold,
        findings: frame.findings
            .filter((finding) => finding.code === "malformed_value")
            .map((finding) => finding.reason),
    };
}

const empty = mustEncode([]);
const snapshot = (payload: Uint8Array): Built => ({
    type: 19,
    content: empty,
    payload,
});

test("a snapshot holds as not_content and its role and body are judged (P10 4.1)", () => {
    const valid = judged(segment([snapshot(mustEncode([1, [1, 2]]))]), 1);
    assert.deepEqual(valid, { fold: { state: "not_content" }, findings: [] });
    for (const [payload, reason] of [
        [mustEncode([4, []]), "unregistered_value"],
        [
            Buffer.concat([mustEncode([1, []]), Buffer.from([0])]),
            "wrong_length",
        ],
        [mustEncode([1]), "wrong_length"],
    ] as const) {
        assert.deepEqual(judged(segment([snapshot(payload)]), 1), {
            fold: { state: "opaque", reason: "malformed" },
            findings: [reason],
        });
    }
});

/** The statement and the carrier of `P11/archival-1.gts`, as decoded values, and its prefix. */
function archival() {
    const data = Uint8Array.from(
        readFileSync(new URL("P11/archival-1.gts", VECTORS)),
    );
    const wire = readWire(data, undefined, [], 3n);
    const frame = wire.segments[1].frames[0];
    assert.equal(frame.payload.state.kind, "verified");
    const payload =
        frame.payload.state.kind === "verified"
            ? frame.payload.state.decoded
            : empty;
    const fields = cbor.decodeFirstSync(Buffer.from(payload)) as unknown[];
    const statement = cbor.decodeFirstSync(fields[0] as Buffer) as unknown[];
    return {
        prefix: data.subarray(0, wire.segments[1].items[0].offset),
        fields,
        statement,
    };
}

const carrier = (prefix: Uint8Array, payload: Uint8Array, count?: bigint) =>
    Buffer.concat([
        prefix,
        segment([{ type: 20, content: empty, payload }], count),
    ]);

const encodePayload = (fields: unknown[], statement: unknown[], trailing = 0) =>
    Buffer.concat([
        mustEncode([
            Buffer.concat([mustEncode(statement), Buffer.alloc(trailing)]),
            ...fields.slice(1),
        ]),
    ]);

test("a certification carrier holds and each edit gives the reason of P11 1.1", () => {
    const { prefix, fields, statement } = archival();
    const read = (edited: unknown[], trailing = 0) =>
        judged(carrier(prefix, encodePayload(fields, edited, trailing)), 1, 1);
    assert.deepEqual(read(statement), {
        fold: { state: "not_content" },
        findings: [],
    });
    const edit = (index: number, value: unknown) =>
        statement.map((item, at) => (at === index ? value : item));
    const reversed = [...(statement[9] as unknown[])].reverse();
    for (const [edited, reason] of [
        [edit(0, "gts2 certificatioN"), "forbidden_combination"],
        [edit(1, 0), "out_of_range"],
        [edit(2, 3), "unregistered_value"],
        [edit(3, Buffer.alloc(31)), "wrong_length"],
        [edit(7, 124), "inconsistent_counts"],
        [edit(9, reversed), "unordered_or_repeated"],
    ] as const) {
        assert.deepEqual(read(edited).findings, [reason], reason);
    }
    assert.deepEqual(read(statement, 1).findings, ["wrong_length"]);
});

test("a certification outside a three-item carrier at a nonzero offset is a forbidden combination (P11 1.1 steps 1 and 4)", () => {
    const { prefix, fields, statement } = archival();
    const payload = encodePayload(fields, statement);
    assert.deepEqual(judged(carrier(prefix, payload, 2n), 1, 1).findings, [
        "forbidden_combination",
    ]);
    assert.deepEqual(
        judged(segment([{ type: 20, content: empty, payload }]), 1).findings,
        ["forbidden_combination"],
    );
});

test("a summary interval is checked against its ordinary position and the admitted end (P5-23a)", () => {
    const membership = mustEncode([
        [2, 1, [8, 1, Buffer.alloc(8), Buffer.alloc(1)]],
    ]);
    const summary = (
        first: number,
        count: number,
        payload = membership,
    ): Built => ({
        type: 22,
        content: mustEncode([first, count]),
        payload,
    });
    const frames = (...more: Built[]) => [
        snapshot(mustEncode([1, []])),
        ...more,
    ];
    assert.deepEqual(judged(segment(frames(summary(0, 1))), 2).findings, []);
    assert.deepEqual(judged(segment(frames(summary(0, 1))), 2).fold, {
        state: "not_content",
    });
    for (const [bad, reason] of [
        [summary(0, 0), "out_of_range"],
        [summary(0, 2), "out_of_range"],
        [summary(1, 1), "out_of_range"],
        [
            summary(
                0,
                1,
                mustEncode([[2, 1, [9, 1, Buffer.alloc(8), Buffer.alloc(1)]]]),
            ),
            "out_of_range",
        ],
        [summary(0, 1, mustEncode([])), "wrong_length"],
    ] as const) {
        assert.deepEqual(
            judged(segment(frames(bad)), 2).findings,
            [reason],
            reason,
        );
    }
    // The second summary starts before the end of the first (reversal or overlap).
    assert.deepEqual(
        judged(segment(frames(summary(0, 1), summary(0, 1))), 3).findings,
        ["unordered_or_repeated"],
    );
});

test("a source index covers an interval once per family and orders its groups (P5-23g)", () => {
    const index = (
        family: number,
        first: number,
        count: number,
        groups: unknown[],
    ): Built => ({
        type: 26,
        content: mustEncode([family, 1, 1, first, count]),
        payload: mustEncode(groups),
    });
    const key = (byte: number) => Buffer.alloc(32, byte);
    const frames = (...more: Built[]) => [
        snapshot(mustEncode([1, []])),
        ...more,
    ];
    assert.deepEqual(
        judged(segment(frames(index(1, 0, 1, [[key(1), 0, 0, false, []]]))), 2),
        {
            fold: { state: "not_content" },
            findings: [],
        },
    );
    for (const [bad, reason] of [
        [index(7, 0, 1, []), "unregistered_value"],
        [index(1, 0, 2, []), "out_of_range"],
        [index(1, 0, 1, [[key(1), 1, 0, false, []]]), "out_of_range"],
        [
            index(1, 0, 1, [
                [key(2), 0, 0, false, []],
                [key(1), 0, 0, false, []],
            ]),
            "unordered_or_repeated",
        ],
        [index(1, 0, 1, [[Buffer.alloc(31), 0, 0, false, []]]), "wrong_length"],
        [index(1, 0, 1, [[key(1), 0, 0, false, [0]]]), "unordered_or_repeated"],
        [
            index(1, 0, 1, [[key(1), 0, 0, true, Buffer.alloc(0)]]),
            "not_deterministic",
        ],
        [index(6, 0, 1, [[key(1), 0, 0, false, []]]), "wrong_length"],
    ] as const) {
        assert.deepEqual(
            judged(segment(frames(bad)), 2).findings,
            [reason],
            reason,
        );
    }
    // A second index of the same family may not start before the end of the first.
    assert.deepEqual(
        judged(segment(frames(index(1, 0, 1, []), index(1, 0, 1, []))), 3)
            .findings,
        ["unordered_or_repeated"],
    );
    assert.deepEqual(
        judged(segment(frames(index(1, 0, 1, []), index(2, 0, 1, []))), 3)
            .findings,
        [],
    );
});
