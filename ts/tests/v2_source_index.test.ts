// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The comparison of the groups of a `source_index` with the groups that its covered source records
//! give (P5-23g, P5-23h): the findings and the state of each claim under the accesses whole and forward.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { cborItemLength } from "../src/browser_wire.js";
import { WorkBudget } from "../src/v2_budget.js";
import { readForward, readWhole } from "../src/v2_read.js";
import { compareSource } from "../src/v2_source_index.js";

const VECTORS = new URL("../../../vectors/v2/P5/", import.meta.url);
const MAX = (1n << 64n) - 1n;

/** The vector with a non-frame item before its first ordinary frame, which loses the positions. */
function withLostItem(data: Uint8Array): Uint8Array {
    const header = cborItemLength(data, 0);
    return new Uint8Array(
        Buffer.concat([
            data.subarray(0, header),
            Uint8Array.of(0x82, 0x09, 0x09),
            data.subarray(header),
        ]),
    );
}

function read(
    file: string,
    access: "whole" | "forward",
    change = (data: Uint8Array): Uint8Array => data,
) {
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
        access,
    };
    const outcome = (access === "whole" ? readWhole : readForward)({
        readers: "second_only",
        registryVersion: 3n,
        data: change(new Uint8Array(readFileSync(new URL(file, VECTORS)))),
        capacity,
        input: { trustedKeys: [], heldKeys: [] },
        budget: new WorkBudget(MAX, MAX),
    });
    assert.equal(outcome.tag, "read_result");
    if (outcome.tag !== "read_result") throw new Error("unreachable");
    const second = outcome.result.file;
    if (second.tag !== "second_generation") throw new Error("unreachable");
    const failed = second.segments.flatMap((segment) =>
        segment.frames.flatMap((frame) =>
            frame.findings
                .filter((finding) => finding.code === "index_claim_failed")
                .map(() => Number(frame.position)),
        ),
    );
    const states = (outcome.claims ?? []).map(
        (claim) => [claim.position, claim.verdict] as const,
    );
    return { failed, states };
}

const CASES: readonly [
    string,
    readonly number[],
    readonly (readonly [number, string])[],
][] = [
    [
        "source-index.all.bin",
        [],
        [9, 10, 11, 12, 13, 14].map((item) => [item, "verified"] as const),
    ],
    [
        "source-index.omitted.bin",
        [9, 10, 11, 12, 13, 14],
        [9, 10, 11, 12, 13, 14].map((item) => [item, "contradicted"] as const),
    ],
    [
        "source-index.errors.bin",
        [17, 18],
        [
            [15, "verified"],
            [17, "contradicted"],
            [18, "contradicted"],
        ],
    ],
    ["source-index.sealed.bin", [], [[13, "unverified"]]],
];

for (const access of ["whole", "forward"] as const) {
    test(`a frame after a lost item gives a source index no key under ${access} (P5-23h)`, () => {
        // Every posting that the vector omits is derived from a frame after the lost item.
        const found = read("source-index.omitted.bin", access, withLostItem);
        assert.deepEqual(found.failed, []);
        assert.deepEqual(
            found.states.map(([, verdict]) => verdict),
            Array(6).fill("unverified"),
        );
    });
    for (const [file, failed, states] of CASES) {
        test(`a source index is compared with its records: ${file} under ${access}`, () => {
            const found = read(file, access);
            assert.deepEqual(
                found.failed.filter((item) => failed.includes(item)),
                failed,
            );
            assert.deepEqual(found.states, states);
        });
    }
}

test("a source index claim at a frame that can give no key is contradicted (P5-23h)", () => {
    // One posting of the adjacency family at the first ordinary frame, which is opaque.
    const claims = {
        family: 4,
        first: 0n,
        count: 1n,
        triples: new Set(["00/0/0"]),
    };
    for (const [type, verdict] of [
        [8n, "contradicted"],
        [2n, "unverified"],
    ] as const) {
        const covered = [
            { type, position: 1, ordinary: 0, reserved: 0n, unavailable: true },
        ];
        assert.equal(
            compareSource(claims, covered as never, false, {} as never),
            verdict,
            `frame type ${type}`,
        );
    }
});
