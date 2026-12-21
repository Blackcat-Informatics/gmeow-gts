// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The comparison of the groups of a `source_index` with the groups that its covered source records
//! give (P5-23g, P5-23h): the findings and the state of each claim under the accesses whole and forward.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { WorkBudget } from "../src/v2_budget.js";
import { readForward, readWhole } from "../src/v2_read.js";

const VECTORS = new URL("../../../vectors/v2/P5/", import.meta.url);
const MAX = (1n << 64n) - 1n;

function read(file: string, access: "whole" | "forward") {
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
        data: new Uint8Array(readFileSync(new URL(file, VECTORS))),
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
    for (const [file, failed, states] of CASES) {
        // The forward read of sealed frames is outside the scope of the reader (the pack opening).
        if (access === "forward" && file.includes("sealed")) continue;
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
