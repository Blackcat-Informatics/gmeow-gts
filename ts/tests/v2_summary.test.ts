// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The comparison of the claims of a segment summary against the clear rows of its interval
//! (P5-23b, P5-23c): the findings and the states of the claims under the accesses whole and forward.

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
    assert.equal(second.tag, "second_generation");
    if (second.tag !== "second_generation") throw new Error("unreachable");
    const findings = second.segments.flatMap((segment) =>
        segment.frames.flatMap((frame) =>
            frame.findings
                .filter((finding) => finding.code === "index_claim_failed")
                .map((finding) => [finding.code, finding.reason]),
        ),
    );
    return { claims: outcome.claims ?? [], findings };
}

const CASES: readonly [string, string, string, readonly string[]][] = [
    ["segment-summary.true.bin", "verified", "verified", []],
    [
        "segment-summary.false-range.bin",
        "contradicted",
        "verified",
        ["summary_range"],
    ],
    [
        "segment-summary.false-membership.bin",
        "verified",
        "contradicted",
        ["summary_membership"],
    ],
    ["segment-summary.unverified.bin", "unverified", "unverified", []],
];

for (const access of ["whole", "forward"] as const) {
    for (const [file, range, membership, failed] of CASES) {
        test(`a summary is compared against its rows: ${file} under ${access}`, () => {
            const { claims, findings } = read(file, access);
            assert.deepEqual(
                claims.map((claim) => [claim.claim, claim.verdict]),
                [
                    ["summary_range", range],
                    ["summary_membership", membership],
                ],
            );
            assert.deepEqual(
                findings,
                failed.map((reason) => ["index_claim_failed", reason]),
            );
        });
    }
}
