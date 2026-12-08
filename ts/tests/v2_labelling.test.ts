// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { blake3 } from "@noble/hashes/blake3.js";
import { BudgetExhausted, UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import {
    ByteWriter,
    LINE_CONTEXT,
    LabellingInput,
    LabellingTerms,
    NO_POSITIONS,
    compareBytes,
    toUint8,
} from "../src/v2_labelling.js";
import {
    LabellingMeter,
    label,
    labelBudgeted,
} from "../src/v2_labelling_budget.js";
import { prepareInput } from "../src/v2_labelling_search.js";
import { walk } from "../src/v2_labelling_walk.js";
import { encodeReadStopped } from "../src/v2_read_result.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);

/** The fold of the one-quad file: the quad `(_:a, <urn:p>, <urn:o>)` in the default graph. */
function oneQuad(): LabellingInput {
    const terms = new LabellingTerms();
    const subject = terms.add({ kind: "blank", source: "a" });
    const predicate = terms.add({ kind: "iri", value: "urn:p" });
    const object = terms.add({ kind: "iri", value: "urn:o" });
    return new LabellingInput(terms, [
        { kind: 0x40, terms: [subject, predicate, object], graph: null },
    ]);
}

function hexOf(bytes: Uint8Array): string {
    return [...bytes]
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
}

/** Reads the one-quad file as the reader does: its own fold (stage 3), then the fold of the file (stage 4). */
function readOneQuad(
    budget: WorkBudget,
): { stopped: string } | { digests: string[] } {
    const digests: string[] = [];
    try {
        for (const stage of [3n, 4n]) {
            const meter = new LabellingMeter(budget, stage);
            const result = labelBudgeted(oneQuad(), meter);
            digests.push(hexOf(result.sequence.digest));
        }
    } catch (error) {
        if (error instanceof BudgetExhausted) {
            return { stopped: hexOf(encodeReadStopped(error.stopped())) };
        }
        throw error;
    }
    return { digests };
}

test("the one-quad fold debits the schedule of L1 8.6 item by item", () => {
    const meter = new LabellingMeter(new WorkBudget(UINT_MAX, UINT_MAX), 3n);
    labelBudgeted(oneQuad(), meter);
    assert.deepEqual(meter.entries, [
        ["split_input", 2],
        ["start", 5],
        ["refine", 1],
        ["refine", 1],
        ["fix_sum", 9],
        ["certificate", 10],
        ["refine", 1],
        ["refine", 1],
        ["fix_sum", 9],
        ["certificate", 10],
        ["canonical_line_sequence", 6],
    ]);
});

test("the walk of the one-quad fold has the limited units of its START, REFINE and FIX-SUM", () => {
    // START 5, REFINE 2 and FIX-SUM 9 (L1 8.1 (a) to (d)); the allowance 40 is not reached.
    assert.equal(walk(prepareInput(oneQuad()), 0n).units, 16n);
});

const oneQuadCases = JSON.parse(
    readFileSync(new URL("read__budget__one-quad.json", P7), "utf8"),
).cases as Array<{
    label: string;
    capacity: { labelling_units: number };
    read_stopped?: string;
    read_result?: string;
}>;

for (const recorded of oneQuadCases) {
    test(`the one-quad read with labelling credit ${recorded.capacity.labelling_units} stops or reads as recorded (${recorded.label})`, () => {
        const budget = new WorkBudget(
            BigInt(recorded.capacity.labelling_units),
            UINT_MAX,
        );
        const outcome = readOneQuad(budget);
        if (recorded.read_stopped !== undefined) {
            assert.deepEqual(outcome, { stopped: recorded.read_stopped });
            return;
        }
        assert.ok(
            "digests" in outcome,
            "the read stopped where the corpus reads",
        );
        const [digest] = outcome.digests;
        assert.ok(
            recorded.read_result?.includes(digest ?? "missing"),
            "the labelling digest of the one-quad fold is in the recorded read result",
        );
    });
}

test("the unlimited walk and the metered run give the same canonical labels", () => {
    const metered = labelBudgeted(
        oneQuad(),
        new LabellingMeter(new WorkBudget(UINT_MAX, UINT_MAX), 3n),
    );
    const walked = label(oneQuad());
    assert.deepEqual(
        [...walked.labels.entries()],
        [...metered.labels.entries()],
    );
    assert.deepEqual(walked.sequence.digest, metered.sequence.digest);
});

test("the sequence digest orders the encodings bytewise, across the pieces of their terms", () => {
    // Two lines share their first term up to a prefix of a text, and the third starts with another term:
    // the digest is that of the encodings sorted bytewise and written with their count (L1 7.6).
    const terms = new LabellingTerms();
    const short = terms.add({ kind: "iri", value: "urn:a" });
    const long = terms.add({ kind: "iri", value: "urn:ab" });
    const predicate = terms.add({ kind: "iri", value: "urn:p" });
    const object = terms.add({ kind: "iri", value: "urn:o" });
    const lines = [
        { kind: 0x40 as const, terms: [short, predicate, object], graph: null },
        { kind: 0x40 as const, terms: [long, predicate, object], graph: null },
        { kind: 0x40 as const, terms: [object, predicate, short], graph: null },
    ];
    const source = new LabellingInput(terms, lines);
    const encodings = lines
        .map((_, index) => source.mask(index, NO_POSITIONS))
        .sort(compareBytes);
    const writer = new ByteWriter();
    writer.uint(encodings.length);
    for (const encoding of encodings) {
        writer.text(encoding);
    }
    const expected = blake3(toUint8(writer.toBytes()), {
        context: toUint8(LINE_CONTEXT),
    });
    assert.deepEqual(source.positionedSequence(new Map()).digest, expected);
});
