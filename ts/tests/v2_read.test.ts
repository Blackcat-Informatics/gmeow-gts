// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { checkStructure } from "../src/v2_canonical_structure.js";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import {
    readWhole,
    recordLine,
    recordWeight,
    type WholeRead,
} from "../src/v2_read.js";
import {
    decodeReadResult,
    decodeReadStopped,
    encodeReadResult,
    encodeReadStopped,
    type Access,
    type Capacity,
    type Finding,
} from "../src/v2_read_result.js";
import type { CallerKeyInput } from "../src/v2_key_input.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));

/** The recorded fields of one case that this test reads. */
interface Case {
    label: string;
    input_file: string;
    capacity: {
        stored_bytes_per_frame: number;
        decoded_bytes_per_frame: number;
        labelling_units: number;
        cryptographic_units: number;
        labelled_lines: number;
        decoded_bytes_per_read: number;
        items_per_read: number;
        rebuilt_bytes_per_read: number;
        formed_bytes_per_read: number;
        labelled_bytes_per_read: number;
        access: string;
    };
    read?: {
        trusted_keys?: string[];
        held_keys?: [string, number, string][];
        sealing_input?: {
            segment_keys: { key_id: string; segment_key: string }[];
            recipient_keys: {
                suite: number;
                recipient_key_id: string;
                seed: string;
            }[];
        };
        signal?: string;
    };
    read_result?: string;
    read_stopped?: string;
}

/**
 * A recorded credit. The maximum is recorded as a value beyond the exact integers of JSON, so
 * any value at or above `MAX_SAFE_INTEGER` is read as the maximum.
 */
const credit = (value: number): bigint =>
    value >= Number.MAX_SAFE_INTEGER ? UINT_MAX : BigInt(value);

const FILES = [
    "read__budget__signature.json",
    "read__budget__signatures-repeated.json",
    "read__budget__cancelled.json",
    "read__budget__one-quad.json",
    "read__budget__sealed-example.json",
    "read__budget__guaranteed-quads.json",
    "read__content-order-segments.json",
];

const PREFIX = "P7 read_result not implemented:";

function casesOf(file: string): { entry: string; c: Case }[] {
    const entry = JSON.parse(readFileSync(new URL(file, P7), "utf8"));
    return (entry.cases as Case[]).map((c) => ({ entry: entry.name, c }));
}

function capacityOf(c: Case): Capacity {
    const cap = c.capacity;
    return {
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
        access: cap.access as Access,
    };
}

function inputOf(c: Case): CallerKeyInput {
    const sealing = c.read?.sealing_input;
    return {
        trustedKeys: (c.read?.trusted_keys ?? []).map(hex),
        heldKeys: (c.read?.held_keys ?? []).map(([keyId, algorithm, key]) => ({
            keyId: hex(keyId),
            algorithm: BigInt(algorithm),
            publicKey: hex(key),
        })),
        ...(sealing === undefined
            ? {}
            : {
                  sealingInput: {
                      segmentKeys: sealing.segment_keys.map((entry) => ({
                          keyId: hex(entry.key_id),
                          segmentKey: hex(entry.segment_key),
                      })),
                      recipientKeys: sealing.recipient_keys.map((entry) => ({
                          suite: BigInt(entry.suite),
                          recipientKeyId: hex(entry.recipient_key_id),
                          seed: hex(entry.seed),
                      })),
                  },
              }),
    };
}

function readOf(c: Case, base = P7): WholeRead {
    const capacity = capacityOf(c);
    // A recorded signal is set from the start, so it is observed at the first observation point.
    const signalled = c.read?.signal !== undefined;
    return {
        readers: c.read_result
            ? decodeReadResult(hex(c.read_result)).readers
            : "second_only",
        data: Uint8Array.from(readFileSync(new URL(c.input_file, base))),
        capacity,
        input: inputOf(c),
        budget: new WorkBudget(
            capacity.labellingUnits,
            capacity.cryptographicUnits,
            { cancelled: () => signalled },
        ),
    };
}

for (const file of FILES) {
    for (const { entry, c } of casesOf(file)) {
        const name = `${entry} ${c.label}`;
        if (c.read_stopped !== undefined) {
            test(`${name} stops as recorded`, () => {
                const outcome = readWhole(readOf(c));
                assert.equal(outcome.tag, "read_stopped");
                if (outcome.tag !== "read_stopped") return;
                const recorded = hex(c.read_stopped as string);
                assert.deepEqual(encodeReadStopped(outcome.stopped), recorded);
                assert.deepEqual(decodeReadStopped(recorded), outcome.stopped);
            });
        } else if (c.read_result !== undefined) {
            test(`${name} forms the recorded read_result`, () => {
                const outcome = readWhole(readOf(c));
                assert.equal(outcome.tag, "read_result");
                if (outcome.tag !== "read_result") return;
                const recorded = hex(c.read_result as string);
                assert.deepEqual(encodeReadResult(outcome.result), recorded);
                assert.deepEqual(
                    encodeReadResult(decodeReadResult(recorded)),
                    recorded,
                );
            });
        }
    }
}

for (const file of [
    "terms-canonical-across-frames.json",
    "terms-canonical-order-ties.json",
    "terms-canonical-skipped-term.json",
    "terms-canonical-literal-value-order.json",
    "labelling-size-values.json",
    "annotations-triple-components-written-alike.json",
    "suppress-not-folded.json",
    "rows-order-canonical-across-frames.json",
]) {
    const entry = JSON.parse(
        readFileSync(new URL(`../P3/${file}`, P7), "utf8"),
    );
    for (const c of entry.cases as Case[]) {
        test(`${entry.name} ${c.label} forms the recorded result for canonical terms, typed values, triple terms and unfolded suppress frames and canonical rows, and blob frames (P3 2.9, 1.5, 3.3, 3.4, 5.1; P4 3 to 6)`, () => {
            const outcome = readWhole(
                readOf({
                    ...c,
                    input_file: `${file.startsWith("../") ? file.slice(0, file.lastIndexOf("/")) : "../P3"}/${c.input_file}`,
                }),
            );
            assert.equal(outcome.tag, "read_result");
            if (outcome.tag !== "read_result") return;
            assert.deepEqual(
                encodeReadResult(outcome.result),
                hex(c.read_result as string),
            );
        });
    }
}

// A depth refusal of the wire framing ends the read with `end` `not_read`, no fold, absent content
// digests and the one terminal finding (P1 6.3a, P7 3.1 THE FATE OF A DEPTH REFUSAL, P7-93).
for (const file of [
    "nesting-wire.json",
    "delimited-deep.json",
    "ser-deep-list.json",
    "torn-deep.json",
    "undelimitable-deep.json",
    // A block of the wrong length stands before the refused item, at a reader of version 2 too.
    "nesting-precedence-shallow-terms-typed-failure.json",
]) {
    const entry = JSON.parse(
        readFileSync(new URL(`../P1/${file}`, P7), "utf8"),
    );
    for (const c of entry.cases as Case[]) {
        if (c.read_result === undefined) continue;
        // An input of the external corpus is absent from a plain checkout.
        const absent = !existsSync(new URL(`../P1/${c.input_file}`, P7));
        test(
            `${entry.name} ${c.label} forms the recorded read_result at the nesting bound (P1 6.3a)`,
            {
                skip: absent ? "input held by the external corpus" : false,
            },
            () => {
                const recorded = hex(c.read_result as string);
                const outcome = readWhole({
                    ...readOf({ ...c, input_file: `../P1/${c.input_file}` }),
                    registryVersion: decodeReadResult(recorded).registryVersion,
                });
                assert.equal(outcome.tag, "read_result");
                if (outcome.tag !== "read_result") return;
                assert.deepEqual(encodeReadResult(outcome.result), recorded);
            },
        );
    }
}

test("a reader older than an index value gives a result, and a stopped whole read no R16 finding", () => {
    const codes = (
        file: string,
        registryVersion: bigint,
        items?: bigint,
        input?: string,
    ) => {
        const entry = JSON.parse(
            readFileSync(new URL(`../P1/${file}.json`, P7), "utf8"),
        );
        const c = (entry.cases as Case[]).find(
            (one) => input === undefined || one.input_file === input,
        ) as Case;
        const base = readOf({ ...c, input_file: `../P1/${c.input_file}` });
        const outcome = readWhole({
            ...base,
            registryVersion,
            capacity: {
                ...base.capacity,
                itemsPerRead: items ?? base.capacity.itemsPerRead,
            },
        });
        assert.equal(outcome.tag, "read_result", file);
        if (outcome.tag !== "read_result") return [];
        const result = outcome.result.file;
        if (result.tag !== "second_generation") return [];
        return result.segments.flatMap((segment) =>
            segment.frames.flatMap((frame) =>
                frame.findings.map((finding) => finding.code),
            ),
        );
    };
    // The frame of type 15 holds a value that version 1 does not (P2-62).
    assert.ok(
        codes(
            "nesting-precedence-shallow-v2-frame-type-typed-failure",
            1n,
        ).includes("unknown_enumeration_value"),
    );
    // The item limit leaves no fold, so no forward reference is reported (P7 3.7).
    const terms = "nesting-payload.plain-1023-accepted.bin";
    assert.ok(
        codes("nesting-payload", 3n, undefined, terms).includes(
            "forward_reference",
        ),
    );
    assert.ok(
        !codes("nesting-payload", 3n, 2n, terms).includes("forward_reference"),
    );
});

test("a finding of the header is no difference of a frame (P7-41)", () => {
    const item = (kind: string, frameType: number | undefined) => ({
        kind,
        size: 1,
        frameType,
        content: undefined,
        identifier: undefined,
        decoded: undefined,
        region: undefined,
        counted: true,
    });
    // A header that matches and has its own finding, then an unopened `keys` frame.
    assert.deepEqual(
        checkStructure(
            true,
            new Uint8Array(32),
            [item("header", undefined), item("frame", 17)],
            () => assert.fail("no fold is formed"),
        ),
        { position: 1, check: "frame_sequence" },
    );
});

test("an access other than whole is refused by name", () => {
    const [{ c }] = casesOf("read__budget__signature.json");
    const read = readOf(c);
    assert.throws(
        () =>
            readWhole({
                ...read,
                capacity: { ...read.capacity, access: "forward" },
            }),
        (error: unknown) => {
            assert.ok(error instanceof RangeError);
            assert.ok(error.message.startsWith(`${PREFIX} access forward`));
            return true;
        },
    );
});

test("a budget that does not hold the credits of the capacity is refused", () => {
    const [{ c }] = casesOf("read__budget__signature.json");
    const read = readOf(c);
    const other = read.capacity.cryptographicUnits === 0n ? 1n : 0n;
    assert.throws(
        () =>
            readWhole({
                ...read,
                budget: new WorkBudget(read.capacity.labellingUnits, other),
            }),
        RangeError,
    );
});

test("the fold of the file is refused by weight once the total labelled weight passes the bound (P3-105)", () => {
    const cases = casesOf("read__budget__one-quad.json").map(({ c }) => c);
    const c = cases.find((item) => item.label === "credit-110");
    assert.ok(c);
    if (c === undefined) return;
    // The one quad weighs 39 (P3 6.5): 2, the blank node 9, and each IRI 9 plus its 5 bytes. The own
    // fold and the fold of the file weigh 39 each, so the total is 78 when both are labelled.
    const read = readOf(c);
    const at = (bound: bigint) => {
        // A fresh budget for each read: a budget holds the debits of the read that it meters.
        const outcome = readWhole({
            ...read,
            capacity: { ...read.capacity, labelledBytesPerRead: bound },
            budget: new WorkBudget(
                read.capacity.labellingUnits,
                read.capacity.cryptographicUnits,
            ),
        });
        assert.equal(outcome.tag, "read_result");
        if (outcome.tag !== "read_result") throw new Error("no read_result");
        assert.equal(outcome.result.file.tag, "second_generation");
        if (outcome.result.file.tag !== "second_generation") {
            throw new Error("the file is not second generation");
        }
        return outcome.result.file;
    };
    const refusedByWeight: Finding = {
        code: "labelling_refused",
        reason: "refusal_weight",
        subject: undefined,
        position: undefined,
        offset: undefined,
        length: undefined,
        count: undefined,
    };
    const both = at(78n);
    assert.equal(both.segments[0].contentDigest !== undefined, true);
    assert.deepEqual(both.findings, []);
    assert.equal(both.contentDigest !== undefined, true);

    const fileOnly = at(77n);
    assert.equal(fileOnly.segments[0].contentDigest !== undefined, true);
    assert.deepEqual(fileOnly.segments[0].findings, []);
    assert.deepEqual(fileOnly.findings, [refusedByWeight]);
    assert.equal(fileOnly.contentDigest, undefined);

    const ownToo = at(38n);
    assert.equal(ownToo.segments[0].contentDigest, undefined);
    assert.deepEqual(ownToo.segments[0].findings, [refusedByWeight]);
    assert.deepEqual(ownToo.findings, [refusedByWeight]);
    assert.equal(ownToo.contentDigest, undefined);
});

test("the weight of a blob declaration is the length of its record line payload plus 17, computed before the line is built (P3 6.5, P3-104)", () => {
    for (const length of [
        0n,
        23n,
        24n,
        255n,
        256n,
        65535n,
        65536n,
        1n << 32n,
    ]) {
        for (const mediaType of [
            undefined,
            "",
            "text/plain",
            "x".repeat(300),
        ]) {
            const entry = {
                algorithm: 1n,
                digest: new Uint8Array(32).fill(7),
                length,
                mediaTypes: mediaType === undefined ? [] : [mediaType],
                state: "complete" as const,
            };
            assert.equal(
                recordWeight(entry),
                17n + BigInt(recordLine(entry).payload?.length ?? 0),
                `${length} ${mediaType?.length}`,
            );
        }
    }
});

test("a first_and_second reader returns the first-generation reader's result for a first-generation file (P9-3)", () => {
    const entry = JSON.parse(
        readFileSync(
            new URL("../P9/reader__first-and-second.json", P7),
            "utf8",
        ),
    );
    const c = entry.cases[0] as Case;
    const read = {
        ...readOf({ ...c, input_file: "../P9/reader__first-and-second.bin" }),
    };
    const outcome = readWhole(read);
    assert.equal(outcome.tag, "read_result");
    if (outcome.tag !== "read_result") return;
    assert.equal(outcome.result.file.tag, "first_generation");
    assert.equal(outcome.result.readers, "first_and_second");
});

test("a reader of registry 2 reports a keys frame of a registry 1 segment as malformed and its link broken (P1 3.1)", () => {
    const entry = JSON.parse(
        readFileSync(
            new URL("../P2/registry__version__forbidden.json", P7),
            "utf8",
        ),
    );
    const c = entry.cases[0] as Case;
    const outcome = readWhole({
        ...readOf({
            ...c,
            input_file: "../P2/registry__version__forbidden.bin",
        }),
        registryVersion: 2n,
    });
    assert.equal(outcome.tag, "read_result");
    if (outcome.tag !== "read_result") return;
    assert.deepEqual(
        encodeReadResult(outcome.result),
        hex(c.read_result as string),
    );
});

for (const label of ["quads", "reifier_bindings", "annotations"]) {
    const entry = JSON.parse(
        readFileSync(
            new URL("../P3/rows-order-canonical-violated.json", P7),
            "utf8",
        ),
    );
    const c = (entry.cases as Case[]).find(
        (one) => one.label === label,
    ) as Case;
    test(`${entry.name} ${label} reports declared_order_violated and folds the frame (P3-28)`, () => {
        const outcome = readWhole(
            readOf({ ...c, input_file: `../P3/${c.input_file}` }),
        );
        assert.equal(outcome.tag, "read_result");
        if (outcome.tag !== "read_result") return;
        assert.deepEqual(
            encodeReadResult(outcome.result),
            hex(c.read_result as string),
        );
    });
}

/** The first case of a recorded entry of another directory of the corpus. */
function recorded(directory: string, file: string): Case {
    const entry = JSON.parse(
        readFileSync(new URL(`../${directory}/${file}`, P7), "utf8"),
    );
    const c = (entry.cases as Case[])[0];
    return { ...c, input_file: `../${directory}/${c.input_file}` };
}

test("a reader without the reference encoder verifies the structure and labelling of a canonical segment and reports no encoder (P7 4.4, 4.6)", () => {
    const c = recorded("P7", "canonical__check__no-encoder.json");
    const outcome = readWhole(readOf(c));
    assert.equal(outcome.tag, "read_result");
    if (
        outcome.tag !== "read_result" ||
        outcome.result.file.tag !== "second_generation"
    )
        return;
    const expected = decodeReadResult(hex(c.read_result as string));
    assert.equal(expected.file.tag, "second_generation");
    if (expected.file.tag !== "second_generation") return;
    assert.deepEqual(
        outcome.result.file.segments[0].canonical,
        expected.file.segments[0].canonical,
    );
});

test("a canonical segment whose items differ from the construction fails the structure level and keeps the labelling level (P7 4.6)", () => {
    const c = recorded("PF-dist", "dist-refuted.json");
    const outcome = readWhole(readOf(c));
    assert.equal(outcome.tag, "read_result");
    if (
        outcome.tag !== "read_result" ||
        outcome.result.file.tag !== "second_generation"
    )
        return;
    const canonical = outcome.result.file.segments[0].canonical;
    assert.deepEqual(canonical.structure, { state: "failed" });
    assert.deepEqual(canonical.labelling, { state: "verified" });
    assert.deepEqual(canonical.storage, {
        state: "unchecked",
        reason: "encoder_not_held",
    });
    assert.deepEqual(canonical.firstDifference, {
        check: "frame_sequence",
        itemPosition: 4n,
    });
});

test("a read that claims the reference encoder without holding it is refused (P7 4.4)", () => {
    const c = recorded("P7", "canonical__check__no-encoder.json");
    const saved = process.env.GTS_ZSTD_REFERENCE;
    delete process.env.GTS_ZSTD_REFERENCE;
    try {
        assert.throws(
            () => readWhole({ ...readOf(c), holdsReferenceEncoder: true }),
            /holdsReferenceEncoder requires the reference encoder/,
        );
    } finally {
        if (saved !== undefined) process.env.GTS_ZSTD_REFERENCE = saved;
    }
});

// An inner `suppress` frame is authenticated exactly when its sealed frame is (P3 9.4). The
// recorded case opens every frame and trusts every signer.
test("an opened suppress frame counts as unauthenticated without a trusted signer", () => {
    const P8 = new URL("../../../vectors/v2/P8/", import.meta.url);
    const entry = JSON.parse(
        readFileSync(new URL("p8-audiences-suppress.json", P8), "utf8"),
    );
    const recorded = (entry.cases as Case[]).find(
        (c) => c.label === "every-key",
    );
    assert.ok(recorded !== undefined);
    // This part records its held keys as named fields.
    const held = (
        recorded.read?.held_keys as unknown as {
            key_id: string;
            algorithm: number;
            public_key: string;
        }[]
    ).map((key): [string, number, string] => [
        key.key_id,
        key.algorithm,
        key.public_key,
    ]);
    const unauthenticated = (trusted: string[]): bigint => {
        const c = {
            ...recorded,
            read: { ...recorded.read, trusted_keys: trusted, held_keys: held },
        };
        const outcome = readWhole(readOf(c, P8));
        assert.ok(outcome.tag === "read_result");
        assert.ok(outcome.result.file.tag === "second_generation");
        return outcome.result.file.visible.unauthenticatedSuppress;
    };
    assert.equal(unauthenticated(recorded.read?.trusted_keys ?? []), 0n);
    assert.ok(unauthenticated([]) > 0n);
});
