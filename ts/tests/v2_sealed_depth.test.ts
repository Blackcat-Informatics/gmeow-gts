// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// The nesting bound in the two roots of a sealed frame (P8 7.2 DEPTH, P1 section 6.3a): the
// sealed inner record and the decoded inner payload are each refused at their first item at
// depth 1025, after the cipher and the commitment accept the frame. A clear frame of the inner
// type has the same outcome, and the place of the refusal among the rules of its part is one.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { encodeCanonical } from "../src/browser_wire.js";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { readWhole } from "../src/v2_read.js";
import { encodeReadResult } from "../src/v2_read_result.js";
import { concat } from "../src/v2_state_image.js";
import { Segment } from "./v2_state_release_fixture.js";

const KEY = {
    keyId: new Uint8Array(32).fill(0xa1),
    segmentKey: new Uint8Array(32).fill(0xa2),
};
const CONTEXT = concat(new TextEncoder().encode("depth"), new Uint8Array(27));
const BINDINGS = 6n;
/** The position of the sealed frame: after the header and the `keys` frame. */
const SEALED = 2;

const TERM = Uint8Array.of(0x82, 0x01, 0x00);

/**
 * A `bindings` payload of one binding whose leaf is a triple nested `nest` deep in its object
 * (P3). The innermost leaf is a term at depth `3 + 2 * nest`, or a blank whose 32-byte label
 * stands one level deeper than its pair.
 */
function bindingsPayload(nest: number, blank: boolean): Uint8Array {
    let leaf = blank
        ? encodeCanonical([2n, [new Uint8Array(32), Uint8Array.of(0x62)]])
        : Uint8Array.of(0x82, 0x01, 0x00);
    for (let level = 0; level < nest; level++) {
        leaf = concat(Uint8Array.of(0x82, 0x03, 0x83), TERM, TERM, leaf);
    }
    const referent = encodeCanonical([2n, new Uint8Array(32)]);
    return concat(Uint8Array.of(0x81, 0x82), leaf, referent);
}

function nested(depth: number): unknown {
    let item: unknown = 0n;
    for (let level = 0; level < depth; level++) item = [item];
    return item;
}

/** A segment of `registry` with one sealed frame of `innerType` at position 2. */
function sealedFile(
    registry: bigint,
    innerType: bigint,
    content: unknown[],
    payload: Uint8Array,
): Uint8Array {
    const segment = new Segment(KEY, CONTEXT, registry);
    segment.put(
        17n,
        [1n, 0n],
        encodeCanonical([[[KEY.keyId, 1n, CONTEXT]], []]),
    );
    segment.seal(innerType, content, payload);
    segment.put(
        14n,
        [segment.ordinal, segment.range.root()],
        new Uint8Array(0),
    );
    return segment.data;
}

function read(data: Uint8Array, readerVersion: bigint, segmentKeys = [KEY]) {
    const outcome = readWhole({
        data,
        registryVersion: readerVersion,
        capacity: {
            storedBytesPerFrame: 1n << 26n,
            decodedBytesPerFrame: 1n << 26n,
            labellingUnits: UINT_MAX,
            cryptographicUnits: UINT_MAX,
            labelledLines: 1n << 26n,
            decodedBytesPerRead: 1n << 36n,
            itemsPerRead: 1n << 26n,
            rebuiltBytesPerRead: 1n << 37n,
            formedBytesPerRead: 1n << 37n,
            labelledBytesPerRead: 1n << 37n,
            access: "whole",
        },
        budget: new WorkBudget(UINT_MAX, UINT_MAX),
        input: {
            trustedKeys: [],
            heldKeys: [],
            sealingInput: { segmentKeys, recipientKeys: [] },
        },
    });
    if (outcome.tag !== "read_result") throw new Error(outcome.tag);
    const file = outcome.result.file;
    if (file.tag !== "second_generation") throw new Error(file.tag);
    const frame = (position: number) =>
        file.segments[0].frames.find((f) => Number(f.position) === position);
    return { file, frame, result: outcome.result };
}

/** A segment of `registry` of the clear frames `[type, content, payload]` and a commit. */
function clearFile(
    registry: bigint,
    frames: readonly [
        bigint,
        unknown[],
        Uint8Array,
        { critical?: boolean; reference?: bigint }?,
    ][],
    broken = false,
): Uint8Array {
    const segment = new Segment(KEY, CONTEXT, registry);
    if (broken) segment.previous = new Uint8Array(32);
    for (const [type, content, payload, envelope] of frames) {
        segment.put(type, content, payload, undefined, envelope);
    }
    segment.put(
        14n,
        [segment.ordinal, segment.range.root()],
        new Uint8Array(0),
    );
    return segment.data;
}

/** The outcome of a frame without its place: its states, and its findings by code and reason. */
function outcomeOf(data: Uint8Array, position: number, readerVersion = 3n) {
    const frame = read(data, readerVersion).frame(position);
    assert.ok(frame);
    return {
        fold: frame.fold,
        payload: frame.payload.state,
        findings: frame.findings.map((f) => [f.code, f.reason, f.count]),
    };
}

const refusal = (reason: string) => ({
    fold: { state: "opaque", reason },
    payload: "unchecked",
    findings: [["exceeds_capacity", "nesting_depth", 1025n]],
});

/** The frame-level depth refusal of P8 7.2 DEPTH at the sealed frame, on its wire extent. */
function assertRefused(data: Uint8Array, readerVersion: bigint): void {
    const { file, frame } = read(data, readerVersion);
    const sealed = frame(SEALED);
    assert.ok(sealed);
    assert.deepEqual(sealed.fold, {
        state: "opaque",
        reason: "exceeds_capacity",
    });
    assert.equal(sealed.payload.state, "unchecked");
    assert.deepEqual(
        sealed.findings.map((f) => [
            f.code,
            f.reason,
            f.offset,
            f.length,
            f.count,
        ]),
        [
            [
                "exceeds_capacity",
                "nesting_depth",
                sealed.offset,
                sealed.length,
                1025n,
            ],
        ],
    );
    // The read continues after the refused frame.
    assert.equal(frame(SEALED + 1)?.link, "linked");
    assert.ok(!file.findings.some((f) => f.reason === "nesting_depth"));
}

test("a sealed inner payload with an item at depth 1025 is refused at the sealed frame in a segment of any version", () => {
    for (const registry of [2n, 3n]) {
        const deepest = sealedFile(
            registry,
            BINDINGS,
            [1n],
            bindingsPayload(510, false),
        );
        const refused = sealedFile(
            registry,
            BINDINGS,
            [1n],
            bindingsPayload(510, true),
        );
        for (const readerVersion of [2n, 3n]) {
            assertRefused(refused, readerVersion);
            const accepted = read(deepest, readerVersion).frame(SEALED);
            assert.equal(accepted?.payload.state, "verified");
            assert.ok(
                !accepted?.findings.some((f) => f.reason === "nesting_depth"),
            );
        }
    }
});

test("a sealed inner record with an item at depth 1025 is refused at the sealed frame", () => {
    // Inner type 11 is not held by a reader of version 2, so in a segment of version 3 its
    // content is one closed item, which the grammar walks to the refused item.
    assertRefused(sealedFile(3n, 11n, [nested(1100)], new Uint8Array(0)), 2n);
});

test("a typed failure decided before the refused item stands in either sealed root", () => {
    // Inner record: the first element of the bindings content is an array, not a `uint`.
    const content = sealedFile(
        3n,
        BINDINGS,
        [nested(1100)],
        bindingsPayload(1, false),
    );
    // Inner payload: the first binding is an empty map, before an item at depth 1025.
    const payload = sealedFile(
        3n,
        BINDINGS,
        [2n],
        concat(Uint8Array.of(0x82, 0xa0), encodeCanonical(nested(1100))),
    );
    for (const readerVersion of [2n, 3n]) {
        for (const data of [content, payload]) {
            const sealed = read(data, readerVersion).frame(SEALED);
            assert.deepEqual(
                sealed?.findings.map((f) => [f.code, f.reason]),
                [["malformed_value", "wrong_type"]],
            );
            assert.deepEqual(sealed?.fold, {
                state: "opaque",
                reason: "malformed",
            });
        }
    }
});

test("a whole read gives every depth case of the corpus its recorded result", () => {
    // The places of the refusal: after a value of the content record, after a typed failure, and
    // before every rule of the part when the link is broken or the fold has stopped.
    let checked = 0;
    for (const [part, pattern] of [
        ["P1", /^nesting-(wire|precedence-shallow-.*)\.json$/],
        ["P8", /^p8-nesting-depth\.json$/],
    ] as const) {
        const directory = new URL(
            `../../../vectors/v2/${part}/`,
            import.meta.url,
        );
        for (const name of readdirSync(directory)) {
            if (!pattern.test(name)) continue;
            const entry = JSON.parse(
                readFileSync(new URL(name, directory), "utf8"),
            ) as {
                cases: {
                    label: string;
                    input_file: string;
                    read_result: string;
                    read: {
                        registry_version: number;
                        sealing_input?: {
                            segment_keys: {
                                key_id: string;
                                segment_key: string;
                            }[];
                        };
                    };
                }[];
            };
            for (const one of entry.cases) {
                const { result } = read(
                    readFileSync(new URL(one.input_file, directory)),
                    BigInt(one.read.registry_version),
                    (one.read.sealing_input?.segment_keys ?? []).map((key) => ({
                        keyId: Buffer.from(key.key_id, "hex"),
                        segmentKey: Buffer.from(key.segment_key, "hex"),
                    })),
                );
                assert.equal(
                    Buffer.from(encodeReadResult(result)).toString("hex"),
                    one.read_result,
                    `${name}:${one.label}`,
                );
                checked += 1;
            }
        }
    }
    assert.ok(checked >= 63, "the corpus cases were read");
});

test("the body of a snapshot is bounded alike in a clear and a sealed frame", () => {
    // The payload is `[role, body]`: the body `nested(n)` ends in an item at depth `n + 2`.
    const snapshot = (role: bigint, depth: number) =>
        encodeCanonical([role, nested(depth)]);
    const clear = (payload: Uint8Array) =>
        outcomeOf(clearFile(3n, [[19n, [], payload]]), 1);
    const sealed = (payload: Uint8Array) =>
        outcomeOf(sealedFile(3n, 11n, [], payload), SEALED);
    for (const outcome of [clear, sealed]) {
        assert.deepEqual(outcome(snapshot(1n, 1022)).findings, []);
        assert.deepEqual(
            outcome(snapshot(1n, 1023)),
            refusal("exceeds_capacity"),
        );
        // The role is judged before the body, so its failure stands.
        assert.deepEqual(outcome(snapshot(9n, 1023)), {
            fold: { state: "opaque", reason: "malformed" },
            payload: "verified",
            findings: [["malformed_value", "unregistered_value", undefined]],
        });
    }
});

test("a deep summary or executable is refused where its grammar is not judged", () => {
    const payload = encodeCanonical(nested(1100));
    for (const [type, content] of [
        [22n, [0n, 1n]],
        [24n, [1n]],
    ] as [bigint, unknown[]][]) {
        const frames: [bigint, unknown[], Uint8Array][] = [
            [2n, [2n, 1n], Uint8Array.of(0x80)],
            [type, content, payload],
        ];
        const linked = outcomeOf(clearFile(3n, frames), 2);
        assert.equal(linked.payload, "verified");
        assert.equal(linked.findings[0][0], "malformed_value");
        const broken = outcomeOf(clearFile(3n, frames.slice(1), true), 1);
        assert.equal(broken.payload, "unchecked");
        assert.deepEqual(broken.fold, {
            state: "opaque",
            reason: "chain_break",
        });
        assert.deepEqual(
            broken.findings.map(([code, reason]) => [code, reason]),
            [
                ["chain_break", undefined],
                ["exceeds_capacity", "nesting_depth"],
            ],
        );
        // A reader that does not hold the type interprets no payload of it, so it is no root.
        assert.equal(
            outcomeOf(clearFile(3n, frames), 2, 2n).payload,
            "verified",
        );
    }
});

test("after a stopped fold an index keeps its typed failure and another frame its refusal", () => {
    // The order 9 of the first quads frame is unknown to the reader and stops the fold.
    const payload = concat(
        Uint8Array.of(0x86, 0x81, 0x80),
        encodeCanonical(nested(1100)),
    );
    const data = clearFile(4n, [
        [2n, [9n, 1n], Uint8Array.of(0x80)],
        [2n, [2n, 1n], payload],
        [15n, [0n, new Uint8Array(32)], payload],
    ]);
    assert.deepEqual(outcomeOf(data, 2), refusal("stopped"));
    assert.deepEqual(outcomeOf(data, 3), {
        fold: { state: "opaque", reason: "malformed" },
        payload: "verified",
        findings: [["malformed_value", "wrong_length", undefined]],
    });
});

/** A quads payload whose first graph run is `run`, before a chain to an item at depth 1025. */
const deepRows = (run: Uint8Array) =>
    concat(Uint8Array.of(0x84, 0x82), run, encodeCanonical(nested(1100)));
/** A graph run that is an empty array, which is a typed failure. */
const EMPTY_RUN = Uint8Array.of(0x80);
/** A graph run whose graph has the tag 3, which no reader of version 3 holds. */
const NEWER_RUN = Uint8Array.of(0x82, 0x81, 0x03, 0x01);
const STOP: [bigint, unknown[], Uint8Array] = [
    2n,
    [9n, 1n],
    Uint8Array.of(0x80),
];

test("a frame that fails a field rule has its depth refusal beside the finding", () => {
    // The `critical` of a quads frame is true; no rule of its part is judged when it is false.
    const flagged = (rowCount: bigint): Parameters<typeof clearFile>[1][0] => [
        2n,
        [1n, rowCount],
        deepRows(EMPTY_RUN),
        { critical: false },
    ];
    const expected = {
        fold: { state: "opaque", reason: "malformed" },
        payload: "unchecked",
        findings: [
            ["malformed_value", "forbidden_combination", undefined],
            ["exceeds_capacity", "nesting_depth", 1025n],
        ],
    };
    for (const registry of [3n, 4n]) {
        for (const rowCount of [0n, 1n]) {
            const data = clearFile(registry, [flagged(rowCount)]);
            assert.deepEqual(outcomeOf(data, 1), expected);
        }
    }
    assert.deepEqual(
        outcomeOf(clearFile(4n, [STOP, flagged(1n)]), 2),
        expected,
    );
});

test("in a segment above the reader's version an unknown payload value is no typed failure", () => {
    const rows = clearFile(4n, [[2n, [1n, 1n], deepRows(NEWER_RUN)]]);
    assert.deepEqual(outcomeOf(rows, 1), refusal("exceeds_capacity"));

    // A summary entry of the kind 3 is of a later version; one of the kind 1 has a typed failure.
    const summary = (kind: bigint) =>
        concat(
            Uint8Array.of(0x81, 0x83),
            encodeCanonical(kind),
            encodeCanonical(1n),
            encodeCanonical(nested(1100)),
        );
    const summarized = (
        content: unknown[],
        payload: Uint8Array,
        registry = 4n,
    ) =>
        outcomeOf(
            clearFile(registry, [
                [5n, [1n], encodeCanonical([[0n]])],
                [22n, content, payload],
            ]),
            2,
        );
    assert.deepEqual(
        summarized([0n, 1n], summary(3n)),
        refusal("exceeds_capacity"),
    );
    const malformed = (reason: string) => ({
        fold: { state: "opaque", reason: "malformed" },
        payload: "verified",
        findings: [["malformed_value", reason, undefined]],
    });
    assert.deepEqual(
        summarized([0n, 1n], summary(1n)),
        malformed("wrong_length"),
    );
    assert.deepEqual(
        summarized([0n, 1n], summary(3n), 3n),
        malformed("unregistered_value"),
    );
    // The interval of the content record is judged before the payload.
    assert.deepEqual(
        summarized([0n, 0n], summary(3n)),
        malformed("out_of_range"),
    );
    // Without an item at depth 1025 the unknown kind makes the frame one of unknown type (P2-62).
    assert.deepEqual(summarized([0n, 1n], encodeCanonical([[3n, 1n, [0n]]])), {
        fold: { state: "opaque", reason: "unknown_frame_type" },
        payload: "verified",
        findings: [
            ["unknown_enumeration_value", "unknown_frame_type", undefined],
        ],
    });

    // The revision of an executable is a value of its content record and stands before the refusal.
    const executable = (revision: bigint) =>
        outcomeOf(
            clearFile(4n, [[24n, [revision], encodeCanonical(nested(1100))]]),
            1,
        );
    assert.equal(executable(2n).fold.state, "opaque");
    assert.deepEqual(executable(2n).findings, [
        ["unknown_enumeration_value", "unknown_frame_type", undefined],
    ]);
    assert.deepEqual(executable(1n), malformed("wrong_length"));
});

test("a reader applies the bound to the types it holds alike before and after a stop", () => {
    const deep = encodeCanonical([1n, nested(1100)]);
    const before = clearFile(4n, [[19n, [], deep]]);
    const after = clearFile(4n, [STOP, [19n, [], deep]]);
    assert.equal(outcomeOf(before, 1, 2n).payload, "verified");
    assert.equal(outcomeOf(after, 2, 2n).payload, "verified");
    assert.equal(outcomeOf(before, 1).payload, "unchecked");
    assert.deepEqual(outcomeOf(after, 2), refusal("stopped"));
});

test("a reference to a payload refused for depth repeats the state and no finding", () => {
    const repeated = (reason: string) => ({
        fold: { state: "opaque", reason },
        payload: "unchecked",
        findings: [],
    });
    const bindings = bindingsPayload(510, true);
    const direct = clearFile(3n, [
        [6n, [1n], bindings],
        [6n, [1n], bindings, { reference: 0n }],
    ]);
    assert.deepEqual(outcomeOf(direct, 1), refusal("exceeds_capacity"));
    assert.deepEqual(outcomeOf(direct, 2), repeated("exceeds_capacity"));

    // After a stop the refusal of the target is settled by the fold, and the reference follows it.
    const rows = deepRows(EMPTY_RUN);
    const stopped = clearFile(4n, [
        STOP,
        [2n, [1n, 1n], rows],
        [2n, [1n, 1n], rows, { reference: 1n }],
    ]);
    assert.deepEqual(outcomeOf(stopped, 2), refusal("stopped"));
    assert.deepEqual(outcomeOf(stopped, 3), repeated("stopped"));

    // The `id_base` 7 of the target lifts its refusal, so the reference is judged by its own record.
    const terms = concat(
        Uint8Array.of(0x82, 0x81, 0x82, 0x08),
        encodeCanonical(nested(1100)),
    );
    const lifted = (base: bigint) =>
        clearFile(4n, [
            [1n, [7n, [[1n, 1n]], 1n, 1n], terms],
            [1n, [base, [[1n, 1n]], 1n, 1n], terms, { reference: 0n }],
        ]);
    const counts = {
        fold: { state: "opaque", reason: "malformed" },
        payload: "verified",
        findings: [["malformed_value", "inconsistent_counts", undefined]],
    };
    assert.deepEqual(outcomeOf(lifted(7n), 1), counts);
    assert.deepEqual(outcomeOf(lifted(7n), 2), counts);
    // The first frame reserves one id, so the base 1 holds and the reference has its own refusal.
    assert.deepEqual(outcomeOf(lifted(1n), 2), refusal("exceeds_capacity"));
});

test("a chain of nested triple terms folds at a cost that its depth bounds", () => {
    // Each triple term has the term before it as its object. A written form that held those of its
    // components would double in length at each level.
    const depth = 64;
    const zeros = new Array<bigint>(depth).fill(0n);
    const objects = zeros.map((_, index) => BigInt(index));
    const iri = new TextEncoder().encode("urn:a");
    const payload = encodeCanonical([
        [
            [1n, [0n], [BigInt(iri.length)], iri],
            [4n, zeros, zeros, objects],
        ],
        [],
    ]);
    const runs = [
        [1n, 1n],
        [4n, BigInt(depth)],
    ];
    const outcome = outcomeOf(
        clearFile(3n, [[1n, [0n, runs, 1n, 1n], payload]]),
        1,
    );
    assert.deepEqual(outcome, {
        fold: { state: "folded" },
        payload: "verified",
        findings: [],
    });
});

test("a clear index beside a keys frame is a forbidden combination whatever its payload", () => {
    const keys: [bigint, unknown[], Uint8Array] = [
        17n,
        [1n, 0n],
        encodeCanonical([[[KEY.keyId, 1n, CONTEXT]], []]),
    ];
    const content = [0n, new Uint8Array(32)];
    const forbidden = {
        fold: { state: "opaque", reason: "malformed" },
        payload: "verified",
        findings: [["malformed_value", "forbidden_combination", undefined]],
    };
    for (const payload of [
        Uint8Array.of(0x80),
        concat(Uint8Array.of(0x86), encodeCanonical(nested(1100))),
    ]) {
        const index: [bigint, unknown[], Uint8Array] = [15n, content, payload];
        // A later `keys` frame prohibits the index as an earlier one does.
        assert.deepEqual(outcomeOf(clearFile(3n, [index, keys]), 1), forbidden);
        assert.deepEqual(outcomeOf(clearFile(3n, [keys, index]), 2), forbidden);
    }
    // A type run of a type that only a later version holds decides nothing there either.
    const newer = encodeCanonical([
        [[99n, 1n]],
        [],
        [0n, 0n, 0n, []],
        new Uint8Array(32),
        [1n],
        [],
    ]);
    const data = clearFile(4n, [keys, [15n, content, newer]]);
    assert.deepEqual(outcomeOf(data, 2), forbidden);
});

test("no sealed frame is opened after a value of a later version stopped the fold", () => {
    const deep = bindingsPayload(511, false);
    const newer: [bigint, unknown[]] = [2n, [9n, 1n]];
    /** A `terms` frame with the unknown order 9: it stops the fold only when its base holds. */
    const terms = (base: bigint): [bigint, unknown[]] => [
        1n,
        [base, [[1n, 1n]], 9n, 1n],
    ];
    const cases: [string, bigint, [bigint, unknown[]], boolean][] = [
        ["clear quads", 4n, newer, false],
        ["sealed quads", 4n, newer, true],
        ["clear terms", 4n, terms(0n), false],
        ["clear terms, wrong base", 4n, terms(5n), false],
    ];
    for (const [label, registry, [type, content], sealed] of cases) {
        const segment = new Segment(KEY, CONTEXT, registry);
        segment.put(
            17n,
            [1n, 0n],
            encodeCanonical([[[KEY.keyId, 1n, CONTEXT]], []]),
        );
        segment.seal(BINDINGS, [0n], Uint8Array.of(0x80));
        if (sealed) segment.seal(type, content, Uint8Array.of(0x80));
        else segment.put(type, content, Uint8Array.of(0x80));
        segment.seal(BINDINGS, [1n], deep);
        segment.put(
            14n,
            [segment.ordinal, segment.range.root()],
            new Uint8Array(0),
        );
        assert.deepEqual(
            outcomeOf(segment.data, 4),
            label.endsWith("wrong base")
                ? refusal("exceeds_capacity")
                : {
                      fold: { state: "opaque", reason: "stopped" },
                      payload: "verified",
                      findings: [],
                  },
            label,
        );
    }
});

test("a keys or sealed frame with a wrong flag is malformed before and after a stop", () => {
    const keys: [bigint, unknown[], Uint8Array] = [
        17n,
        [1n, 0n],
        encodeCanonical([[[KEY.keyId, 1n, CONTEXT]], []]),
    ];
    const sealed: [bigint, unknown[], Uint8Array] = [
        18n,
        [0n, 0n, new Uint8Array(32)],
        new Uint8Array(48),
    ];
    for (const [frame, critical] of [
        [keys, true],
        [sealed, false],
    ] as const) {
        for (const before of [[], [STOP]]) {
            const data = clearFile(4n, [...before, [...frame, { critical }]]);
            const { file, frame: at } = read(data, 3n);
            const position = before.length + 1;
            assert.deepEqual(outcomeOf(data, position), {
                fold: { state: "opaque", reason: "malformed" },
                payload: "verified",
                findings: [
                    ["malformed_value", "forbidden_combination", undefined],
                ],
            });
            assert.ok(at(position));
            assert.equal(file.segments[0].integrity, "damaged");
        }
    }
});

test("the bytes after the one item of a payload have no depth", () => {
    const row = Uint8Array.from(
        Buffer.from("8481828101018182020181018101", "hex"),
    );
    const payload = concat(row, encodeCanonical(nested(1100)));
    for (const broken of [false, true]) {
        assert.deepEqual(
            outcomeOf(clearFile(3n, [[2n, [1n, 1n], payload]], broken), 1),
            {
                fold: {
                    state: "opaque",
                    reason: broken ? "chain_break" : "malformed",
                },
                payload: "verified",
                findings: [
                    broken
                        ? ["chain_break", undefined, undefined]
                        : ["malformed_value", "wrong_length", undefined],
                ],
            },
        );
    }
});

test("a string index that names a scheme of a later version is a frame of unknown type", () => {
    const content = [0n, [1n], [1n, new Uint8Array(32)], 1n, 9n, 1n];
    const data = clearFile(4n, [[25n, content, Uint8Array.of(0x80)]]);
    assert.deepEqual(outcomeOf(data, 1), {
        fold: { state: "opaque", reason: "unknown_frame_type" },
        payload: "verified",
        findings: [
            ["unknown_enumeration_value", "unknown_frame_type", undefined],
        ],
    });
});
