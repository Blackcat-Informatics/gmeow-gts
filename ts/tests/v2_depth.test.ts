// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Crafted segments whose payloads nest deeper than the bound (P1 6.3a, P8 7.2 DEPTH), each with
//! its result under both accesses. The fields of a frame are written in hexadecimal.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { WorkBudget } from "../src/v2_budget.js";
import { contextHash } from "../src/v2_integrity.js";
import { readResult } from "../src/v2_read.js";
import {
    decodeReadResult,
    encodeReadResult,
    type FrameResult,
    type SegmentResult,
} from "../src/v2_read_result.js";
import { padPlaintext, sealPlaintext } from "../src/v2_sealed.js";

const DEPTH = "exceeds_capacity nesting_depth";
const BROKEN = "chain_break";
const HEALED = "healed_link";
const UNKNOWN_TYPE = "unknown_enumeration_value unknown_frame_type";
const UNKNOWN_CODEC = "unknown_enumeration_value unknown_codec";
const UNSUPPORTED = "unsupported_critical";
const DIGEST = "damaged_frame payload_digest";
const WRONG_TYPE = "malformed_value wrong_type";
const WRONG_LENGTH = "malformed_value wrong_length";
const OUT_OF_RANGE = "malformed_value out_of_range";
const UNREGISTERED = "malformed_value unregistered_value";
const REPEATED = "malformed_value unordered_or_repeated";
const INCONSISTENT = "malformed_value inconsistent_counts";
const FORBIDDEN = "malformed_value forbidden_combination";
const PADDING = "malformed_value padding";

/** The findings, the payload state and the fold state, or the reason of an opaque frame. */
type Outcome = readonly [
    findings: readonly string[],
    payload: string,
    fold: string,
];

const REFUSED: Outcome = [[DEPTH], "unchecked", "exceeds_capacity"];
const FOLDED: Outcome = [[], "verified", "folded"];
const STOPPED: Outcome = [[], "verified", "stopped"];
const CRITICAL: Outcome = [[UNSUPPORTED], "verified", "unsupported_critical"];
const malformed = (finding: string): Outcome => [
    [finding],
    "verified",
    "malformed",
];

const KEY = {
    keyId: new Uint8Array(32).fill(1),
    segmentKey: new Uint8Array(32).fill(2),
};
const QUADS = "820101";
const ONE_QUAD = "8481828101018182020181018101";
const ONE_TERM = "82818401810081054575726e3a6180";
const ZERO = `5820${"00".repeat(32)}`;

/** One frame; a flag that is absent is the one that its type requires. */
interface Frame {
    kind: number;
    content: string;
    payload: string;
    critical?: boolean;
    transparent?: boolean;
    /** The target of a `stored_reference`, which stores no bytes of its own. */
    target?: number;
    /** Whether another identifier than the computed one is stored. */
    broken?: boolean;
    /** The bytes of `decoded_length` in place of the length of the payload. */
    length?: string;
    /** The bytes of `storage` and `payload` in place of plain storage. */
    storage?: string;
}

const unhex = (text: string): Uint8Array =>
    Uint8Array.from(Buffer.from(text, "hex"));
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

/** The CBOR head of major type `major` with `argument`. */
function head(major: number, argument: number): string {
    const [info, width] =
        argument < 24
            ? [argument, 0]
            : argument < 0x100
              ? [24, 1]
              : argument < 0x10000
                ? [25, 2]
                : [26, 4];
    const first = ((major << 5) | info).toString(16).padStart(2, "0");
    return width === 0
        ? first
        : first + argument.toString(16).padStart(2 * width, "0");
}

/** `levels` arrays around a scalar, which stands `levels` below the first item. */
const chain = (levels: number): string => `${"81".repeat(levels)}00`;

/** A binding of a triple that nests `levels` triples through its objects, two items deep each. */
const binding = (levels: number): string =>
    `82${"820383820100820100".repeat(levels)}820282${ZERO}41628202${ZERO}`;

/** One binding, whose deepest item stands at depth 1025. */
const DEEP_BINDINGS = `81${binding(510)}`;

/** One suppression of a binding, whose deepest item stands at depth 1024. */
const LIMIT_SUPPRESSION = `818208${binding(509)}`;

const frame = (kind: number, content: string, payload: string): Frame => ({
    kind,
    content,
    payload,
});

/** A critical `quads` frame with a value of registry version 4, which stops the fold of a reader of version 3. */
const STOP = frame(2, "820901", ONE_QUAD);
const QUAD = frame(2, QUADS, ONE_QUAD);
const KEYS = frame(17, "820100", `8281835820${hex(KEY.keyId)}014080`);

const header = (version: number): string =>
    `870102${head(0, version)}01810181018101`;
const identifierOf = (version: number): Uint8Array =>
    contextHash("gts2 header", unhex(header(version)));

/** A sequence of frames, each linked to the one before it. */
class Builder {
    data: string;
    previous: Uint8Array;

    constructor(readonly version: number) {
        this.data = header(version);
        this.previous = identifierOf(version);
    }

    append(...frames: readonly Frame[]): this {
        for (const one of frames) {
            const flag = (set: boolean): string => (set ? "f5" : "f4");
            const length = one.payload.length / 2;
            const fields = [
                head(0, one.kind),
                flag(one.critical ?? (one.kind < 14 || one.kind === 18)),
                flag(one.transparent ?? (one.kind === 16 || one.kind === 23)),
                one.content,
                one.length ?? head(0, length),
                "5820",
                hex(contextHash("gts2 payload", unhex(one.payload))),
            ].join("");
            this.previous = contextHash(
                "gts2 frame",
                unhex(`875820${hex(this.previous)}${fields}`),
            );
            const storage =
                one.target === undefined
                    ? (one.storage ?? `8101${head(2, length)}${one.payload}`)
                    : `8203${head(0, one.target)}40`;
            const stored = this.previous.slice();
            if (one.broken) stored[0] ^= 1;
            this.data += `8b02${fields}${storage}5820${hex(stored)}80`;
        }
        return this;
    }
}

const segment = (version: number, frames: readonly Frame[]): string =>
    new Builder(version).append(...frames).data;

/** The sealed frame of ordinal `ordinal` that holds the inner record `record`. */
function sealedFrame(version: number, ordinal: number, record: string): Frame {
    const { content, ciphertext } = sealPlaintext({
        segmentKey: KEY.segmentKey,
        headerIdentifier: identifierOf(version),
        keyId: KEY.keyId,
        context: new Uint8Array(),
        keyIndex: 0n,
        ordinal: BigInt(ordinal),
        plaintext: padPlaintext(unhex(record)),
    });
    return frame(
        18,
        `8300${head(0, ordinal)}5820${hex(content.sv)}`,
        hex(ciphertext),
    );
}

/** A `keys` frame, a sealed frame of each inner record of `records` and the frames of `after`. */
const sealed = (
    version: number,
    records: readonly string[],
    after: readonly Frame[] = [],
): string =>
    segment(version, [
        KEYS,
        ...records.map((record, index) =>
            sealedFrame(version, index + 1, record),
        ),
        ...after,
    ]);

/** The record of an inner frame with plain storage. */
function inner(kind: number, content: string, payload: string): string {
    const length = payload.length / 2;
    const digest = hex(contextHash("gts2 payload", unhex(payload)));
    return `86${head(0, kind)}${content}${head(0, length)}5820${digest}8101${head(2, length)}${payload}`;
}

/**
 * A parity frame of the first byte of the segment of identifier `h0`, whose predecessor is
 * `anchor`. Its table holds, which is what a read needs to resume at it (P5 7.2, step 6).
 */
function parity(h0: Uint8Array, anchor: Uint8Array): Frame {
    const shard = `50${"00".repeat(16)}`;
    const lists = `81${shard}84${shard.repeat(4)}`;
    const table = contextHash(
        "gts2 parity table",
        unhex(`835820${hex(h0)}${lists}`),
    );
    return frame(
        16,
        `850100015820${hex(anchor)}5820${hex(table)}`,
        `83${lists}590100${"00".repeat(256)}`,
    );
}

interface Limits {
    cryptographicUnits?: bigint;
    storedBytesPerFrame?: bigint;
    decodedBytesPerRead?: bigint;
}

const ACCESSES = ["whole", "forward"] as const;
type Access = (typeof ACCESSES)[number];

/** The last segment of the result of reading `data` by a reader of registry version `reader`. */
function read(
    data: string,
    reader: number,
    access: Access,
    limits: Limits = {},
): SegmentResult {
    const capacity = {
        storedBytesPerFrame: 1n << 26n,
        decodedBytesPerFrame: 1n << 26n,
        labellingUnits: 1n << 40n,
        labelledLines: 1n << 26n,
        decodedBytesPerRead: 1n << 36n,
        rebuiltBytesPerRead: 1n << 37n,
        formedBytesPerRead: 1n << 37n,
        labelledBytesPerRead: 1n << 37n,
        cryptographicUnits: 1n << 40n,
        itemsPerRead: 1n << 26n,
        access,
        ...limits,
    };
    const outcome = readResult({
        data: unhex(data),
        registryVersion: BigInt(reader),
        holdsReferenceEncoder: false,
        profiles: [],
        readers: "first_and_second",
        capacity,
        input: {
            trustedKeys: [],
            heldKeys: [],
            ...(reader > 1
                ? { sealingInput: { segmentKeys: [KEY], recipientKeys: [] } }
                : {}),
        },
        budget: new WorkBudget(
            capacity.labellingUnits,
            capacity.cryptographicUnits,
        ),
    });
    assert.equal(outcome.tag, "read_result");
    // The result is read back from its encoding, which holds the order of the findings.
    const { file } = decodeReadResult(encodeReadResult(outcome.result));
    assert.equal(file.tag, "second_generation");
    return file.segments[file.segments.length - 1];
}

/** The findings that these segments give without a cause in the case: each frame stands past the last commit, and a row may name a term of no frame. */
const INCIDENTAL = new Set([
    "uncommitted_tail",
    "forward_reference",
    "suppression_unmatched",
]);

function outcomeOf(one: FrameResult): Outcome {
    const findings = one.findings
        .filter(({ code }) => !INCIDENTAL.has(code))
        .map((finding) => {
            if (finding.reason === "nesting_depth") {
                // The finding states the extent of the item of the frame and the refused depth.
                assert.deepEqual(
                    [finding.offset, finding.length, finding.count],
                    [one.offset, one.length, 1025n],
                );
            }
            return [finding.code, finding.reason ?? ""].join(" ").trim();
        });
    const fold = one.fold;
    return [
        findings,
        one.payload.state,
        fold.state === "opaque" ? fold.reason : "folded",
    ];
}

/** Requires `want` of the frame at `at` of the last segment, under both accesses. */
function check(
    label: string,
    data: string,
    at: number,
    want: Outcome,
    reader = 3,
    limits: Limits = {},
): void {
    for (const access of ACCESSES) {
        const found = read(data, reader, access, limits).frames[at];
        assert.deepEqual(outcomeOf(found), want, `${label}, ${access}`);
    }
}

test("a reader of version 3 accepts depth 1024 and refuses depth 1025 in clear and sealed roots", () => {
    const newerContent = (levels: number): string =>
        inner(12, chain(levels), "80");
    for (const version of [2, 3]) {
        for (const [depth, kind, payload, want] of [
            [1024, 7, LIMIT_SUPPRESSION, FOLDED],
            [1025, 6, DEEP_BINDINGS, REFUSED],
        ] as const) {
            const label = `version ${version}, depth ${depth}`;
            const clear = segment(version, [frame(kind, "8101", payload)]);
            check(`clear, ${label}`, clear, 0, want);
            const within = sealed(version, [inner(kind, "8101", payload)]);
            check(`sealed payload, ${label}`, within, 1, want);
            // A reader of an earlier version applies no bound.
            check(`earlier clear, ${label}`, clear, 0, FOLDED, 2);
            check(`earlier sealed, ${label}`, within, 1, FOLDED, 2);
        }
    }
    // The inner record is a root: the content of a newer inner type holds its deepest item.
    check("record 1024", sealed(4, [newerContent(1022)]), 1, CRITICAL);
    check("record 1025", sealed(4, [newerContent(1023)]), 1, REFUSED);
});

test("a typed failure before the first too deep item stands without a refusal", () => {
    const deep = chain(1023);
    const base = "8407818201010101";
    const cases: [number, number, string, string, string][] = [
        // The id base is judged against the terms before the frame, before any payload byte.
        [3, 1, base, `828180${deep}`, INCONSISTENT],
        [4, 1, base, `82818209${deep}80`, INCONSISTENT],
        [3, 3, QUADS, `838180${deep}80`, WRONG_LENGTH],
        [3, 5, "8101", `818260${deep}`, WRONG_TYPE],
        [3, 10, `84${ZERO}0582030001`, `81${deep}`, UNREGISTERED],
        [3, 13, "820100", `828180${deep}`, WRONG_LENGTH],
        // The role of a snapshot is judged before its body, whose map stands before the chain.
        [4, 19, "80", `8204${deep}`, UNREGISTERED],
        [3, 19, "80", `820182a0${deep}`, WRONG_TYPE],
        // The interval of a summary, the revision of an executable and the scheme of a string
        // index are values of the content record.
        [3, 22, "820001", `81${chain(1100)}`, OUT_OF_RANGE],
        [3, 24, "8102", `81${deep}`, OUT_OF_RANGE],
        [3, 24, "8101", `8f${deep}`, WRONG_TYPE],
        [3, 25, `860081018201${ZERO}010901`, `81${deep}`, UNREGISTERED],
        // The key table is read past a cipher that the reader does not hold.
        [3, 17, "820100", `8281${chain(1100)}`, WRONG_LENGTH],
        [4, 17, "820100", `828183${ZERO}09${deep}80`, WRONG_TYPE],
        // A byte after the one item of the payload.
        [3, 2, QUADS, `${ONE_QUAD}${chain(1024)}`, WRONG_LENGTH],
    ];
    for (const [version, kind, content, payload, reason] of cases) {
        const data = segment(version, [frame(kind, content, payload)]);
        check(`type ${kind} ${content}`, data, 0, malformed(reason));
    }
    // The ids of a `terms` frame that is not folded stay reserved.
    const terms = [
        frame(1, "8400818201010101", `828180${chain(1100)}`),
        frame(1, "8401818201010101", ONE_TERM),
    ];
    check("ids", segment(3, terms), 1, FOLDED);
    // After the fold has stopped an index is still judged.
    const index = frame(15, `8201${ZERO}`, `86818180${deep}`);
    check("index", segment(4, [STOP, index]), 1, malformed(WRONG_LENGTH));
});

test("the refusal stands where no typed failure of the payload is made", () => {
    const deep = chain(1023);
    const newerRows = `8481828109${deep}8080`;
    const shallowRows = `848180${deep}8080`;
    const index = (count: string): Frame =>
        frame(15, `82${count}${ZERO}`, `8681821863${deep}80808080`);
    const cases: [number, number, Frame[], string[], string][] = [
        // The version of the reader decides, whatever that of the segment.
        [1, 0, [frame(6, "8101", DEEP_BINDINGS)], [DEPTH], "exceeds_capacity"],
        [3, 0, [frame(19, "80", `8201${deep}`)], [DEPTH], "exceeds_capacity"],
        // A value of a newer version is no failure, and the refusal adds no unknown type.
        [4, 0, [frame(2, QUADS, newerRows)], [DEPTH], "exceeds_capacity"],
        [
            4,
            1,
            [QUAD, frame(22, "820001", `81830901${chain(1022)}`)],
            [DEPTH],
            "exceeds_capacity",
        ],
        // The content of a frame with a broken link or a malformed envelope is not judged.
        [
            3,
            0,
            [{ ...frame(17, "820100", `8281${chain(1100)}`), broken: true }],
            [BROKEN, DEPTH],
            "chain_break",
        ],
        [
            3,
            0,
            [{ ...frame(2, QUADS, shallowRows), critical: false }],
            [FORBIDDEN, DEPTH],
            "malformed",
        ],
        [
            3,
            0,
            [{ ...frame(17, "820100", `81${chain(1024)}`), critical: true }],
            [FORBIDDEN, DEPTH],
            "malformed",
        ],
        // After the fold has stopped no part judges the frame, and a `keys` frame has no finding.
        [4, 1, [STOP, frame(2, QUADS, shallowRows)], [DEPTH], "stopped"],
        [
            4,
            1,
            [STOP, frame(17, "820000", `8281${chain(1100)}`)],
            [DEPTH],
            "stopped",
        ],
        // The refusal and the rule of an index in a sealed segment (P8-28) stand together.
        [4, 1, [KEYS, index("01")], [DEPTH, FORBIDDEN], "malformed"],
        [4, 0, [index("00"), KEYS], [DEPTH, FORBIDDEN], "malformed"],
    ];
    for (const [row, [version, at, frames, findings, fold]] of cases.entries())
        check(`refusal ${row}`, segment(version, frames), at, [
            findings,
            "unchecked",
            fold,
        ]);
});

test("a certification and a summary are judged in the order of their bytes", () => {
    // A certification follows a header of its own, so it stands in a second segment.
    const certified = (payload: string): string =>
        segment(3, [QUAD]) + segment(3, [frame(20, "80", payload)]);
    for (const tail of ["00", "a0", "f6", "1801"]) {
        const data = certified("81".repeat(1100) + tail);
        check(`certification ${tail}`, data, 0, malformed(WRONG_LENGTH));
    }
    // The statement of the wrong type stands before the map and before the trailing byte.
    const data = certified("8400a081018000");
    check("statement", data, 0, malformed(WRONG_TYPE));

    const entry = `8302018408014800000000000000004100`;
    for (const [version, payload, want] of [
        // The kind is judged before the length of the entry.
        [4, "81820900", [[UNKNOWN_TYPE], "verified", "unknown_frame_type"]],
        [3, "81820900", malformed(UNREGISTERED)],
        [3, "8183090180", malformed(UNREGISTERED)],
        [3, "81820100", malformed(WRONG_LENGTH)],
        [3, "8180", malformed(WRONG_LENGTH)],
        [3, `82${entry}${entry}`, malformed(REPEATED)],
    ] as [number, string, Outcome][]) {
        const frames = [QUAD, frame(22, "820001", payload)];
        check(payload, segment(version, frames), 1, want);
    }
});

/**
 * The envelope check reads the shape of an option, so the link holds; its tag is a value of the
 * content record, judged by its part (P1 5.1). A tag that only a later version may hold makes the
 * frame one of unknown type (P2-62), and a refusal for depth stands over it.
 */
test("the member option of a string index is judged with the values of its record", () => {
    for (const version of [3, 4]) {
        for (const [tag, zero] of [
            ["8100", true],
            ["820000", true],
            ["8103", false],
            ["83030000", false],
        ] as const) {
            for (const [payload, deep] of [
                [chain(1101), true],
                ["80", false],
            ] as const) {
                const content = `8600${tag}8201${ZERO}010101`;
                const data = segment(version, [frame(25, content, payload)]);
                const want: Outcome =
                    version === 3 || zero
                        ? malformed(UNREGISTERED)
                        : deep
                          ? REFUSED
                          : [[UNKNOWN_TYPE], "verified", "unknown_frame_type"];
                check(
                    `tag ${tag}, version ${version}, deep ${deep}`,
                    data,
                    0,
                    want,
                );
                assert.equal(read(data, 3, "whole").frames[0].link, "linked");
            }
        }
    }
});

test("a reference has the outcome that its target has in the end", () => {
    const shallow = frame(2, QUADS, `848180${chain(1023)}8080`);
    const pair = (target: Frame): string =>
        segment(3, [target, { ...target, target: 0 }]);
    const refused = pair(frame(6, "8101", DEEP_BINDINGS));
    check("target", refused, 0, REFUSED);
    check("reference", refused, 1, [[], "unchecked", "exceeds_capacity"]);
    for (const at of [0, 1]) {
        check("malformed target", pair(shallow), at, malformed(WRONG_LENGTH));
    }
    const healed = segment(3, [{ ...shallow, broken: true }, QUAD]);
    check("healed", healed, 0, [
        [HEALED, WRONG_LENGTH],
        "verified",
        "malformed",
    ]);
});

/**
 * A reference runs the steps before the lookup itself, and a failed lookup is its own damage: the
 * refusal of its target for depth replaces neither (P1-40c, P1 5.4).
 */
test("a reference keeps the outcome of its own steps before a refusal of its target", () => {
    const deep = frame(6, "8101", DEEP_BINDINGS);
    const size = BigInt(deep.payload.length / 2);
    const missing: Outcome = [
        ["damaged_frame reference_target"],
        "damaged",
        "damaged",
    ];
    const pair = segment(3, [deep, { ...deep, target: 0 }]);
    const inherited: Outcome = [[], "unchecked", "exceeds_capacity"];
    const capacity = (reason: string): Outcome => [
        [`exceeds_capacity ${reason}`],
        "unchecked",
        "exceeds_capacity",
    ];

    const total = { decodedBytesPerRead: size + 1n };
    check("target before the total", pair, 0, REFUSED, 3, total);
    check(
        "total of the reference",
        pair,
        1,
        capacity("total_decoded"),
        3,
        total,
    );
    const other = segment(3, [deep, { ...deep, kind: 7, target: 0 }]);
    check("target of another type", other, 1, missing);
    const refused = { ...deep, critical: false };
    check(
        "malformed target",
        segment(3, [refused, { ...deep, target: 0 }]),
        1,
        missing,
    );
    const twice = [deep, { ...deep, target: 0 }, { ...deep, target: 1 }];
    check("target that is a reference", segment(3, twice), 2, missing);

    // The refusal of the target comes before the length and the digest of the reference, also when
    // only the end of the fold decides it.
    const rows = frame(2, QUADS, `848180${chain(1023)}8080`);
    for (const [label, payload] of [
        ["length", `${rows.payload}00`],
        ["digest", rows.payload.replace("8080", "8081")],
    ]) {
        const data = segment(4, [STOP, rows, { ...rows, payload, target: 1 }]);
        check(label, data, 2, [[], "unchecked", "stopped"]);
        for (const access of ACCESSES) {
            const { integrity } = read(data, 3, access);
            assert.equal(integrity, "intact_unchecked", `${label}, ${access}`);
        }
    }

    // Any other refusal of the target gives the reference its state and no finding.
    const codec = segment(4, [
        { ...QUAD, storage: "82090040" },
        { ...QUAD, target: 0 },
    ]);
    check("codec of the target", codec, 0, [
        [UNKNOWN_CODEC],
        "unchecked",
        "unknown_codec",
    ]);
    check("codec of the reference", codec, 1, [
        [],
        "unchecked",
        "unknown_codec",
    ]);
    const stored = { storedBytesPerFrame: size - 1n };
    check("size of the target", pair, 0, capacity("stored_size"), 3, stored);
    check("size of the reference", pair, 1, inherited, 3, stored);
});

/** The rows of a `quads` frame, whose typed failure stands before an item at depth 1025. */
const DEEP_ROWS = frame(2, QUADS, `848180${chain(1023)}8080`);

/** The payloads of a reference to `DEEP_ROWS`: its own, one of another length and one of another digest. */
const REFERENCED = [
    ["same", DEEP_ROWS.payload],
    ["length", `${DEEP_ROWS.payload}00`],
    ["digest", DEEP_ROWS.payload.replace("8080", "8081")],
] as const;

/**
 * The state of the target decides the outcome of a reference before its length and its digest, also
 * when its link is broken: a refusal of the target gives the reference no finding of its own
 * (P1-40c).
 */
test("a reference with a broken link takes the refusal that its target has in the end", () => {
    for (const [label, payload] of REFERENCED) {
        // The end of the fold refuses the target.
        const reference = { ...DEEP_ROWS, payload, target: 1, broken: true };
        const data = segment(4, [STOP, DEEP_ROWS, reference]);
        check(`${label}, target`, data, 1, [[DEPTH], "unchecked", "stopped"]);
        check(label, data, 2, [[BROKEN], "unchecked", BROKEN]);
    }
});

/** A target that is not refused in the end leaves the reference its own checks (P1 5.4). */
test("a reference with a broken link has its own checks when its target is not refused", () => {
    const outcomes: readonly Outcome[] = [
        [[BROKEN, DEPTH], "unchecked", BROKEN],
        [[BROKEN, "damaged_frame decoded_length"], "damaged", BROKEN],
        [[BROKEN, DIGEST], "damaged", BROKEN],
    ];
    REFERENCED.forEach(([label, payload], index) => {
        const reference = { ...DEEP_ROWS, payload, target: 0, broken: true };
        const data = segment(3, [DEEP_ROWS, reference]);
        check(`${label}, target`, data, 0, malformed(WRONG_LENGTH));
        check(label, data, 1, outcomes[index]);
    });
    // Only the fold knows that the id base of the target is wrong.
    const terms = frame(1, "8407818201010101", `82818209${chain(1023)}80`);
    const based = segment(4, [terms, { ...terms, target: 0, broken: true }]);
    check("id base, target", based, 0, malformed(INCONSISTENT));
    check("id base", based, 1, outcomes[0]);
});

/**
 * A flag that the type does not allow leaves a reference to its lookup (P1 5.4), so the state that
 * its target has in the end decides its payload as it does for a sound envelope (P1-40c).
 */
test("a reference with a malformed envelope takes the refusal that its target has in the end", () => {
    const flag = "malformed_value forbidden_combination";
    const own: readonly Outcome[] = [
        [[flag, DEPTH], "unchecked", "malformed"],
        [[flag, "damaged_frame decoded_length"], "damaged", "malformed"],
        [[flag, DIGEST], "damaged", "malformed"],
    ];
    REFERENCED.forEach(([label, payload], index) => {
        const reference = { ...DEEP_ROWS, payload, critical: false };
        const stopped = segment(4, [
            STOP,
            DEEP_ROWS,
            { ...reference, target: 1 },
        ]);
        check(`${label}, refused target`, stopped, 2, [
            [flag],
            "unchecked",
            "malformed",
        ]);
        const sound = segment(3, [DEEP_ROWS, { ...reference, target: 0 }]);
        check(`${label}, verified target`, sound, 1, own[index]);
    });
});

/**
 * A critical frame of an unknown type stops the fold whatever else its envelope breaks (P1 3.3,
 * P2-59), and a newer inner type stops it at any sealed frame that opens (P8-33).
 */
test("a frame that stops the fold does so beside its other findings", () => {
    const unknown: Frame = {
        ...frame(30, "80", ""),
        critical: true,
        length: "60",
    };
    const sound: Frame = { ...frame(30, "80", "80"), critical: true };
    const ancillary = segment(4, [{ ...unknown, critical: false }, QUAD]);
    check("malformed ancillary", ancillary, 0, [
        [UNKNOWN_TYPE, WRONG_TYPE],
        "damaged",
        "malformed",
    ]);
    check("after a malformed ancillary", ancillary, 1, FOLDED);
    // `unsupported_critical` stands at the step ITEMS, before the `malformed_value` of the same
    // step by its encoding and before the findings of the later steps (P7 1.4).
    for (const [label, one, want] of [
        [
            "malformed",
            unknown,
            [[UNSUPPORTED, WRONG_TYPE], "damaged", "malformed"],
        ],
        [
            "malformed and broken",
            { ...unknown, broken: true },
            [[UNSUPPORTED, WRONG_TYPE], "damaged", "malformed"],
        ],
        [
            "broken",
            { ...sound, broken: true },
            [[UNSUPPORTED, BROKEN], "verified", "chain_break"],
        ],
        [
            "another payload digest",
            { ...sound, storage: "81014100" },
            [[UNSUPPORTED, DIGEST], "damaged", "damaged"],
        ],
    ] as [string, Frame, Outcome][]) {
        const builder = new Builder(4).append(one);
        // The next frame links to the stored identifier, so a broken link does not heal.
        if (one.broken) builder.previous[0] ^= 1;
        const { data } = builder.append(QUAD);
        check(label, data, 0, want);
        check(`after ${label}`, data, 1, STOPPED);
    }

    const newer = sealedFrame(4, 1, inner(12, "80", "80"));
    const healed = segment(4, [KEYS, { ...newer, broken: true }, QUAD]);
    check("healed sealed", healed, 1, [
        [HEALED, UNSUPPORTED],
        "verified",
        "unsupported_critical",
    ]);
    check("after a healed sealed", healed, 2, STOPPED);

    // The read resumes at a parity frame after a byte that begins no item, so the next frame is
    // detached. A forward read does not resume there.
    const h0 = identifierOf(4);
    const anchor = new Uint8Array(32).fill(9);
    const builder = new Builder(4).append(
        KEYS,
        sealedFrame(4, 1, inner(2, QUADS, ONE_QUAD)),
    );
    builder.data += "ff";
    builder.previous = anchor;
    builder.append(parity(h0, anchor));
    builder.previous = anchor;
    builder.append(sealedFrame(4, 2, inner(12, "80", "80")), QUAD);
    const { frames } = read(builder.data, 3, "whole");
    assert.equal(frames.length, 5, "the read resumes");
    assert.deepEqual(outcomeOf(frames[3]), CRITICAL, "detached");
    assert.deepEqual(outcomeOf(frames[4]), STOPPED, "after a detached frame");
});

/**
 * Only transparent frames stand between a `keys` frame and the sealed frame under its entry: any
 * other item breaks the layout (P8-61), a damaged region and an `offsets` item included.
 */
test("only a transparent frame keeps the layout of a keys frame", () => {
    const h0 = identifierOf(3);
    const anchor = new Uint8Array(32).fill(9);
    const under = sealedFrame(3, 1, inner(2, QUADS, ONE_QUAD));

    // Whole access resumes at the parity frame after the region, so it meets the sealed frame.
    const region = new Builder(3).append(KEYS);
    region.data += "ff";
    region.previous = anchor;
    region.append(parity(h0, anchor));
    region.previous = anchor;
    region.append(under);
    check("damaged region", region.data, 0, malformed(REPEATED));
    assert.equal(read(region.data, 3, "whole").frames.length, 3);

    const offsets = new Builder(3).append(KEYS);
    const opener = header(3).length / 2;
    const rest = offsets.data.length / 2 - opener;
    offsets.data += `820482${head(0, opener)}${head(0, rest)}`;
    offsets.append(under);
    check("offsets", offsets.data, 0, malformed(REPEATED));

    // The transparent frame is no predecessor, so the sealed frame links to the `keys` frame.
    const transparent = new Builder(3).append(KEYS);
    const { previous } = transparent;
    transparent.append(PAGE);
    transparent.previous = previous;
    transparent.append(under);
    check("keys", transparent.data, 0, FOLDED);
    check("sealed", transparent.data, 2, FOLDED);
});

/** A `state_page` whose pin has an algorithm that no registry version up to 3 holds. */
const PAGE = frame(23, `8601${ZERO}828202${ZERO}01000009`, "00".repeat(9));

test("a transparent frame leaves the integrity of its segment alone", () => {
    const broken = segment(3, [{ ...PAGE, broken: true }]);
    check("broken page", broken, 0, [[BROKEN], "verified", "folded"]);
    const page = segment(3, [PAGE]);
    check("page pin", page, 0, malformed(UNREGISTERED));
    const refused = segment(3, [
        { ...frame(17, "820100", `81${chain(1024)}`), transparent: true },
    ]);
    for (const access of ACCESSES) {
        for (const data of [refused, page]) {
            assert.equal(read(data, 3, access).integrity, "intact", access);
        }
    }
});

/** An inner record is judged in the order of its bytes, then its padding and the rules of its type (P8 7.2 step 8). */
test("an inner record is judged in the order of its bytes", () => {
    const deep = chain(1100);
    const record = `8606810101${ZERO}`;
    const empty = `8606810100${ZERO}82020140`;
    const unknownCodec: Outcome = [
        [UNKNOWN_CODEC],
        "unchecked",
        "unknown_codec",
    ];
    for (const [version, reader, plaintext, want] of [
        [3, 3, `8606821801818181${deep}`, malformed(WRONG_LENGTH)],
        [4, 3, `${record}820900${deep}`, malformed(WRONG_TYPE)],
        // No sealed frame has a `stored_reference`, which registry version 3 adds (P1-40b).
        [3, 3, `${record}82030040`, malformed(FORBIDDEN)],
        [2, 2, `${record}82030040`, malformed(UNREGISTERED)],
        // The inner type 11 belongs to registry version 3, and it is stored plain (P8-66).
        [2, 3, `860b8000${ZERO}810140`, malformed(FORBIDDEN)],
        [2, 2, `860b8000${ZERO}810140`, malformed(UNREGISTERED)],
        [3, 3, `860b8001${ZERO}8202014100`, malformed(FORBIDDEN)],
        // A compressed payload has a decoded length of at least 1 (P1-35), after the padding.
        [3, 3, empty, malformed(FORBIDDEN)],
        [2, 2, empty, malformed(FORBIDDEN)],
        [3, 3, empty + "01".repeat(9), malformed(PADDING)],
        // A codec that the reader does not hold leaves the payload unchecked (P8-32).
        [4, 3, `${record}82020940`, unknownCodec],
        [4, 3, `${record}82090040`, unknownCodec],
        [3, 3, inner(6, deep, "80"), malformed(WRONG_TYPE)],
        // A plaintext without a complete item is of a wrong length, whatever stops its item.
        ...["ff", "1c", "f818", "5f01ff", "8606ff", "8606811c"].flatMap(
            (torn) => [3, 4].map((v) => [v, 3, torn, malformed(WRONG_LENGTH)]),
        ),
    ] as [number, number, string, Outcome][]) {
        const label = `${plaintext.slice(0, 40)}, version ${version}`;
        check(label, sealed(version, [plaintext]), 1, want, reader);
    }
});

test("a decoded inner payload is a root of its own", () => {
    const deep = chain(1100);
    const limit = chain(1023);
    const newerRows = `8481828109${limit}8080`;
    for (const [version, record, want] of [
        [3, inner(11, "80", `8201${limit}`), REFUSED],
        [4, inner(2, QUADS, newerRows), REFUSED],
        [3, inner(6, "8102", `8280${deep}`), malformed(WRONG_LENGTH)],
        [4, inner(2, "820100", newerRows), malformed(OUT_OF_RANGE)],
        [
            4,
            inner(1, "8407818201010101", `828180${deep}`),
            malformed(INCONSISTENT),
        ],
        [3, inner(10, "820001", `81${deep}`), malformed(WRONG_LENGTH)],
        [3, inner(11, "80", "820180"), FOLDED],
        [3, inner(11, "80", `8204${limit}`), malformed(UNREGISTERED)],
    ] as [number, string, Outcome][]) {
        const data = sealed(version, [record]);
        const label = record.slice(0, 40);
        check(label, data, 1, want);
        const [, payload, fold] = want;
        assert.equal(
            read(data, 3, "whole").integrity,
            payload === "unchecked"
                ? "intact_unchecked"
                : fold === "malformed"
                  ? "damaged"
                  : "intact",
            label,
        );
    }
    // A damaged inner payload is not judged for its depth.
    const payload = DEEP_BINDINGS;
    const digest = hex(contextHash("gts2 payload", unhex(payload)));
    const damaged = inner(6, "8101", payload).replace(digest, "01".repeat(32));
    check("damaged", sealed(3, [damaged]), 1, [[DIGEST], "damaged", "damaged"]);
    // The ids of an inner `terms` frame that is not folded stay reserved, for a sealed frame and
    // for a clear one.
    const failed = inner(1, "8400818201010101", `828180${deep}`);
    const next = "8401818201010101";
    const within = sealed(3, [failed, inner(1, next, ONE_TERM)]);
    check("sealed ids", within, 2, FOLDED);
    const clear = sealed(3, [failed], [frame(1, next, ONE_TERM)]);
    check("clear ids", clear, 2, FOLDED);
});

/**
 * A sealed frame has the outcome of the clear frame of its inner type, and the rules on the
 * envelope of a sealed frame and on its plaintext come before it (P8 7.2, steps 8 and 10).
 */
test("a sealed frame shares the failures of the clear frame of its type", () => {
    for (const version of [3, 4]) {
        // The flags of the type `sealed` are fixed (P8-6), and its key index counts as a use of the
        // entry whatever they are (P8-61).
        const under = sealedFrame(version, 1, inner(2, QUADS, ONE_QUAD));
        const ancillary = segment(version, [
            KEYS,
            { ...under, critical: false },
        ]);
        check("not critical", ancillary, 1, malformed(FORBIDDEN));
        check("keys before it", ancillary, 0, FOLDED);
        const transparent = [KEYS, { ...under, transparent: true }];
        check(
            "transparent",
            segment(version, transparent),
            1,
            malformed(FORBIDDEN),
        );
        // The key index stands before the fields that break the content, whatever they hold: a
        // field that nests to the bound of the frame, and an undefined value.
        const after = sealedFrame(version, 2, inner(2, QUADS, ONE_QUAD));
        for (const field of [chain(1021), "f7"]) {
            const broken = { ...after, content: `8300${field}${ZERO}` };
            const data = segment(version, [KEYS, broken, after]);
            check("keys before a malformed use", data, 0, FOLDED);
            check("malformed use", data, 1, malformed(WRONG_TYPE));
            check("after a malformed use", data, 2, FOLDED);
        }
        // No registry version adds a tag to the option of a media type (P2-66).
        for (const tag of [
            "8100",
            "820000",
            "8103",
            "83030000",
            "8104",
            "820300",
        ]) {
            const content = `838201${ZERO}00${tag}`;
            const clear = segment(version, [frame(12, content, "")]);
            check(`media type ${tag}`, clear, 0, malformed(UNREGISTERED));
            const within = sealed(version, [inner(8, content, "")]);
            check(`sealed ${tag}`, within, 1, malformed(UNREGISTERED));
        }
        for (const [kind, payload, reason] of [
            [2, "0081828101018182020181018101", WRONG_TYPE],
            [3, "841801828101018182020181018101", WRONG_LENGTH],
        ] as const) {
            const clear = segment(version, [frame(kind, QUADS, payload)]);
            check(`clear ${payload}`, clear, 0, malformed(reason));
            const within = sealed(version, [inner(kind, QUADS, payload)]);
            check(`sealed ${payload}`, within, 1, malformed(reason));
        }
    }

    // A newer kind of a pack member stops the fold of its segment.
    const pack = "8281830580004100";
    const clear = segment(4, [frame(13, "820100", pack), QUAD]);
    check("clear pack", clear, 0, CRITICAL);
    check("after a clear pack", clear, 1, STOPPED);
    const within = sealed(4, [inner(9, "820100", pack)], [QUAD]);
    check("sealed pack", within, 1, CRITICAL);
    check("after a sealed pack", within, 2, STOPPED);
});

/** A critical frame of a type that no version holds, which stops the fold by its envelope alone. */
const UNKNOWN = { ...frame(30, "80", ""), critical: true };

test("an index after the end of the fold keeps its failure before a too deep item", () => {
    // A type run of code 99, which is read past after a stop, then a graph directory entry without
    // a field, then the deep item.
    const start = "81821863018180";
    const deep = chain(1023);
    for (const [label, index] of [
        ["index", frame(15, `8201${ZERO}`, `86${start}${deep}808080`)],
        ["structural", frame(21, `8201${ZERO}`, `84${start}${deep}80`)],
    ] as const) {
        check(label, segment(4, [UNKNOWN, index]), 1, malformed(WRONG_LENGTH));
    }
});

test("the flags of a keys or sealed frame are judged after the end of the fold", () => {
    const pack = sealedFrame(4, 2, inner(2, QUADS, ONE_QUAD));
    for (const stop of [UNKNOWN, STOP]) {
        const keys = segment(4, [stop, { ...KEYS, critical: true }]);
        check("keys", keys, 1, malformed(FORBIDDEN));
        const sealed = segment(4, [KEYS, stop, { ...pack, critical: false }]);
        check("sealed", sealed, 2, malformed(FORBIDDEN));
    }
});

test("no key is admitted and no frame opened after a critical frame of an unknown type", () => {
    const pack = (ordinal: number): Frame =>
        sealedFrame(4, ordinal, inner(2, QUADS, ONE_QUAD));
    // The offered key takes 10 units and each opening 18, so the credit covers only what stands
    // before the stop.
    const opened = { cryptographicUnits: 28n };
    const first = [KEYS, pack(1), UNKNOWN];
    check("before the stop", segment(4, first), 1, FOLDED, 3, opened);
    const after = segment(4, [...first, pack(3)]);
    check("sealed", after, 3, STOPPED, 3, opened);
    const offered = { cryptographicUnits: 10n };
    const late = segment(4, [UNKNOWN, KEYS, pack(2)]);
    check("keys and sealed", late, 2, STOPPED, 3, offered);
});

test("an index in a segment with a keys or sealed frame is refused whatever its codes", () => {
    // The type run names type 30, which no version holds (P8-28).
    const index = frame(
        15,
        `8201${ZERO}`,
        `868182181e01808400000080${ZERO}810180`,
    );
    const structural = frame(21, `8201${ZERO}`, `848182181e0180${ZERO}80`);
    const wrongKeys = { ...KEYS, critical: true };
    for (const [version, reader, closing] of [
        [4, 3, index],
        [4, 3, structural],
        [3, 2, index],
        [4, 2, index],
    ] as const) {
        const pack = sealedFrame(version, 1, inner(2, QUADS, ONE_QUAD));
        for (const before of [[KEYS], [KEYS, pack], [wrongKeys]]) {
            const label = `version ${version}, reader ${reader}, ${before.length} before`;
            const data = segment(version, [...before, closing]);
            check(label, data, before.length, malformed(FORBIDDEN), reader);
        }
    }
});

test("an index in a segment with a keys or sealed frame is refused for depth only without an earlier failure", () => {
    const pack = sealedFrame(4, 1, inner(2, QUADS, ONE_QUAD));
    const deep = chain(1023);
    const newer = sealedFrame(4, 1, inner(23, QUADS, ONE_QUAD));
    // After a stop code 99 is read past, whatever ended the fold (P5 4.3; P8-33). The directory entry without a field fails before the deep
    // item. The fields of a graph name of the later tag 9 are read past, so no failure stands
    // before a deep item in them.
    const failing = `81821863018180${deep}`;
    const deepName = `8081828209${deep}80`;
    const both = [[DEPTH, FORBIDDEN], "unchecked", "malformed"] as Outcome;
    for (const [label, closing, want] of [
        [
            "index",
            frame(15, `8201${ZERO}`, `86${failing}808080`),
            malformed(FORBIDDEN),
        ],
        [
            "structural",
            frame(21, `8201${ZERO}`, `84${failing}80`),
            malformed(FORBIDDEN),
        ],
        ["deep index", frame(15, `8201${ZERO}`, `86${deepName}80808080`), both],
        [
            "deep structural",
            frame(21, `8201${ZERO}`, `84${deepName}8080`),
            both,
        ],
    ] as const) {
        for (const [ended, before, outcome] of [
            ["clear type", [KEYS, pack, UNKNOWN], want],
            ["inner type", [KEYS, newer], want],
            ["value", [KEYS, pack, STOP], want],
            // A fold that goes on judges code 99 as an unknown value, which is no failure.
            ["nothing", [KEYS, pack], both],
        ] as const) {
            const data = segment(4, [...before, closing]);
            check(`${label}, ended by ${ended}`, data, before.length, outcome);
        }
    }
});

test("a critical frame of a type that the reader holds does not stop the claims of an index", () => {
    // The wrong flag refuses the snapshot. The fold goes on, so the directory of the row after it
    // is compared, and the empty one that the index states is false (P2-59, P5 4.3).
    const snapshot = { ...frame(19, "80", "820180"), critical: true };
    const index = frame(
        15,
        `8202${ZERO}`,
        `8682821301820201808400000080${ZERO}810180`,
    );
    const data = segment(4, [snapshot, QUAD, index]);
    const claims = read(data, 3, "whole").frames[2];
    assert.deepEqual(outcomeOf(claims)[0], [
        "index_claim_failed index_head",
        "index_claim_failed index_root",
        "index_claim_failed index_directory",
    ]);
});
