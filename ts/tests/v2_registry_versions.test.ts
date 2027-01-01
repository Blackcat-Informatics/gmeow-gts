// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// The registry version by which a version 3 reader judges a value (P2-57 to P2-64).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { contextHash } from "../src/v2_integrity.js";
import { V2Range } from "../src/v2_range.js";
import { encodeCanonical } from "../src/browser_wire.js";
import { reservedAfter } from "../src/v2_content.js";
import { readResult } from "../src/v2_read.js";
import { found, sortFindings } from "../src/v2_result_findings.js";
import type { Access, Capacity } from "../src/v2_read_result.js";

const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));
const digest = (context: string, ...parts: Uint8Array[]): string =>
    Buffer.from(contextHash(context, ...parts)).toString("hex");

const UNREGISTERED = "malformed_value/unregistered_value";
const FORBIDDEN = "malformed_value/forbidden_combination";
const UNKNOWN_CODEC = "unknown_enumeration_value/unknown_codec";
const UNKNOWN_TYPE = "unknown_enumeration_value/unknown_frame_type";
const PLAIN = "8101";
const ZERO = "00".repeat(32);
const BLOB = `815820${digest("gts2 unit", hex("61"))}`;
const CODEC_2 = `83020250${digest("gts2 stored", hex("810261")).slice(0, 32)}`;
const GEOMETRY_2 = `850200015820${"00".repeat(32)}5820${"00".repeat(32)}`;

function header(
    version: number,
    algorithm = "01",
    canonical = "8101",
    lineage = "8101",
): string {
    return `8701020${version}${algorithm}8101${canonical}${lineage}`;
}

/** The shortest head of `value`, below 256, with the major type `major`. */
function head(major: number, value: number): string {
    const lead = major << 5;
    return Buffer.from(
        value < 24 ? [lead | value] : [lead | 24, value],
    ).toString("hex");
}

/** A frame linked to `predecessor`, and its identifier. */
function frame(
    predecessor: string,
    kind: string,
    flags: string,
    content: string,
    payload: string,
    storage = PLAIN,
    length = hex(payload).length,
): { item: string; identifier: string } {
    const bytes = hex(payload);
    const size = head(0, length);
    const identity = `${kind}${flags}${content}${size}5820${digest("gts2 payload", bytes)}`;
    const identifier = digest(
        "gts2 frame",
        hex(`875820${predecessor}${identity}`),
    );
    const wrapped = `${head(2, bytes.length)}${payload}`;
    return {
        item: `8b02${identity}${storage}${wrapped}5820${identifier}80`,
        identifier,
    };
}

/** A header and one linked frame. */
function file(
    version: number,
    kind = "08",
    flags = "f5f4",
    content = BLOB,
    storage = PLAIN,
    payload = "61",
    opening = header(version),
): string {
    const opener = digest("gts2 header", hex(opening));
    return `${opening}${frame(opener, kind, flags, content, payload, storage).item}`;
}

type Row = [
    name: string,
    build: (version: number) => string,
    two: string | undefined,
    three: string | undefined,
    four: string | undefined,
];

// The input at a segment version, then the finding at versions 2, 3 and 4.
const ROWS: Row[] = [
    [
        "storage tag",
        (v) => file(v, "08", "f5f4", BLOB, "820400"),
        UNREGISTERED,
        UNREGISTERED,
        UNKNOWN_CODEC,
    ],
    [
        "reference storage of another length",
        (v) => file(v, "08", "f5f4", BLOB, "83030000"),
        FORBIDDEN,
        "malformed_value/wrong_length",
        "malformed_value/wrong_length",
    ],
    [
        "codec",
        (v) => file(v, "08", "f5f4", BLOB, CODEC_2),
        UNREGISTERED,
        UNREGISTERED,
        UNKNOWN_CODEC,
    ],
    [
        "frame type",
        (v) => file(v, "1863", "f4f4"),
        UNREGISTERED,
        UNREGISTERED,
        UNKNOWN_TYPE,
    ],
    [
        "critical frame type",
        (v) => file(v, "1863"),
        UNREGISTERED,
        UNREGISTERED,
        "unsupported_critical/",
    ],
    [
        "snapshot frame with a storage tag",
        (v) => file(v, "13", "f4f4", "80", "820400", "820283030180"),
        FORBIDDEN,
        UNREGISTERED,
        UNKNOWN_CODEC,
    ],
    [
        "critical source index frame",
        (v) => file(v, "181a", "f5f4", "850101010001"),
        FORBIDDEN,
        FORBIDDEN,
        FORBIDDEN,
    ],
    [
        "hash algorithm",
        (v) => header(v, "07"),
        UNREGISTERED,
        UNREGISTERED,
        undefined,
    ],
    [
        "canonical form",
        (v) => header(v, "01", "820207"),
        UNREGISTERED,
        UNREGISTERED,
        undefined,
    ],
    [
        "term order",
        (v) => file(v, "01", "f5f4", "8400818201010901", PLAIN, ""),
        UNREGISTERED,
        UNREGISTERED,
        "unsupported_critical/",
    ],
    [
        "item kind",
        (v) => `${file(v)}820900`,
        UNREGISTERED,
        UNREGISTERED,
        "unknown_enumeration_value/unknown_item_kind",
    ],
    [
        "parity geometry",
        (v) => file(v, "10", "f4f5", GEOMETRY_2),
        "parity_damaged/",
        "parity_damaged/",
        UNKNOWN_TYPE,
    ],
    [
        "critical keys frame",
        (v) => file(v, "11", "f5f4", "820101"),
        FORBIDDEN,
        FORBIDDEN,
        FORBIDDEN,
    ],
    [
        "keys frame with a storage tag",
        (v) => file(v, "11", "f4f4", "820101", "820400"),
        UNREGISTERED,
        UNREGISTERED,
        UNKNOWN_CODEC,
    ],
    [
        "critical source index frame with a codec",
        (v) => file(v, "181a", "f4f4", "850101010001", CODEC_2),
        FORBIDDEN,
        UNREGISTERED,
        FORBIDDEN,
    ],
    [
        "external name algorithm",
        (v) => file(v, "0c", "f5f4", `8382095820${ZERO}018101`, PLAIN, ""),
        UNREGISTERED,
        UNREGISTERED,
        "unsupported_critical/",
    ],
    [
        "snapshot role",
        (v) => file(v, "13", "f4f4", "80", PLAIN, "820980"),
        FORBIDDEN,
        UNREGISTERED,
        UNREGISTERED,
    ],
    [
        "page definition algorithm",
        (v) =>
            file(v, "17", "f4f5", `86015820${ZERO}8282095820${ZERO}01010101`),
        FORBIDDEN,
        UNREGISTERED,
        UNKNOWN_TYPE,
    ],
    [
        "executable revision",
        (v) => file(v, "1818", "f4f4", "8109", PLAIN, "80"),
        FORBIDDEN,
        "malformed_value/out_of_range",
        UNKNOWN_TYPE,
    ],
    [
        "source index family",
        (v) => file(v, "181a", "f4f4", "850901010001"),
        FORBIDDEN,
        UNREGISTERED,
        UNKNOWN_TYPE,
    ],
    [
        "summary payload of another type",
        (v) => {
            const opening = header(v);
            const first = frame(
                digest("gts2 header", hex(opening)),
                "08",
                "f5f4",
                BLOB,
                "61",
            );
            const summary = frame(
                first.identifier,
                "16",
                "f4f4",
                "820001",
                "00",
            );
            return `${opening}${first.item}${summary.item}`;
        },
        FORBIDDEN,
        "malformed_value/wrong_type",
        "malformed_value/wrong_type",
    ],
    [
        "snapshot locator out of place",
        (v) => `${file(v)}82061b0000000000000001`,
        FORBIDDEN,
        "malformed_value/unordered_or_repeated",
        "malformed_value/unordered_or_repeated",
    ],
];

function fileOf(
    data: string,
    access: Access,
    items = 1n << 26n,
    profiles: { profile: bigint; checks: bigint }[] = [],
) {
    const room = 1n << 26n;
    const capacity: Capacity = {
        storedBytesPerFrame: room,
        decodedBytesPerFrame: room,
        labellingUnits: UINT_MAX,
        cryptographicUnits: UINT_MAX,
        labelledLines: room,
        decodedBytesPerRead: room,
        itemsPerRead: items,
        rebuiltBytesPerRead: room,
        formedBytesPerRead: room,
        labelledBytesPerRead: room,
        access,
    };
    const outcome = readResult({
        registryVersion: 3n,
        data: hex(data),
        capacity,
        input: { trustedKeys: [], heldKeys: [] },
        budget: new WorkBudget(UINT_MAX, UINT_MAX),
        profiles,
    });
    assert.ok(outcome.tag === "read_result");
    assert.ok(outcome.result.file.tag === "second_generation");
    return outcome.result.file;
}

function segmentsOf(data: string, access: Access) {
    return fileOf(data, access).segments;
}

/** The code and reason of each finding, those of the version and the tail aside. */
function findings(data: string, access: Access): string[] {
    const segment = segmentsOf(data, access)[0];
    return [...segment.findings, ...segment.frames.flatMap((f) => f.findings)]
        .filter(
            ({ code }) =>
                code !== "unsupported_registry_version" &&
                code !== "uncommitted_tail" &&
                code !== "unreferenced_unit",
        )
        .map(({ code, reason }) => `${code}/${reason ?? ""}`);
}

for (const [name, build, ...expected] of ROWS)
    test(`${name}: unknown only above the version of the reader`, () => {
        for (const access of ["whole", "forward"] as const)
            expected.forEach((finding, index) => {
                const version = index + 2;
                assert.deepEqual(
                    findings(build(version), access),
                    finding === undefined ? [] : [finding],
                    `version ${version}, ${access}`,
                );
            });
    });

const PATTERN = "8b050250fcf3eb32a2f0267dd16a53f09bff8792";

/** A resync item that states `offset`. */
function resync(offset: number): string {
    const body = `${PATTERN.slice(2)}010181018101${head(0, offset)}810180`;
    return `8b${body}5820${digest("gts2 header", hex(`8a${body}`))}`;
}

const blob = (version: number, payload: string, opening?: string): string =>
    file(
        version,
        "08",
        "f5f4",
        `815820${digest("gts2 unit", hex(payload))}`,
        PLAIN,
        payload,
        opening,
    );

// A file that holds a resync item, then the extents of its segments. The item states its place, so
// a reader that has lost the framing at an item that holds it accepts it.
const HELD: [
    name: string,
    build: (version: number, item: string) => string,
    extents: (size: number, at: number) => number[][],
][] = [
    [
        "in a frame before a header with an unknown hash",
        (v, item) => blob(v, item) + header(v, "07"),
        (size) => [
            [0, size - 11],
            [size - 11, 11],
        ],
    ],
    [
        "in a first header with an unknown hash",
        (v, item) =>
            header(
                v,
                "07",
                "8101",
                `820282${head(2, item.length / 2)}${item}01`,
            ),
        (size) => [[0, size]],
    ],
    [
        "in a broken frame after a header with an unknown canonical form",
        (v, item) =>
            `${blob(v, item, header(v, "01", "820207")).slice(0, -66)}${"00".repeat(32)}80`,
        (size, at) => [
            [0, 12],
            [at, size - at],
        ],
    ],
    [
        "in a frame of a later type with malformed content",
        (v, item) => file(v, "16", "f4f4", "80", PLAIN, item),
        (size) => [[0, size]],
    ],
];

// The framing test of P1 section 6.7 holds no value of a later version (P1-100).
for (const [name, build, extents] of HELD)
    test(`a resync item ${name}: framing as a reader of version 1 judges it`, () => {
        for (const access of ["whole", "forward"] as const)
            for (const version of [2, 3, 4]) {
                const at = build(version, resync(0)).indexOf(PATTERN) / 2;
                const item = resync(at);
                const data = build(version, item);
                assert.equal(data.indexOf(PATTERN) / 2, at);
                assert.deepEqual(
                    segmentsOf(data, access).map(({ offset, length }) => [
                        Number(offset),
                        Number(length),
                    ]),
                    extents(data.length / 2, at),
                    `version ${version}, ${access}`,
                );
            }
    });

/** A publication close (P10 QD-3): a header, a role-1 root, a commit and a snapshot locator. */
function publication(distanceError = 0): string {
    const opening = header(3);
    const opener = digest("gts2 header", hex(opening));
    const located = `845820${"00".repeat(32)}010101`;
    const root = frame(opener, "13", "f4f4", "80", `820183018101${located}`);
    const range = new V2Range();
    range.push(hex(opener));
    range.push(hex(root.identifier));
    const commit = frame(
        root.identifier,
        "0e",
        "f4f4",
        `82015820${Buffer.from(range.root()).toString("hex")}`,
        "",
    );
    const close = `${opening}${root.item}${commit.item}`;
    const distance = BigInt(close.length / 2 + distanceError);
    return `${close}82061b${distance.toString(16).padStart(16, "0")}`;
}

test("a snapshot locator claims the close of its own segment", () => {
    for (const access of ["whole", "forward"] as const) {
        assert.deepEqual(findings(publication(), access), []);
        assert.deepEqual(findings(publication(1), access), [
            "index_claim_failed/snapshot_locator",
        ]);
    }
});

// The shape of a content record is a field rule at every version of the segment (P1 5.1 step 1).
test("a frame with another content shape witnesses no healing", () => {
    for (const access of ["whole", "forward"] as const)
        for (const version of [1, 2, 3, 4]) {
            const opening = header(version);
            const opener = digest("gts2 header", hex(opening));
            const first = frame(opener, "08", "f5f4", BLOB, "61");
            const damaged = `${first.item.slice(0, -66)}${"00".repeat(32)}80`;
            for (const kind of ["16", "1818", "181a"]) {
                const next = frame(first.identifier, kind, "f4f4", "80", "61");
                const [segment] = segmentsOf(
                    `${opening}${damaged}${next.item}`,
                    access,
                );
                assert.deepEqual(
                    segment.frames.map(({ link }) => link),
                    ["broken", "broken"],
                    `type ${kind}, version ${version}, ${access}`,
                );
            }
        }
});

// The length rules of a frame type are no term of the framing test (P1 section 6.7).
test("a decoded length that the type refuses loses no framing", () => {
    for (const access of ["whole", "forward"] as const)
        for (const [kind, flags, content, payload] of [
            ["08", "f5f4", BLOB, ""],
            ["0e", "f4f4", `82005820${ZERO}`, "00"],
        ]) {
            const opening = header(3);
            const opener = digest("gts2 header", hex(opening));
            const first = frame(opener, kind, flags, content, payload);
            const next = frame(first.identifier, "08", "f5f4", BLOB, "61");
            const segments = segmentsOf(
                `${opening}${first.item}${next.item}`,
                access,
            );
            assert.equal(segments.length, 1, `type ${kind}, ${access}`);
            assert.equal(segments[0].frames.length, 2, `type ${kind}`);
        }
});

// At the item limit no candidate of an undelimitable region is tested (P1 section 6.7).
test("the item limit leaves an undelimitable region to the end of the input", () => {
    const start = blob(3, "61");
    const data = `${start}ff${resync(start.length / 2 + 1)}`;
    for (const access of ["whole", "forward"] as const) {
        const file = fileOf(data, access, 3n);
        assert.equal(file.segments.length, 1, access);
        const codes = [...file.findings, ...file.segments[0].findings].map(
            ({ code }) => code,
        );
        assert.ok(codes.includes("undelimitable_input"), access);
        assert.ok(!codes.includes("exceeds_capacity"), access);
    }
});

// A sealed frame's payload is checked as its own bytes, and a frame that fails that check is not
// judged for its storage (P8 7.2 step 1, P8-19).
test("a sealed frame that fails its payload check keeps no storage rule", () => {
    const sealed = `8300005820${ZERO}`;
    const codec1 = `83020150${"00".repeat(16)}`;
    const damaged = "damaged_frame/payload_digest";
    for (const access of ["whole", "forward"] as const)
        for (const [storage, version, intact, broken] of [
            [codec1, 3, [FORBIDDEN], [damaged]],
            [codec1, 4, [FORBIDDEN], [damaged]],
            [CODEC_2, 3, [UNREGISTERED], [UNREGISTERED, damaged]],
            [CODEC_2, 4, [FORBIDDEN], [damaged]],
        ] as const) {
            const data = file(version, "12", "f5f4", sealed, storage);
            const judged = (input: string): string[] =>
                findings(input, access).filter(
                    (finding) => !finding.startsWith("stored_check_mismatch"),
                );
            const where = `${storage.slice(0, 6)} ${version} ${access}`;
            assert.deepEqual(judged(data), intact, where);
            assert.deepEqual(
                judged(data.replace("41615820", "41625820")),
                broken,
                where,
            );
        }
    for (const access of ["whole", "forward"] as const) {
        // A complete `sealed` or `suppress` item counts under an opener that is not readable,
        // and a torn one does not (P7 3.6, P1-103).
        for (const version of [3, 4]) {
            const opening = header(version, "07");
            const item = frame(ZERO, "12", "f5f4", sealed, "61").item;
            const suppress = frame(ZERO, "07", "f5f4", "80", "61").item;
            assert.deepEqual(
                fileOf(`${opening}${item}${suppress}`, access).visible,
                {
                    state: "incomplete",
                    unfoldedSuppress: 1n,
                    unopenedSealed: 1n,
                    unauthenticatedSuppress: 0n,
                },
                `version ${version}, ${access}`,
            );
            for (const torn of [item, suppress]) {
                assert.deepEqual(
                    fileOf(`${opening}${torn.slice(0, -2)}`, access).visible,
                    { state: "complete", unauthenticatedSuppress: 0n },
                    `torn, version ${version}, ${access}`,
                );
            }
        }
        // A sealed segment claims no canonical form, at every version and with any value (P8-28).
        for (const [version, canonical] of [
            [1, "820201"],
            [3, "820201"],
            [4, "820207"],
        ] as const) {
            const opening = header(version, "01", canonical);
            const opener = digest("gts2 header", hex(opening));
            const item = frame(opener, "12", "f5f4", sealed, "61").item;
            const [segment] = segmentsOf(`${opening}${item}`, access);
            assert.ok(
                segment.findings.some(
                    ({ code, reason, position }) =>
                        code === "malformed_value" &&
                        reason === "forbidden_combination" &&
                        position === 0n,
                ),
                `version ${version}, ${access}`,
            );
            // A forbidden index with a fault of its own keeps that one finding (P1-9).
            const index = frame(
                frame(opener, "12", "f5f4", sealed, "61").identifier,
                "0f",
                "f4f4",
                "00",
                "61",
            ).item;
            const [indexed] = segmentsOf(`${opening}${item}${index}`, access);
            assert.equal(
                indexed.frames[1].findings.filter(
                    ({ code }) => code === "malformed_value",
                ).length,
                1,
                `version ${version}, ${access}`,
            );
            assert.deepEqual(indexed.frames[1].fold, {
                state: "opaque",
                reason: "malformed",
            });
        }
        // A fault of the flags leaves a stored reference to its lookup (P1 5.4).
        const opening = header(3);
        const opener = digest("gts2 header", hex(opening));
        const first = frame(opener, "08", "f5f4", BLOB, "61");
        const next = frame(first.identifier, "08", "f4f4", BLOB, "61");
        const reference = next.item.replace("810141615820", "820300405820");
        const [segment] = segmentsOf(
            `${opening}${first.item}${reference}`,
            access,
        );
        assert.deepEqual(
            segment.frames[1].payload,
            { state: "verified" },
            access,
        );
        // A reference to an unchecked target has no finding of its own (P1-40c).
        const later = header(4);
        const root = digest("gts2 header", hex(later));
        const target = frame(root, "08", "f5f4", BLOB, "61", CODEC_2);
        const repeat = frame(target.identifier, "08", "f5f4", BLOB, "61");
        const [unchecked] = segmentsOf(
            `${later}${target.item}${repeat.item.replace("810141615820", "820300405820")}`,
            access,
        );
        assert.deepEqual(
            unchecked.frames.map((one) => [
                one.payload.state,
                one.findings.filter(({ reason }) => reason === "unknown_codec")
                    .length,
            ]),
            [
                ["unchecked", 1],
                ["unchecked", 0],
            ],
            access,
        );
    }
});

// Every later frame but parity is stopped, transparent or not (P7 1.3).
test("a transparent frame after a stop is stopped", () => {
    for (const access of ["whole", "forward"] as const) {
        const opening = header(4);
        const opener = digest("gts2 header", hex(opening));
        const first = frame(opener, "1863", "f5f4", BLOB, "61");
        const next = frame(first.identifier, "1863", "f4f5", BLOB, "61");
        const [segment] = segmentsOf(
            `${opening}${first.item}${next.item}`,
            access,
        );
        assert.deepEqual(
            segment.frames[1].fold,
            { state: "opaque", reason: "stopped" },
            access,
        );
        // A `keys` frame after the stop is not judged (P7 3.3).
        const keys = frame(first.identifier, "11", "f4f4", "820101", "61");
        const [after] = segmentsOf(
            `${opening}${first.item}${keys.item}`,
            access,
        );
        assert.deepEqual(
            [
                after.frames[1].fold,
                after.frames[1].findings.filter(
                    ({ code }) => code === "malformed_value",
                ),
            ],
            [{ state: "opaque", reason: "stopped" }, []],
            access,
        );
        // Only a folded chunk is judged as referenced by no file (P4-41).
        const chunk = frame(first.identifier, "08", "f5f4", BLOB, "61");
        const [stopped] = segmentsOf(
            `${opening}${first.item}${chunk.item}`,
            access,
        );
        assert.ok(
            !stopped.frames[1].findings.some(
                ({ code }) => code === "unreferenced_unit",
            ),
            access,
        );
        // A `blob` after a stop names nothing (P4-41); only a whole read judges it.
        const unit = `825820${digest("gts2 unit", hex("61"))}8101`;
        const lone = frame(opener, "08", "f5f4", BLOB, "61");
        const stop = frame(lone.identifier, "1863", "f5f4", BLOB, "61");
        for (const [before, after] of [
            [lone, undefined],
            [stop, stop],
        ] as const) {
            const blob = frame(before.identifier, "09", "f5f4", unit, "61");
            const [named] = segmentsOf(
                `${opening}${lone.item}${after?.item ?? ""}${blob.item}`,
                access,
            );
            assert.equal(
                named.frames[0].findings.some(
                    ({ code }) => code === "unreferenced_unit",
                ),
                access === "whole" && after !== undefined,
                access,
            );
        }
    }
});

// A list is ordered by the step that produces each finding (P7 1.4).
test("an R11 finding stands before an R14 finding at an earlier position", () => {
    assert.deepEqual(
        sortFindings([
            found("missing_dependency", { reason: "chunk", position: 0n }),
            found("declared_order_violated", { position: 1n }),
        ]).map(({ code }) => code),
        ["declared_order_violated", "missing_dependency"],
    );
});

test("a terms frame with an unregistered term kind reserves no id (P3-5)", () => {
    // The content record `[id_base, [[kind, 1]], order, restart_group]`.
    const after = (kind: string, newer: boolean): bigint =>
        reservedAfter(hex(`84008182${kind}010201`), 5n, newer);
    assert.equal(after("01", false), 6n);
    assert.equal(after("00", false), 5n);
    assert.equal(after("00", true), 5n);
    assert.equal(after("09", false), 5n);
    // A kind that only a newer registry holds leaves the runs well formed.
    assert.equal(after("09", true), 6n);
});

test("a forward read compares no directory of an index (P7 3.7)", () => {
    const codes = (access: Access): boolean => {
        const data = readFileSync(
            new URL(
                "../../../vectors/v2/P5/index-after-stop.wrong-type-runs.bin",
                import.meta.url,
            ),
        );
        return findings(data.toString("hex"), access).includes(
            "index_claim_failed/index_directory",
        );
    };
    assert.ok(codes("whole"));
    assert.ok(!codes("forward"));
});

test("a reserved run takes no room by its count, and an item limit of 0 reads no item (P3 2.1, P7 3.1)", () => {
    // Two `terms` frames whose payload is no record: each reserves 2^40 ids after the other.
    const opening = header(3);
    const count = 1n << 40n;
    const wide = (base: bigint): string =>
        `84${Buffer.from(encodeCanonical(base)).toString("hex")}818201${Buffer.from(
            encodeCanonical(count),
        ).toString("hex")}0201`;
    const first = frame(
        digest("gts2 header", hex(opening)),
        "01",
        "f5f4",
        wide(0n),
        "00",
    );
    const second = frame(first.identifier, "01", "f5f4", wide(count), "00");
    const data = `${opening}${first.item}${second.item}`;
    for (const access of ["whole", "forward"] as const) {
        const codes = findings(data, access);
        assert.ok(!codes.includes("malformed_value/inconsistent_counts"));
        const stopped = fileOf(data, access, 0n);
        assert.deepEqual(stopped.segments, []);
        assert.deepEqual(
            stopped.findings.map(({ reason, count }) => [reason, count]),
            [["item_count", 1n]],
        );
    }
});

test("after a stop a malformed index payload stands before stopped (P7 R11)", () => {
    const opening = header(4);
    const unknown = frame(
        digest("gts2 header", hex(opening)),
        "1863",
        "f5f4",
        "80",
        "80",
    );
    const index = frame(
        unknown.identifier,
        "0f",
        "f4f4",
        `82005820${ZERO}`,
        "00",
    );
    assert.ok(
        findings(`${opening}${unknown.item}${index.item}`, "whole").includes(
            "malformed_value/wrong_type",
        ),
    );
});

test("a forward read resolves no referent of a binding (P7 3.7, R17)", () => {
    const opening = header(3);
    // The term is a blank node of another segment, which keeps the binding in the fold, and
    // the referent is a state that no commit of the file names (P3 7.1).
    const binding = frame(
        digest("gts2 header", hex(opening)),
        "06",
        "f5f4",
        "8101",
        `81828202825820${ZERO}416182035820${ZERO}`,
    );
    const data = `${opening}${binding.item}`;
    const resolved = (access: Access): boolean =>
        findings(data, access).some((one) =>
            one.startsWith("missing_dependency/state"),
        );
    assert.ok(resolved("whole"));
    assert.ok(!resolved("forward"));
});

test("a forward read reports a claimed profile that it does not check (P7-31)", () => {
    // The header declares the files profile, and the caller claims its first check.
    const data = "870102030182020581018101";
    const reported = (access: Access): boolean =>
        fileOf(data, access, 1n << 26n, [
            { profile: 5n, checks: 1n },
        ]).segments[0].findings.some((f) => f.code === "profile_not_checked");
    assert.ok(!reported("whole"));
    assert.ok(reported("forward"));
    // Without a claim the profile is reported under either access.
    for (const access of ["whole", "forward"] as const)
        assert.ok(
            fileOf(data, access).segments[0].findings.some(
                (f) => f.code === "profile_not_checked",
            ),
        );
});

/** A header and linked frames, each given as the arguments of `frame` after the predecessor. */
function chain(
    version: number,
    ...frames: [string, string, string, string, string?, number?][]
): string {
    const opening = header(version);
    let predecessor = digest("gts2 header", hex(opening));
    let data = opening;
    for (const [kind, flags, content, payload, storage, length] of frames) {
        const next = frame(
            predecessor,
            kind,
            flags,
            content,
            payload,
            storage,
            length,
        );
        predecessor = next.identifier;
        data += next.item;
    }
    return data;
}

const SEALED_CONTENT = `8300005820${ZERO}`;
const STOP: [string, string, string, string] = ["1863", "f5f4", "80", "61"];

// The input, the frame judged, its payload state, its opaque reason and its findings.
const SEALED_ROWS: [string, string, number, string, string, string[]][] = [
    [
        "storage tag 0 with a true digest",
        chain(3, ["12", "f5f4", SEALED_CONTENT, "61", "820000"]),
        0,
        "verified",
        "malformed",
        [UNREGISTERED],
    ],
    [
        "reference storage with another decoded length",
        chain(3, ["12", "f5f4", SEALED_CONTENT, "61", "820300", 2]),
        0,
        "damaged",
        "damaged",
        ["damaged_frame/decoded_length"],
    ],
    [
        "compressed storage after a fold stop",
        chain(4, STOP, ["12", "f5f4", SEALED_CONTENT, "61", CODEC_2]),
        1,
        "verified",
        "stopped",
        [],
    ],
];

for (const [name, data, at, payload, reason, expected] of SEALED_ROWS)
    test(`sealed frame, ${name} (P8 7.2)`, () => {
        for (const access of ["whole", "forward"] as const) {
            const judged = segmentsOf(data, access)[0].frames[at];
            assert.equal(judged.payload.state, payload, access);
            assert.deepEqual(judged.fold, { state: "opaque", reason }, access);
            assert.deepEqual(
                judged.findings
                    .filter(
                        (f) =>
                            f.code !== "stored_check_mismatch" &&
                            f.code !== "uncommitted_tail",
                    )
                    .map((f) => `${f.code}/${f.reason ?? ""}`),
                expected,
                access,
            );
        }
    });

test("a critical unknown type stops the blob walk only above the version of the reader (P2-57)", () => {
    for (const [version, named] of [
        [3, true],
        [4, false],
    ] as const) {
        const data = chain(version, STOP, ["08", "f5f4", BLOB, "61"]);
        const chunk = segmentsOf(data, "whole")[0].frames[1];
        assert.equal(
            chunk.findings.some((f) => f.code === "unreferenced_unit"),
            named,
            `version ${version}`,
        );
    }
});

test("a rebuild that is not run leaves a segment unchecked (P7 1.3)", () => {
    const unit = (octets: string): string =>
        `5820${digest("gts2 unit", hex(octets))}`;
    const data = chain(
        3,
        ["08", "f5f4", `81${unit("61")}`, "61"],
        ["08", "f5f4", `81${unit("62")}`, "62"],
        [
            "0a",
            "f5f4",
            `84${unit("6162")}02810102`,
            `8282${unit("61")}0182${unit("62")}01`,
        ],
    );
    assert.equal(segmentsOf(data, "whole")[0].integrity, "intact");
    assert.equal(segmentsOf(data, "forward")[0].integrity, "intact_unchecked");
});

test("a state page of revision 0 is out of range at a later segment version (P12-4)", () => {
    const pin = `8282015820${ZERO}01`;
    const data = chain(4, [
        "17",
        "f4f5",
        `86005820${ZERO}${pin}000009`,
        "62".repeat(9),
    ]);
    for (const access of ["whole", "forward"] as const)
        assert.ok(
            findings(data, access).includes("malformed_value/out_of_range"),
            access,
        );
});
