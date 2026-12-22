// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// The registry version by which a version 3 reader judges a value (P2-57 to P2-64).

import assert from "node:assert/strict";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { contextHash } from "../src/v2_integrity.js";
import { readResult } from "../src/v2_read.js";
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
    const bytes = hex(payload);
    const size = head(0, bytes.length);
    const identity = `${kind}${flags}${content}${size}5820${digest("gts2 payload", bytes)}`;
    const opener = digest("gts2 header", hex(opening));
    const identifier = digest("gts2 frame", hex(`875820${opener}${identity}`));
    const wrapped = `${head(2, bytes.length)}${payload}`;
    return `${opening}8b02${identity}${storage}${wrapped}5820${identifier}80`;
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
];

function segmentsOf(data: string, access: Access) {
    const room = 1n << 26n;
    const capacity: Capacity = {
        storedBytesPerFrame: room,
        decodedBytesPerFrame: room,
        labellingUnits: UINT_MAX,
        cryptographicUnits: UINT_MAX,
        labelledLines: room,
        decodedBytesPerRead: room,
        itemsPerRead: room,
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
    });
    assert.ok(outcome.tag === "read_result");
    assert.ok(outcome.result.file.tag === "second_generation");
    return outcome.result.file.segments;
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
