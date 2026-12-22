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

function header(version: number, algorithm = "01", canonical = "8101"): string {
    return `8701020${version}${algorithm}8101${canonical}8101`;
}

/** A header and one linked frame. */
function file(
    version: number,
    kind = "08",
    flags = "f5f4",
    content = BLOB,
    storage = PLAIN,
    payload = "61",
): string {
    const bytes = hex(payload);
    const size = bytes.length.toString(16).padStart(2, "0");
    const identity = `${kind}${flags}${content}${size}5820${digest("gts2 payload", bytes)}`;
    const opener = digest("gts2 header", hex(header(version)));
    const identifier = digest("gts2 frame", hex(`875820${opener}${identity}`));
    const wrapped = `${(0x40 + bytes.length).toString(16)}${payload}`;
    return `${header(version)}8b02${identity}${storage}${wrapped}5820${identifier}80`;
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

/** The code and reason of each finding, those of the version and the tail aside. */
function findings(data: string, access: Access): string[] {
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
    const segment = outcome.result.file.segments[0];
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
