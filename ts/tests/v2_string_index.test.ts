// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P5 section 4.6 string index grammar, the R19 comparison and the P7 section 3.9b probe, and
//! the P1 section 3.1a payload references, against the shared cases.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { decodeFrame, FrameError, lastFrameType } from "../src/v2_frame.js";
import type { ReadCapacity } from "../src/v2_payload.js";
import { decodePack } from "../src/v2_rdf_rebuild.js";
import { encodeCanonical } from "../src/browser_wire.js";
import { contextHash } from "../src/v2_integrity.js";
import { readWire, type WireFrame, type WireRead } from "../src/v2_segment.js";
import {
    selectStringIndex,
    unitKeys,
    type ProbeInputs,
    type StringIndexEvidence,
    type StringIndexPlan,
    type StringIndexTarget,
} from "../src/v2_string_index.js";
import { Segment } from "./v2_state_release_fixture.js";
import type { HeldKey } from "../src/v2_verifier_keys.js";

const P5 = new URL("../../../vectors/v2/P5/", import.meta.url);
const P1 = new URL("../../../vectors/v2/P1/", import.meta.url);

type Limits = Record<string, number | string>;

type PlanTarget = [
    number,
    [number] | [number, number],
    [number, string],
    number,
];

interface PlanRow {
    literal_hex: string;
    probe_limit: number;
    plan: [string, PlanTarget, ...unknown[]];
}

interface Expected {
    item?: number;
    segment?: number;
    claim?: string;
    fold?: string | string[];
    signature?: string;
    finding?: [string, string, unknown?];
    continue_fold?: boolean;
    verified_items?: number[];
    findings_by_item?: unknown[];
    plans?: PlanRow[];
    scan_offsets?: number[][];
    stream_order?: number[];
    stream_match_offsets?: number[];
    payload?: string | string[];
    decoded_hex?: string;
    repaired_sha256?: string;
    keys?: string[];
}

interface Case {
    label: string;
    input_file: string;
    evidence_file?: string;
    capacity: Limits;
    capacities_read?: Limits[];
    read: {
        registry_version: number;
        trusted_keys?: string[];
        held_keys?: [string, number, string][];
    };
    result: Expected;
    input?: { bytes_hex: string };
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const unhex = (text: string): Uint8Array =>
    new Uint8Array(Buffer.from(text, "hex"));

function capacityOf(limits: Limits): ReadCapacity {
    return {
        storedBytesPerFrame: BigInt(limits.stored_bytes_per_frame),
        decodedBytesPerFrame: BigInt(limits.decoded_bytes_per_frame),
        decodedBytesPerRead: BigInt(limits.decoded_bytes_per_read),
        itemsPerRead: BigInt(limits.items_per_read),
    };
}

function inputsOf(entry: Case, limits: Limits): ProbeInputs {
    return {
        capacity: capacityOf(limits),
        readerVersion: BigInt(entry.read.registry_version),
        trustedKeys: (entry.read.trusted_keys ?? []).map(unhex),
        heldKeys: (entry.read.held_keys ?? []).map(
            ([keyId, algorithm, publicKey]): HeldKey => ({
                keyId: unhex(keyId),
                algorithm: BigInt(algorithm),
                publicKey: unhex(publicKey),
            }),
        ),
    };
}

function read(data: Uint8Array, inputs: ProbeInputs): WireRead {
    const wire = readWire(
        data,
        inputs.capacity,
        inputs.heldKeys,
        inputs.readerVersion,
        { trustedKeys: inputs.trustedKeys },
    );
    assert.ok("segments" in wire, "the read completes");
    return wire;
}

/** The P2 finding of the payload check of a frame, as `[code, reason]`. */
function payloadFinding(frame: WireFrame): [string, string] | undefined {
    const state = frame.payload.state;
    if (state.kind === "damaged") {
        return state.damage === "malformed_fields"
            ? undefined
            : ["damaged_frame", state.damage];
    }
    if (state.kind === "unchecked") {
        return state.refusal.kind === "unknown_codec"
            ? ["unknown_enumeration_value", "unknown_codec"]
            : ["exceeds_capacity", state.refusal.kind];
    }
    return undefined;
}

/** The findings of the frame at `position` of the segment, as `[code, reason]`. */
function findingsAt(
    wire: WireRead,
    inputs: ProbeInputs,
    position: number,
): [string, string][] {
    const segment = wire.segments[0];
    const frame = segment.frames.find((entry) => entry.position === position);
    assert.ok(frame, `frame at ${position}`);
    const found: [string, string][] = [];
    if (!("frame" in frame.envelope)) {
        found.push(["malformed_value", frame.envelope.error.reason]);
    }
    const payload = payloadFinding(frame);
    if (payload !== undefined) found.push(payload);
    for (const entry of segment.stringIndexes.findings) {
        if (entry.position === position) found.push([entry.code, entry.reason]);
    }
    if (
        frame.frameType !== undefined &&
        frame.frameType > lastFrameType(inputs.readerVersion)
    ) {
        found.push(["unknown_enumeration_value", "unknown_frame_type"]);
    }
    return found;
}

/** The `fold_state` of a string index frame, from the reader's judgement of it. */
function foldOf(
    wire: WireRead,
    inputs: ProbeInputs,
    frame: WireFrame,
): string | string[] {
    const found = findingsAt(wire, inputs, frame.position);
    if (found.some(([, reason]) => reason === "unknown_frame_type")) {
        return ["opaque", "unknown_frame_type"];
    }
    if (found.some(([code]) => code === "malformed_value")) {
        return ["opaque", "malformed"];
    }
    return "not_content";
}

/** The ordinary frames of the first segment, as the targets of an index count them. */
function ordinaryFrames(wire: WireRead): WireFrame[] {
    return wire.segments[0].frames.filter(
        (frame) =>
            !frame.transparent && frame.link.effectiveIdentifier !== undefined,
    );
}

function optionOf(value: Uint8Array | undefined): unknown[] {
    return value === undefined ? [1] : [2, hex(value)];
}

function listOf(plan: StringIndexPlan): unknown[] {
    return [
        plan.decision,
        targetList(plan.target),
        optionOf(plan.index),
        optionOf(plan.signer),
    ];
}

function targetList(target: StringIndexTarget): unknown[] {
    return [
        Number(target.position),
        target.member === undefined ? [1] : [2, Number(target.member)],
        [Number(target.algorithm), hex(target.digest)],
        Number(target.length),
    ];
}

function targetOf(plan: PlanTarget): StringIndexTarget {
    const [position, member, [algorithm, digest], length] = plan;
    return {
        position: BigInt(position),
        member: member.length === 2 ? BigInt(member[1]) : undefined,
        algorithm: BigInt(algorithm),
        digest: unhex(digest),
        length: BigInt(length),
    };
}

/** The exact decoded bytes of a target occurrence, for the scans. */
function unitOf(wire: WireRead, target: StringIndexTarget): Uint8Array {
    const frame = ordinaryFrames(wire)[Number(target.position)];
    const state = frame.payload.state;
    assert.equal(state.kind, "verified");
    if (target.member === undefined) return state.decoded;
    assert.ok("frame" in frame.envelope);
    const { bodies } = decodePack(frame.envelope.frame.content, state.decoded);
    return bodies[Number(target.member)];
}

function scan(data: Uint8Array, literal: Uint8Array): number[] {
    const offsets: number[] = [];
    for (let at = 0; at + literal.length <= data.length; at++) {
        if (literal.every((byte, index) => data[at + index] === byte)) {
            offsets.push(at);
        }
    }
    return offsets;
}

const stringIndexCases: Case[] = JSON.parse(
    readFileSync(new URL("string-index.json", P5), "utf8"),
).cases;

for (const entry of stringIndexCases.filter((item) => "read" in item)) {
    test(`P5 string index ${entry.label} under whole and forward reads`, () => {
        const data = new Uint8Array(
            readFileSync(new URL(entry.input_file, P5)),
        );
        const evidenceData = new Uint8Array(
            readFileSync(new URL(entry.evidence_file ?? entry.input_file, P5)),
        );
        const expected = entry.result;
        for (const limits of entry.capacities_read ?? [entry.capacity]) {
            const label = `${entry.label}/${limits.access}`;
            const inputs = inputsOf(entry, limits);
            const wire = read(data, inputs);
            const evidence: StringIndexEvidence = {
                data: evidenceData,
                inputs,
                wire: read(evidenceData, inputs),
            };
            const segment = wire.segments[0];
            if ("item" in expected) {
                const frame = segment.frames.find(
                    (entry) => entry.position === expected.item,
                );
                assert.ok(frame, label);
                const index = segment.stringIndexes.indexes.find(
                    (item) => item.position === expected.item,
                );
                if ("claim" in expected) {
                    assert.equal(index?.status, expected.claim, label);
                }
                if ("fold" in expected) {
                    assert.deepEqual(
                        foldOf(wire, inputs, frame),
                        expected.fold,
                        label,
                    );
                }
                if ("signature" in expected) {
                    assert.equal(
                        frame.signatures[0].status,
                        expected.signature,
                        label,
                    );
                }
                const found = findingsAt(wire, inputs, expected.item as number);
                if (expected.finding !== undefined) {
                    const [code, reason, subject] = expected.finding;
                    assert.deepEqual(found, [[code, reason]], label);
                    if (subject !== undefined) {
                        assert.deepEqual(
                            subject,
                            [2, Number(frame.frameType)],
                            label,
                        );
                    }
                } else {
                    assert.deepEqual(found, [], label);
                }
            }
            if (expected.continue_fold) {
                assert.ok(
                    segment.frames.every(
                        (frame) => !frame.unknownTypeStopsFold,
                    ),
                    label,
                );
            }
            if ("verified_items" in expected) {
                assert.deepEqual(
                    segment.stringIndexes.indexes
                        .filter((index) => index.status === "verified")
                        .map((index) => index.position),
                    expected.verified_items,
                    label,
                );
            }
            if ("findings_by_item" in expected) {
                const rows = new Map<string, [number, string, string]>();
                for (const frame of segment.frames) {
                    for (const [code, reason] of findingsAt(
                        wire,
                        inputs,
                        frame.position,
                    )) {
                        if (
                            code === "index_claim_failed" ||
                            code === "malformed_value"
                        ) {
                            rows.set(`${frame.position}/${code}/${reason}`, [
                                frame.position,
                                code,
                                reason,
                            ]);
                        }
                    }
                }
                assert.deepEqual(
                    [...rows.values()].sort((a, b) => a[0] - b[0]),
                    expected.findings_by_item,
                    label,
                );
            }
            const scans: number[][] = [];
            (expected.plans ?? []).forEach((row: PlanRow, number: number) => {
                const literal = unhex(row.literal_hex);
                const target = targetOf(row.plan[1]);
                const plan = selectStringIndex(
                    data,
                    evidence,
                    0,
                    target,
                    literal,
                    BigInt(row.probe_limit),
                    inputs,
                );
                assert.deepEqual(
                    listOf(plan),
                    row.plan,
                    `${label} plan ${number}`,
                );
                if ("scan_offsets" in expected) {
                    scans.push(scan(unitOf(wire, target), literal));
                }
            });
            assert.deepEqual(scans, expected.scan_offsets ?? [], label);
            if (expected.stream_order !== undefined && expected.plans) {
                const plans = expected.plans;
                const literal = unhex(plans[0].literal_hex);
                const parts = expected.stream_order.map((at: number) =>
                    unitOf(wire, targetOf(plans[at].plan[1])),
                );
                const joined = new Uint8Array(
                    parts.reduce(
                        (sum: number, part: Uint8Array) => sum + part.length,
                        0,
                    ),
                );
                let at = 0;
                for (const part of parts) {
                    joined.set(part, at);
                    at += part.length;
                }
                assert.deepEqual(
                    scan(joined, literal),
                    expected.stream_match_offsets,
                    label,
                );
            }
        }
    });
}

for (const entry of stringIndexCases.filter((item) => "input" in item)) {
    test(`P5-23e unit keys ${entry.label}`, () => {
        const keys = unitKeys(unhex(entry.input?.bytes_hex ?? ""));
        assert.deepEqual(
            keys.map((key) => key.toString(16).padStart(16, "0")),
            entry.result.keys,
        );
    });
}

test("a probe needs the exact evidence inputs", () => {
    const entry = stringIndexCases.find((item) => item.label === "plain");
    assert.ok(entry);
    const data = new Uint8Array(readFileSync(new URL(entry.input_file, P5)));
    const inputs = inputsOf(entry, entry.capacity);
    const evidence: StringIndexEvidence = {
        data,
        inputs,
        wire: read(data, inputs),
    };
    const row = (entry.result.plans ?? [])[0];
    const target = targetOf(row.plan[1]);
    const literal = unhex(row.literal_hex);
    const probe = (
        bytes: Uint8Array,
        current: ProbeInputs,
        want: StringIndexTarget = target,
    ) =>
        selectStringIndex(bytes, evidence, 0, want, literal, 1n, current)
            .decision;
    assert.equal(probe(data, inputs), "exclude");
    for (const changed of [
        {
            ...inputs,
            trustedKeys: [...inputs.trustedKeys, ...inputs.trustedKeys],
        },
        { ...inputs, heldKeys: [...inputs.heldKeys, ...inputs.heldKeys] },
    ]) {
        assert.equal(probe(data, changed), "unknown");
    }
    assert.equal(probe(new Uint8Array([...data, 32]), inputs), "unknown");
    assert.equal(
        probe(data, inputs, { ...target, length: target.length + 1n }),
        "unknown",
    );
});

const referenceCases: Case[] = JSON.parse(
    readFileSync(new URL("payload-reference.json", P1), "utf8"),
).cases;

for (const entry of referenceCases.filter(
    (item) => !["parity", "repair"].includes(item.label),
)) {
    test(`P1 3.1a payload reference ${entry.label}`, () => {
        const data = new Uint8Array(
            readFileSync(new URL(entry.input_file, P1)),
        );
        const expected = entry.result;
        for (const limits of entry.capacities_read ?? [entry.capacity]) {
            const inputs = inputsOf(entry, limits);
            const wire = read(data, inputs);
            const segment = wire.segments[expected.segment ?? 0];
            const frame = segment.frames.find(
                (item) => item.position === (expected.item ?? 2),
            );
            assert.ok(frame, entry.label);
            const state = frame.payload.state;
            if (Array.isArray(expected.payload)) {
                assert.equal(state.kind, "unchecked");
                assert.equal(
                    state.kind === "unchecked" &&
                        state.refusal.kind === "unknown_codec"
                        ? "unknown_codec"
                        : "exceeds_capacity",
                    expected.payload[1],
                );
            } else {
                assert.equal(state.kind, expected.payload);
            }
            if ("decoded_hex" in expected) {
                assert.ok(state.kind === "verified");
                assert.equal(hex(state.decoded), expected.decoded_hex);
            }
            if (expected.finding !== undefined) {
                const [code, reason] = expected.finding;
                assert.deepEqual(payloadFinding(frame), [code, reason]);
            }
        }
    });
}

/** The parity case verifies a referring frame through its parity stream; the repair case replaces the damaged target. */
test("P1 3.1a parity and repair cases match the vector", () => {
    const parity = referenceCases.find((item) => item.label === "parity");
    const repair = referenceCases.find((item) => item.label === "repair");
    assert.ok(parity && repair);

    const parityData = new Uint8Array(
        readFileSync(new URL(parity.input_file, P1)),
    );
    const parityWire = read(parityData, inputsOf(parity, parity.capacity));
    const frame = parityWire.segments[0].frames.find(
        (item) => item.position === 2,
    );
    assert.ok(frame, "parity: the referring frame is read");
    assert.equal(frame.payload.state.kind, "verified", "parity");
    assert.equal(
        hex(frame.payload.state.decoded),
        parity.result.decoded_hex,
        "parity: decoded bytes",
    );
    assert.equal(
        parityWire.segments[0].parityFindings.some(
            (finding) => finding.code === "parity_mismatch",
        ),
        false,
        "parity: the stream verifies without a mismatch",
    );

    const repairData = new Uint8Array(
        readFileSync(new URL(repair.input_file, P1)),
    );
    const repairInputs = inputsOf(repair, repair.capacity);
    const damaged = read(repairData, repairInputs);
    const target = damaged.segments[0].frames.find(
        (item) => item.position === 1,
    );
    assert.ok(target, "repair: the target is read");
    assert.equal(target.payload.state.kind, "damaged", "repair: target");
    assert.ok(damaged.repairedCopy, "repair: a repaired copy is produced");
    assert.equal(
        createHash("sha256").update(damaged.repairedCopy).digest("hex"),
        repair.result.repaired_sha256,
        "repair: the copy hashes to the vector",
    );
    const fresh = read(damaged.repairedCopy, repairInputs);
    const reference = fresh.segments[0].frames.find(
        (item) => item.position === 2,
    );
    assert.equal(
        reference?.payload.state.kind,
        "verified",
        "repair: the repaired reference verifies",
    );
});

test("a reference in a segment that declares registry version 1 or 2 is forbidden_combination", () => {
    const data = new Uint8Array(
        readFileSync(new URL("payload-reference.reference.bin", P1)),
    );
    const inputs: ProbeInputs = {
        capacity: capacityOf({
            stored_bytes_per_frame: 1 << 26,
            decoded_bytes_per_frame: 1 << 26,
            decoded_bytes_per_read: 1 << 30,
            items_per_read: 1 << 20,
        }),
        readerVersion: 3n,
        trustedKeys: [],
        heldKeys: [],
    };
    const item = read(data, inputs).segments[0].items[2];
    assert.equal(
        decodeFrame(data, item.offset, 3n, 3n).storage.kind,
        "reference",
    );
    for (const version of [1n, 2n]) {
        assert.throws(
            () => decodeFrame(data, item.offset, version, 3n),
            (error: unknown) =>
                error instanceof FrameError &&
                error.reason === "forbidden_combination",
        );
    }
});

test("P5 string index zero-body exclusion names the plain row", () => {
    // Plan 0 of the plain case is a valid exclusion whose exhaustive scan finds nothing:
    // the decision is exclude with a named signer, and the target unit has no occurrence.
    const entry = stringIndexCases.find((item) => item.label === "plain");
    assert.ok(entry !== undefined && "read" in entry, "the plain case");
    const data = new Uint8Array(readFileSync(new URL(entry.input_file, P5)));
    const inputs = inputsOf(entry, entry.capacity);
    const wire = read(data, inputs);
    const evidence: StringIndexEvidence = { data, inputs, wire };
    const row: PlanRow = entry.result.plans![0];
    assert.equal(row.plan[0], "exclude");
    const literal = unhex(row.literal_hex);
    const target = targetOf(row.plan[1]);
    const plan = selectStringIndex(
        data,
        evidence,
        0,
        target,
        literal,
        BigInt(row.probe_limit),
        inputs,
    );
    assert.equal(plan.decision, "exclude");
    assert.notEqual(plan.signer, undefined, "the exclusion names its signer");
    assert.deepEqual(scan(unitOf(wire, target), literal), []);
});

test("an unknown frame beside the target leaves a proved string_index contradiction (P5-23f)", () => {
    const body = new TextEncoder().encode("needle");
    const digest = contextHash("gts2 unit", body);
    const segment = new Segment(
        { keyId: new Uint8Array(32), segmentKey: new Uint8Array(32) },
        new Uint8Array(32),
        4n,
    );
    segment.put(8n, [digest], body);
    segment.put(99n, [], body);
    // The index names the chunk with a length that the unit does not have.
    segment.put(
        25n,
        [0n, [1n], [1n, digest], BigInt(body.length + 1), 1n, 1n],
        encodeCanonical([0n, 4n, 1n, new Uint8Array(24)]),
    );
    const wire = read(segment.data, {
        capacity: capacityOf({
            stored_bytes_per_frame: 4096,
            decoded_bytes_per_frame: 4096,
            decoded_bytes_per_read: 4096,
            items_per_read: 16,
        }),
        readerVersion: 3n,
        trustedKeys: [],
        heldKeys: [],
    });
    assert.deepEqual(
        wire.segments[0].stringIndexes.indexes.map((index) => index.status),
        ["contradicted"],
    );
});
