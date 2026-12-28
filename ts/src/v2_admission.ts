// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The generic reader admission of the frames that registry version 3 adds and that fold no content
//! (P7 R11): `snapshot` (P10 4.1), `certification` (P11 1.1), `summary` (P5 4.5), `state_page` and
//! `executable` (P12-4) and `source_index` (P5 4.7). Each judges the content record and the decoded
//! payload of a linked or healed frame whose payload verified, and gives the first violation as
//! `malformed_value`. No check parses DER, verifies a signature, resolves a pin or runs a guest.

import { Buffer } from "node:buffer";
import {
    compareBytes,
    Decoder,
    HeaderError,
    reachedLimit,
    type HeaderReason,
} from "./v2_decoder.js";
import {
    CERTIFICATION,
    COMMIT,
    EXECUTABLE,
    SNAPSHOT,
    SOURCE_INDEX,
    STATE_PAGE,
    SUMMARY,
} from "./v2_frame.js";
import { decodedOf, refusedOf } from "./v2_result_opaque.js";
import type { TypedFailure } from "./v2_records.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";
import {
    contentCode,
    end,
    fail,
    readValue,
    UnknownCode,
    unknownCode,
    uintFrom,
} from "./v2_typed_judge.js";

const UINT_MAX = (1n << 64n) - 1n;
const DOMAIN = "gts2 certification";
const CERTIFICATION_LIMIT = 1 << 20;
const DIGEST = 64;
const CRL_LIMIT = 16n;
const MINIMAL_HEADER = 11;
const SUMMARY_LIMIT = 65536;
const OPERATION_LIMIT = 1 << 20;
const MEMBER_LIMIT = 1024n;
const LABEL_BYTES = 255;
const ASSET_BYTES = 4096;
const XSD = "http://www.w3.org/2001/XMLSchema#";
const SUMMARY_DATATYPES = new Map<number, string>([
    [1, XSD + "boolean"],
    [2, XSD + "nonNegativeInteger"],
    [3, XSD + "integer"],
    [4, XSD + "dateTime"],
]);

// ---- P10 4.1: snapshot ----

/** The payload `E([role, body])` of a `snapshot`: a role from 1 to 3 and one closed item. */
export function snapshotPayload(payload: Uint8Array, readLimit?: number): void {
    const decoder = new Decoder(payload, 0);
    decoder.readLimit = readLimit;
    decoder.record(2);
    const at = decoder.offset;
    const role = decoder.uint();
    if (role < 1n || role > 3n) fail("unregistered_value", at);
    decoder.closedItem();
    end(decoder);
}

// ---- P11 1.1: certification ----

/** The offset of the carrier header when the segment opens with the minimal header at a nonzero offset. */
function minimalOpener(
    segment: WireSegment,
    frame: WireFrame,
): number | undefined {
    const opener = segment.opener;
    if (opener.kind !== "header") return undefined;
    const header = opener.header;
    const first = segment.items[0];
    const next = segment.items[1];
    const minimal =
        header.registryVersion === 3n &&
        header.hashAlgorithm === 1n &&
        header.profile === undefined &&
        header.canonical === undefined &&
        header.lineage === undefined &&
        first?.kind === "header" &&
        first.end - first.offset === MINIMAL_HEADER;
    return minimal &&
        first.offset !== 0 &&
        frame.position === 1 &&
        next?.kind === "frame"
        ? first.offset
        : undefined;
}

/** Whether the item after the certification is a plain unsigned count-one commit that ends the segment. */
function closingCommit(segment: WireSegment): boolean {
    const commit = segment.frames[1];
    if (segment.items.length !== 3 || commit === undefined) return false;
    if (segment.items[2].kind !== "frame" || !("frame" in commit.envelope)) {
        return false;
    }
    const envelope = commit.envelope.frame;
    if (
        envelope.frameType !== COMMIT ||
        envelope.storage.kind !== "plain" ||
        envelope.signatures.length !== 0 ||
        envelope.decodedLength !== 0n
    ) {
        return false;
    }
    try {
        const content = new Decoder(envelope.content, 0);
        content.record(2);
        return content.uint() === 1n;
    } catch (error) {
        if (error instanceof HeaderError) return false;
        throw error;
    }
}

/** The rows `[code, digest]` of the hash or signer list, compared with the rows the policy requires. */
function rows(fields: Decoder, required: readonly bigint[]): number {
    const count = fields.head(4);
    const codes: bigint[] = [];
    for (let row = 0n; row < count; row++) {
        fields.record(2);
        const order = fields.error("unordered_or_repeated");
        const code = fields.code(2);
        if (codes.length > 0 && code <= codes[codes.length - 1]) throw order;
        codes.push(code);
        fields.byteString(DIGEST);
    }
    if (codes.length !== required.length) {
        throw new HeaderError("inconsistent_counts", fields.offset);
    }
    if (codes.some((code, index) => code !== required[index])) {
        throw new HeaderError("forbidden_combination", fields.offset);
    }
    return codes.length;
}

/** The previous carrier `[offset, length, sha512, sha3_512]` ending no later than this header. */
function previous(fields: Decoder, headerOffset: number): true {
    fields.record(4);
    const offset = fields.uint();
    const bound = fields.error("out_of_range");
    const length = fields.uint();
    if (length === 0n || offset + length > BigInt(headerOffset)) throw bound;
    fields.byteString(DIGEST);
    fields.byteString(DIGEST);
    return true;
}

/** The embedded statement, one complete record of ten fields, and its policy and signer count. */
function statement(
    bytes: Uint8Array,
    headerOffset: number,
): { policy: bigint; signers: number } {
    const fields = new Decoder(bytes, 0);
    fields.record(10);
    const domain = fields.error("forbidden_combination");
    if (fields.text() !== DOMAIN) throw domain;
    const revision = fields.error("out_of_range");
    if (fields.uint() !== 1n) throw revision;
    const policy = fields.code(2);
    fields.byteString(32);
    const purpose = fields.error("out_of_range");
    const length = new TextEncoder().encode(fields.text()).length;
    if (length < 1 || length > 255) throw purpose;
    const bound = fields.error("out_of_range");
    const combination = fields.error("forbidden_combination");
    const sequence = fields.uint();
    if (sequence === 0n) throw bound;
    if (policy === 1n && sequence !== 1n) throw combination;
    const presence = fields.error("forbidden_combination");
    const prior = fields.option(() => previous(fields, headerOffset));
    if ((prior !== undefined) !== sequence > 1n) throw presence;
    const counts = fields.error("inconsistent_counts");
    if (fields.uint() !== BigInt(headerOffset)) throw counts;
    const required = policy === 1n ? [1n] : [1n, 2n];
    rows(fields, required);
    const signers = rows(fields, required);
    end(fields);
    return { policy, signers };
}

/** The payload `[statement, signatures, timestamp, crls]` in wire order (P11 1.1 steps 2 and 3). */
function certificationPayload(payload: Uint8Array, headerOffset: number): void {
    const outer = new Decoder(payload, 0);
    outer.record(4);
    const { policy, signers } = statement(outer.byteString(), headerOffset);
    const counts = outer.error("inconsistent_counts");
    const signatures = outer.head(4);
    if (signatures !== BigInt(signers)) throw counts;
    for (let index = 0n; index < signatures; index++) outer.byteString();
    const presence = outer.error("forbidden_combination");
    const timestamp = outer.option(() => outer.byteString());
    if ((timestamp !== undefined) !== (policy === 2n)) throw presence;
    const bound = outer.error("out_of_range");
    const policyCount = outer.error("inconsistent_counts");
    const crls = outer.head(4);
    if (crls > CRL_LIMIT) throw bound;
    if (policy === 1n && crls !== 0n) throw policyCount;
    for (let index = 0n; index < crls; index++) outer.byteString();
    end(outer);
}

function certification(
    segment: WireSegment,
    frame: WireFrame,
    payload: Uint8Array,
): void {
    const headerOffset = minimalOpener(segment, frame);
    if (headerOffset === undefined) fail("forbidden_combination", 0);
    if (payload.length > CERTIFICATION_LIMIT) fail("out_of_range", 0);
    certificationPayload(payload, headerOffset);
    if (!closingCommit(segment)) fail("forbidden_combination", 0);
}

// ---- P5 4.5: summary ----

/** The covered interval of a summary against its ordinary position and the end of the last admitted one. */
function interval(
    content: Uint8Array,
    ordinary: number,
    admittedEnd: bigint,
): bigint {
    const decoder = new Decoder(content, 0);
    decoder.record(2);
    const first = decoder.uint();
    const count = decoder.uint();
    const position = BigInt(ordinary);
    if (count === 0n || first > position || count > position - first) {
        fail("out_of_range", 0);
    }
    if (first < admittedEnd) fail("unordered_or_repeated", 0);
    return first + count;
}

/** The `value_range` entry: predicate, datatype and the two bounds of one common kind. */
function valueRange(decoder: Decoder): void {
    decoder.uint();
    const datatype = decoder.text();
    const lowAt = decoder.offset;
    const low = readValue(decoder);
    if (low.kind > 4 || SUMMARY_DATATYPES.get(low.kind) !== datatype) {
        fail("forbidden_combination", lowAt);
    }
    const highAt = decoder.offset;
    const high = readValue(decoder);
    if (high.kind !== low.kind) fail("forbidden_combination", highAt);
    if (
        high.key[0] < low.key[0] ||
        (high.key[0] === low.key[0] && high.key[1] < low.key[1])
    ) {
        fail("out_of_range", highAt);
    }
}

/** The payload of a summary: one or two entries in strictly increasing kind order. */
function summaryPayload(payload: Uint8Array, readLimit?: number): void {
    if (payload.length > SUMMARY_LIMIT) fail("out_of_range", 0);
    const decoder = new Decoder(payload, 0);
    decoder.readLimit = readLimit;
    const size = decoder.head(4);
    if (size !== 1n && size !== 2n) fail("wrong_length", 0);
    let previous = 0;
    for (let entry = 0n; entry < size; entry++) {
        decoder.record(3);
        const at = decoder.offset;
        const kind = contentCode(decoder, 2);
        if (kind <= previous) fail("unordered_or_repeated", at);
        previous = kind;
        contentCode(decoder, 2);
        decoder.record(4);
        if (kind === 1) {
            valueRange(decoder);
        } else {
            const bitsAt = decoder.offset;
            const bits = uintFrom(decoder, 8n, 524288n);
            if (bits % 8n !== 0n) fail("out_of_range", bitsAt);
            uintFrom(decoder, 1n, 8n);
            decoder.byteString(8);
            decoder.byteString(Number(bits / 8n));
        }
    }
    end(decoder);
}

// ---- P12-4: state_page and executable ----

function pin(decoder: Decoder): void {
    decoder.record(2);
    decoder.record(2);
    uintFrom(decoder, 1n, 1n);
    decoder.byteString(32);
    decoder.uint();
}

function label(decoder: Decoder, limit = LABEL_BYTES): Uint8Array {
    const start = decoder.offset;
    const text = new TextEncoder().encode(decoder.text());
    if (text.length === 0 || text.length > limit) fail("out_of_range", start);
    return text;
}

function asset(decoder: Decoder): void {
    decoder.record(2);
    label(decoder, ASSET_BYTES);
    pin(decoder);
}

function members(decoder: Decoder): bigint {
    const start = decoder.offset;
    const count = decoder.head(4);
    if (count > MEMBER_LIMIT) fail("out_of_range", start);
    return count;
}

/** A set of labels in strictly increasing encoded order. */
function labels(decoder: Decoder): void {
    let previous: Uint8Array | undefined;
    for (let member = members(decoder); member > 0n; member--) {
        const start = decoder.offset;
        label(decoder);
        const encoded = decoder.bytes.subarray(start, decoder.offset);
        if (previous !== undefined && compareBytes(previous, encoded) >= 0) {
            fail("unordered_or_repeated", start);
        }
        previous = encoded;
    }
}

function parameters(decoder: Decoder): void {
    const names = new Set<string>();
    for (let member = members(decoder); member > 0n; member--) {
        decoder.record(4);
        const nameAt = decoder.offset;
        const name = Buffer.from(label(decoder)).toString("hex");
        if (names.has(name)) fail("unordered_or_repeated", nameAt);
        names.add(name);
        const typeAt = decoder.offset;
        const type = new TextDecoder().decode(label(decoder));
        if (!["int", "uint", "bytes", "object"].includes(type)) {
            fail("forbidden_combination", typeAt);
        }
        label(decoder);
        const widthAt = decoder.offset;
        const width = uintFrom(decoder, 1n, 65536n);
        if (
            (type === "object" && width !== 32n) ||
            ((type === "int" || type === "uint") &&
                ![1n, 2n, 4n, 8n].includes(width))
        ) {
            fail("out_of_range", widthAt);
        }
    }
}

/** A list of field grants `[field, first, count]` in increasing order with disjoint ranges. */
function grants(decoder: Decoder): void {
    let endKey = 0n;
    let endIndex = 0n;
    for (let member = members(decoder); member > 0n; member--) {
        decoder.record(3);
        const start = decoder.offset;
        const key = uintFrom(decoder, 1n);
        const index = decoder.uint();
        if (key < endKey || (key === endKey && index < endIndex)) {
            fail("unordered_or_repeated", start);
        }
        endKey = key;
        endIndex = index + uintFrom(decoder, 1n);
    }
}

function descriptor(payload: Uint8Array, readLimit?: number): void {
    if (payload.length > OPERATION_LIMIT) fail("out_of_range", 0);
    const decoder = new Decoder(payload, 0);
    decoder.readLimit = readLimit;
    decoder.record(15);
    label(decoder, ASSET_BYTES);
    asset(decoder);
    label(decoder);
    label(decoder);
    uintFrom(decoder, 1n);
    asset(decoder);
    pin(decoder);
    pin(decoder);
    parameters(decoder);
    parameters(decoder);
    labels(decoder);
    grants(decoder);
    grants(decoder);
    labels(decoder);
    decoder.record(5);
    for (let limit = 0; limit < 5; limit++) decoder.uint();
    end(decoder);
}

/**
 * Reads the revision that opens the content record of a `state_page` or an `executable` (P12-4) and
 * returns the reader of the fields after it. `newer` tells whether the segment is of a later
 * registry version than the reader's.
 *
 * @throws UnknownCode for a revision above the supported range in a newer segment (P2-62).
 */
export function operationContent(
    type: bigint,
    content: Uint8Array,
    newer: boolean,
): Decoder {
    const decoder = new Decoder(content, 0);
    decoder.record(type === EXECUTABLE ? 1 : 6);
    const at = decoder.offset;
    const last = type === STATE_PAGE ? 2n : 1n;
    const revision = uintFrom(decoder, 1n, newer ? undefined : last);
    if (revision > last) throw new UnknownCode(at);
    return decoder;
}

/** The content record and payload of a `state_page` or an `executable` (P12-4, P12-9). */
function operationFrame(
    type: bigint,
    content: Uint8Array,
    payload: Uint8Array,
    newer: boolean,
    readLimit?: number,
): void {
    const decoder = operationContent(type, content, newer);
    if (type === EXECUTABLE) {
        descriptor(payload, readLimit);
        return;
    }
    decoder.byteString(32);
    pin(decoder);
    uintFrom(decoder, 0n, 1n);
    uintFrom(decoder, 0n, 4096n);
    const lengthAt = decoder.offset;
    const length = uintFrom(decoder, 9n, 65872n);
    if (length !== BigInt(payload.length))
        fail("inconsistent_counts", lengthAt);
}

// ---- P5 4.7: source_index ----

/** The length of the deterministic encoding of an unsigned integer. */
function uintLength(value: bigint): number {
    if (value < 24n) return 1;
    if (value < 256n) return 2;
    if (value < 65536n) return 3;
    if (value < 4294967296n) return 5;
    return 9;
}

/** The ordinals of a group: sparse differences or dense bits, and whether the representation is the shorter one. */
function groupData(decoder: Decoder, base: bigint, dense: boolean): void {
    if (!dense) {
        const count = decoder.head(4);
        let listLength = uintLength(count);
        let ordinal = base;
        for (let step = 0n; step < count; step++) {
            const at = decoder.offset;
            const difference = decoder.uint();
            if (difference === 0n) fail("unordered_or_repeated", at);
            ordinal += difference;
            if (ordinal > UINT_MAX) fail("out_of_range", at);
            listLength += uintLength(difference);
        }
        const span = ordinal - base + 1n;
        const bytes = (span + 7n) / 8n;
        const bitmapLength = Number(uintLength(bytes)) + Number(bytes);
        if (bitmapLength < listLength) {
            fail("not_deterministic", decoder.offset);
        }
        return;
    }
    const at = decoder.offset;
    const bitmap = decoder.byteString();
    if (
        bitmap.length === 0 ||
        (bitmap[0] & 1) === 0 ||
        bitmap[bitmap.length - 1] === 0
    ) {
        fail("not_deterministic", at);
    }
    let listLength = 0;
    let count = 0n;
    let last = 0n;
    for (let index = 0; index < bitmap.length; index++) {
        for (let bit = 0; bit < 8; bit++) {
            if ((bitmap[index] & (1 << bit)) === 0) continue;
            const ordinal = BigInt(index * 8 + bit);
            if (count > 0n) listLength += uintLength(ordinal - last);
            last = ordinal;
            count++;
        }
    }
    listLength += uintLength(count - 1n);
    if (!(uintLength(BigInt(bitmap.length)) + bitmap.length < listLength)) {
        fail("not_deterministic", at);
    }
}

/** The payload of a `source_index`: groups in strict key then position order inside the interval. */
function sourcePayload(
    payload: Uint8Array,
    family: number,
    first: bigint,
    count: bigint,
): void {
    const decoder = new Decoder(payload, 0);
    const groups = decoder.head(4);
    let previous: { key: Uint8Array; position: bigint } | undefined;
    for (let group = 0n; group < groups; group++) {
        decoder.record(5);
        const key = decoder.byteString(family === 6 ? 17 : 32);
        const positionAt = decoder.offset;
        const position = decoder.uint();
        if (position < first || position - first >= count) {
            fail("out_of_range", positionAt);
        }
        if (previous !== undefined) {
            const order = compareBytes(previous.key, key);
            if (order > 0 || (order === 0 && previous.position >= position)) {
                fail("unordered_or_repeated", positionAt);
            }
        }
        previous = { key, position };
        const base = decoder.uint();
        const dense = decoder.boolean();
        groupData(decoder, base, dense);
    }
    end(decoder);
}

/** The content record of a `source_index`: family, revision, law and the covered interval. */
function sourceIndexContent(
    content: Uint8Array,
    ordinary: number,
): { family: number; first: bigint; count: bigint } {
    const decoder = new Decoder(content, 0);
    decoder.record(5);
    const family = contentCode(decoder, 6);
    contentCode(decoder, 1);
    contentCode(decoder, 2);
    const first = decoder.uint();
    const count = decoder.uint();
    const position = BigInt(ordinary);
    if (count === 0n || first > position || count > position - first) {
        fail("out_of_range", 0);
    }
    return { family, first, count };
}

// ---- the frames of a segment ----

/**
 * The first typed failure of a `snapshot`, `summary` or `executable` among the bytes of `payload`
 * before `refused`, the first byte of an item refused for depth (P1 section 6.3a). The rules that
 * need the segment are not judged here. `content` is needed by an `executable` alone.
 */
export function admittedPayloadFailure(
    frameType: bigint,
    content: Uint8Array | undefined,
    payload: Uint8Array,
    refused: number,
    registryVersion: bigint,
    readerVersion: bigint,
): TypedFailure | undefined {
    try {
        if (frameType === SNAPSHOT) snapshotPayload(payload, refused);
        else if (frameType === SUMMARY) summaryPayload(payload, refused);
        else if (content === undefined) descriptor(payload, refused);
        else {
            operationFrame(
                EXECUTABLE,
                content,
                payload,
                registryVersion > readerVersion,
                refused,
            );
        }
    } catch (error) {
        if (error instanceof UnknownCode) {
            return unknownCode(error, registryVersion, readerVersion);
        }
        if (!(error instanceof HeaderError)) throw error;
        return reachedLimit(error, refused)
            ? undefined
            : { reason: error.reason, offset: error.offset };
    }
    return undefined;
}

/** The frame types that this module admits. */
const ADMITTED = new Set<bigint>([
    SNAPSHOT,
    CERTIFICATION,
    SUMMARY,
    STATE_PAGE,
    EXECUTABLE,
    SOURCE_INDEX,
]);

/**
 * The first violation of each admitted frame of `segment`, by position, under a header of registry
 * version `headerVersion` read by a reader of `readerVersion`, or `unknown_frame_type` for a value
 * that only a later version holds (P2-62). A frame whose link is broken or whose payload did not
 * verify is not judged, but for the interval of a `summary` whose payload is refused for depth: that
 * value of the content record stands before the refusal (P1 section 6.3a). A `certification` stands
 * in a segment of version 3 alone and is not judged in a later one. The ordinary position and the admitted intervals advance in item order (P5-23a, P5-23g).
 */
export function admissionFailures(
    segment: WireSegment,
    headerVersion: bigint,
    readerVersion: bigint,
): Map<number, HeaderReason | "unknown_frame_type"> {
    const failures = new Map<number, HeaderReason | "unknown_frame_type">();
    if (headerVersion < 3n || readerVersion < 3n) return failures;
    const newer = headerVersion > readerVersion;
    let ordinary = 0;
    let summaryEnd = 0n;
    const sourceEnds = new Map<number, bigint>();
    for (const frame of segment.frames) {
        const position = ordinary;
        if (!frame.transparent) ordinary++;
        const type = frame.frameType;
        if (
            type === undefined ||
            !ADMITTED.has(type) ||
            (newer && type === CERTIFICATION) ||
            !("frame" in frame.envelope)
        ) {
            continue;
        }
        const content = frame.envelope.frame.content;
        const payload = decodedOf(frame);
        try {
            if (payload === undefined) {
                if (type === SUMMARY && refusedOf(frame) !== undefined) {
                    interval(content, position, summaryEnd);
                }
                continue;
            }
            switch (type) {
                case SNAPSHOT:
                    snapshotPayload(payload);
                    break;
                case CERTIFICATION:
                    certification(segment, frame, payload);
                    break;
                case SUMMARY: {
                    const covered = interval(content, position, summaryEnd);
                    summaryPayload(payload);
                    summaryEnd = covered;
                    break;
                }
                case SOURCE_INDEX: {
                    const claim = sourceIndexContent(content, position);
                    const admitted = sourceEnds.get(claim.family) ?? 0n;
                    if (claim.first < admitted) {
                        fail("unordered_or_repeated", 0);
                    }
                    sourcePayload(
                        payload,
                        claim.family,
                        claim.first,
                        claim.count,
                    );
                    sourceEnds.set(claim.family, claim.first + claim.count);
                    break;
                }
                default:
                    operationFrame(type, content, payload, newer);
            }
        } catch (error) {
            if (error instanceof HeaderError) {
                failures.set(frame.position, error.reason);
            } else if (error instanceof UnknownCode) {
                const failure = unknownCode(
                    error,
                    headerVersion,
                    readerVersion,
                );
                failures.set(
                    frame.position,
                    failure?.reason ?? "unknown_frame_type",
                );
            } else {
                throw error;
            }
        }
    }
    return failures;
}
