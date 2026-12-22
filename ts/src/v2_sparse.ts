// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The read by range of P7 section 3.9: the access `sparse` (P7 3.7, P7-66 to P7-78). A read by
//! range locates the index of one segment from the locator at the end of the segment, reads the
//! covered frames that the index's query names by byte ranges, and returns an `answer` in the
//! place of a `read_result`.
//!
//! The procedure reads only the byte ranges that its steps name. Every range is charged to the
//! decoded-byte total of the read before it is read, and a range read once is kept and neither
//! read nor charged again (CHARGES). Every byte the procedure uses comes from a range it read.
//! The first check that fails stops the procedure, and the answer then has the outcome `unknown`
//! with the reason of that check. The steps and the reasons are those of P7 3.9.

import { Decoder, HeaderError, BLAKE3_256 } from "./v2_decoder.js";
import { decodeResync } from "./v2_resync.js";
import { decodeHeader } from "./v2_header.js";
import {
    decodeFrame,
    FrameError,
    closingIndex,
    lastFrameType,
    STRUCTURAL_INDEX,
    type Frame,
} from "./v2_frame.js";
import { contextHash, frameIdentifier } from "./v2_integrity.js";
import {
    storedMatches,
    checkPayload,
    type ReferenceTarget,
} from "./v2_payload.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import { Buffer } from "node:buffer";
import {
    Dictionary,
    Malformed,
    decodeRowFrame,
    decodeTermsFrame,
    namesByReference,
    rowState,
    type RowFrame,
    type SparseRow,
} from "./v2_sparse_content.js";
import {
    decodeSuppressFrame,
    judgeVisibility,
    type SuppressionEntry,
    type VisibilityLine,
} from "./v2_sparse_suppress.js";
import { encodeCanonical } from "./browser_wire.js";
import { writeCapacity, type Capacity } from "./v2_read_result.js";
import {
    BudgetExhausted,
    ReadCancelled,
    type WorkBudget,
} from "./v2_budget.js";

/** The reason of a read by range that stops (P2, `range_reason`), in the order of its codes. */
export const RANGE_REASON = [
    "locator",
    "index_item",
    "offsets",
    "header",
    "identifier",
    "payload",
    "index_claims",
    "sealed",
    "frame_type",
    "contradiction",
    "capacity",
    "query",
    "value",
    "placement",
    "read",
] as const;

/** A reason of a read by range that stops (P2, `range_reason`). */
export type RangeReason = (typeof RANGE_REASON)[number];

/** The target of a query (P2, `query_target`): the rows of one graph, or the unit of one digest. */
export type QueryTarget =
    | { kind: "graph"; graph: string | undefined }
    | { kind: "unit"; digest: Uint8Array };

/** The query of a read by range (P7 3.9, THE QUERY). */
export interface SparseQuery {
    /** The offset of the end of the segment asked. */
    segmentEnd: number;
    target: QueryTarget;
    /** Whether the suppression entries of the segment apply to the rows of the answer. */
    suppression: boolean;
}

/** A read that fails: its offset and the length asked for (P1, "A failed read is not the end"). */
export interface FailedRead {
    offset: number;
    length: number;
}

/** The input of a read by range: the bytes it reads, its capacity, its query and its inputs. */
export interface SparseRead {
    /** The bytes of the file. A read takes from them only the ranges that the procedure names. */
    data: Uint8Array;
    /** The capacity of the read; its access is `sparse`. */
    capacity: Capacity;
    /** The registry version of the reader (P7-2), recorded in the answer. */
    registryVersion: bigint;
    query: SparseQuery;
    /** The read that fails, when the holder fails one. */
    failedRead: FailedRead | undefined;
    budget: WorkBudget;
}

/** The scope of an answer that passed the header (P7 3.9, THE ANSWER). */
export interface AnswerScope {
    headerOffset: number;
    indexOffset: number;
    frameCount: bigint | undefined;
}

/** One row or unit of an answer (P7 3.9, THE ANSWER). */
export interface AnswerItem {
    position: number;
    member: number | undefined;
    index: number;
    byReference: boolean;
    visibility: "visible" | "hidden" | undefined;
}

/** The typed answer of a read by range (P7 3.9, THE ANSWER). */
export interface Answer {
    registryVersion: bigint;
    capacity: Capacity;
    query: SparseQuery;
    outcome: "answered" | "unknown";
    reason: RangeReason | undefined;
    scope: AnswerScope | undefined;
    items: AnswerItem[];
}

/** The ranges that a read by range read, in order, and the total it charged (P7 3.9, CHARGES). */
export interface ReadTrace {
    ranges: Array<[number, number]>;
    charged: bigint;
}

/** The outcome of a read by range: an answer, or a stop at a debit of the work budget. */
export type SparseOutcome =
    | { tag: "answer"; answer: Answer; reads: ReadTrace }
    | {
          tag: "read_stopped";
          stopped: BudgetExhausted | ReadCancelled;
          reads: ReadTrace;
      };

/** A check of the procedure that fails, with the reason that the answer records. */
class SparseStop extends Error {
    constructor(readonly reason: RangeReason) {
        super(`read by range stops: ${reason}`);
    }
}

/** A run of bytes that does not parse as the grammar of the step that reads it. */
class Bad extends Error {}

/** A payload or head that declares more bytes than its item has (P7 3.9, NO READ PASSES THE END). */
class Overrun extends Bad {}

/** The byte ranges of one read by range: charged, kept, and failed by the holder when asked. */
class Ranges {
    readonly ranges: Array<[number, number]> = [];
    charged = 0n;
    readonly #kept: Array<{ offset: number; bytes: Uint8Array }> = [];

    constructor(
        private readonly data: Uint8Array,
        private readonly decodedBytesPerRead: bigint,
        private readonly failed: FailedRead | undefined,
    ) {}

    /** The bytes of `[offset, offset + length)`, read and charged once (CHARGES). */
    range(offset: number, length: number): Uint8Array {
        if (length === 0) return new Uint8Array(0);
        const end = offset + length;
        if (offset < 0 || end > this.data.length) throw new Bad("outside");
        for (const kept of this.#kept) {
            if (
                offset >= kept.offset &&
                end <= kept.offset + kept.bytes.length
            ) {
                return kept.bytes.subarray(
                    offset - kept.offset,
                    end - kept.offset,
                );
            }
        }
        const next = this.charged + BigInt(length);
        if (next > this.decodedBytesPerRead) throw new SparseStop("capacity");
        this.charged = next;
        this.ranges.push([offset, length]);
        if (
            this.failed !== undefined &&
            offset < this.failed.offset + this.failed.length &&
            this.failed.offset < end
        ) {
            throw new SparseStop("read");
        }
        const bytes = this.data.slice(offset, end);
        this.#kept.push({ offset, bytes });
        return bytes;
    }

    /** Charges `length` decoded bytes that are not read as a range (P7 3.9, CHARGES). */
    charge(length: bigint): void {
        const next = this.charged + length;
        if (next > this.decodedBytesPerRead) throw new SparseStop("capacity");
        this.charged = next;
    }

    /** The bytes `[start, end)` assembled from the kept ranges; every byte must have been read. */
    bytes(start: number, end: number): Uint8Array {
        const out = new Uint8Array(end - start);
        const have = new Uint8Array(end - start);
        for (const kept of this.#kept) {
            const from = Math.max(start, kept.offset);
            const to = Math.min(end, kept.offset + kept.bytes.length);
            for (let at = from; at < to; at++) {
                out[at - start] = kept.bytes[at - kept.offset];
                have[at - start] = 1;
            }
        }
        if (have.some((flag) => flag === 0)) {
            throw new RangeError(`unread byte range ${start}..${end}`);
        }
        return out;
    }
}

interface Head {
    major: number;
    arg: bigint;
    end: number;
}

/**
 * The CBOR head at `offset`: its first byte as one range, and its argument as a second range when
 * it has one (CHARGES). A head that passes `limit` or is not delimitable is `Bad`.
 */
function head(ranges: Ranges, offset: number, limit: number): Head {
    if (offset >= limit) throw new Bad("head");
    const first = ranges.range(offset, 1)[0];
    const major = first >> 5;
    const info = first & 31;
    if (info < 24) return { major, arg: BigInt(info), end: offset + 1 };
    if (info > 27) throw new Bad("indefinite");
    const width = 1 << (info - 24);
    const end = offset + 1 + width;
    // The argument is read before the head is judged against the limit (P7 3.9, step 1).
    let arg = 0n;
    for (const byte of ranges.range(offset + 1, width)) {
        arg = (arg << 8n) | BigInt(byte);
    }
    if (end > limit) throw new Bad("head");
    return { major, arg, end };
}

/** The byte count of a string or the size of a container, bounded by the bytes that remain. */
function count(arg: bigint, remaining: number): number {
    if (arg > BigInt(remaining)) throw new Bad("count");
    return Number(arg);
}

/**
 * Walks the heads of one item from `offset` to its end (P7 3.9, "A walk skips the content of a
 * byte or text string"): the contents of byte and text strings are read when `readStrings` is set
 * and skipped otherwise. Returns the offset after the item.
 */
function walk(
    ranges: Ranges,
    offset: number,
    limit: number,
    readStrings: boolean,
    depth = 0,
): number {
    if (depth >= 1024) throw new Bad("nesting_depth");
    const h = head(ranges, offset, limit);
    switch (h.major) {
        case 0:
        case 1:
        case 7:
            return h.end;
        case 2:
        case 3: {
            const size = count(h.arg, limit - h.end);
            if (readStrings) ranges.range(h.end, size);
            return h.end + size;
        }
        case 4: {
            let at = h.end;
            for (let index = 0n; index < h.arg; index++) {
                at = walk(ranges, at, limit, readStrings, depth + 1);
            }
            return at;
        }
        case 5: {
            let at = h.end;
            for (let index = 0n; index < 2n * h.arg; index++) {
                at = walk(ranges, at, limit, readStrings, depth + 1);
            }
            return at;
        }
        default:
            return walk(ranges, h.end, limit, readStrings, depth + 1);
    }
}

/** A frame read whole (P7 3.9, READING A FRAME): its item bytes and the head's shape. */
interface WholeFrame {
    start: number;
    end: number;
    bytes: Uint8Array;
    /** Whether element `8` of the item is a byte string (P1, "The record, in identity order"). */
    payloadIsBytes: boolean;
}

/**
 * Reads the frame at `start` whole, its head with the contents of its strings, its payload, and
 * its tail. When `tailEnd` is given the tail is read as one range (after OFFSETS); otherwise its
 * heads are walked with the contents of its strings (at step INDEX).
 */
function readFrame(
    ranges: Ranges,
    start: number,
    limit: number,
    tailEnd: number | undefined,
    typeCheck?: (type: bigint) => void,
    capacity?: Capacity,
): WholeFrame {
    const top = head(ranges, start, limit);
    if (top.major !== 4 || top.arg !== 11n) throw new Bad("frame");
    // Element 0 is the uint `2` and element 1 a uint in its one form (P7 3.9, step 2).
    const kind = head(ranges, top.end, limit);
    if (kind.major !== 0 || kind.arg !== 2n || kind.end !== top.end + 1) {
        throw new Bad("frame");
    }
    const type = head(ranges, kind.end, limit);
    if (type.major !== 0 || (type.end - kind.end === 2 && type.arg < 24n)) {
        throw new Bad("frame");
    }
    typeCheck?.(type.arg);
    let at = type.end;
    let decoded = 0n;
    for (let index = 2; index < 8; index++) {
        if (index === 5) decoded = head(ranges, at, limit).arg;
        at = walk(ranges, at, limit, true);
    }
    const payload = head(ranges, at, limit);
    const payloadIsBytes = payload.major === 2;
    let end: number;
    if (payloadIsBytes) {
        if (payload.arg > BigInt(limit - payload.end))
            throw new Overrun("payload");
        if (
            capacity &&
            (payload.arg > capacity.storedBytesPerFrame ||
                decoded > capacity.decodedBytesPerFrame)
        )
            throw new SparseStop("capacity");
        const size = count(payload.arg, limit - payload.end);
        ranges.range(payload.end, size);
        const payloadEnd = payload.end + size;
        if (tailEnd !== undefined) {
            if (tailEnd < payloadEnd || tailEnd > limit) throw new Bad("tail");
            ranges.range(payloadEnd, tailEnd - payloadEnd);
            end = tailEnd;
        } else {
            let tail = walk(ranges, payloadEnd, limit, true);
            tail = walk(ranges, tail, limit, true);
            end = tail;
        }
    } else {
        end = walk(ranges, payload.end, limit, true);
    }
    return {
        start,
        end,
        bytes: ranges.bytes(start, end),
        payloadIsBytes,
    };
}

/**
 * Walks one item after the index at step INDEX: the heads of the item, with the contents of its
 * strings skipped. A frame whose element `8` is not a byte string has the reason `payload`.
 */
function walkIndexItem(ranges: Ranges, start: number, limit: number): number {
    if (ranges.range(start, 1)[0] !== 0x8b)
        return walk(ranges, start, limit, false);
    let at = start + 1;
    for (let index = 0; index < 8; index++) {
        at = walk(ranges, at, limit, false);
    }
    const payload = head(ranges, at, limit);
    if (payload.major !== 2) throw new SparseStop("payload");
    at = payload.end + Number(payload.arg);
    if (at > limit) throw new Bad("payload");
    at = walk(ranges, at, limit, false);
    return walk(ranges, at, limit, false);
}

/** The decoded fields of an `offsets` item (P1 2.5): its item lengths. */
function decodeOffsets(bytes: Uint8Array): bigint[] {
    const cursor = new Decoder(bytes, 0);
    cursor.record(2);
    if (cursor.uint() !== 4n) throw new Bad("offsets kind");
    const n = cursor.head(4);
    const lengths: bigint[] = [];
    for (let index = 0n; index < n; index++) lengths.push(cursor.uint());
    if (cursor.offset !== bytes.length) throw new Bad("offsets end");
    return lengths;
}

/** Reads the answer of a query by range over `read` (P7 3.9, THE PROCEDURE). */
export function readAnswer(read: SparseRead): SparseOutcome {
    const { capacity, query } = read;
    if (capacity.access !== "sparse")
        throw new RangeError("readAnswer requires sparse access");
    const ranges = new Ranges(
        read.data,
        capacity.decodedBytesPerRead,
        read.failedRead,
    );
    const reads = (): ReadTrace => ({
        ranges: ranges.ranges.slice(),
        charged: ranges.charged,
    });
    const answer: Answer = {
        registryVersion: read.registryVersion,
        capacity,
        query,
        outcome: "unknown",
        reason: undefined,
        scope: undefined,
        items: [],
    };
    try {
        read.budget.boundary();
        const found = procedure(read, ranges, answer);
        read.budget.boundary();
        answer.outcome = "answered";
        answer.reason = undefined;
        answer.scope = found.scope;
        answer.items = found.items;
        return { tag: "answer", answer, reads: reads() };
    } catch (error) {
        if (error instanceof SparseStop) {
            answer.reason = error.reason;
            return { tag: "answer", answer, reads: reads() };
        }
        if (
            error instanceof BudgetExhausted ||
            error instanceof ReadCancelled
        ) {
            return { tag: "read_stopped", stopped: error, reads: reads() };
        }
        throw error;
    }
}

interface Procedure {
    scope: AnswerScope;
    items: AnswerItem[];
}

/** One covered frame of the segment as PLACE places it (P7 3.9, step PLACE). */
interface Covered {
    /** The ordinary position of the frame. */
    position: number;
    /** The item number of the frame in its segment. */
    item: number;
    start: number;
    length: number;
}

/** The claims of an index payload (P5 4.1), decoded from its bytes. */
interface IndexClaims {
    typeRuns: Array<{ type: bigint; run: bigint }>;
    graphs: Array<{
        graph: bigint | undefined;
        ranges: Array<{
            type: bigint;
            firstFrame: bigint;
            firstRow: bigint;
            rowCount: bigint;
        }>;
    }>;
    rangeRoot: Uint8Array;
    contentDigest: Uint8Array | undefined;
    packMembers: Array<{
        unit: Uint8Array;
        position: bigint;
        member: bigint;
    }>;
}

/** The S-position span size of PLACE (P5 6.3): one span is 4194304 bytes. */
const SPAN = 4194304;

/** The frame types of the index claims by their codes (P2, `frame_type`). */
const SEALED_TYPES = [17n, 18n];
const TERMS = 1n;
const ROW_TYPES = [2n, 3n, 4n, 5n];
const PACK = 13n;
const PARITY = 16n;

/**
 * The predecessor value of the item at `start` that the frame at `x` follows (P7 3.9, READING A
 * FRAME, step 1, and LOCAL VERIFICATION check 1). Returns `undefined` when check 1 fails with the
 * reason `identifier`; a frame whose `payload` is not a byte string fails with `payload`.
 */
function predecessorOf(
    ranges: Ranges,
    start: number,
    x: number,
): Uint8Array | undefined {
    try {
        if (start >= x) return undefined;
        // The head of the item is read with its argument before it is judged to be an array of 11.
        const top = head(ranges, start, x);
        if (top.major !== 4 || top.arg !== 11n) return undefined;
        let at = top.end;
        at = walk(ranges, at, x, false); // element 0: the kind
        const type = head(ranges, at, x);
        at = type.end; // element 1: the frame type
        at = head(ranges, at, x).end; // element 2: critical
        const transparentHead = head(ranges, at, x);
        at = transparentHead.end; // element 3: transparent
        const transparent = transparentHead.arg === 21n;
        const content = contentWalk(ranges, at, x, type.arg === PARITY);
        at = content.end;
        for (let element = 5; element <= 7; element++) {
            at = walk(ranges, at, x, false);
        }
        const payload = head(ranges, at, x);
        if (payload.major !== 2) throw new SparseStop("payload");
        const payloadEnd = payload.end + Number(payload.arg);
        if (payloadEnd > x) return undefined;
        const tail = ranges.range(payloadEnd, x - payloadEnd);
        if (type.arg === PARITY && transparent) {
            return content.anchor !== undefined && content.anchor.length === 32
                ? content.anchor
                : undefined;
        }
        if (transparent) return undefined;
        return new Decoder(tail, 0).byteString(32);
    } catch (error) {
        if (error instanceof Bad || error instanceof HeaderError)
            return undefined;
        throw error;
    }
}

/**
 * Walks the content record of a frame (element 4). For a parity frame only its `anchor`
 * (element 3 of the record) has its string read; the other strings are skipped.
 */
function contentWalk(
    ranges: Ranges,
    at: number,
    limit: number,
    parity: boolean,
): { end: number; anchor: Uint8Array | undefined } {
    const top = head(ranges, at, limit);
    if (!parity || top.major !== 4) {
        return { end: walk(ranges, at, limit, false), anchor: undefined };
    }
    let next = top.end;
    let anchor: Uint8Array | undefined;
    for (let index = 0n; index < top.arg; index++) {
        if (index === 3n) {
            const anchorHead = head(ranges, next, limit);
            if (anchorHead.major === 2) {
                const size = Number(anchorHead.arg);
                if (anchorHead.end + size > limit) throw new Bad("anchor");
                anchor = ranges.range(anchorHead.end, size);
                next = anchorHead.end + size;
                continue;
            }
        }
        next = walk(ranges, next, limit, false);
    }
    return { end: next, anchor };
}

/** Decodes the claims of an index payload (P5 4.1); a payload that is not in the grammar throws. */
function decodeIndexClaims(
    payload: Uint8Array,
    version: bigint,
    structural: boolean,
): IndexClaims {
    const cursor = new Decoder(payload, 0);
    cursor.record(structural ? 4 : 6);
    const typeRuns: IndexClaims["typeRuns"] = [];
    const runs = cursor.head(4);
    for (let index = 0n; index < runs; index++) {
        cursor.record(2);
        typeRuns.push({
            type: frameTypeCode(cursor, version),
            run: cursor.uint(),
        });
    }
    const graphs: IndexClaims["graphs"] = [];
    const entries = cursor.head(4);
    for (let index = 0n; index < entries; index++) {
        cursor.record(2);
        const graph = graphName(cursor);
        const ranges: IndexClaims["graphs"][number]["ranges"] = [];
        const count = cursor.head(4);
        for (let range = 0n; range < count; range++) {
            cursor.record(4);
            ranges.push({
                type: frameTypeCode(cursor, version),
                firstFrame: cursor.uint(),
                firstRow: cursor.uint(),
                rowCount: cursor.uint(),
            });
        }
        graphs.push({ graph, ranges });
    }
    if (!structural) {
        cursor.record(4);
        cursor.uint();
        cursor.uint();
        cursor.uint();
        const perPredicate = cursor.head(4);
        for (let index = 0n; index < perPredicate; index++) {
            cursor.record(2);
            cursor.uint();
            cursor.uint();
        }
    }
    const rangeRoot = cursor.byteString(32);
    const contentDigest = structural
        ? undefined
        : cursor.option((d) => d.byteString(32));
    const packMembers: IndexClaims["packMembers"] = [];
    const members = cursor.head(4);
    for (let index = 0n; index < members; index++) {
        cursor.record(3);
        packMembers.push({
            unit: cursor.byteString(32),
            position: cursor.uint(),
            member: cursor.uint(),
        });
    }
    if (cursor.offset !== payload.length) throw new Bad("trailing");
    return { typeRuns, graphs, rangeRoot, contentDigest, packMembers };
}

/** A `frame_type` code of the index claims; a code outside the registry of `version` throws. */
function frameTypeCode(cursor: Decoder, version: bigint): bigint {
    const code = cursor.uint();
    const last = lastFrameType(version);
    if (code === 0n || code > last) throw new Bad("frame_type");
    return code;
}

/** A `graph_name`: `[1]` for the default graph, `[2, term_id]` for a named graph (P3, 3). */
function graphName(cursor: Decoder): bigint | undefined {
    const arity = cursor.head(4);
    const tag = cursor.uint();
    if (tag === 1n && arity === 1n) return undefined;
    if (tag === 2n && arity === 2n) return cursor.uint();
    throw new Bad("graph_name");
}

/**
 * The properties that the claims of an index state (P7 3.9, THE INDEX VERIFIED, step 6): the
 * runs of `type_runs`, the directory of graphs, and the members of packs. A violation is the
 * reason `index_claims`.
 */
function claimsWellFormed(claims: IndexClaims, frameCount: bigint): boolean {
    let total = 0n;
    for (let index = 0; index < claims.typeRuns.length; index++) {
        const entry = claims.typeRuns[index];
        if (entry.run < 1n) return false;
        if (index > 0 && claims.typeRuns[index - 1].type === entry.type) {
            return false;
        }
        total += entry.run;
    }
    if (total !== frameCount) return false;
    let previous: bigint | undefined;
    let sawDefault = false;
    for (const entry of claims.graphs) {
        const graphKey = entry.graph === undefined ? -1n : entry.graph;
        if (entry.graph === undefined) {
            if (sawDefault || claims.graphs.indexOf(entry) !== 0) return false;
            sawDefault = true;
        } else if (previous !== undefined && graphKey <= previous) {
            return false;
        }
        if (entry.graph !== undefined) previous = entry.graph;
        let lastFrame: bigint | undefined;
        let lastRow: bigint | undefined;
        for (const range of entry.ranges) {
            if (!ROW_TYPES.includes(range.type) || range.rowCount < 1n) {
                return false;
            }
            if (lastFrame !== undefined && lastRow !== undefined) {
                const ahead =
                    range.firstFrame > lastFrame ||
                    (range.firstFrame === lastFrame &&
                        range.firstRow > lastRow);
                if (!ahead) return false;
            }
            lastFrame = range.firstFrame;
            lastRow = range.firstRow;
        }
    }
    for (let index = 1; index < claims.packMembers.length; index++) {
        const before = claims.packMembers[index - 1];
        const after = claims.packMembers[index];
        const order = compareBytes(before.unit, after.unit);
        if (order > 0) return false;
        if (order === 0) {
            if (before.position > after.position) return false;
            if (
                before.position === after.position &&
                before.member >= after.member
            ) {
                return false;
            }
        }
    }
    return true;
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
    const n = Math.min(left.length, right.length);
    for (let index = 0; index < n; index++) {
        if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
}

/**
 * The steps of P7 3.9 in order: LOCATE, INDEX, OFFSETS, HEADER, QUERY, THE INDEX VERIFIED and
 * PLACE. Each step that fails throws a SparseStop. The answer's scope is set when HEADER passes.
 */
function procedure(
    read: SparseRead,
    ranges: Ranges,
    answer: Answer,
): Procedure {
    const length = read.data.length;
    const segEnd = read.query.segmentEnd;
    // 1. LOCATE: the 11 bytes before `segment_end` (P1 2.6, RECOGNITION).
    if (segEnd < 11 || segEnd > length) throw new SparseStop("locator");
    const locator = ranges.range(segEnd - 11, 11);
    if (locator[0] !== 0x82 || locator[1] !== 0x03 || locator[2] !== 0x1b) {
        throw new SparseStop("locator");
    }
    const p = segEnd - 11;
    let distance = 0n;
    for (const byte of locator.subarray(3)) {
        distance = (distance << 8n) | BigInt(byte);
    }
    if (distance === 0n || distance > BigInt(p))
        throw new SparseStop("locator");
    const q = p - Number(distance);

    // 2. INDEX: the index at `q`, and the items from its end to `p`.
    let index: WholeFrame;
    try {
        index = readFrame(ranges, q, p, undefined);
    } catch (error) {
        if (error instanceof Bad) throw new SparseStop("index_item");
        throw error;
    }
    if (!index.payloadIsBytes) throw new SparseStop("payload");
    const indexFrame = frameOf(index.bytes, read.registryVersion, "index_item");
    if (!closingIndex(indexFrame.frameType, read.registryVersion))
        throw new SparseStop("index_item");
    const walked: Array<{ start: number; end: number }> = [];
    let at = index.end;
    try {
        while (at < p) {
            const end = walkIndexItem(ranges, at, p);
            walked.push({ start: at, end });
            at = end;
        }
    } catch (error) {
        if (error instanceof Bad) throw new SparseStop("index_item");
        throw error;
    }
    if (at !== p || walked.length === 0) throw new SparseStop("index_item");
    const offsetsStart = walked[walked.length - 1].start;
    const offsetsBytes = ranges.bytes(offsetsStart, p);
    if (offsetsBytes[0] !== 0x82 || offsetsBytes[1] !== 0x04) {
        throw new SparseStop("index_item");
    }

    // 3. OFFSETS: the `offsets` item, its grammar, its counts and the placement of `q`.
    let lengths: bigint[];
    try {
        lengths = decodeOffsets(offsetsBytes);
    } catch (error) {
        if (error instanceof Bad || error instanceof HeaderError) {
            throw new SparseStop("offsets");
        }
        throw error;
    }
    if (lengths.length === 0 || lengths.some((value) => value < 1n)) {
        throw new SparseStop("offsets");
    }
    if (BigInt(lengths.length) + 1n > read.capacity.itemsPerRead) {
        throw new SparseStop("capacity");
    }
    const sum = lengths.reduce((total, value) => total + value, 0n);
    if (sum > BigInt(offsetsStart)) throw new SparseStop("offsets");
    const h = offsetsStart - Number(sum);
    const offsets: number[] = [];
    let running = h;
    for (const value of lengths) {
        offsets.push(running);
        running += Number(value);
    }
    const iq = offsets.indexOf(q);
    if (iq < 1) throw new SparseStop("offsets");
    if (lengths[iq] !== BigInt(index.end - q)) throw new SparseStop("offsets");
    // The last walked item is the `offsets` item itself; the items between the index and it are
    // the walked items before it.
    const between = walked.slice(0, -1);
    if (between.length !== lengths.length - 1 - iq) {
        throw new SparseStop("offsets");
    }
    for (let k = 0; k < between.length; k++) {
        const j = iq + 1 + k;
        if (offsets[j] !== between[k].start) throw new SparseStop("offsets");
        if (lengths[j] !== BigInt(between[k].end - between[k].start)) {
            throw new SparseStop("offsets");
        }
    }

    // 4. HEADER: the item at `h` of `l_0` bytes.
    const headerLength = Number(lengths[0]);
    const headerBytes = ranges.range(h, headerLength);
    let header:
        ReturnType<typeof decodeHeader> | ReturnType<typeof decodeResync>;
    try {
        try {
            header = decodeHeader(headerBytes, 0, answer.registryVersion);
        } catch (error) {
            if (!(error instanceof HeaderError)) throw error;
            header = decodeResync(
                headerBytes,
                0,
                headerLength,
                answer.registryVersion,
            );
        }
    } catch (error) {
        if (error instanceof HeaderError) throw new SparseStop("header");
        throw error;
    }
    if (
        header.nextOffset !== headerLength ||
        header.header.registryVersion > answer.registryVersion ||
        header.header.hashAlgorithm !== BLAKE3_256 ||
        header.identifier === undefined
    ) {
        throw new SparseStop("header");
    }
    const registry = header.header.registryVersion;
    if (!closingIndex(indexFrame.frameType, registry))
        throw new SparseStop("index_item");
    answer.scope = { headerOffset: h, indexOffset: q, frameCount: undefined };

    // 5. QUERY: a unit digest has the length of the digest of the header's hash algorithm.
    if (
        read.query.target.kind === "unit" &&
        read.query.target.digest.length !== 32
    ) {
        throw new SparseStop("query");
    }

    // 6. THE INDEX VERIFIED: checks 1 to 4 of the index, then its claims.
    const predecessor =
        iq === 1
            ? header.identifier
            : predecessorOf(ranges, offsets[iq - 1], q);
    if (predecessor === undefined) throw new SparseStop("identifier");
    if (
        !equalBytes(
            frameIdentifier(predecessor, indexFrame.identityFields),
            indexFrame.identifier,
        )
    ) {
        throw new SparseStop("identifier");
    }
    const payloadState = sparsePayload(indexFrame, read, ranges, registry);
    if (payloadState.kind !== "verified") throw new SparseStop("payload");
    let claims: IndexClaims;
    try {
        claims = decodeIndexClaims(
            payloadState.decoded,
            registry,
            indexFrame.frameType === STRUCTURAL_INDEX,
        );
    } catch (error) {
        if (error instanceof Bad || error instanceof HeaderError) {
            throw new SparseStop("payload");
        }
        throw error;
    }
    const content = new Decoder(indexFrame.content, 0);
    content.record(2);
    const frameCount = content.uint();
    content.byteString(32);
    // The scope names the index's frame count once checks 1 to 4 hold, whatever its claims say.
    answer.scope.frameCount = frameCount;
    if (!claimsWellFormed(claims, frameCount)) {
        throw new SparseStop("index_claims");
    }
    if (claims.typeRuns.some((entry) => SEALED_TYPES.includes(entry.type))) {
        throw new SparseStop("sealed");
    }

    // 7. PLACE: the covered frames, among the items `1` to `i_q - 1`.
    const covered: Covered[] = [];
    if (BigInt(iq - 1) === frameCount) {
        for (let k = 0; k < iq - 1; k++) {
            covered.push({
                position: k,
                item: k + 1,
                start: offsets[k + 1],
                length: Number(lengths[k + 1]),
            });
        }
    } else {
        let s = Number(lengths[0]);
        let e = SPAN;
        for (let j = 1; j < iq; j++) {
            if (s >= e) {
                e += SPAN;
            } else {
                covered.push({
                    position: covered.length,
                    item: j,
                    start: offsets[j],
                    length: Number(lengths[j]),
                });
                s += Number(lengths[j]);
            }
        }
    }
    if (BigInt(covered.length) !== frameCount) {
        throw new SparseStop("placement");
    }
    const types = typeOfPosition(claims.typeRuns);
    const context: FetchContext = {
        registry,
        read,
        ranges,
        offsets,
        lengths,
        predecessorHeader: header.identifier,
        types,
        covered,
        dictionary: new Dictionary(),
        termsFrames: [],
        formedKept: 0n,
        verified: new Map(),
    };

    // THE DICTIONARY: the covered `terms` frames of the segment, read whole in item order.
    if (read.query.target.kind === "graph") {
        for (const frame of covered) {
            if (types[frame.position] !== TERMS) continue;
            const read1 = readCovered(context, frame, 1n);
            let terms;
            try {
                terms = decodeTermsFrame(
                    read1.frame.content,
                    read1.payload,
                    context.dictionary,
                    (units) => {
                        const next = context.formedKept + units;
                        if (next > read.capacity.formedBytesPerRead) {
                            throw new SparseStop("capacity");
                        }
                        context.formedKept = next;
                    },
                );
            } catch (error) {
                if (error instanceof Malformed) throw new SparseStop("payload");
                throw error;
            }
            context.dictionary.terms.push(...terms.terms);
            context.termsFrames.push({
                item: frame.item,
                reserved: context.dictionary.reserved,
            });
        }
    }

    // FETCH and ANSWER: the rows of the target graph, in item order.
    const items: AnswerItem[] = [];
    if (read.query.target.kind === "graph") {
        const target = read.query.target;
        const lines: VisibilityLine[] = [];
        fetchRows(context, target.graph, claims, items, lines);
        if (read.query.suppression) applySuppression(context, lines, items);
    } else {
        fetchUnits(context, read.query.target.digest, claims, items);
    }
    return { scope: answer.scope, items };
}

/**
 * The payload check of a frame read by range (P7 3.9 check 4). A compressed frame and a
 * `stored_reference` frame charge their decoded length first; `target` then resolves the
 * referenced payload of a `stored_reference` frame (REFERENCE LOOKUP).
 */
function sparsePayload(
    frame: Frame,
    read: SparseRead,
    ranges: Ranges,
    registry: bigint,
    target?: (position: bigint) => ReferenceTarget,
) {
    if (storedMatches(frame.storage, [frame.storedPayload]) === false)
        throw new SparseStop("payload");
    if (frame.storage.kind === "compressed") ranges.charge(frame.decodedLength);
    if (frame.storage.kind !== "reference" || target === undefined) {
        return checkPayload(frame, read.registryVersion, registry);
    }
    ranges.charge(frame.decodedLength);
    return checkPayload(
        frame,
        read.registryVersion,
        registry,
        target(frame.storage.target),
    );
}

function unitHead(
    context: FetchContext,
    cov: Covered,
    type: bigint,
): Uint8Array {
    const { ranges } = context;
    const end = cov.start + cov.length;
    const top = head(ranges, cov.start, end);
    const kind = head(ranges, top.end, end);
    const code = head(ranges, kind.end, end);
    if (
        top.major !== 4 ||
        top.arg !== 11n ||
        kind.major !== 0 ||
        kind.arg !== 2n ||
        code.major !== 0
    )
        throw new SparseStop("placement");
    if (
        code.arg === 0n ||
        code.arg > lastFrameType(context.read.registryVersion)
    )
        throw new SparseStop("frame_type");
    if (code.arg !== type) throw new SparseStop("placement");
    let at = code.end;
    let content = new Uint8Array();
    let decoded = 0n;
    for (let i = 2; i < 8; i++) {
        const start = at;
        at = walk(ranges, start, end, i === 4);
        if (i === 5) decoded = head(ranges, start, end).arg;
        if (i === 4) content = Uint8Array.from(ranges.bytes(start, at));
    }
    const payload = head(ranges, at, end);
    if (payload.major !== 2 || payload.arg > BigInt(end - payload.end))
        throw new SparseStop("payload");
    if (type === 8n && decoded === 0n) throw new SparseStop("payload");
    const cursor = new Decoder(content, 0);
    cursor.record(type === 8n ? 1 : 2);
    return cursor.byteString(32);
}

function fetchUnits(
    context: FetchContext,
    target: Uint8Array,
    claims: IndexClaims,
    items: AnswerItem[],
) {
    const named = new Map<number, Set<bigint>>();
    for (const entry of claims.packMembers) {
        if (!equalBytes(entry.unit, target)) continue;
        const p = Number(entry.position);
        if (context.types[p] !== PACK) throw new SparseStop("index_claims");
        const list = named.get(p) ?? new Set<bigint>();
        list.add(entry.member);
        named.set(p, list);
    }
    const emit = (
        position: number,
        member: number | undefined,
        body: Uint8Array,
    ) => {
        if (!equalBytes(contextHash("gts2 unit", body), target))
            throw new SparseStop("payload");
        items.push({
            position,
            member,
            index: 0,
            byReference: false,
            visibility: undefined,
        });
    };
    try {
        const units = context.covered.filter((c) => {
            const type = context.types[c.position];
            return (
                (type === 8n || type === 9n) &&
                equalBytes(unitHead(context, c, type), target)
            );
        });
        for (const c of units)
            emit(
                c.item,
                undefined,
                readCovered(context, c, context.types[c.position]).payload,
            );
        for (const [p, entries] of named) {
            const c = context.covered[p];
            const { frame, payload } = readCovered(context, c, PACK);
            const { members, bodies } = decodePack(frame.content, payload);
            const digest = Buffer.from(target).toString("hex");
            for (const [i, { record }] of members.entries()) {
                const matches = record.kind < 10 && record.digest === digest;
                if (matches !== entries.delete(BigInt(i)))
                    throw new SparseStop("contradiction");
                if (matches) emit(c.item, i, bodies[i]);
            }
            if (entries.size) throw new SparseStop("contradiction");
        }
    } catch (error) {
        if (error instanceof Bad) throw new SparseStop("placement");
        if (error instanceof HeaderError || error instanceof RdfProjectionError)
            throw new SparseStop("payload");
        throw error;
    }
    items.sort(
        (a, b) =>
            a.position - b.position || (a.member ?? -1) - (b.member ?? -1),
    );
}
function definedAt(context: FetchContext, item: number): bigint {
    let defined = 0n;
    for (const frame of context.termsFrames) {
        if (frame.item < item) defined = frame.reserved;
    }
    return defined;
}

/** The type of each ordinary position, from `type_runs` (P5 4.1). */
function typeOfPosition(runs: IndexClaims["typeRuns"]): bigint[] {
    const types: bigint[] = [];
    for (const run of runs) {
        for (let index = 0n; index < run.run; index++) types.push(run.type);
    }
    return types;
}

/** What the steps after PLACE share: the ranges, the items, the dictionary and the formed total. */
interface FetchContext {
    registry: bigint;
    read: SparseRead;
    ranges: Ranges;
    offsets: number[];
    lengths: bigint[];
    predecessorHeader: Uint8Array | undefined;
    types: bigint[];
    covered: Covered[];
    dictionary: Dictionary;
    /** The terms frames in item order, each with the ids it reserves through its end. */
    termsFrames: Array<{ item: number; reserved: bigint }>;
    formedKept: bigint;
    /** The covered frames already read whole and verified locally, by position: each is read once. */
    verified: Map<number, ReadFrame>;
}

/** A covered frame read whole and verified locally (P7 3.9, READING A FRAME, LOCAL VERIFICATION). */
interface ReadFrame {
    frame: Frame;
    payload: Uint8Array;
}

/**
 * Reads the covered frame `cov` whole and verifies it locally (P7 3.9, READING A FRAME and LOCAL
 * VERIFICATION OF A FRAME). `type` is the type that `type_runs` names for it.
 */
function readCovered(
    context: FetchContext,
    cov: Covered,
    type: bigint,
    direct = false,
): ReadFrame {
    const known = context.verified.get(cov.position);
    if (known !== undefined) {
        if (direct && known.frame.storage.kind === "reference") {
            throw new SparseStop("payload");
        }
        return known;
    }
    const { ranges, read } = context;
    // 1. The item before the frame.
    const predecessor =
        cov.item === 1
            ? context.predecessorHeader
            : predecessorOf(ranges, context.offsets[cov.item - 1], cov.start);
    if (predecessor === undefined) throw new SparseStop("identifier");
    // 2. The head of the frame: its type and the type that `type_runs` names.
    const end = cov.start + cov.length;
    let whole: WholeFrame;
    try {
        whole = readFrame(
            ranges,
            cov.start,
            end,
            end,
            (value) => {
                if (
                    value === 0n ||
                    value > lastFrameType(read.registryVersion)
                ) {
                    throw new SparseStop("frame_type");
                }
                if (value !== type) throw new SparseStop("placement");
            },
            read.capacity,
        );
    } catch (error) {
        if (error instanceof Overrun) throw new SparseStop("payload");
        if (error instanceof Bad) throw new SparseStop("placement");
        throw error;
    }
    const frame = frameOf(whole.bytes, context.registry, "payload");
    // The target of a reference is stored directly: a second hop is never followed.
    if (direct && frame.storage.kind === "reference") {
        throw new SparseStop("payload");
    }
    // 3. The identifier.
    if (
        !equalBytes(
            frameIdentifier(predecessor, frame.identityFields),
            frame.identifier,
        )
    ) {
        throw new SparseStop("identifier");
    }
    // 4. The payload: stored check, decode and the rules of the content.
    const state = sparsePayload(
        frame,
        read,
        ranges,
        context.registry,
        (position) => referenceTarget(context, cov, position, type),
    );
    if (state.kind !== "verified") throw new SparseStop("payload");
    const verified = { frame, payload: state.decoded };
    context.verified.set(cov.position, verified);
    return verified;
}

/**
 * REFERENCE LOOKUP (P7 3.9, P1 3.1a): the decoded payload of the earlier covered ordinary frame of
 * the same type that the `stored_reference` frame `cov` names by `position`, read and verified locally once. A
 * target that is not earlier, not covered, of another type or itself a reference gives `payload`;
 * a failure of the read of the target keeps its own reason.
 */
function referenceTarget(
    context: FetchContext,
    cov: Covered,
    position: bigint,
    type: bigint,
): ReferenceTarget {
    if (position >= BigInt(cov.position)) {
        throw new SparseStop("payload");
    }
    const target = context.covered[Number(position)];
    if (context.types[target.position] !== type) {
        throw new SparseStop("payload");
    }
    return {
        kind: "verified",
        decoded: readCovered(context, target, type, true).payload,
    };
}

/**
 * FETCH for the graph target (P7 3.9, steps THE FRAMES OF THE TARGET and FETCH): the row frames
 * that a range of `graph_directory` names are read in item order, their rows are assigned to the
 * ranges, and the lines of the target graph are returned as items.
 */
function fetchRows(
    context: FetchContext,
    graph: string | undefined,
    claims: IndexClaims,
    items: AnswerItem[],
    lines: VisibilityLine[],
): void {
    const targetIds = targetGraphIds(context, graph);
    const ranges: Array<{
        type: bigint;
        firstFrame: bigint;
        firstRow: bigint;
        rowCount: bigint;
        remaining: bigint;
        started: boolean;
    }> = [];
    for (const entry of claims.graphs) {
        const matches =
            entry.graph === undefined
                ? graph === undefined
                : targetIds.includes(entry.graph);
        if (!matches) continue;
        for (const range of entry.ranges) {
            if (
                range.firstFrame >= BigInt(context.types.length) ||
                context.types[Number(range.firstFrame)] !== range.type
            ) {
                throw new SparseStop("index_claims");
            }
            ranges.push({
                ...range,
                remaining: range.rowCount,
                started: false,
            });
        }
    }
    if (ranges.length === 0) return;
    for (const cov of context.covered) {
        const type = context.types[cov.position];
        if (!ROW_FRAME_TYPES_LIST.includes(Number(type))) continue;
        const starts = ranges.filter(
            (range) =>
                !range.started &&
                range.type === type &&
                range.firstFrame === BigInt(cov.position),
        );
        const active = ranges.filter(
            (range) =>
                range.started && range.type === type && range.remaining > 0n,
        );
        if (starts.length === 0 && active.length === 0) continue;
        const read1 = readCovered(context, cov, type);
        let rows: RowFrame;
        try {
            rows = decodeRowFrame(
                Number(type),
                read1.frame.content,
                read1.payload,
                context.dictionary,
                definedAt(context, cov.item),
            );
        } catch (error) {
            if (error instanceof Malformed) throw new SparseStop("payload");
            throw error;
        }
        const count = BigInt(rows.rows.length);
        const mine = new Set<number>();
        for (const range of [...starts, ...active]) {
            if (range.type !== type) continue;
            let at = range.started ? 0n : range.firstRow;
            if (!range.started) {
                if (range.firstRow >= count)
                    throw new SparseStop("contradiction");
                range.started = true;
            }
            while (range.remaining > 0n && at < count) {
                const index = Number(at);
                if (mine.has(index)) throw new SparseStop("contradiction");
                mine.add(index);
                range.remaining--;
                at++;
            }
        }
        const own = rows.rows.filter((row) =>
            rowGraphMatches(row, graph, targetIds),
        );
        const ownIndexes = new Set(own.map((row) => row.index));
        if (
            ownIndexes.size !== mine.size ||
            [...ownIndexes].some((index) => !mine.has(index))
        ) {
            throw new SparseStop("contradiction");
        }
        for (const row of own) {
            if (
                rowState(
                    row,
                    Number(type),
                    context.dictionary,
                    definedAt(context, cov.item),
                ) !== "line"
            )
                continue;
            items.push({
                position: cov.item,
                member: undefined,
                index: row.index,
                byReference: namesByReference(row, context.dictionary),
                visibility: undefined,
            });
            lines.push({ type: Number(type), row });
        }
    }
    for (const range of ranges) {
        if (range.remaining > 0n) throw new SparseStop("contradiction");
    }
}

/**
 * SUPPRESSION (P7 3.9, step 11): the covered `suppress` frames are read whole, in item order, and
 * judged over the dictionary; each row of the answer gets its visibility. `lines` and `items` are
 * the rows of the answer in the same order.
 */
function applySuppression(
    context: FetchContext,
    lines: readonly VisibilityLine[],
    items: AnswerItem[],
): void {
    const entries: SuppressionEntry[] = [];
    for (const cov of context.covered) {
        if (context.types[cov.position] !== 7n) continue;
        const read7 = readCovered(context, cov, 7n);
        try {
            entries.push(
                ...decodeSuppressFrame(
                    read7.frame.content,
                    read7.payload,
                    context.dictionary,
                    definedAt(context, cov.item),
                ),
            );
        } catch (error) {
            if (error instanceof Malformed) throw new SparseStop("payload");
            throw error;
        }
    }
    const verdict = judgeVisibility(lines, entries, context.dictionary);
    if (verdict === "value") throw new SparseStop("value");
    items.forEach((item, index) => {
        item.visibility = verdict[index];
    });
}

const ROW_FRAME_TYPES_LIST = [2, 3, 4, 5];

/** The ids that name the target graph by its text (P3 2.1): the dictionary's iri terms of that text. */
function targetGraphIds(
    context: FetchContext,
    graph: string | undefined,
): bigint[] {
    if (graph === undefined) return [];
    return context.dictionary.terms
        .filter((term) => term.variant === "iri" && term.iri === graph)
        .map((term) => term.id);
}

/** Whether a row of the frame `type` belongs to the target graph (P3 3.1, its graph run). */
function rowGraphMatches(
    row: SparseRow,
    graph: string | undefined,
    targetIds: readonly bigint[],
): boolean {
    if (graph === undefined) return row.graph === null;
    return row.graph !== null && targetIds.includes(row.graph);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/** Decodes the item of a frame, refusing it with `reason` when it is not a frame envelope. */
function frameOf(
    bytes: Uint8Array,
    registryVersion: bigint,
    reason: RangeReason,
): Frame {
    try {
        return decodeFrame(bytes, 0, registryVersion, registryVersion);
    } catch (error) {
        if (error instanceof FrameError) throw new SparseStop(reason);
        throw error;
    }
}

/** The deterministic encoding of an answer (P7 3.9, THE ANSWER). */
export function encodeAnswer(answer: Answer): Uint8Array {
    const scope =
        answer.scope === undefined
            ? [1n]
            : [
                  2n,
                  [
                      BigInt(answer.scope.headerOffset),
                      BigInt(answer.scope.indexOffset),
                      answer.scope.frameCount === undefined
                          ? [1n]
                          : [2n, answer.scope.frameCount],
                  ],
              ];
    return encodeCanonical([
        answer.registryVersion,
        writeCapacity(answer.capacity),
        writeQuery(answer.query),
        answer.outcome === "answered" ? 1n : 2n,
        answer.reason === undefined
            ? [1n]
            : [2n, BigInt(RANGE_REASON.indexOf(answer.reason) + 1)],
        scope,
        answer.items.map(writeItem),
    ]);
}

function writeQuery(query: SparseQuery): unknown[] {
    const target =
        query.target.kind === "graph"
            ? [
                  1n,
                  query.target.graph === undefined
                      ? [1n]
                      : [2n, query.target.graph],
              ]
            : [2n, query.target.digest];
    return [BigInt(query.segmentEnd), target, query.suppression];
}

function writeItem(item: AnswerItem): unknown[] {
    const visibility =
        item.visibility === undefined
            ? [1n]
            : [2n, item.visibility === "visible" ? 1n : 2n];
    return [
        BigInt(item.position),
        item.member === undefined ? [1n] : [2n, BigInt(item.member)],
        BigInt(item.index),
        item.byReference,
        visibility,
    ];
}
