// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A side-effect-free judge of the first typed failure of the grammar of a frame whose payload
//! is CBOR: term frames, row frames, packs, rebuild declarations and indexes (P1 section 6.3a,
//! "Shallow findings"). The projector of the reader builds a dictionary and rows; this judge
//! reads the same grammar and keeps only counts, so it may run over a prefix of a payload.
//!
//! The judge runs the grammar of the frame type in byte order over the bytes before `cutoff`.
//! A failure decided on a byte before `cutoff` is the finding; a read that needs a byte at or
//! after it end the judgement without one, and so does a code that P1 section 2.7 does not let
//! the judge call malformed (see `unknownCode`).
//! A failure of the content record is decided before any payload byte and always stands. A
//! `cutoff` at the payload length judges the whole payload, where missing bytes, trailing bytes
//! and the checks across fields are failures too. The checks that need other frames of the
//! read (the running term count, the order against an earlier row frame, the written-alike
//! annotations) are not part of it.

import { Decoder, HeaderError } from "./v2_decoder.js";
import type { TypedFailure } from "./v2_records.js";

/** The registry codes of the frame types judged here. */
const TERMS = 1n;
const QUADS = 2n;
const REIFIER_BINDINGS = 3n;
const ANNOTATIONS = 4n;
const EMPTY_GRAPHS = 5n;
const RECIPE = 10n;
const VALUE = 11n;
const PACK = 13n;
const INDEX = 15n;

const UINT_MAX = (1n << 64n) - 1n;
import {
    lastFrameType,
    SNAPSHOT,
    STRING_INDEX,
    STRUCTURAL_INDEX,
} from "./v2_frame.js";
const OLDEST_SECOND = -62135596800n;
const LATEST_SECOND = 253402300799n;
const MAX_NANOSECOND = 999999999n;
const BLOCK_SIZES = [4, 7, 2, 4, 6, 2, 3];
const ROW_RECORD_SIZES = new Map<bigint, number>([
    [QUADS, 4],
    [REIFIER_BINDINGS, 3],
    [ANNOTATIONS, 5],
    [EMPTY_GRAPHS, 1],
]);

/**
 * A content code above the last the grammar registers, at `offset`. `introduced` is the registry
 * version that registers it, or 0 when no version does. `unknownCode` judges it (P1 section 2.7).
 */
export class UnknownCode extends Error {
    constructor(
        readonly offset: number,
        readonly introduced = 0,
    ) {
        super("unknown content code");
    }
}

/** Registry versions for keys, sealed, snapshot and certification (P2). */
function frameTypeSince(code: number): number {
    if (code === 17 || code === 18) return 2;
    return code >= 19 && code <= 26 ? 3 : 0;
}

export function fail(reason: HeaderError["reason"], offset: number): never {
    throw new HeaderError(reason, offset);
}

export function contentCode(
    decoder: Decoder,
    last: number,
    since?: (code: number) => number,
): number {
    const start = decoder.offset;
    const value = decoder.uint();
    if (value < 1n) fail("unregistered_value", start);
    if (value > BigInt(last)) {
        throw new UnknownCode(
            start,
            since !== undefined && value < 1n << 32n ? since(Number(value)) : 0,
        );
    }
    return Number(value);
}

export function uintFrom(
    decoder: Decoder,
    minimum: bigint,
    maximum = UINT_MAX,
): bigint {
    const start = decoder.offset;
    const value = decoder.uint();
    if (value < minimum || value > maximum) fail("out_of_range", start);
    return value;
}

export function integer(decoder: Decoder): bigint {
    return decoder.peekByte() >> 5 === 1
        ? -1n - decoder.head(1)
        : decoder.head(0);
}

export function list<T>(decoder: Decoder, read: () => T): T[] {
    const count = decoder.head(4);
    const items: T[] = [];
    for (let index = 0n; index < count; index++) items.push(read());
    return items;
}

export function end(decoder: Decoder): void {
    if (decoder.offset !== decoder.bytes.length) {
        fail("wrong_length", decoder.offset);
    }
}

function sum(values: readonly bigint[]): bigint {
    return values.reduce((total, value) => total + value, 0n);
}

/** Runs of a value and its repeat count: a value may not repeat in the next run. */
function runs<T>(
    decoder: Decoder,
    read: () => T,
    same: (a: T, b: T) => boolean,
) {
    const result: { value: T; count: bigint }[] = [];
    for (let index = decoder.head(4); index > 0n; index--) {
        decoder.record(2);
        const offset = decoder.offset;
        const value = read();
        const last = result[result.length - 1];
        if (last !== undefined && same(last.value, value)) {
            fail("not_deterministic", offset);
        }
        result.push({ value, count: uintFrom(decoder, 1n) });
    }
    return result;
}

function deltas(decoder: Decoder, minimum: bigint): bigint[] {
    let value = 0n;
    return list(decoder, () => {
        const offset = decoder.offset;
        value += integer(decoder);
        if (value < minimum || value > UINT_MAX) fail("out_of_range", offset);
        return value;
    });
}

/** The graph of a row run: `[1]` for none, `[2, id]` for a graph. */
function graph(decoder: Decoder): bigint | undefined {
    const offset = decoder.offset;
    const size = decoder.head(4);
    if (size === 0n) fail("wrong_length", offset);
    const tag = contentCode(decoder, 2);
    if (size !== BigInt(tag)) fail("wrong_length", offset);
    return tag === 2 ? decoder.uint() : undefined;
}

// Rows (P3 sections 1.4 and 3).

function rowsContent(
    frameType: bigint,
    content: Uint8Array,
): { count: bigint } {
    const record = new Decoder(content, 0);
    if (frameType === EMPTY_GRAPHS) {
        record.record(1);
    } else {
        record.record(2);
        contentCode(record, 2);
    }
    const count = uintFrom(record, 1n);
    end(record);
    return { count };
}

function rowsPayload(
    frameType: bigint,
    payload: Uint8Array,
    claim: { count: bigint } | undefined,
): void {
    const decoder = new Decoder(payload, 0);
    decoder.record(ROW_RECORD_SIZES.get(frameType) ?? 0);
    if (frameType === EMPTY_GRAPHS) {
        const offset = decoder.offset;
        const graphs = deltas(decoder, 0n);
        end(decoder);
        if (claim !== undefined && BigInt(graphs.length) !== claim.count) {
            fail("inconsistent_counts", offset);
        }
        return;
    }
    const graphsAt = decoder.offset;
    const graphRuns = runs(
        decoder,
        () => graph(decoder),
        (a, b) => a === b,
    );
    const predicatesAt = decoder.offset;
    const predicateRuns =
        frameType === QUADS
            ? runs(
                  decoder,
                  () => decoder.uint(),
                  (a, b) => a === b,
              )
            : [];
    const columns: { at: number; length: number }[] = [];
    for (let index = 0; index < (frameType === ANNOTATIONS ? 4 : 2); index++) {
        const at = decoder.offset;
        columns.push({
            at,
            length: deltas(decoder, index === 3 ? 1n : 0n).length,
        });
    }
    end(decoder);
    if (claim === undefined) return;
    if (sum(graphRuns.map((run) => run.count)) !== claim.count) {
        fail("inconsistent_counts", graphsAt);
    }
    for (const column of columns) {
        if (BigInt(column.length) !== claim.count) {
            fail("inconsistent_counts", column.at);
        }
    }
    if (
        frameType === QUADS &&
        sum(predicateRuns.map((run) => run.count)) !== claim.count
    ) {
        fail("inconsistent_counts", predicatesAt);
    }
}

// Terms (P2 section 5 and P3 section 2).

interface Block {
    kind: number;
    offset: number;
    counts: number[];
    suffixes?: Uint8Array;
    prefixes?: bigint[];
    lengths?: bigint[];
    forms?: { forms: number[]; datatypes: number; indexes: bigint[] };
}

function readForms(decoder: Decoder): NonNullable<Block["forms"]> {
    const forms = list(decoder, () => contentCode(decoder, 4));
    const datatypes = list(decoder, () => decoder.uint());
    const indexes = list(decoder, () => decoder.uint());
    return { forms, datatypes: datatypes.length, indexes };
}

/** A typed value of a `terms` block or a summary bound: its kind and its comparable key. */
export interface ReadValue {
    kind: number;
    /** The value as a pair that orders like the value: seconds and nanoseconds for a time. */
    key: readonly [bigint, bigint];
}

export function readValue(decoder: Decoder): ReadValue {
    const offset = decoder.offset;
    const size = decoder.head(4);
    if (size === 0n) fail("wrong_length", offset);
    const kind = contentCode(decoder, 5);
    if (size !== (kind === 4 ? 3n : 2n)) fail("wrong_length", offset);
    switch (kind) {
        case 1:
            return { kind, key: [decoder.boolean() ? 1n : 0n, 0n] };
        case 2:
            return { kind, key: [decoder.uint(), 0n] };
        case 3:
            return { kind, key: [integer(decoder), 0n] };
        case 4: {
            const secondsAt = decoder.offset;
            const seconds = integer(decoder);
            if (seconds < OLDEST_SECOND || seconds > LATEST_SECOND) {
                fail("out_of_range", secondsAt);
            }
            const nanosAt = decoder.offset;
            const nanoseconds = decoder.uint();
            if (nanoseconds > MAX_NANOSECOND) fail("out_of_range", nanosAt);
            return { kind, key: [seconds, nanoseconds] };
        }
        default:
            decoder.byteString();
            return { kind, key: [0n, 0n] };
    }
}

function readBlock(decoder: Decoder): Block {
    const offset = decoder.offset;
    const size = decoder.head(4);
    if (size === 0n) fail("wrong_length", offset);
    const kind = contentCode(decoder, 7);
    if (size !== BigInt(BLOCK_SIZES[kind - 1])) fail("wrong_length", offset);
    if (kind === 1 || kind === 2) {
        const prefixes = list(decoder, () => decoder.uint());
        const lengths = list(decoder, () => decoder.uint());
        const suffixes = decoder.byteString();
        const block: Block = {
            kind,
            offset,
            counts: [prefixes.length, lengths.length],
            prefixes,
            lengths,
            suffixes,
        };
        if (kind === 2) {
            block.forms = readForms(decoder);
            block.counts.push(block.forms.forms.length);
        }
        return block;
    }
    if (kind === 3) {
        const labels = list(decoder, () => decoder.byteString());
        return { kind, offset, counts: [labels.length] };
    }
    if (kind === 4) {
        const subjects = list(decoder, () => decoder.uint());
        const predicates = list(decoder, () => decoder.uint());
        const objects = list(decoder, () => decoder.uint());
        return {
            kind,
            offset,
            counts: [subjects.length, predicates.length, objects.length],
        };
    }
    if (kind === 6) {
        const values = list(decoder, () => readValue(decoder));
        return { kind, offset, counts: [values.length] };
    }
    const digests = list(decoder, () => decoder.byteString(32));
    const lengths = list(decoder, () => decoder.uint());
    const block: Block = {
        kind,
        offset,
        counts: [digests.length, lengths.length],
    };
    if (kind === 5) {
        block.forms = readForms(decoder);
        block.counts.push(block.forms.forms.length);
    }
    return block;
}

function checkCounts(block: Block, expected: bigint): void {
    if (block.counts.some((count) => BigInt(count) !== expected)) {
        fail("inconsistent_counts", block.offset);
    }
    if (block.forms !== undefined) {
        const typed = block.forms.forms.filter((form) => form === 1).length;
        if (
            block.forms.datatypes !== typed ||
            BigInt(block.forms.indexes.length) !== expected - BigInt(typed)
        ) {
            fail("inconsistent_counts", block.offset);
        }
    }
}

function expand(block: Block, restart: bigint): void {
    const { prefixes, lengths, suffixes } = block;
    if (
        prefixes === undefined ||
        lengths === undefined ||
        suffixes === undefined
    ) {
        return;
    }
    if (sum(lengths) !== BigInt(suffixes.length)) {
        fail("inconsistent_counts", block.offset);
    }
    let previous = new Uint8Array(0);
    let start = 0;
    for (let index = 0; index < prefixes.length; index++) {
        const prefix = prefixes[index];
        const length = Number(lengths[index]);
        if (index > 0 && prefix > BigInt(previous.length)) {
            fail("out_of_range", block.offset);
        }
        if (BigInt(index) % restart === 0n) {
            if (prefix !== 0n) fail("forbidden_combination", block.offset);
        } else if (
            prefix < BigInt(previous.length) &&
            length > 0 &&
            previous[Number(prefix)] === suffixes[start]
        ) {
            fail("not_deterministic", block.offset);
        }
        const text = new Uint8Array(Number(prefix) + length);
        text.set(previous.subarray(0, Number(prefix)));
        text.set(suffixes.subarray(start, start + length), Number(prefix));
        previous = text;
        start += length;
    }
}

interface TermsClaim {
    runs: { value: number; count: bigint }[];
    restart: bigint;
}

function termsContent(content: Uint8Array): TermsClaim {
    const record = new Decoder(content, 0);
    record.record(4);
    const base = record.uint();
    const start = record.offset;
    const size = record.head(4);
    if (size === 0n) fail("out_of_range", start);
    record.offset = start;
    const termRuns = runs(
        record,
        () => contentCode(record, 7),
        (a, b) => a === b,
    );
    if (base + sum(termRuns.map((run) => run.count)) > UINT_MAX + 1n) {
        fail("out_of_range", start);
    }
    contentCode(record, 2);
    const restart = uintFrom(record, 1n);
    end(record);
    return { runs: termRuns, restart };
}

function termsPayload(
    payload: Uint8Array,
    claim: TermsClaim | undefined,
): void {
    const decoder = new Decoder(payload, 0);
    decoder.record(2);
    const blocksAt = decoder.offset;
    const blocks = list(decoder, () => readBlock(decoder));
    const languagesAt = decoder.offset;
    const languages = list(decoder, () => decoder.text());
    end(decoder);
    if (claim === undefined) return;
    if (blocks.length !== claim.runs.length)
        fail("inconsistent_counts", blocksAt);
    blocks.forEach((block, index) =>
        checkCounts(block, claim.runs[index].count),
    );
    blocks.forEach((block, index) => {
        if (block.kind !== claim.runs[index].value) {
            fail("forbidden_combination", block.offset);
        }
    });
    for (const block of blocks) expand(block, claim.restart);
    const used: bigint[] = [];
    for (const block of blocks) {
        for (const index of block.forms?.indexes ?? []) {
            if (index >= BigInt(languages.length))
                fail("out_of_range", block.offset);
            if (!used.includes(index)) used.push(index);
        }
    }
    if (
        used.length !== languages.length ||
        used.some((index, position) => index !== BigInt(position)) ||
        new Set(languages).size !== languages.length
    ) {
        fail("not_deterministic", languagesAt);
    }
}

// String indexes (P5 section 4.6).

const FINGERPRINT_BYTES = 2n;
const MIN_SEGMENT_LENGTH = 4n;
const MAX_SEGMENT_LENGTH = 262144n;
const MAX_SLOTS = (1n << 32n) - 1n;

/** The content record of a `string_index` frame (P1 section 3.2), its values checked in field order. */
export interface StringIndexBinding {
    /** The ordinary position of the frame that holds the unit. */
    targetPosition: bigint;
    /** The member of a pack, or absent for a unit stored in its own frame. */
    member: bigint | undefined;
    algorithm: bigint;
    digest: Uint8Array;
    length: bigint;
    scheme: bigint;
    law: bigint;
}

/**
 * Reads the content of a `string_index` frame.
 *
 * @throws HeaderError for the first value outside the grammar, and UnknownCode for a code that
 *   the registry does not hold.
 */
export function stringIndexContent(content: Uint8Array): StringIndexBinding {
    const decoder = new Decoder(content, 0);
    decoder.record(6);
    const targetPosition = decoder.uint();
    const member = decoder.option((reader) => reader.uint());
    decoder.record(2);
    const algorithm = BigInt(contentCode(decoder, 1));
    const digest = decoder.byteString(32);
    const length = decoder.uint();
    const scheme = BigInt(contentCode(decoder, 1));
    const law = BigInt(contentCode(decoder, 2));
    return { targetPosition, member, algorithm, digest, length, scheme, law };
}

/** The fields of the payload of a `string_index` frame; `fingerprints` is a view of the payload. */
export interface StringIndexFilterFields {
    seed: bigint;
    segmentLength: number;
    segmentCount: number;
    fingerprints: Uint8Array;
}

/**
 * Reads the payload of a `string_index` frame: `[seed, segment_length, segment_count,
 * fingerprints]`. No count is trusted for an allocation, as the fingerprints are a view.
 *
 * @throws HeaderError with `out_of_range` or `wrong_length` at the first field outside the grammar.
 */
export function stringIndexPayload(
    payload: Uint8Array,
): StringIndexFilterFields {
    const decoder = new Decoder(payload, 0);
    decoder.record(4);
    const seed = decoder.uint();
    let at = decoder.offset;
    const length = decoder.uint();
    if (
        length < MIN_SEGMENT_LENGTH ||
        length > MAX_SEGMENT_LENGTH ||
        (length & (length - 1n)) !== 0n
    ) {
        fail("out_of_range", at);
    }
    at = decoder.offset;
    const count = decoder.uint();
    if (count < 1n || count > MAX_SLOTS / length - 2n) fail("out_of_range", at);
    at = decoder.offset;
    const fingerprints = decoder.byteString();
    if (
        BigInt(fingerprints.length) !==
        FINGERPRINT_BYTES * (count + 2n) * length
    ) {
        fail("wrong_length", at);
    }
    end(decoder);
    return {
        seed,
        segmentLength: Number(length),
        segmentCount: Number(count),
        fingerprints,
    };
}

// Indexes (P5 sections 4.1 and 4.3).

function indexPayload(
    payload: Uint8Array,
    version: bigint,
    structural: boolean,
): void {
    const decoder = new Decoder(payload, 0);
    const frameType = (): number =>
        contentCode(decoder, Number(lastFrameType(version)), frameTypeSince);
    decoder.record(structural ? 4 : 6);
    list(decoder, () => {
        decoder.record(2);
        frameType();
        decoder.uint();
    });
    list(decoder, () => {
        decoder.record(2);
        graph(decoder);
        list(decoder, () => {
            decoder.record(4);
            frameType();
            decoder.uint();
            decoder.uint();
            decoder.uint();
        });
    });
    if (!structural) {
        decoder.record(4);
        decoder.uint();
        decoder.uint();
        decoder.uint();
        list(decoder, () => {
            decoder.record(2);
            decoder.uint();
            decoder.uint();
        });
    }
    decoder.byteString(32);
    if (!structural) decoder.option((d) => d.byteString(32));
    list(decoder, () => {
        decoder.record(3);
        decoder.byteString(32);
        decoder.uint();
        decoder.uint();
    });
    end(decoder);
}

// Entry lists of rebuild declarations (P4 section 5) and packs (P4 section 6).

interface EntriesClaim {
    recipe: boolean;
    count: bigint;
    total: bigint;
}

function entries(
    body: Uint8Array,
    claim: EntriesClaim | undefined,
    shift: number,
): void {
    if (claim !== undefined && claim.count < (claim.recipe ? 2n : 1n)) {
        fail("out_of_range", shift);
    }
    const decoder = new Decoder(body, 0);
    const lengths: bigint[] = [];
    try {
        for (let index = decoder.head(4); index > 0n; index--) {
            decoder.record(2);
            decoder.byteString(32);
            lengths.push(decoder.uint());
        }
        end(decoder);
    } catch (error) {
        if (error instanceof HeaderError) {
            throw new HeaderError(error.reason, shift + error.offset);
        }
        throw error;
    }
    if (claim === undefined) return;
    if (BigInt(lengths.length) !== claim.count)
        fail("inconsistent_counts", shift);
    if (lengths.some((length) => length === 0n)) fail("out_of_range", shift);
    const total = sum(lengths);
    if (total > UINT_MAX) fail("out_of_range", shift);
    if (total !== claim.total) fail("inconsistent_counts", shift);
}

function declarationContent(
    frameType: bigint,
    content: Uint8Array,
): EntriesClaim {
    const recipe = frameType === RECIPE;
    const record = new Decoder(content, 0);
    record.record(recipe ? 4 : 3);
    record.byteString(32);
    const total = record.uint();
    if (recipe) record.option((d) => d.text());
    const count = record.uint();
    if (count < (recipe ? 2n : 1n)) fail("out_of_range", 0);
    return { recipe, count, total };
}

interface Member {
    kind: number;
    bodyLength: bigint;
    total: bigint;
    count: bigint;
}

function member(decoder: Decoder): Member {
    const start = decoder.offset;
    const size = decoder.head(4);
    if (size === 0n) fail("wrong_length", start);
    const kind = contentCode(decoder, 4);
    if (size !== 3n) fail("wrong_length", start);
    decoder.record([1, 2, 4, 3][kind - 1]);
    decoder.byteString(32);
    const declaration = kind >= 3;
    const total = declaration ? decoder.uint() : 0n;
    if (kind === 2 || kind === 3) decoder.option((d) => d.text());
    const count = declaration ? decoder.uint() : 0n;
    const bodyLength = decoder.uint();
    return { kind, bodyLength, total: declaration ? total : bodyLength, count };
}

function packPayload(
    payload: Uint8Array,
    claim: { members: bigint; unit: bigint } | undefined,
): void {
    const decoder = new Decoder(payload, 0);
    decoder.record(2);
    const directory = list(decoder, () => member(decoder));
    const bodies = decoder.byteString();
    end(decoder);
    if (claim === undefined) return;
    if (BigInt(directory.length) !== claim.members)
        fail("inconsistent_counts", 0);
    if (
        sum(directory.map((entry) => entry.bodyLength)) !==
        BigInt(bodies.length)
    ) {
        fail("inconsistent_counts", 0);
    }
    const units = directory.filter((entry) => entry.kind <= 2);
    if (sum(units.map((entry) => entry.bodyLength)) !== claim.unit) {
        fail("inconsistent_counts", 0);
    }
    const bodyStart = decoder.offset - bodies.length;
    let offset = 0;
    for (const entry of directory) {
        const finish = offset + Number(entry.bodyLength);
        if (entry.kind === 1 && finish === offset) {
            fail("out_of_range", bodyStart + offset);
        }
        if (entry.kind >= 3) {
            entries(
                bodies.subarray(offset, finish),
                {
                    recipe: entry.kind === 3,
                    count: entry.count,
                    total: entry.total,
                },
                bodyStart + offset,
            );
        }
        offset = finish;
    }
}

/**
 * The first typed failure of the grammar of a frame whose payload is CBOR, among the bytes of
 * `payload` before `cutoff`, or `undefined` when the grammar decides none there. `content` is
 * the content record of the frame, when the reader holds it. A frame type with no grammar here
 * gives `undefined`.
 */
export function firstPayloadFailure(
    frameType: bigint,
    content: Uint8Array | undefined,
    payload: Uint8Array,
    cutoff: number,
    registryVersion: bigint,
    readerVersion: bigint,
): TypedFailure | undefined {
    const complete = cutoff >= payload.length;
    let judge: (decoder: Uint8Array) => void;
    try {
        switch (frameType) {
            case TERMS: {
                const claim = content && termsContent(content);
                judge = (bytes) => termsPayload(bytes, claim);
                break;
            }
            case QUADS:
            case REIFIER_BINDINGS:
            case ANNOTATIONS:
            case EMPTY_GRAPHS: {
                const claim = content && rowsContent(frameType, content);
                judge = (bytes) => rowsPayload(frameType, bytes, claim);
                break;
            }
            case RECIPE:
            case VALUE: {
                const claim = content && declarationContent(frameType, content);
                judge = (bytes) => entries(bytes, claim, 0);
                break;
            }
            case PACK: {
                let claim: { members: bigint; unit: bigint } | undefined;
                if (content !== undefined) {
                    const record = new Decoder(content, 0);
                    record.record(2);
                    claim = { members: record.uint(), unit: record.uint() };
                    if (claim.members === 0n) fail("out_of_range", 0);
                }
                judge = (bytes) => packPayload(bytes, claim);
                break;
            }
            case STRING_INDEX:
                if (content !== undefined) stringIndexContent(content);
                judge = (bytes) => void stringIndexPayload(bytes);
                break;
            case SNAPSHOT:
                // The content record fails before any payload byte; the body is one item of
                // the closed grammar (P1 6.3a, P10 4.1).
                if (content !== undefined) new Decoder(content, 0).record(0);
                judge = (bytes) => {
                    const decoder = new Decoder(bytes, 0);
                    decoder.record(2);
                    uintFrom(decoder, 1n, 3n);
                    decoder.closedItem();
                };
                break;
            case INDEX:
            case STRUCTURAL_INDEX:
                judge = (bytes) =>
                    indexPayload(
                        bytes,
                        registryVersion < readerVersion
                            ? registryVersion
                            : readerVersion,
                        frameType === STRUCTURAL_INDEX,
                    );
                break;
            default:
                return undefined;
        }
    } catch (error) {
        // A failure of the content record is decided before any payload byte.
        if (error instanceof HeaderError) {
            return { reason: error.reason, offset: error.offset };
        }
        if (error instanceof UnknownCode)
            return unknownCode(error, registryVersion, readerVersion);
        throw error;
    }
    try {
        judge(complete ? payload : payload.subarray(0, cutoff));
    } catch (error) {
        if (error instanceof HeaderError) {
            return complete || error.offset < cutoff
                ? { reason: error.reason, offset: error.offset }
                : undefined;
        }
        if (error instanceof UnknownCode)
            return unknownCode(error, registryVersion, readerVersion);
        throw error;
    }
    return undefined;
}

/**
 * The finding of an unknown code of a segment of `registryVersion`, for a reader that implements
 * `readerVersion` (P1 section 2.7). A segment above the reader's version has no malformed value
 * for being unknown (the table of P2 section 3.3 handles it), and a code that the segment's own
 * version registers is one the grammar does not read: neither gives a finding. Otherwise the code
 * is `forbidden_combination` when a later version that the reader implements registers it, and
 * `unregistered_value` when none does.
 */
export function unknownCode(
    error: UnknownCode,
    registryVersion: bigint,
    readerVersion: bigint,
): TypedFailure | undefined {
    const introduced = BigInt(error.introduced);
    if (
        registryVersion > readerVersion ||
        (introduced !== 0n && introduced <= registryVersion)
    ) {
        return undefined;
    }
    return {
        reason:
            introduced !== 0n && introduced <= readerVersion
                ? "forbidden_combination"
                : "unregistered_value",
        offset: error.offset,
    };
}
