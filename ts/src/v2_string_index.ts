// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P5 section 4.6 unit substring indexes, the comparison of an index with its target (R19) and the
//! P7 section 3.9b probe over their filters.

import { Decoder, HeaderError, type HeaderReason } from "./v2_decoder.js";
import { UINT_MAX } from "./v2_budget.js";
import { contextHash } from "./v2_integrity.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import type { ReadCapacity } from "./v2_payload.js";
import type { WireRead, WireSegment } from "./v2_segment.js";
import {
    stringIndexContent,
    stringIndexPayload,
    UnknownCode,
    unknownCode,
    type StringIndexBinding,
} from "./v2_typed_judge.js";
import type { HeldKey } from "./v2_signature.js";
import { lastFrameType, STRING_INDEX } from "./v2_frame.js";

const MASK = (1n << 64n) - 1n;
const EXCLUSION_ATTESTED = 2n;
const WINDOW = 16;
const WINDOW_GRAMS = 11;
const CHUNK = 8n;
const BLOB = 9n;
const PACK = 13n;
const LAST_KNOWN_FRAME = 26n;

function mix(
    value: bigint,
    a: bigint,
    b: bigint,
    c: bigint,
    m: bigint,
    n: bigint,
): bigint {
    let x = ((value ^ (value >> a)) * m) & MASK;
    x = ((x ^ (x >> b)) * n) & MASK;
    return x ^ (x >> c);
}

function rank(key: bigint): bigint {
    return mix(key, 30n, 27n, 31n, 0xbf58476d1ce4e5b9n, 0x94d049bb133111ebn);
}

function gram(data: Uint8Array, start: number, size: number): bigint {
    let value = 0n;
    for (let index = 0; index < size; index++) {
        value = (value << 8n) | BigInt(data[start + index]);
    }
    return (BigInt(size) << 48n) | value;
}

/**
 * The distinct P5-23e keys of `data` in ascending order: the overlapping three-byte grams and, for
 * each complete 16-byte window, the least of its eleven six-byte grams by `(rank, key)`.
 */
export function unitKeys(data: Uint8Array): bigint[] {
    const keys = new Set<bigint>();
    for (let index = 0; index + 3 <= data.length; index++) {
        keys.add(gram(data, index, 3));
    }
    if (data.length >= WINDOW) {
        const ranked: { rank: bigint; key: bigint }[] = [];
        for (let index = 0; index + 6 <= data.length; index++) {
            const key = gram(data, index, 6);
            ranked.push({ rank: rank(key), key });
        }
        for (let index = 0; index + WINDOW <= data.length; index++) {
            let least = ranked[index];
            for (let step = 1; step < WINDOW_GRAMS; step++) {
                const next = ranked[index + step];
                if (
                    next.rank < least.rank ||
                    (next.rank === least.rank && next.key < least.key)
                ) {
                    least = next;
                }
            }
            keys.add(least.key);
        }
    }
    return [...keys].sort((left, right) =>
        left < right ? -1 : left > right ? 1 : 0,
    );
}

/** The number of filter tests that a literal of `length` bytes needs (P7 section 3.9b). */
export function probeCount(length: number): number {
    return Math.max(0, length - 2) + Math.max(0, length - 15);
}

/** A `binary_fuse16_w11` filter over the keys of one unit (P5-23d). */
export class UnitFilter {
    constructor(
        readonly seed: bigint,
        readonly segmentLength: number,
        readonly segmentCount: number,
        readonly fingerprints: Uint8Array,
    ) {}

    /** Tests one key with the P5-23d lookup. */
    contains(key: bigint): boolean {
        const length = BigInt(this.segmentLength);
        const h = mix(
            (key + this.seed) & MASK,
            33n,
            33n,
            33n,
            0xff51afd7ed558ccdn,
            0xc4ceb9fe1a85ec53n,
        );
        const i = (h * BigInt(this.segmentCount) * length) >> 64n;
        const j = (i + length) ^ ((h >> 18n) & (length - 1n));
        const k = (i + 2n * length) ^ (h & (length - 1n));
        const slot = (index: bigint): number => {
            const at = Number(2n * index);
            return this.fingerprints[at] | (this.fingerprints[at + 1] << 8);
        };
        return (
            (slot(i) ^ slot(j) ^ slot(k)) === Number((h ^ (h >> 32n)) & 0xffffn)
        );
    }
}

/** The verdict of the comparison of an index with its target (P5-23f). */
export type Verdict = "verified" | "unverified" | "contradicted";

/** One admitted index with the verdict of its comparison. */
export interface StringIndex {
    /** The position of the index frame in its segment. */
    position: number;
    /** The number of ordinary frames before the index frame. */
    ordinary: number;
    identifier: Uint8Array;
    content: StringIndexBinding;
    filter: UnitFilter;
    status: Verdict;
}

/** A finding that the admission of a `string_index` frame gives. */
export interface StringIndexFinding {
    position: number;
    code:
        "index_claim_failed" | "malformed_value" | "unknown_enumeration_value";
    reason: "string_index" | "unknown_frame_type" | HeaderReason;
    /** The frame type that an unknown code makes unknown. */
    subject?: { kind: "frame_type"; code: bigint };
}

/** The string indexes of one segment and their findings, in frame order. */
export interface SegmentStringIndexes {
    indexes: StringIndex[];
    findings: StringIndexFinding[];
}

interface Unit {
    digest: Uint8Array;
    kind: bigint;
    body: Uint8Array;
}

/** The retained occurrence of an ordinary frame: its type and the units it holds. */
interface Occurrence {
    frameType: bigint;
    /** The unit of a chunk or blob frame, the members of a pack, or none when undecoded. */
    unit: Unit | Unit[] | undefined;
    /** Whether the frame stands after a lost item, so that its ordinary position is unknown. */
    afterLost: boolean;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/** The unit of a chunk or blob frame, or of the members of a pack, once its payload is verified. */
function unitsOf(
    frameType: bigint,
    content: Uint8Array,
    decoded: Uint8Array,
): Unit | Unit[] | undefined {
    try {
        if (frameType === CHUNK || frameType === BLOB) {
            const reader = new Decoder(content, 0);
            reader.record(frameType === CHUNK ? 1 : 2);
            const digest = reader.byteString(32);
            if (frameType === BLOB) reader.option((media) => media.text());
            return { digest, kind: frameType, body: decoded };
        }
        if (frameType === PACK) {
            const { members, bodies } = decodePack(content, decoded);
            return members.map(({ record }, index) => ({
                digest: Uint8Array.from(Buffer.from(record.digest, "hex")),
                kind: BigInt(record.kind),
                body: bodies[index],
            }));
        }
    } catch (error) {
        if (error instanceof HeaderError || error instanceof RdfProjectionError)
            return undefined;
        throw error;
    }
    return undefined;
}

function compareOrder(
    left: readonly [bigint, bigint],
    right: readonly [bigint, bigint],
): number {
    if (left[0] !== right[0]) return left[0] < right[0] ? -1 : 1;
    if (left[1] !== right[1]) return left[1] < right[1] ? -1 : 1;
    return 0;
}

/** The P5-23f comparison of one admitted index with the occurrence that it names. */
function compare(
    binding: StringIndexBinding,
    filter: UnitFilter,
    occurrences: readonly Occurrence[],
    lost: boolean,
): Verdict {
    // A lost frame may have held a target that the frames read do not reach (P5-23f).
    if (binding.targetPosition >= BigInt(occurrences.length))
        return lost ? "unverified" : "contradicted";
    const occurrence = occurrences[Number(binding.targetPosition)];
    const kind = occurrence.frameType;
    if (occurrence.afterLost || kind === 0n || kind > LAST_KNOWN_FRAME) {
        return "unverified";
    }
    if (kind === CHUNK || kind === BLOB) {
        if (binding.member !== undefined) return "contradicted";
    } else if (kind !== PACK || binding.member === undefined) {
        return "contradicted";
    }
    const unit = occurrence.unit;
    if (unit === undefined) return "unverified";
    let member: Unit;
    if (Array.isArray(unit)) {
        if (binding.member === undefined) return "unverified";
        if (binding.member >= BigInt(unit.length)) return "contradicted";
        member = unit[Number(binding.member)];
    } else {
        member = unit;
    }
    if (member.kind !== CHUNK && member.kind !== BLOB) return "contradicted";
    const body = member.body;
    if (!sameBytes(contextHash("gts2 unit", body), member.digest)) {
        return "unverified";
    }
    if (
        binding.algorithm !== 1n ||
        !sameBytes(binding.digest, member.digest) ||
        binding.length !== BigInt(body.length)
    ) {
        return "contradicted";
    }
    return unitKeys(body).every((key) => filter.contains(key))
        ? "verified"
        : "contradicted";
}

/**
 * Admits the string indexes of `segment` and compares each with its target as the frames arrive
 * (P5-23f, R19). Every ordinary occurrence is retained by reference as it arrives, so a comparison
 * needs no second read of the target. A segment read at a registry version below 3 has none.
 *
 * `headerVersion` is the registry version of the segment's header and `readerVersion` that of the
 * reader; an unknown code of a header above the reader's is the unknown frame type of P1 section 2.7.
 */
export function readStringIndexes(
    segment: WireSegment,
    headerVersion: bigint,
    readerVersion: bigint,
): SegmentStringIndexes {
    const result: SegmentStringIndexes = { indexes: [], findings: [] };
    if (headerVersion < 3n || readerVersion < 3n) return result;
    // The first lost item: an opaque item that is not a frame, or a damaged region (P3 2.8).
    const lostAt = segment.items.findIndex(
        ({ kind }) =>
            kind === "malformed" ||
            kind === "unknown" ||
            kind === "damaged_region",
    );
    const lostBefore = (position: number): boolean =>
        lostAt >= 0 && position > lostAt;
    const occurrences: Occurrence[] = [];
    let stopped = false;
    let last: readonly [bigint, bigint] | undefined;
    for (const frame of segment.frames) {
        const envelope =
            "frame" in frame.envelope ? frame.envelope.frame : undefined;
        const decoded =
            envelope !== undefined &&
            frame.link.state !== "broken" &&
            frame.payload.state.kind === "verified"
                ? frame.payload.state.decoded
                : undefined;
        if (
            frame.frameType === STRING_INDEX &&
            envelope !== undefined &&
            decoded !== undefined &&
            !stopped
        ) {
            try {
                const binding = stringIndexContent(envelope.content);
                const fields = stringIndexPayload(decoded);
                const order: readonly [bigint, bigint] = [
                    binding.targetPosition,
                    binding.member ?? -1n,
                ];
                if (last !== undefined && compareOrder(order, last) <= 0) {
                    throw new HeaderError("unordered_or_repeated", 0);
                }
                last = order;
                const filter = new UnitFilter(
                    fields.seed,
                    fields.segmentLength,
                    fields.segmentCount,
                    fields.fingerprints,
                );
                const status = compare(
                    binding,
                    filter,
                    occurrences,
                    lostBefore(frame.position),
                );
                result.indexes.push({
                    position: frame.position,
                    ordinary: occurrences.length,
                    identifier: frame.link.effectiveIdentifier as Uint8Array,
                    content: binding,
                    filter,
                    status,
                });
                if (status === "contradicted") {
                    result.findings.push({
                        position: frame.position,
                        code: "index_claim_failed",
                        reason: "string_index",
                    });
                }
            } catch (error) {
                if (error instanceof HeaderError) {
                    result.findings.push({
                        position: frame.position,
                        code: "malformed_value",
                        reason: error.reason,
                    });
                } else if (error instanceof UnknownCode) {
                    const failure = unknownCode(
                        error,
                        headerVersion,
                        readerVersion,
                    );
                    result.findings.push(
                        failure === undefined
                            ? {
                                  position: frame.position,
                                  code: "unknown_enumeration_value",
                                  reason: "unknown_frame_type",
                                  subject: {
                                      kind: "frame_type",
                                      code: STRING_INDEX,
                                  },
                              }
                            : {
                                  position: frame.position,
                                  code: "malformed_value",
                                  reason: failure.reason,
                              },
                    );
                } else {
                    throw error;
                }
            }
        }
        // A critical frame of a type that the reader does not know stops the fold (P1 section 2.7).
        if (
            envelope?.critical === true &&
            frame.frameType !== undefined &&
            frame.frameType > lastFrameType(readerVersion)
        ) {
            stopped = true;
        }
        if (
            !frame.transparent &&
            frame.link.effectiveIdentifier !== undefined
        ) {
            occurrences.push({
                afterLost: lostBefore(frame.position),
                frameType: frame.frameType ?? 0n,
                unit:
                    envelope !== undefined &&
                    decoded !== undefined &&
                    !stopped &&
                    frame.frameType !== undefined
                        ? unitsOf(frame.frameType, envelope.content, decoded)
                        : undefined,
            });
        }
    }
    return result;
}

/** The decision of a probe (P7 section 3.9b). */
export type Decision = "exclude" | "possible" | "unknown";

/**
 * Decides one literal against a verified index (P7 section 3.9b rules 1 to 4). `signer` is the key
 * identifier of the first qualifying signature, if any. Returns the decision and whether the
 * index identifier is reported.
 */
export function probeStringIndex(
    index: StringIndex,
    literal: Uint8Array,
    probeLimit: bigint,
    literalLimit: bigint,
    signer: Uint8Array | undefined,
): { decision: Decision; reported: boolean } {
    const count = literal.length;
    if (
        index.status !== "verified" ||
        count < 3 ||
        BigInt(count) > literalLimit ||
        probeLimit < 0n ||
        probeLimit > UINT_MAX ||
        probeLimit < BigInt(probeCount(count))
    ) {
        return { decision: "unknown", reported: false };
    }
    if (unitKeys(literal).every((key) => index.filter.contains(key))) {
        return { decision: "possible", reported: true };
    }
    if (index.content.law === EXCLUSION_ATTESTED && signer !== undefined) {
        return { decision: "exclude", reported: true };
    }
    return { decision: "unknown", reported: true };
}

/** The current inputs of a probe: they must be those of the retained read. */
export interface ProbeInputs {
    capacity: ReadCapacity;
    readerVersion: bigint;
    trustedKeys: readonly Uint8Array[];
    heldKeys: readonly HeldKey[];
}

/**
 * The evidence of a retained read (P7 section 3.9b): the immutable bytes, the inputs that produced
 * the read and the read itself. A probe uses it only with exactly those inputs.
 */
export interface StringIndexEvidence {
    data: Uint8Array;
    inputs: ProbeInputs;
    wire: WireRead;
}

/** The target of a probe: `[target_position, member, [algorithm, digest], length]`. */
export interface StringIndexTarget {
    position: bigint;
    member: bigint | undefined;
    algorithm: bigint;
    digest: Uint8Array;
    length: bigint;
}

/** The plan of a probe: its decision, the index that decided it and the signer that attested. */
export interface StringIndexPlan {
    decision: Decision;
    target: StringIndexTarget;
    index: Uint8Array | undefined;
    signer: Uint8Array | undefined;
}

function sameList<T>(
    left: readonly T[],
    right: readonly T[],
    same: (a: T, b: T) => boolean,
): boolean {
    return (
        left.length === right.length &&
        left.every((item, index) => same(item, right[index]))
    );
}

function sameHeld(left: HeldKey, right: HeldKey): boolean {
    return (
        left.algorithm === right.algorithm &&
        sameBytes(left.keyId, right.keyId) &&
        sameBytes(left.publicKey, right.publicKey)
    );
}

function sameCapacity(left: ReadCapacity, right: ReadCapacity): boolean {
    return (
        left.storedBytesPerFrame === right.storedBytesPerFrame &&
        left.decodedBytesPerFrame === right.decodedBytesPerFrame &&
        left.decodedBytesPerRead === right.decodedBytesPerRead &&
        left.itemsPerRead === right.itemsPerRead
    );
}

/**
 * Probes one occurrence with retained evidence (P7 section 3.9b). `data` and `inputs` must be
 * exactly those of the evidence; otherwise the plan is `unknown` with no identifier. No target
 * body is read, no signature is checked and no key outside the evidence is used.
 */
export function selectStringIndex(
    data: Uint8Array,
    evidence: StringIndexEvidence | undefined,
    segment: number,
    target: StringIndexTarget,
    literal: Uint8Array,
    probeLimit: bigint,
    inputs: ProbeInputs,
): StringIndexPlan {
    const unknown: StringIndexPlan = {
        decision: "unknown",
        target,
        index: undefined,
        signer: undefined,
    };
    if (
        evidence === undefined ||
        !Number.isSafeInteger(segment) ||
        segment < 0 ||
        segment >= evidence.wire.segments.length ||
        evidence.inputs.readerVersion < 3n ||
        evidence.inputs.readerVersion !== inputs.readerVersion ||
        !sameBytes(data, evidence.data) ||
        !sameCapacity(inputs.capacity, evidence.inputs.capacity) ||
        !sameList(inputs.trustedKeys, evidence.inputs.trustedKeys, sameBytes) ||
        !sameList(inputs.heldKeys, evidence.inputs.heldKeys, sameHeld)
    ) {
        return unknown;
    }
    for (const index of evidence.wire.segments[segment].stringIndexes.indexes) {
        if (
            index.content.targetPosition !== target.position ||
            index.content.member !== target.member
        ) {
            continue;
        }
        if (
            index.content.algorithm !== target.algorithm ||
            !sameBytes(index.content.digest, target.digest) ||
            index.content.length !== target.length
        ) {
            return unknown;
        }
        let signer: Uint8Array | undefined;
        for (const frame of evidence.wire.segments[segment].frames) {
            signer = frame.signatures.find(
                (signature) =>
                    signature.authenticated &&
                    signature.coverageFirst === 0n &&
                    signature.coverageEnd > BigInt(index.ordinary),
            )?.keyId;
            if (signer !== undefined) break;
        }
        const { decision, reported } = probeStringIndex(
            index,
            literal,
            probeLimit,
            inputs.capacity.decodedBytesPerFrame,
            signer,
        );
        return {
            decision,
            target,
            index: reported ? index.identifier : undefined,
            signer: decision === "exclude" ? signer : undefined,
        };
    }
    return unknown;
}
