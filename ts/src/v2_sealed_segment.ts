// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealed frames of one segment of registry version 2 or later (P8 sections 4.3, 7.2 and 9.4): the
//! key table built from the `keys` frames, the resolution of each key entry, and the opening of
//! each sealed frame by the steps of P8 7.2, in file order, under the work budget of P7 2.2.
//!
//! The segment's frames are read by `readWire` (P1). This module judges only what P8 adds: its
//! findings, its opaque reasons and its opened inner frames. The fold of an inner frame is the
//! fold of its type, which is not part of this module.

import {
    PRIMITIVE,
    STAGE,
    primitiveCharge,
    type WorkBudget,
} from "./v2_budget.js";
import { judgeBlobFrame, PACK_FRAME } from "./v2_blobs.js";
import { FoldStop } from "./v2_content.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import { snapshotPayload } from "./v2_admission.js";
import { Decoder, HeaderError } from "./v2_decoder.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";
import {
    judgeKeysFrame,
    resolveSegmentKey,
    type KeyTableEntry,
    type SealFinding,
    type ValidatedSealing,
} from "./v2_keys.js";
import { contextHash } from "./v2_integrity.js";
import { SNAPSHOT, type Frame } from "./v2_frame.js";
import { NESTING_LIMIT } from "./v2_framing.js";
import { nestingState, type PayloadState } from "./v2_payload.js";
import {
    checkInnerPayload,
    decodeSealedContent,
    INNER_SEALED_MEMBERS,
    INNER_SNAPSHOT,
    judgeMemberIndex,
    MAX_FAILED_OPENINGS,
    MAX_SEALED_PAYLOAD,
    MIN_SEALED_PAYLOAD,
    openSealed,
    parsePackDirectory,
    parseSealedInner,
    type MemberEntry,
} from "./v2_sealed.js";
import {
    judgeMemberLayout,
    type MemberPassOutcome,
} from "./v2_sealed_members.js";

/** The frame type of a `keys` frame (P8 3.1). */
const KEYS_FRAME = 17n;
/** The frame type of a `sealed` frame (P8 3.1). */
const SEALED_FRAME = 18n;
/** First registry assigning keys and sealed frames (P8 3.1). */
const FIRST_SEALED_REGISTRY = 2n;
/** The inner type of a pack (P8 3.2). */
const PACK_INNER = 9n;

/** The opaque reasons that a sealed frame's opening gives (P8 7.2, P2 opaque reasons). */
export type SealOpaqueReason =
    | "malformed"
    | "chain_break"
    | "damaged"
    | "unsupported_critical"
    | "unknown_codec"
    | "exceeds_capacity"
    | "missing_key"
    | "stopped";

/** The fold state of a sealed frame after its opening (P8 7.2). */
export type SealFold =
    { state: "folded" } | { state: "opaque"; reason: SealOpaqueReason };

/** The inner frame of an opened sealed frame, as its fold sees it (P8 6.7). */
export interface InnerFrame {
    innerType: bigint;
    /** The frame type the inner type names: `external` is 12 and `pack` is 13 (P8 3.2). */
    frameType: bigint;
    content: Uint8Array;
    decodedLength: bigint;
    payloadDigest: Uint8Array;
    decoded: Uint8Array;
    /** The state of the inner payload as a clear frame has it: verified, or refused for depth. */
    state: PayloadState;
    /** For a `sealed_members` frame, its entries in the order of P8 8.3. */
    members?: MemberEntry[];
}

/** The result of the opening of one sealed frame. */
export interface SealedFrameOutcome extends MemberPassOutcome {
    position: number;
    fold: SealFold;
    /** The payload state the opening leaves the frame with, when the opening changed it (P8 7.2). */
    payload?: "verified" | "damaged" | "unchecked";
    /**
     * The inner frame, when the frame opened and passed steps 8 and 9 (P8 6.7). A payload refused
     * for depth leaves the frame opaque with no finding here: the fold of the segment settles the
     * refusal as it does for a clear frame, and its reader reports it.
     */
    inner?: InnerFrame;
}

/** The outcome of one `keys` frame: whether the table applies it (P8 4.3, P8-13). */
export interface KeysFrameOutcome {
    position: number;
    applied: boolean;
    /** The reason that refused the frame, when it does not apply (P8-59 and P8-6). */
    reason?: string;
}

/** What the sealed frames of one segment give to the fold of the read. */
export interface SealedSegmentResult {
    /** The outcome of every sealed frame of the segment, in position order. */
    frames: SealedFrameOutcome[];
    /** The outcome of every `keys` frame of the segment, in position order. */
    keys: KeysFrameOutcome[];
    /** The positions of the `keys` frames that the table applies (P8 4.3). */
    appliedKeys: number[];
    /** The findings of P8 3.4 and of steps 2 to 10 of P8 7.2, in the order they were produced. */
    findings: SealFinding[];
    /** The sealed frames that are not folded: the count of `unopened_sealed` (P7 1.4). */
    unopened: number;
}

/** The state that a read shares across its segments (P8-37). */
export interface SealedReadState {
    /** The failed openings per segment key, keyed by the key in hex. */
    failedOpenings: Map<string, number>;
}

/** The inputs of the opening of one segment. */
export interface SealedSegmentInput {
    segment: WireSegment;
    sealing: ValidatedSealing;
    budget: WorkBudget;
    read: SealedReadState;
    /** The decoded bytes per frame of the reader's capacity (P1 5.4, step 1). */
    decodedLimit: bigint;
    /** The registry version that the reader implements. */
    readerRegistry: bigint;
    /** The decoded bytes per read of the reader's capacity (P1 5.4, step 1). */
    decodedTotalLimit: bigint;
    /** The decoded length of the inner payloads charged so far in the read, in item order (P7-44). */
    innerDecoded: { total: bigint };
}

/** The outcome of a sealed frame's opening before the member pass has set its state. */
type FrameResult = Omit<SealedFrameOutcome, keyof MemberPassOutcome>;

type PayloadOutcome = "verified" | "damaged" | "unchecked";

function hex(bytes: Uint8Array): string {
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
        "",
    );
}

function envelopeOf(frame: WireFrame) {
    return "frame" in frame.envelope ? frame.envelope.frame : undefined;
}

/**
 * The payload check of a sealed frame (P8 7.2 step 1): the stored bytes are `C`, compared with
 * `decoded_length` and `payload_digest` whatever the storage field holds, since no codec is run.
 * Returns the damage reason, or `undefined` when the payload is consistent.
 */
function sealedPayloadDamage(
    envelope: Frame,
): "decoded_length" | "payload_digest" | undefined {
    if (BigInt(envelope.storedPayload.length) !== envelope.decodedLength) {
        return "decoded_length";
    }
    const digest = contextHash("gts2 payload", envelope.storedPayload);
    const same =
        digest.length === envelope.payloadDigest.length &&
        digest.every((byte, index) => byte === envelope.payloadDigest[index]);
    return same ? undefined : "payload_digest";
}

/**
 * The key index of a sealed frame, read from its content record whatever its other fields, link,
 * payload or outcome (P8 4.3), or `undefined` when it cannot be read.
 */
function keyIndexOf(frame: WireFrame): bigint | undefined {
    if (frame.frameType !== SEALED_FRAME) return undefined;
    try {
        const content = new Decoder(frame.content, 0);
        return content.head(4) === 0n ? undefined : content.uint();
    } catch (error) {
        if (error instanceof HeaderError) return undefined;
        throw error;
    }
}

/**
 * Opens the sealed frames of one segment of registry version 2 or later and applies its `keys` frames
 * (P8 4.3, 7.2, 9.4).
 *
 * A registry 1 segment, and a segment whose opener cannot be read, has no
 * sealed frame judged here. The debits of P7 2.2 are made in the order of the frames: the
 * resolution of a key entry (tag 1) before the first opening under it, and each opening (tag 2)
 * at step 6, after steps 1 to 5 pass.
 *
 * @throws BudgetExhausted when a debit exceeds the cryptographic credit (P7 2.2).
 * @throws ReadCancelled when the caller's signal is observed at a debit.
 */
export function openSealedSegment(
    input: SealedSegmentInput,
): SealedSegmentResult {
    const { segment, budget } = input;
    const opener = segment.opener;
    if (
        opener.kind !== "header" ||
        opener.identifier === undefined ||
        opener.header.registryVersion < FIRST_SEALED_REGISTRY
    ) {
        return {
            frames: [],
            keys: [],
            appliedKeys: [],
            findings: [],
            unopened: 0,
        };
    }
    const newer = opener.header.registryVersion > input.readerRegistry;
    const header = opener.identifier;
    const findings: SealFinding[] = [];
    const outcomes: SealedFrameOutcome[] = [];
    const keys: KeysFrameOutcome[] = [];
    const appliedKeys: number[] = [];
    const table: KeyTableEntry[] = [];
    const resolved = new Map<bigint, Uint8Array | undefined>();
    const sealedBefore = new Set<bigint>();
    const byPosition = new Map(segment.frames.map((f) => [f.position, f]));
    const spanOf = (position: number): { offset: number; length: number } => {
        const item = segment.items[position];
        return { offset: item.offset, length: item.end - item.offset };
    };

    // The first sealed frame under each key index and how many there are (P8 4.3, 9.4).
    const under = new Map<bigint, { first: number; count: bigint }>();
    for (const frame of segment.frames) {
        const index = keyIndexOf(frame);
        if (index === undefined) continue;
        const known = under.get(index);
        if (known === undefined) {
            under.set(index, { first: frame.position, count: 1n });
        } else {
            known.count++;
        }
    }

    /** The segment key of a key entry, resolved once for the read (P8 9.4). */
    const resolve = (index: bigint): Uint8Array | undefined => {
        if (resolved.has(index)) return resolved.get(index);
        const resolution = resolveSegmentKey(
            table[Number(index)],
            header,
            input.sealing,
            budget,
        );
        const first = under.get(index);
        if (first !== undefined) {
            for (let n = 0; n < resolution.unwrapFailures; n++) {
                findings.push({ code: "unwrap_failed", position: first.first });
            }
            if (resolution.tag === "conflict") {
                findings.push({ code: "key_conflict", position: first.first });
            } else if (resolution.tag === "not_held") {
                findings.push({
                    code: "segment_key_not_held",
                    position: first.first,
                    count: first.count,
                });
            }
        }
        const key =
            resolution.tag === "key" ? resolution.segmentKey : undefined;
        resolved.set(index, key);
        return key;
    };

    /** The key index of the next item that is not a transparent frame, if it is a sealed frame. */
    const nextSealedKeyIndex = (position: number): bigint | undefined => {
        for (let next = position + 1; next < segment.items.length; next++) {
            if (segment.items[next].kind !== "frame") return undefined;
            const frame = byPosition.get(next);
            if (frame === undefined) return undefined;
            if (frame.transparent) continue;
            return keyIndexOf(frame);
        }
        return undefined;
    };

    let ordinal = 0n;
    const fold = new FoldStop(
        opener.header.registryVersion,
        input.readerRegistry,
    );
    for (const frame of segment.frames) {
        const thisOrdinal = ordinal;
        if (
            !frame.transparent &&
            frame.link.effectiveIdentifier !== undefined
        ) {
            ordinal++;
        }
        const envelope = envelopeOf(frame);
        if (frame.frameType === KEYS_FRAME) {
            // A frame after a stop is not judged (P7 R11).
            if (fold.stopped) continue;
            if (
                envelope === undefined ||
                frame.link.state === "broken" ||
                frame.payload.state.kind !== "verified"
            ) {
                keys.push({ position: frame.position, applied: false });
                continue;
            }
            const judged = judgeKeysFrame({
                position: frame.position,
                storedPlain: envelope.storage.kind === "plain",
                content: envelope.content,
                payload: frame.payload.state.decoded,
                newer,
                tableKeyIds: table.map((entry) => entry.keyId),
                sealedBefore,
                nextSealedKeyIndex: nextSealedKeyIndex(frame.position),
            });
            if (judged.tag === "refused") {
                findings.push({
                    code: "malformed_value",
                    reason: judged.reason,
                    position: frame.position,
                    ...spanOf(frame.position),
                });
                keys.push({
                    position: frame.position,
                    applied: false,
                    reason: judged.reason,
                });
                continue;
            }
            findings.push(
                ...judged.findings.map((finding) => ({
                    ...finding,
                    ...spanOf(finding.position),
                })),
            );
            table.push(judged.entry);
            appliedKeys.push(frame.position);
            keys.push({ position: frame.position, applied: true });
            continue;
        }
        if (frame.frameType !== SEALED_FRAME) {
            fold.observe({
                frameType: frame.frameType,
                critical: frame.critical === true,
                broken: frame.link.state === "broken",
                content: frame.content,
                state: frame.payload.state,
            });
            continue;
        }
        // A sealed frame after a stop of the fold, by a clear or an inner frame, stays unopened (P8-33).
        if (fold.stopped) {
            outcomes.push({
                position: frame.position,
                fold: { state: "opaque", reason: "stopped" },
                resolved: false,
            });
            continue;
        }

        const state: MemberPassOutcome = { resolved: false };
        const outcome = openFrame({
            frame,
            ordinal: thisOrdinal,
            table,
            registryVersion: opener.header.registryVersion,
            header,
            input,
            resolve,
            findings,
            state,
        });
        outcomes.push({ ...outcome, ...state });
        if (
            outcome.fold.state === "opaque" &&
            outcome.fold.reason === "unsupported_critical"
        ) {
            fold.stopped = true;
        }
        if (outcome.inner !== undefined) {
            fold.observe({
                frameType: outcome.inner.frameType,
                critical: true,
                broken: false,
                content: outcome.inner.content,
                state: outcome.inner.state,
            });
        }
        const index = keyIndexOf(frame);
        if (index !== undefined) sealedBefore.add(index);
    }
    // P8-62, P8-44 and P8-45: the member index of the segment, judged once every frame is opened.
    const layout = judgeMemberLayout({
        frames: segment.frames,
        outcomes: new Map(outcomes.map((o) => [o.position, o])),
        keyIndexOf,
        spanOf,
    });
    findings.push(...layout.findings);
    for (const position of layout.broken) {
        const outcome = outcomes.find((o) => o.position === position);
        if (outcome === undefined) continue;
        outcome.fold = { state: "opaque", reason: "malformed" };
        delete outcome.inner;
    }
    const unopened = outcomes.filter((o) => o.fold.state !== "folded").length;
    return { frames: outcomes, keys, appliedKeys, findings, unopened };
}

interface OpenFrameArgs {
    frame: WireFrame;
    /** The frame's own ordinal, which its clear content must state (P8-21). */
    ordinal: bigint;
    table: KeyTableEntry[];
    registryVersion: bigint;
    header: Uint8Array;
    input: SealedSegmentInput;
    resolve: (index: bigint) => Uint8Array | undefined;
    findings: SealFinding[];
    /** The opening state that the member pass reads (P8 6.7, 8.3); this function sets it. */
    state: MemberPassOutcome;
}

/**
 * Runs steps 1 to 10 of P8 7.2 for one sealed frame. Each finding carries the frame's position
 * and its item's offset and length (P8 3.4). A frame that ends at step 6 or 7 is a failed
 * opening under its segment key (P8-37).
 */
function openFrame(args: OpenFrameArgs): FrameResult {
    const { frame, findings } = args;
    const position = frame.position;
    const item = args.input.segment.items[position];
    const span = { offset: item.offset, length: item.end - item.offset };
    const opaque = (
        reason: SealOpaqueReason,
        payload?: PayloadOutcome,
    ): FrameResult => ({
        position,
        fold: { state: "opaque", reason },
        ...(payload === undefined ? {} : { payload }),
    });
    const malformed = (reason: string): FrameResult => {
        findings.push({
            code: "malformed_value",
            reason,
            position,
            ...span,
        });
        return opaque("malformed");
    };

    // Step 1: the container checks, which need no key (P8 7.2 step 1). A frame whose link is
    // broken is not judged further; a payload that fails is damaged_frame, the end of the
    // procedure.
    const envelope = envelopeOf(frame);
    if (frame.transparent || envelope === undefined) return opaque("malformed");
    if (frame.link.state === "broken") return opaque("chain_break");
    if (frame.payload.state.kind === "unchecked") {
        return opaque("exceeds_capacity", "unchecked");
    }
    const damage = sealedPayloadDamage(envelope);
    if (damage !== undefined) {
        findings.push({
            code: "damaged_frame",
            reason: damage,
            position,
            ...span,
        });
        return opaque("damaged", "damaged");
    }

    // Step 2: the clear content, P8-19 to P8-22 in order.
    const content = decodeSealedContent(envelope.content);
    if (content.tag === "malformed") return malformed(content.reason);
    if (envelope.storage.kind !== "plain") {
        return malformed("forbidden_combination");
    }
    const { keyIndex, ordinal } = content.content;
    if (keyIndex >= BigInt(args.table.length)) return malformed("out_of_range");
    if (ordinal !== args.ordinal) return malformed("sealed_ordinal");
    const ciphertext = envelope.storedPayload;
    if (
        ciphertext.length < MIN_SEALED_PAYLOAD ||
        ciphertext.length > MAX_SEALED_PAYLOAD
    ) {
        return malformed("out_of_range");
    }

    // Step 3: the key, resolved once for the read (P8 9.4).
    const segmentKey = args.resolve(keyIndex);
    if (segmentKey === undefined) return opaque("missing_key");
    const entry = args.table[Number(keyIndex)];

    // Step 4: the failed openings under the segment key (P8-37).
    const failures = args.input.read.failedOpenings;
    const keyHex = hex(segmentKey);
    if ((failures.get(keyHex) ?? 0) >= MAX_FAILED_OPENINGS) {
        findings.push({
            code: "exceeds_capacity",
            reason: "failed_openings",
            position,
            count: BigInt(MAX_FAILED_OPENINGS),
            ...span,
        });
        return opaque("exceeds_capacity");
    }

    // Steps 5 and 6: the opening is debited before the decryption (P7 tag 2).
    args.input.budget.debit(
        STAGE.sealedOpening,
        primitiveCharge(PRIMITIVE.opening, ciphertext.length),
    );
    const opened = openSealed({
        segmentKey,
        headerIdentifier: args.header,
        keyId: entry.keyId,
        context: entry.context,
        content: content.content,
        ciphertext,
    });
    if (opened.tag === "refused") {
        failures.set(keyHex, (failures.get(keyHex) ?? 0) + 1);
        findings.push({
            code: "seal_failed",
            reason: opened.reason,
            position,
            ...span,
        });
        return opaque("damaged", "damaged");
    }

    // Step 8: the inner record, its padding and its shape (P8-31 to P8-33).
    const parsed = parseSealedInner(
        opened.plaintext,
        args.registryVersion,
        args.input.readerRegistry,
    );
    if (parsed.tag === "nesting_depth") {
        // A depth refusal is judged only now that the cipher and the commitment have accepted the
        // frame, so it is no decryption oracle (P8 7.2 DEPTH); it counts no failed opening. In the
        // inner record it is the result of step 8, and steps 9 and 10 are not reached.
        findings.push({
            code: "exceeds_capacity",
            reason: "nesting_depth",
            position,
            count: BigInt(NESTING_LIMIT + 1),
            ...span,
        });
        return opaque("exceeds_capacity", "unchecked");
    }
    if (parsed.tag === "malformed") return malformed(parsed.reason);

    // Step 9: the inner payload (P1 5.4, steps 1, 5 and 7).
    const payload = checkInnerPayload(parsed.record, args.input.decodedLimit, {
        before: (args.frame.decodedTotal ?? 0n) + args.input.innerDecoded.total,
        limit: args.input.decodedTotalLimit,
    });
    if (payload.tag !== "exceeds_capacity") {
        args.input.innerDecoded.total += parsed.record.decodedLength;
    }
    if (payload.tag !== "verified") {
        return reportPayload(payload, position, findings, span, opaque);
    }
    args.state.resolved = true;
    args.state.innerType = parsed.record.innerType;

    // An inner type this reader does not hold is critical and gives no fold (P8-32, P8-33).
    if (parsed.tag === "unknown") {
        findings.push({
            code: "unsupported_critical",
            position,
            ...span,
            subject: { kind: "frame_type", code: SEALED_FRAME },
        });
        return opaque("unsupported_critical", "verified");
    }

    // Step 10: the rules of the inner type that its fold judges. The inner payload is refused for
    // depth as the payload of a clear frame of that type is (P8 7.2 DEPTH, P1 section 6.3a). No
    // clear frame carries `sealed_members`, whose grammar fails before any item at the bound.
    const frameType = innerFrameType(parsed.record.innerType);
    const inner: InnerFrame = {
        innerType: parsed.record.innerType,
        frameType,
        content: parsed.record.content,
        decodedLength: parsed.record.decodedLength,
        payloadDigest: parsed.record.payloadDigest,
        decoded: payload.decoded,
        state:
            parsed.record.innerType === INNER_SEALED_MEMBERS
                ? { kind: "verified", decoded: payload.decoded }
                : nestingState(
                      frameType,
                      payload.decoded,
                      args.input.readerRegistry,
                      {
                          content: parsed.record.content,
                          registryVersion: args.registryVersion,
                      },
                  ),
    };
    if (inner.state.kind === "unchecked") {
        return { ...opaque("exceeds_capacity", "unchecked"), inner };
    }
    if (parsed.record.innerType === INNER_SNAPSHOT) {
        try {
            snapshotPayload(payload.decoded);
        } catch (error) {
            if (!(error instanceof HeaderError)) throw error;
            findings.push({
                code: "malformed_value",
                reason: error.reason,
                position,
                ...span,
            });
            return opaque("malformed", "verified");
        }
    }
    return foldInner(inner, position, args.ordinal, findings, span, args.state);
}

/** The findings and the state of a step 9 that does not verify, in the reasons of P1. */
function reportPayload(
    payload: Exclude<ReturnType<typeof checkInnerPayload>, { tag: "verified" }>,
    position: number,
    findings: SealFinding[],
    span: { offset: number; length: number },
    opaque: (reason: SealOpaqueReason, payload?: PayloadOutcome) => FrameResult,
): FrameResult {
    switch (payload.tag) {
        case "exceeds_capacity":
            findings.push({
                code: "exceeds_capacity",
                reason: payload.reason,
                position,
                count: payload.count,
                ...span,
            });
            return opaque("exceeds_capacity", "unchecked");
        case "unknown_codec":
            findings.push({
                code: "unknown_enumeration_value",
                reason: "unknown_codec",
                position,
                ...span,
            });
            return opaque("unknown_codec", "unchecked");
        case "codec_constraint":
            findings.push({
                code: "malformed_value",
                reason: "codec_constraint",
                position,
                ...span,
            });
            return opaque("malformed", "damaged");
        case "damaged":
            findings.push({
                code: "damaged_frame",
                reason: payload.reason,
                position,
                ...span,
            });
            return opaque("damaged", "damaged");
    }
}

/** The frame type that an inner type names: `external` is 12 and `pack` is 13 (P8 3.2). */
function innerFrameType(innerType: bigint): bigint {
    if (innerType === 8n) return 12n;
    if (innerType === PACK_INNER) return PACK_FRAME;
    if (innerType === INNER_SNAPSHOT) return SNAPSHOT;
    return innerType;
}

/**
 * Step 10 of P8 7.2 for an inner frame that passed steps 8 and 9: the inner type's own rules.
 * For `sealed_members` these are the grammar, count, first and order of P8-43; the other types'
 * fold rules are not judged here, and their inner frame is returned for the fold of its type.
 */
function foldInner(
    inner: InnerFrame,
    position: number,
    ordinal: bigint,
    findings: SealFinding[],
    span: { offset: number; length: number },
    state: MemberPassOutcome,
): FrameResult {
    const { content, decoded } = inner;
    if (inner.innerType === PACK_INNER) {
        const parsed = parsePackDirectory(decoded);
        if (parsed.tag === "malformed") {
            findings.push({
                code: "malformed_value",
                reason: parsed.reason,
                position,
                ...span,
            });
            return {
                position,
                fold: { state: "opaque", reason: "malformed" },
                payload: "verified",
            };
        }
        try {
            judgeBlobFrame(PACK_FRAME, content, decoded);
        } catch (error) {
            if (!(error instanceof RdfProjectionError)) throw error;
            findings.push({
                code: "malformed_value",
                reason: error.message,
                position,
                ...span,
            });
            return {
                position,
                fold: { state: "opaque", reason: "malformed" },
                payload: "verified",
            };
        }
        state.packMembers = parsed.members;
        return { position, fold: { state: "folded" }, inner };
    }
    if (inner.innerType === INNER_SEALED_MEMBERS) {
        const judged = judgeMemberIndex(content, decoded, ordinal);
        if (judged.tag === "malformed") {
            findings.push({
                code: "malformed_value",
                reason: judged.reason,
                position,
                ...span,
            });
            return {
                position,
                fold: { state: "opaque", reason: "malformed" },
                payload: "verified",
            };
        }
        state.memberIndex = { first: judged.first, entries: judged.entries };
        return {
            position,
            fold: { state: "folded" },
            inner: { ...inner, members: judged.entries },
        };
    }
    return { position, fold: { state: "folded" }, inner };
}
