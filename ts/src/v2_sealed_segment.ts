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
import { isBlobFrame, judgeBlobFrame, PACK_FRAME } from "./v2_blobs.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import { admissionFailures, snapshotPayload } from "./v2_admission.js";
import { idBaseDiffers, reservedAfter } from "./v2_content.js";
import { Decoder, HeaderError } from "./v2_decoder.js";
import {
    CBOR_PAYLOAD_TYPES,
    depthRefusal,
    NESTING_LIMIT,
} from "./v2_framing.js";
import {
    firstTypedFailure,
    SUPPRESSION,
    type TypedFailure,
} from "./v2_records.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";
import {
    judgeKeysFrame,
    resolveSegmentKey,
    type KeyTableEntry,
    type SealFinding,
    type ValidatedSealing,
} from "./v2_keys.js";
import { contextHash } from "./v2_integrity.js";
import { lastFrameType, SNAPSHOT, type Frame } from "./v2_frame.js";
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
    type InnerRecord,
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
const TERMS_FRAME = 1n;
/** First registry assigning keys and sealed frames (P8 3.1). */
const FIRST_SEALED_REGISTRY = 2n;
/** The step ITEMS of reading, which judges the flags of a type (P7 3.2, P8-6). */
export const ITEMS_STEP = 4;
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
    /** The typed failure that stands before an item of `decoded` deeper than the limit (P1 6.3a). */
    typedFailure: TypedFailure | undefined;
    /** For a `sealed_members` frame, its entries in the order of P8 8.3. */
    members?: MemberEntry[];
}

/** The result of the opening of one sealed frame. */
export interface SealedFrameOutcome extends MemberPassOutcome {
    position: number;
    fold: SealFold;
    /** The payload state the opening leaves the frame with, when the opening changed it (P8 7.2). */
    payload?: "verified" | "damaged" | "unchecked";
    /** The inner frame, when the frame opened and passed steps 8 and 9 (P8 6.7). */
    inner?: InnerFrame;
    /** The content of a `terms` inner frame refused for depth, whose runs still reserve (P3 2.1). */
    reserves?: Uint8Array;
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
    /** Whether the read is a forward read, which makes no member claim (P7 R19). */
    forward?: boolean;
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
 * The registry columns of P8-6: a `keys` frame is neither critical nor transparent, and a
 * `sealed` frame is critical and not transparent. Returns whether the frame's flags hold.
 */
function flagsOf(envelope: Frame, sealed: boolean): boolean {
    return sealed
        ? envelope.critical && !envelope.transparent
        : !envelope.critical && !envelope.transparent;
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
 * The key index of a sealed frame, read from its envelope alone (P8 4.3 and P8-61): the first field
 * of the content record, whatever the fields after it hold. `undefined` for a frame of another type
 * and for a content without an unsigned integer in that place.
 */
function keyIndexOf(frame: WireFrame): bigint | undefined {
    if (frame.frameType !== SEALED_FRAME) return undefined;
    const record = new Decoder(frame.content, 0);
    try {
        return record.head(4) === 0n ? undefined : record.uint();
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
    // The frame that stops the fold is found in item order, so no `keys` or `sealed` frame
    // after it is judged, applied or opened (P7 3.3, P8-33). Only a segment above the reader's
    // version holds a type or a value that stops it (P2-59, P2-62).
    let stopped = false;
    // The first id that no `terms` frame passed so far reserves (P3 2.1).
    let reserved = 0n;
    const admitted = newer
        ? admissionFailures(
              segment,
              opener.header.registryVersion,
              input.readerRegistry,
          )
        : undefined;
    const holdsLaterValue = (
        type: bigint,
        content: Uint8Array,
        payload: Uint8Array,
    ): boolean => {
        // An `id_base` other than the expected one comes before any value of the frame (P3-6).
        if (type === TERMS_FRAME && idBaseDiffers(content, reserved)) {
            return false;
        }
        if (isBlobFrame(type)) {
            try {
                judgeBlobFrame(type, content, payload);
                return false;
            } catch (error) {
                if (!(error instanceof RdfProjectionError)) throw error;
                return error.unknown;
            }
        }
        // A violation of the grammar stands at any version; a later value is a failure only for
        // a segment at the reader's version.
        const failureAt = (version: bigint) =>
            firstTypedFailure(
                type,
                payload,
                payload.length,
                content,
                version,
                input.readerRegistry,
            );
        return (
            failureAt(opener.header.registryVersion) === undefined &&
            failureAt(input.readerRegistry) !== undefined
        );
    };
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
            if (envelope === undefined || frame.link.state === "broken") {
                keys.push({ position: frame.position, applied: false });
                continue;
            }
            if (!flagsOf(envelope, false)) {
                findings.push({
                    code: "malformed_value",
                    reason: "forbidden_combination",
                    position: frame.position,
                    ...spanOf(frame.position),
                    step: ITEMS_STEP,
                });
                keys.push({
                    position: frame.position,
                    applied: false,
                    reason: "forbidden_combination",
                });
                continue;
            }
            // No key is admitted after the end of the fold (P7 R11).
            if (stopped) continue;
            if (frame.payload.state.kind !== "verified") {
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
            const type = frame.frameType;
            if (type === undefined) continue;
            if (!stopped && newer && frame.critical === true) {
                stopped =
                    type > lastFrameType(input.readerRegistry) ||
                    (envelope !== undefined &&
                        frame.link.state !== "broken" &&
                        frame.payload.state.kind === "verified" &&
                        (admitted?.get(frame.position)?.newer === true ||
                            holdsLaterValue(
                                type,
                                envelope.content,
                                frame.payload.state.decoded,
                            )));
            }
            if (type === TERMS_FRAME) {
                reserved = reservedAfter(frame.content, reserved, newer);
            }
            continue;
        }
        // A frame after the end of the fold stays unopened (P7 R11, P8-33). The opening judges the
        // flags of the type first, and wrong ones end it there.
        if (stopped && (envelope === undefined || flagsOf(envelope, true))) {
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
            // Every inner type is critical (P8-33).
            laterValue: newer ? holdsLaterValue : () => false,
            reserved,
        });
        outcomes.push({ ...outcome, ...state });
        if (
            outcome.fold.state === "opaque" &&
            outcome.fold.reason === "unsupported_critical"
        ) {
            stopped = true;
        }
        const terms =
            outcome.inner?.frameType === TERMS_FRAME
                ? outcome.inner.content
                : outcome.reserves;
        if (terms !== undefined) {
            reserved = reservedAfter(terms, reserved, newer);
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
        forward: input.forward,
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
    /** Whether the first violation of an opened frame is a value of a later version (P2-62). */
    laterValue: (
        type: bigint,
        content: Uint8Array,
        payload: Uint8Array,
    ) => boolean;
    /** The id base that a `terms` frame at this position has to state (P3-6). */
    reserved: bigint;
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
    if (envelope === undefined) return opaque("malformed");
    if (!flagsOf(envelope, true)) {
        findings.push({
            code: "malformed_value",
            reason: "forbidden_combination",
            position,
            ...span,
            step: ITEMS_STEP,
        });
        return opaque("malformed");
    }
    if (frame.link.state === "broken") return opaque("chain_break");
    if (frame.payload.state.kind === "unchecked") {
        return opaque(
            frame.payload.state.refusal.kind === "unknown_codec"
                ? "unknown_codec"
                : "exceeds_capacity",
            "unchecked",
        );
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
    if (parsed.tag === "malformed") return malformed(parsed.reason);
    // DEPTH: the refusal stands after steps 6 and 7 have accepted the sealed frame.
    const refused = (): FrameResult =>
        reportPayload(
            {
                tag: "exceeds_capacity",
                reason: "nesting_depth",
                count: BigInt(NESTING_LIMIT + 1),
            },
            position,
            findings,
            span,
            opaque,
        );
    if (parsed.tag === "too_deep") return refused();

    // Step 9: the inner payload (P1 5.4, steps 1, 5 and 7).
    const payload = checkInnerPayload(parsed.record, args.input.decodedLimit, {
        before: (args.frame.decodedTotal ?? 0n) + args.input.innerDecoded.total,
        limit: args.input.decodedTotalLimit,
    });
    if (payload.tag !== "exceeds_capacity") {
        args.input.innerDecoded.total += parsed.record.decodedLength;
    }
    if (payload.tag !== "verified") {
        const codec = parsed.record.codec;
        return reportPayload(payload, position, findings, span, opaque, codec);
    }
    args.state.resolved = true;
    args.state.innerType = parsed.record.innerType;

    // An inner type this reader does not hold is critical and gives no fold (P8-32, P8-33).
    const unsupported = (): FrameResult => {
        findings.push({
            code: "unsupported_critical",
            position,
            ...span,
            subject: { kind: "frame_type", code: SEALED_FRAME },
        });
        return opaque("unsupported_critical", "verified");
    };
    if (parsed.tag === "unknown") return unsupported();

    // The decoded inner payload is a root of its own. A typed failure that the bytes before the
    // first item deeper than the limit decide stands in place of the refusal (P1 6.3a).
    // A `terms` frame with another id base is left to the fold, which gives that failure first.
    const frameType = innerFrameType(parsed.record.innerType);
    let typedFailure: TypedFailure | undefined;
    if (
        args.input.readerRegistry >= 3n &&
        parsed.record.innerType !== INNER_SEALED_MEMBERS &&
        CBOR_PAYLOAD_TYPES.has(frameType) &&
        !(
            frameType === TERMS_FRAME &&
            idBaseDiffers(parsed.record.content, args.reserved)
        )
    ) {
        const deep = depthRefusal(payload.decoded, NESTING_LIMIT);
        if (deep !== undefined) {
            typedFailure = firstTypedFailure(
                frameType,
                payload.decoded,
                deep,
                parsed.record.content,
                args.registryVersion,
                args.input.readerRegistry,
            );
            if (typedFailure === undefined) {
                // The frame passed steps 8 and 9, so its runs still reserve (P8 6.7, P3 2.1).
                return frameType === TERMS_FRAME
                    ? { ...refused(), reserves: parsed.record.content }
                    : refused();
            }
            // The fold gives the failure of a content frame, as it does for a clear one.
            if (frameType > SUPPRESSION) {
                findings.push({
                    code: "malformed_value",
                    reason: typedFailure.reason,
                    position,
                    ...span,
                });
                return opaque("malformed", "verified");
            }
        }
    }

    // Step 10: the rules of the inner type that its fold judges.
    // A value of the content or the payload that this reader does not hold makes a critical frame
    // of unknown type, which gives no fold and stops it (P8-33).
    if (
        parsed.record.innerType !== INNER_SEALED_MEMBERS &&
        args.laterValue(frameType, parsed.record.content, payload.decoded)
    ) {
        return unsupported();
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
    return foldInner(
        parsed.record,
        payload.decoded,
        position,
        args.ordinal,
        findings,
        span,
        args.state,
        typedFailure,
    );
}

/** The findings and the state of a step 9 that does not verify, in the reasons of P1. */
function reportPayload(
    payload: Exclude<ReturnType<typeof checkInnerPayload>, { tag: "verified" }>,
    position: number,
    findings: SealFinding[],
    span: { offset: number; length: number },
    opaque: (reason: SealOpaqueReason, payload?: PayloadOutcome) => FrameResult,
    codec?: bigint,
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
                ...(codec === undefined
                    ? {}
                    : { subject: { kind: "codec", code: codec } }),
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

/** The frame type of the inner type `innerType`, which a member index does not have (P8 3.2). */
function innerFrameType(innerType: bigint): bigint {
    if (innerType === 8n) return 12n;
    if (innerType === PACK_INNER) return PACK_FRAME;
    return innerType === INNER_SNAPSHOT ? SNAPSHOT : innerType;
}

/**
 * Step 10 of P8 7.2 for an inner frame that passed steps 8 and 9: the inner type's own rules.
 * For `sealed_members` these are the grammar, count, first and order of P8-43; the other types'
 * fold rules are not judged here, and their inner frame is returned for the fold of its type.
 */
function foldInner(
    record: InnerRecord,
    decoded: Uint8Array,
    position: number,
    ordinal: bigint,
    findings: SealFinding[],
    span: { offset: number; length: number },
    state: MemberPassOutcome,
    typedFailure: TypedFailure | undefined,
): FrameResult {
    const frameType = innerFrameType(record.innerType);
    const inner = {
        innerType: record.innerType,
        frameType,
        content: record.content,
        decodedLength: record.decodedLength,
        payloadDigest: record.payloadDigest,
        decoded,
        typedFailure,
    };
    if (record.innerType === PACK_INNER) {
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
            // The rules of P4 for the pack; no member of this judgment is kept.
            decodePack(record.content, decoded);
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
    if (record.innerType === INNER_SEALED_MEMBERS) {
        const judged = judgeMemberIndex(record.content, decoded, ordinal);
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
