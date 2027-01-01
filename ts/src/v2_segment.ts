// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The segment reader (P1 sections 2 to 4, P5 section 1): the segments of a whole input, each
//! opened by a header or a resync item, with the links, payload checks and closing items of its
//! frames. A lost item (a framing failure, a malformed item, a frame whose link is broken, a
//! closing item that breaks its grammar, an opener that cannot be read) is recovered by the
//! next resync item that the scanner accepts (P1 section 6.7). The commit, index and parity
//! checks come in later slices. A frame whose fields do not decode is still a frame: its link
//! and payload are read from its raw fields, and it is lost.

import { V2InvariantError } from "./v2_invariant.js";
import {
    dispatch,
    CBOR_PAYLOAD_TYPES,
    depthRefusal,
    FramingError,
    itemEnd,
    NESTING_LIMIT,
    type FramingReason,
} from "./v2_framing.js";
import { HeaderError } from "./v2_decoder.js";
import {
    checkClosing,
    checkClosingGrammar,
    type ClosingFinding,
    type ClosingItem,
} from "./v2_closing.js";
import { snapshotClaim } from "./v2_snapshot_close.js";
import {
    asFrameError,
    readSignatures,
    type Signature,
    checkTypeLength,
    decodeEnvelope,
    FrameError,
    COMMIT,
    lastFrameType,
    PARITY,
    SEALED,
    SOURCE_INDEX,
    referenceEligible,
    STRING_INDEX,
    STRUCTURAL_INDEX,
    type Frame,
} from "./v2_frame.js";
import {
    checkPrefixes,
    type CommitReadError,
    type CommitReport,
    type IndexCheck,
} from "./v2_prefix.js";
import { verifyAdmittedSignature, type HeldKey } from "./v2_signature.js";
import { BudgetExhausted, ReadCancelled } from "./v2_budget.js";
import type { SignatureResult } from "./v2_read_result.js";
import {
    WireVerifier,
    type WireWorkOptions,
    type WireWorkStop,
} from "./v2_verifier_keys.js";
import { fieldOffsets, inspectLink, malformedPayload } from "./v2_inspect.js";
import {
    EarlierParity,
    judgeParity,
    statesParityEnvelope,
    type ParityJudgement,
} from "./v2_parity.js";
import { Decoder } from "./v2_decoder.js";
import { decodeHeader, REGISTRY_VERSION, type Header } from "./v2_header.js";
import { frameIdentifier } from "./v2_integrity.js";
import { firstTypedFailure, type TypedFailure } from "./v2_records.js";
import { linkOf, type FrameLink } from "./v2_link.js";
import {
    DEFAULT_CAPACITY,
    PayloadBudget,
    type PayloadCheck,
    type PayloadFields,
    type ReadCapacity,
    type ReferenceTarget,
    refuseDeep,
    storedMatches,
} from "./v2_payload.js";
import {
    decodeResync,
    RESYNC_MAX,
    ResyncScanner,
    type Candidate,
    type DecodedResync,
} from "./v2_resync.js";
import type { ParityFinding, Patch } from "./v2_parity_repair.js";
import { verifyParity } from "./v2_parity_repair.js";
import {
    readStringIndexes,
    type SegmentStringIndexes,
} from "./v2_string_index.js";
import {
    classify,
    classifyWithin,
    ItemWalk,
    type Boundary,
    type ItemKind,
    type MalformedReason,
} from "./v2_walk.js";

/** The opener of a segment: a header item, or a resync item that begins a segment. */
export type SegmentOpener =
    | { kind: "header"; header: Header; identifier: Uint8Array | undefined }
    | { kind: "resync"; value: DecodedResync }
    | {
          /** An item that begins a segment and breaks the grammar of its opener (P1 section 2.4). */
          kind: "unreadable";
          opener: "header" | "resync";
          error: HeaderError;
      };

/** A frame of a segment as read from the wire. */
export interface WireFrame {
    /** The position of the frame's item in its segment. */
    position: number;
    /** The type of the frame, absent when the item's type field cannot be read. */
    frameType: bigint | undefined;
    transparent: boolean;
    /**
     * The `critical` flag: the decoded one, or for a frame whose envelope fails the raw one when
     * both flags are single octets and the segment is of a later registry version, absent otherwise (P1 section 6.7).
     */
    critical: boolean | undefined;
    /** The bytes of the `content` element, read from the raw item when the envelope fails. */
    content: Uint8Array;
    /** The decoded frame, or the first malformed field (including a length invalid for its type). */
    envelope: { frame: Frame } | { error: FrameError };
    /** The identifier stored in the frame, read from its raw bytes when the envelope fails. */
    stored: Uint8Array | undefined;
    link: FrameLink;
    payload: PayloadCheck;
    /** The payload fields of a frame stored by `stored_reference` whose target was looked up. */
    referring?: PayloadFields | undefined;
    /** The decoded bytes charged to the read when this frame was, absent when the total refused it. */
    decodedTotal: bigint | undefined;
    /**
     * The first typed failure of the grammar of a bindings frame whose payload is verified. The
     * frame is then opaque as `malformed` with a `malformed_value` finding of this reason (P1
     * section 6.3a, shallow findings; P3 section 7.1). Absent for any other frame.
     */
    typedFailure: TypedFailure | undefined;
    /** Whether the frame is of a type a later registry introduces and the fold stops at. */
    unknownTypeStopsFold: boolean;
    /** The stage 1 judgement of a parity frame in order, absent for any other frame. */
    judgement: ParityJudgement | undefined;
    /**
     * Whether the frame is a parity frame of a later registry version whose geometry is above `1`
     * and whose envelope is as the type states: the reader handles it as a frame of unknown type
     * (P1 section 3.1, THE EXCEPTION OF PARITY FRAMES).
     */
    futureGeometry: boolean;
    /** Whether the frame is read after a resumption and its anchor is not its predecessor. */
    detached: boolean;
    /** The result of each signature of the frame, empty when the frame is not eligible. */
    signatures: SignatureResult[];
}

/**
 * An ordinary frame delimited so far: the lookup table of the targets of `stored_reference`
 * storage (P1 section 3.1a), indexed by the ordinary position.
 */
export interface OrdinaryFrame {
    frameType: bigint | undefined;
    /** Whether the envelope decoded and the payload is stored in the frame itself. */
    direct: boolean;
    link: FrameLink["state"];
    payload: PayloadCheck;
}

/** The frame type of a `keys` frame (P8 3.1). */
const KEYS_FRAME = 17n;

/** An item of a segment and the bytes it covers. */
export interface WireItem {
    kind: ItemKind["kind"] | "frame";
    offset: number;
    end: number;
    /** The reason of a `malformed` item. */
    reason?: MalformedReason;
    /** The code of an `unknown` item. */
    code?: bigint;
}

/**
 * The chain of a segment as a reader of registry version 1 computes it. It decides where framing
 * is lost, for every reader (P1 section 6.7, P1-100), and nothing of it enters a result.
 */
interface FramingChain {
    registryVersion: bigint;
    /** The identifier that the next frame is linked to. */
    predecessor: Uint8Array;
    /** Whether the last item is a frame whose link is healed. */
    healed: boolean;
}

/** A segment of the input: its opener, its items and frames, and its closing findings. */
export interface WireSegment {
    opener: SegmentOpener;
    items: WireItem[];
    frames: WireFrame[];
    /** The ordinary frames in order, the lookup table of payload references. */
    ordinary: OrdinaryFrame[];
    /** Whether the opener is a resync item that a scan found after a lost item (P7 1.2, `opener.reached`). */
    scanned: boolean;
    /** The identifier that the next frame is linked to. */
    head: Uint8Array | undefined;
    /** Absent when a reader of registry version 1 checks no link of the segment. */
    framing: FramingChain | undefined;
    closing: ClosingFinding[];
    /** The earlier parity frames of the segment, as condition 6 of P5 section 6.6 compares them. */
    earlier: EarlierParity;
    /** The `anchor` of the parity frame at which reading resumed, until the next ordinary frame. */
    anchor: Uint8Array | undefined;
    /** The damaged regions that a parity frame resumed the read after. */
    resumptions: FramingDamage[];
    /** The parity candidate that the total decoded length refused while recovering a lost item. */
    parityRefusal: ResyncRefusal | undefined;
    /** The commit checks of the segment, or the claim that cannot be read. */
    commits: CommitReport | CommitReadError | undefined;
    /** The checks of the index frames of the segment. */
    indexes: IndexCheck[];
    /** The string indexes of the segment (P5 section 4.6) with their comparison findings. */
    stringIndexes: SegmentStringIndexes;
    /** The offset after the last byte that belongs to the segment. */
    endOffset: number;
    /** The framing damage that ends the segment before the resync item that recovered it. */
    framingFailure: FramingDamage | undefined;
    /** The candidate that the decoded-byte budget refused while recovering a lost item. */
    resyncRefusal: ResyncRefusal | undefined;
    /** The parity findings of the segment, in input order. */
    parityFindings: ParityFinding[];
    /** The byte patches of the repairs that the segment accepts. */
    parityPatches: Patch[];
}

/** Framing damage over a run of bytes. */
export interface FramingDamage {
    reason: FramingReason;
    offset: number;
    length: number;
}

/** A resync candidate that the total decoded length refused (P1 section 5.4). */
export interface ResyncRefusal {
    /** The position in the segment of the item that was being recovered. */
    position: number;
    offset: number;
    length: number;
    count: bigint;
}

/** Why the read stopped before the end of the input. */
export type ReadStop =
    | { kind: "framing"; reason: string; offset: number }
    | { kind: "lost_item"; offset: number }
    | { kind: "item_limit"; offset: number }
    /** The first byte of the first item deeper than the nesting limit (P1 section 6.3a). */
    | { kind: "nesting_depth"; offset: number };

/** The segments of an input, in order, and the reason reading stopped, if it did. */
export interface WireRead {
    segments: WireSegment[];
    stop: ReadStop | undefined;
    /** The framing damage before the first segment's resync opener, if one recovered the read. */
    prefixFailure: FramingDamage | undefined;
    /** The candidate refused before any segment began. */
    resyncRefusal: ResyncRefusal | undefined;
    /** The input with the accepted repairs written in place, absent when none is accepted (P5 7.1). */
    repairedCopy: Uint8Array | undefined;
    /** The items delimited and the decoded bytes charged by the read so far. */
    usage: () => { items: bigint; decoded: bigint };
    /** What the first item of an input that no segment opens states (P1 section 2.1). */
    opening:
        | {
              decision:
                  | "not_this_format"
                  | "unsupported_generation"
                  | "first_generation";
              offset: number;
              end: number;
          }
        | undefined;
}

function headerOf(opener: SegmentOpener): {
    registryVersion: bigint;
    identifier: Uint8Array | undefined;
} {
    if (opener.kind === "unreadable") {
        return { registryVersion: REGISTRY_VERSION, identifier: undefined };
    }
    if (opener.kind === "header") {
        return {
            registryVersion: opener.header.registryVersion,
            identifier: opener.identifier,
        };
    }
    return {
        registryVersion: opener.value.header.registryVersion,
        identifier: opener.value.identifier,
    };
}

function openerOf(
    data: Uint8Array,
    offset: number,
    end: number,
    kind: "header" | "resync",
    readerVersion: bigint,
): SegmentOpener {
    try {
        if (kind === "header") {
            const decoded = decodeHeader(
                data.subarray(0, end),
                offset,
                readerVersion,
            );
            return {
                kind: "header",
                header: decoded.header,
                identifier: decoded.identifier,
            };
        }
        return {
            kind: "resync",
            value: decodeResync(data, offset, end, readerVersion),
        };
    } catch (error) {
        if (error instanceof HeaderError) {
            return { kind: "unreadable", opener: kind, error };
        }
        throw error;
    }
}

/**
 * The opener that decides the framing: as a reader of registry version 1 reads it (P1-100). A value
 * that this reader rejects can be one of a later version there, so that no framing is lost.
 */
function framingOpenerOf(
    data: Uint8Array,
    offset: number,
    end: number,
    opener: SegmentOpener,
): SegmentOpener {
    return opener.kind === "unreadable"
        ? openerOf(data, offset, end, opener.opener, REGISTRY_VERSION)
        : opener;
}

/**
 * Whether the next item is a frame whose stored identifier equals the identifier computed
 * from `candidate` as its predecessor (P1 section 3.4): the evidence that heals a link.
 *
 * @throws FramingError when the next frame's elements cannot be delimited.
 */
function followingConfirms(
    data: Uint8Array,
    walk: ItemWalk,
    candidate: Uint8Array,
    readerVersion: bigint,
): boolean {
    const next = walk.peek();
    if (
        next === undefined ||
        next.failure !== undefined ||
        data[next.offset] !== 0x8b ||
        data[next.offset + 1] !== 0x02
    )
        return false;
    const following = inspectLink(
        data,
        fieldOffsets(data, next.offset),
        readerVersion,
    );
    if (following.identity === undefined || following.stored === undefined)
        return false;
    const computed = frameIdentifier(candidate, following.identity);
    return (
        computed.length === following.stored.length &&
        computed.every((byte, index) => byte === following.stored?.[index])
    );
}

/** The lookup of the target of a `stored_reference` among the ordinary frames (P1 section 3.1a). */
function resolveReference(
    ordinary: readonly OrdinaryFrame[],
    target: bigint,
    frameType: bigint,
): ReferenceTarget {
    if (target >= BigInt(ordinary.length)) return { kind: "damaged" };
    const entry = ordinary[Number(target)];
    if (
        entry.frameType !== frameType ||
        !entry.direct ||
        entry.link === "broken"
    ) {
        return { kind: "damaged" };
    }
    const state = entry.payload.state;
    if (state.kind === "unchecked") {
        return { kind: "unchecked", refusal: state.refusal };
    }
    return state.kind === "verified"
        ? { kind: "verified", decoded: state.decoded }
        : { kind: "damaged" };
}

/**
 * The typed failure of a verified payload that the bytes before its first item deeper than the
 * limit decide. The grammar decides only what stands before that item, at every registry version; a
 * payload that holds no such item has no refusal to precede.
 */
export function typedFailureOf(
    frame: Frame,
    payload: PayloadCheck,
    registryVersion: bigint,
    readerVersion: bigint,
): TypedFailure | undefined {
    if (payload.state.kind !== "verified") return undefined;
    const decoded = payload.state.decoded;
    const refusedAt = CBOR_PAYLOAD_TYPES.has(frame.frameType)
        ? depthRefusal(decoded, NESTING_LIMIT)
        : undefined;
    const structural =
        frame.frameType === STRUCTURAL_INDEX &&
        readerVersion >= 3n &&
        registryVersion >= 3n;
    if (refusedAt === undefined && !structural) return undefined;
    return firstTypedFailure(
        frame.frameType,
        decoded,
        refusedAt ?? decoded.length,
        frame.content,
        registryVersion,
        readerVersion,
    );
}

/**
 * Reads the frame item at `boundary`: its envelope when it decodes, otherwise its link and
 * payload from its raw fields. `failed` tells whether the envelope failed before the check of the
 * length against the type.
 *
 * @throws FramingError when the elements of an undecodable frame cannot be delimited.
 */
function observeFrame(
    data: Uint8Array,
    boundary: Boundary,
    position: number,
    predecessor: Uint8Array,
    registryVersion: bigint,
    walk: ItemWalk,
    budget: PayloadBudget,
    parity: { h0: Uint8Array; earlier: EarlierParity } | undefined,
    ordinary: readonly OrdinaryFrame[],
): { wire: WireFrame; failed: boolean } {
    let decoded: { frame: Frame; lengthOffset: number } | undefined;
    let failure: FrameError | undefined;
    try {
        decoded = asFrameError(() =>
            decodeEnvelope(
                data,
                boundary.offset,
                registryVersion,
                false,
                budget.readerVersion,
            ),
        );
    } catch (error) {
        if (!(error instanceof FrameError)) throw error;
        failure = error;
    }
    let frameType: bigint | undefined;
    let fields: {
        transparent: boolean;
        identity: Uint8Array | undefined;
        stored: Uint8Array | undefined;
    };
    let offsets: readonly number[] | undefined;
    let critical: boolean | undefined;
    if (decoded !== undefined) {
        frameType = decoded.frame.frameType;
        critical = decoded.frame.critical;
        fields = {
            transparent: decoded.frame.transparent,
            identity: decoded.frame.identityFields,
            stored: decoded.frame.identifier,
        };
    } else {
        offsets = fieldOffsets(data, boundary.offset);
        try {
            frameType = new Decoder(data, offsets[0]).uint();
        } catch (error) {
            if (!(error instanceof HeaderError)) throw error;
        }
        fields = inspectLink(data, offsets, budget.readerVersion);
        const flag = data[offsets[1]];
        if (
            registryVersion > REGISTRY_VERSION &&
            offsets[2] - offsets[1] === 1 &&
            offsets[3] - offsets[2] === 1 &&
            (flag === 0xf4 || flag === 0xf5) &&
            (data[offsets[2]] === 0xf4 || data[offsets[2]] === 0xf5)
        ) {
            critical = flag === 0xf5;
        }
    }
    const link = linkOf(fields, predecessor, (candidate) =>
        followingConfirms(data, walk, candidate, budget.readerVersion),
    );
    let payload: PayloadCheck;
    let referring: PayloadFields | undefined;
    if (decoded !== undefined) {
        const reference = decoded.frame.storage;
        if (reference.kind === "reference" && frameType !== SEALED) {
            referring = decoded.frame;
        }
        payload = budget.check(
            // The bytes of a sealed frame are checked as they stand (P8 7.2 step 1).
            decoded.frame.frameType === SEALED && budget.readerVersion >= 2n
                ? { ...decoded.frame, storage: { kind: "plain" } }
                : decoded.frame,
            storedMatches(decoded.frame.storage, [decoded.frame.storedPayload]),
            registryVersion,
            reference.kind === "reference"
                ? resolveReference(
                      ordinary,
                      reference.target,
                      decoded.frame.frameType,
                  )
                : undefined,
        );
    } else {
        // The payload of a sealed frame is checked as its own bytes, whatever storage it names
        // (P8 7.2 step 1, P1 3.1a), so a value of the storage that it may not have is no bar.
        const sealed = frameType === SEALED && budget.readerVersion >= 2n;
        const at = offsets ?? fieldOffsets(data, boundary.offset);
        const reference = budget.readerVersion >= 3n;
        const newer = registryVersion > budget.readerVersion;
        const raw = malformedPayload(data, at, newer, reference);
        if (sealed) {
            // A codec outside the grammar of the version has no stored check (P1 5.3), which is
            // the strict read above; the payload check holds no value of the storage. Tag 0 is
            // a fault of the value alone, so the stored bytes are checked (P8 7.2 step 1).
            const tagZero =
                data[at[6]] > 0x80 &&
                data[at[6]] < 0x98 &&
                data[at[6] + 1] === 0x00;
            const fields = malformedPayload(
                data,
                at,
                true,
                reference,
                tagZero,
            ).fields;
            raw.fields = fields && { ...fields, storage: { kind: "plain" } };
        }
        const storage = raw.fields?.storage;
        // Only a storage rule or a field outside its grammar damages the payload at step 0
        // (P1 5.4); another fault of the frame leaves a stored reference to its lookup.
        const target =
            storage?.kind === "reference" &&
            frameType !== undefined &&
            registryVersion >= 3n &&
            referenceEligible(frameType) &&
            raw.fields?.decodedLength !== 0n &&
            raw.fields?.storedPayload.length === 0
                ? resolveReference(ordinary, storage.target, frameType)
                : undefined;
        if (target !== undefined) referring = raw.fields;
        payload =
            raw.fields === undefined ||
            (storage?.kind === "reference" && target === undefined) ||
            (storage?.kind === "compressed" &&
                budget.readerVersion >= 3n &&
                (frameType === STRING_INDEX || frameType === SOURCE_INDEX))
                ? {
                      storedMatches: raw.storedMatches,
                      state: { kind: "damaged", damage: "malformed_fields" },
                  }
                : budget.check(
                      raw.fields,
                      raw.storedMatches,
                      registryVersion,
                      target,
                  );
    }
    let envelope: WireFrame["envelope"];
    if (decoded === undefined) {
        envelope = { error: failure as FrameError };
    } else {
        try {
            envelope = {
                frame: checkTypeLength(decoded.frame, decoded.lengthOffset),
            };
        } catch (error) {
            if (!(error instanceof FrameError)) throw error;
            envelope = { error };
        }
    }
    // Nothing of a part is judged for a broken link, a malformed envelope or a `keys` frame with
    // other flags (P8-6), so no typed failure stands in place of a refusal for depth.
    if (
        link.state === "broken" ||
        !("frame" in envelope) ||
        (frameType === KEYS_FRAME &&
            (envelope.frame.critical || envelope.frame.transparent))
    ) {
        refuseDeep(frameType, payload, budget.readerVersion);
    }
    const typedFailure =
        "frame" in envelope
            ? typedFailureOf(
                  envelope.frame,
                  payload,
                  registryVersion,
                  budget.readerVersion,
              )
            : undefined;
    const newer = registryVersion > budget.readerVersion;
    const unknownTypeStopsFold =
        newer &&
        frameType !== undefined &&
        frameType > lastFrameType(budget.readerVersion) &&
        (decoded !== undefined
            ? decoded.frame.critical
            : data[(offsets ?? [])[1]] === 0xf5 &&
              (data[(offsets ?? [])[2]] === 0xf4 ||
                  data[(offsets ?? [])[2]] === 0xf5));
    const judgement =
        frameType === PARITY && parity !== undefined
            ? judgeParity(
                  {
                      envelope: decoded?.frame,
                      link: link.state,
                      predecessor,
                      payload: payload.state,
                      h0: parity.h0,
                      earlier: parity.earlier,
                  },
                  newer,
              )
            : undefined;
    const raw = decoded === undefined ? (offsets ?? []) : [];
    const content = decoded?.frame.content ?? data.subarray(raw[3], raw[4]);
    return {
        wire: {
            position,
            unknownTypeStopsFold,
            judgement,
            futureGeometry:
                frameType === PARITY &&
                parity !== undefined &&
                judgement === undefined,
            signatures: [],
            detached: false,
            frameType,
            transparent: fields.transparent,
            critical,
            content,
            envelope,
            stored: fields.stored,
            link,
            payload,
            referring,
            decodedTotal: budget.totalRefused ? undefined : budget.total,
            typedFailure,
        },
        failed: failure !== undefined,
    };
}

/**
 * Judges the frame item at `boundary` as a reader of registry version 1 does (P1 section 6.7,
 * test 3): whether framing is lost at it, and the link that this reader finds. `observed` is
 * the observation of the reader itself against `predecessor`, absent in a segment whose opener
 * it cannot read. It spares the second judgement of a frame that both readers accept.
 *
 * @throws FramingError when the elements of the frame cannot be delimited.
 */
function judgeFraming(
    data: Uint8Array,
    boundary: Boundary,
    chain: FramingChain,
    walk: ItemWalk,
    observed:
        | { wire: WireFrame; failed: boolean; predecessor: Uint8Array }
        | undefined,
): { lost: boolean; link: FrameLink } {
    const link =
        observed !== undefined &&
        observed.wire.link.state !== "broken" &&
        bytesEqual(observed.predecessor, chain.predecessor)
            ? observed.wire.link
            : linkOf(
                  inspectLink(
                      data,
                      fieldOffsets(data, boundary.offset),
                      REGISTRY_VERSION,
                  ),
                  chain.predecessor,
                  (candidate) =>
                      followingConfirms(
                          data,
                          walk,
                          candidate,
                          REGISTRY_VERSION,
                      ),
              );
    if (link.state === "broken") return { lost: true, link };
    if (observed?.failed === false) return { lost: false, link };
    try {
        decodeEnvelope(
            data,
            boundary.offset,
            chain.registryVersion,
            false,
            REGISTRY_VERSION,
        );
        return { lost: false, link };
    } catch (error) {
        if (!(error instanceof HeaderError)) throw error;
        return { lost: true, link };
    }
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/** The identifier of the segment's opener, absent when the opener has none. */
function identifierOf(segment: WireSegment): Uint8Array | undefined {
    return headerOf(segment.opener).identifier;
}

/**
 * Records a parity frame for condition 6 of P5 section 6.6 when its link is not broken. The
 * frame is read from its raw item, so a frame whose envelope fails elsewhere still counts.
 */
function rememberParity(
    segment: WireSegment,
    data: Uint8Array,
    boundary: Boundary,
    frame: WireFrame,
    newer: boolean,
): void {
    if (frame.frameType !== PARITY || frame.link.state === "broken") return;
    let offsets: readonly number[];
    try {
        offsets = fieldOffsets(data.subarray(0, boundary.end), boundary.offset);
    } catch (error) {
        if (error instanceof FramingError) return;
        throw error;
    }
    segment.earlier.remember(
        data.subarray(offsets[3], offsets[4]),
        newer,
        statesParityEnvelope(data, offsets),
    );
}

/** A segment with no items. `framingOpener` is the opener that decides its framing. */
function emptySegment(
    opener: SegmentOpener,
    framingOpener = opener,
): WireSegment {
    const { identifier } = headerOf(opener);
    const framing = headerOf(framingOpener);
    return {
        opener,
        items: [],
        frames: [],
        ordinary: [],
        head: identifier,
        framing:
            framing.identifier === undefined
                ? undefined
                : {
                      registryVersion: framing.registryVersion,
                      predecessor: framing.identifier,
                      healed: false,
                  },
        closing: [],
        earlier: new EarlierParity(),
        anchor: undefined,
        resumptions: [],
        parityRefusal: undefined,
        commits: undefined,
        indexes: [],
        stringIndexes: { indexes: [], findings: [] },
        endOffset: 0,
        scanned: false,
        framingFailure: undefined,
        resyncRefusal: undefined,
        parityFindings: [],
        parityPatches: [],
    };
}

/**
 * The signature records of a frame item whose encoded list fits the stored size limit,
 * or absent when the element is outside the grammar of P6 section 1.
 */
function signatureRecords(
    data: Uint8Array,
    item: WireItem,
    frame: WireFrame,
    newer: boolean,
    storedLimit: bigint,
): readonly Signature[] | undefined {
    if ("frame" in frame.envelope) {
        const decoded = frame.envelope.frame;
        return BigInt(decoded.encodedSignaturesSize) <= storedLimit
            ? decoded.signatures
            : undefined;
    }
    const itemData = data.subarray(0, item.end);
    try {
        const offsets = fieldOffsets(itemData, item.offset);
        if (BigInt(offsets[10] - offsets[9]) > storedLimit) return undefined;
        return readSignatures(new Decoder(itemData, offsets[9]), newer);
    } catch (error) {
        if (error instanceof HeaderError || error instanceof FramingError) {
            return undefined;
        }
        throw error;
    }
}

/** Whether the `signatures` field of a frame that the envelope does not decode is out of grammar (P6 1). */
export function signaturesMalformed(
    data: Uint8Array,
    item: WireItem,
    frame: WireFrame,
    newer: boolean,
): boolean {
    if ("frame" in frame.envelope) return false;
    try {
        const offsets = fieldOffsets(data.subarray(0, item.end), item.offset);
        readSignatures(
            new Decoder(data.subarray(0, item.end), offsets[9]),
            newer,
        );
        return false;
    } catch (error) {
        if (error instanceof HeaderError || error instanceof FramingError) {
            return true;
        }
        throw error;
    }
}

/**
 * Verifies each signature of each eligible frame against the opener's identifier `h0` (P6
 * section 6.2). A frame is eligible when it is ordinary, has an effective identifier, has a
 * `signatures` element in grammar and that element is within `storedLimit`; its other fields
 * do not matter.
 */
function verifySignatures(
    segment: WireSegment,
    data: Uint8Array,
    h0: Uint8Array,
    storedLimit: bigint,
    verifier: WireVerifier,
    newer: boolean,
): void {
    const commits = segment.commits;
    const checks = commits && "checks" in commits ? commits.checks : [];
    let commitIndex = 0;
    let ordinary = 0n;
    let first = 0n;
    for (const frame of segment.frames) {
        const commit = checks[commitIndex];
        const checkedCommit = commit?.position === frame.position;
        if (checkedCommit) commitIndex++;
        if (frame.transparent) continue;
        const identifier = frame.link.effectiveIdentifier;
        if (identifier === undefined) {
            first = ordinary;
            continue;
        }
        if (frame.detached) first = ordinary;
        const item = segment.items[frame.position];
        const records = signatureRecords(data, item, frame, newer, storedLimit);
        const linked = frame.link.state !== "broken";
        const validCarrier =
            frame.frameType !== COMMIT || (checkedCommit && commit.valid);
        frame.signatures = (records ?? []).map((record) => {
            const result = verifyAdmittedSignature(
                record,
                h0,
                identifier,
                verifier,
            );
            const covered = linked && result.status === "valid";
            return {
                ...result,
                reason: result.reason,
                coverageFirst: covered ? first : ordinary,
                coverageEnd: covered ? ordinary + 1n : ordinary,
                authenticated:
                    covered && validCarrier && verifier.trusts(record.keyId),
            };
        });
        ordinary++;
        if (!linked) first = ordinary;
    }
}

function finish(
    segment: WireSegment,
    data: Uint8Array,
    capacity: ReadCapacity,
    budget: PayloadBudget,
    verifier: WireVerifier,
    recovery: boolean,
): void {
    verifier.boundary();
    const { registryVersion, identifier } = headerOf(segment.opener);
    if (identifier === undefined) return;
    const items: ClosingItem[] = segment.items.map((item) => ({
        kind:
            item.kind === "offsets" ||
            item.kind === "locator" ||
            item.kind === "snapshot_locator"
                ? item.kind
                : "other",
        offset: item.offset,
        end: item.end,
    }));
    const frames = segment.frames.map((frame) => ({
        position: frame.position,
        frameType: frame.frameType,
    }));
    verifier.boundary();
    const checked = checkPrefixes(
        identifier,
        segment.frames,
        capacity.storedBytesPerFrame,
        registryVersion,
        budget.readerVersion,
    );
    if (checked.ok) {
        segment.commits = checked.report;
        segment.indexes = checked.indexes;
    } else {
        segment.commits = checked.error;
    }
    segment.closing = checkClosing(
        data,
        items,
        frames,
        registryVersion < budget.readerVersion
            ? registryVersion
            : budget.readerVersion,
        (distance) => snapshotClaim(segment, distance),
    );
    if (checked.ok) {
        // A malformed commit is reported as its own finding, in item order (P5 2.2, P1 6.3a).
        segment.closing = [
            ...segment.closing,
            ...checked.report.malformed.map(
                ({ position, error }): ClosingFinding => ({
                    kind: "malformed",
                    position,
                    error,
                }),
            ),
        ].sort((left, right) => left.position - right.position);
    }
    segment.stringIndexes = readStringIndexes(
        segment,
        registryVersion,
        budget.readerVersion,
    );
    verifier.boundary();
    const verification = verifyParity(
        data,
        segment,
        budget,
        registryVersion,
        identifier,
        recovery,
    );
    segment.parityFindings = verification.findings;
    segment.parityPatches = verification.patches;
}

/** The input with the patches of every segment written in place, in segment order (P5 7.1). */
function repairedCopy(
    data: Uint8Array,
    segments: readonly WireSegment[],
): Uint8Array | undefined {
    const patches = segments.flatMap((segment) => segment.parityPatches);
    if (patches.length === 0) return undefined;
    const output = new Uint8Array(data);
    for (const patch of patches) output.set(patch.data, patch.offset);
    return output;
}

function damageBefore(
    data: Uint8Array,
    start: number,
    end: number,
): FramingDamage | undefined {
    if (start >= end) return undefined;
    try {
        itemEnd(data.subarray(0, end), start);
    } catch (error) {
        if (!(error instanceof FramingError)) throw error;
        return { reason: error.reason, offset: start, length: end - start };
    }
    return undefined;
}

function recoveredSegment(
    offset: number,
    candidate: Extract<Candidate, { kind: "accepted" }>,
): WireSegment {
    const segment = emptySegment({ kind: "resync", value: candidate.value });
    segment.scanned = true;
    segment.items.push({
        kind: "resync",
        offset,
        end: candidate.value.nextOffset,
    });
    segment.endOffset = candidate.value.nextOffset;
    return segment;
}

/** Whether the last frame of `segment` is the last item and its link was healed. */
function healedLast(segment: WireSegment): WireFrame | undefined {
    const last = segment.frames.at(-1);
    return last !== undefined &&
        last.position + 1 === segment.items.length &&
        last.link.state === "healed"
        ? last
        : undefined;
}

/**
 * Ends `segment` at the accepted resync item at `offset`. A healed link of the last frame was
 * confirmed by the item the resync item replaces, so it is broken again and keeps its stored
 * identifier. Damage before the resync item is reported on the segment.
 */
function endAtResync(
    segment: WireSegment,
    data: Uint8Array,
    lost: Boundary,
    offset: number,
    readerVersion: bigint,
): void {
    const healed = healedLast(segment);
    if (healed !== undefined) {
        const stored = healed.stored;
        healed.link = {
            ...healed.link,
            state: "broken",
            effectiveIdentifier: stored,
        };
        refuseDeep(healed.frameType, healed.payload, readerVersion);
        healed.typedFailure = undefined;
        segment.head = stored;
    }
    segment.endOffset = offset;
    segment.framingFailure = damageBefore(data, lost.offset, offset);
    const failure = segment.framingFailure;
    if (failure === undefined) return;
    if (failure.reason === "torn_tail") {
        segment.endOffset = failure.offset;
    } else {
        segment.items.push({
            kind: "damaged_region",
            offset: failure.offset,
            end: offset,
        });
    }
}

/**
 * Recovers from a lost item by scanning for the next resync item or parity candidate. An accepted
 * resync item ends `segment` and is returned. A passing parity candidate keeps `segment`: the bytes
 * before it become one damaged region, and its anchor becomes the predecessor of the next ordinary
 * frame. A refused candidate is recorded on `segment` and the read goes on without recovery.
 */
function recoverLostItem(
    segment: WireSegment,
    walk: ItemWalk,
    scanner: ResyncScanner,
    budget: PayloadBudget,
    lost: Boundary,
    data: Uint8Array,
    recovery: boolean,
): Extract<Candidate, { kind: "accepted" }> | { kind: "parity" } | undefined {
    const last = segment.items.at(-1);
    const start =
        segment.framing?.healed === true || last === undefined
            ? lost.offset
            : last.offset + 1;
    const identifier = identifierOf(segment);
    const parity =
        recovery && lost.failure !== undefined && identifier !== undefined
            ? {
                  h0: identifier,
                  registry: headerOf(segment.opener).registryVersion,
                  earlier: segment.earlier,
              }
            : undefined;
    const candidate = walk.recover(scanner, start, lost, budget, parity);
    if (candidate?.kind === "accepted") {
        endAtResync(
            segment,
            data,
            lost,
            candidate.offset,
            budget.readerVersion,
        );
        return candidate;
    }
    if (candidate?.kind === "parity") {
        segment.resumptions.push({
            reason: "undelimitable_input",
            offset: lost.offset,
            length: candidate.offset - lost.offset,
        });
        segment.items.push({
            kind: "damaged_region",
            offset: lost.offset,
            end: candidate.offset,
        });
        segment.endOffset = candidate.offset;
        segment.anchor = candidate.anchor;
        if (segment.framing !== undefined) {
            segment.framing.predecessor = candidate.anchor;
            segment.framing.healed = false;
        }
        return { kind: "parity" };
    }
    if (candidate?.kind === "parity_refused") {
        segment.parityRefusal = {
            position: segment.items.length,
            offset: candidate.offset,
            length: candidate.length,
            count: candidate.count,
        };
        return undefined;
    }
    if (candidate?.kind === "refused") {
        segment.resyncRefusal = {
            position:
                segment.items.length - (candidate.offset < lost.offset ? 1 : 0),
            offset: candidate.offset,
            length: RESYNC_MAX,
            count: candidate.count,
        };
    }
    return undefined;
}

/**
 * Reads the segments of `data` in order. Each frame is linked to the identifier before it,
 * its payload is checked against `capacity`, and the closing items are checked when a segment
 * ends. A lost item is recovered at the next accepted resync item, which begins a segment;
 * otherwise the read stops at the first item it cannot yet read, with that item's offset.
 *
 * `readerVersion` is the registry version that the reader declares. From version 3 it applies
 * the nesting bound of P1 section 6.3a: the first item at depth `NESTING_LIMIT + 1` ends the
 * read at its first byte with the stop `nesting_depth`, and a decoded payload with such an
 * item is an unchecked payload refused as `nesting_depth`. Earlier versions apply no bound.
 */
export function readWire(
    data: Uint8Array,
    capacity?: ReadCapacity,
    keys?: readonly HeldKey[],
    readerVersion?: bigint,
): WireRead;
/** With explicit work options a P7 budget or cancellation outcome replaces all wire observations. */
export function readWire(
    data: Uint8Array,
    capacity: ReadCapacity | undefined,
    keys: readonly HeldKey[],
    readerVersion: bigint | undefined,
    options: WireWorkOptions,
): WireRead | WireWorkStop;
export function readWire(
    data: Uint8Array,
    capacity: ReadCapacity = DEFAULT_CAPACITY,
    keys: readonly HeldKey[] = [],
    readerVersion: bigint = 1n,
    options?: WireWorkOptions,
): WireRead | WireWorkStop {
    try {
        const verifier = new WireVerifier(keys, options, readerVersion);
        verifier.boundary();
        const read = readWireStructure(data, capacity, readerVersion, verifier);
        verifyWireSignatures(read, data, capacity, readerVersion, verifier);
        return read;
    } catch (error) {
        if (options !== undefined) {
            if (error instanceof ReadCancelled) return { kind: "cancelled" };
            if (
                error instanceof BudgetExhausted &&
                (error.stage === 5n || error.stage === 9n)
            )
                return {
                    kind: "budget",
                    resource: "cryptographic",
                    stage: error.stage === 5n ? 5 : 9,
                };
        }
        throw error;
    }
}

/** Run the closing phase once the preceding work has been admitted (P7 R20). */
export function verifyWireSignatures(
    read: WireRead,
    data: Uint8Array,
    capacity: ReadCapacity,
    readerVersion: bigint,
    verifier: WireVerifier,
): void {
    verifier.boundary();
    for (const segment of read.segments) {
        verifier.boundary();
        const { identifier, registryVersion } = headerOf(segment.opener);
        if (identifier !== undefined)
            verifySignatures(
                segment,
                data,
                identifier,
                capacity.storedBytesPerFrame,
                verifier,
                registryVersion > readerVersion,
            );
    }
    verifier.boundary();
    read.repairedCopy = repairedCopy(data, read.segments);
    verifier.boundary();
}

/** Frame the input without running the later signature phase. */
export function readWireStructure(
    data: Uint8Array,
    capacity: ReadCapacity,
    readerVersion: bigint,
    verifier: WireVerifier,
    recovery = true,
): WireRead {
    const result: WireRead = {
        segments: [],
        stop: undefined,
        prefixFailure: undefined,
        resyncRefusal: undefined,
        repairedCopy: undefined,
        opening: undefined,
        usage: () => ({ items: 0n, decoded: 0n }),
    };
    const bounded = readerVersion >= 3n;
    const walk = new ItemWalk(
        data,
        Number(capacity.itemsPerRead),
        bounded ? NESTING_LIMIT : undefined,
    );
    const scanner = new ResyncScanner(data, readerVersion);
    const budget = new PayloadBudget(capacity, readerVersion);
    result.usage = () => ({
        items: BigInt(walk.taken),
        decoded: budget.total,
    });
    const first = walk.take();
    if (first === undefined) {
        // An item limit of 0 stops the read before the first item (P7 3.1).
        if (data.length > 0) result.stop = { kind: "item_limit", offset: 0 };
        return result;
    }
    if (first.failure === "nesting_depth") {
        result.stop = { kind: "nesting_depth", offset: first.end };
        return result;
    }
    let segment: WireSegment;
    let format: ReturnType<typeof dispatch> | undefined;
    if (first.failure === undefined) {
        try {
            format = dispatch(data.subarray(first.offset, first.end));
        } catch (error) {
            if (!(error instanceof FramingError)) throw error;
            format = { kind: "unknown" };
        }
    }
    if (
        format !== undefined &&
        (format.kind === "v1" || format.kind === "unsupported")
    ) {
        result.opening = {
            decision:
                format.kind === "v1"
                    ? "first_generation"
                    : "unsupported_generation",
            offset: first.offset,
            end: first.end,
        };
        return result;
    }
    const firstKind =
        first.failure === undefined && format?.kind === "v2"
            ? classify(data, first.offset, false).kind
            : undefined;
    const firstOpener: SegmentOpener | undefined =
        firstKind === "header" || firstKind === "resync"
            ? openerOf(data, first.offset, first.end, firstKind, readerVersion)
            : undefined;
    const firstFraming =
        firstOpener &&
        framingOpenerOf(data, first.offset, first.end, firstOpener);
    if (firstOpener !== undefined && firstFraming?.kind !== "unreadable") {
        segment = emptySegment(firstOpener, firstFraming);
        segment.items.push({
            kind: firstKind as "header" | "resync",
            offset: first.offset,
            end: first.end,
        });
        segment.endOffset = first.end;
    } else {
        const candidate = walk.recover(scanner, 0, first, budget);
        if (candidate?.kind === "accepted") {
            result.prefixFailure = damageBefore(data, 0, candidate.offset);
            segment = recoveredSegment(candidate.offset, candidate);
        } else {
            const refusal =
                candidate?.kind === "refused"
                    ? {
                          position: 0,
                          offset: candidate.offset,
                          length: RESYNC_MAX,
                          count: candidate.count,
                      }
                    : undefined;
            // The refusal stands in the file when no segment opens, otherwise in the first segment (P1 6.7).
            if (firstOpener === undefined) result.resyncRefusal = refusal;
            if (firstOpener === undefined) {
                if (first.failure === undefined) {
                    result.opening = {
                        decision: "not_this_format",
                        offset: first.offset,
                        end: first.end,
                    };
                }
                result.stop =
                    first.failure !== undefined
                        ? {
                              kind: "framing",
                              reason: first.failure,
                              offset: first.offset,
                          }
                        : { kind: "lost_item", offset: first.offset };
                return result;
            }
            segment = emptySegment(firstOpener);
            segment.resyncRefusal = refusal;
            segment.items.push({
                kind: firstKind as "header" | "resync",
                offset: first.offset,
                end: first.end,
            });
            segment.endOffset = first.end;
        }
    }
    for (let next = walk.take(); next !== undefined; next = walk.take()) {
        if (next.failure === "nesting_depth") {
            // P1 section 6.3a: nothing after the refused byte is scanned or read.
            result.stop = { kind: "nesting_depth", offset: next.end };
            break;
        }
        const { registryVersion } = headerOf(segment.opener);
        const blind = segment.head === undefined;
        const kind: ItemKind =
            next.failure === undefined
                ? blind
                    ? classify(data, next.offset, true)
                    : classifyWithin(
                          data,
                          next.offset,
                          registryVersion,
                          readerVersion,
                      )
                : { kind: "unchecked" };
        // An unregistered kind loses the framing in a segment of version 1 only (P1-100).
        let lost =
            next.failure !== undefined ||
            (kind.kind === "malformed" &&
                (kind.code === undefined ||
                    registryVersion <= REGISTRY_VERSION));
        let begun: SegmentOpener | undefined;
        let framingOpener: SegmentOpener | undefined;
        let framingLink: FrameLink | undefined;
        let frame: WireFrame | undefined;
        if (next.failure === undefined) {
            if (kind.kind === "header" || kind.kind === "resync") {
                begun = openerOf(
                    data,
                    next.offset,
                    next.end,
                    kind.kind,
                    readerVersion,
                );
                framingOpener = framingOpenerOf(
                    data,
                    next.offset,
                    next.end,
                    begun,
                );
                lost = framingOpener.kind === "unreadable";
            } else if (kind.kind === "frame" && segment.framing !== undefined) {
                try {
                    const predecessor = segment.anchor ?? segment.head;
                    const observed = predecessor && {
                        predecessor,
                        ...observeFrame(
                            data,
                            next,
                            segment.items.length,
                            predecessor,
                            registryVersion,
                            walk,
                            budget,
                            identifierOf(segment) === undefined
                                ? undefined
                                : {
                                      h0: identifierOf(segment) as Uint8Array,
                                      earlier: segment.earlier,
                                  },
                            segment.ordinary,
                        ),
                    };
                    frame = observed?.wire;
                    if (frame !== undefined) {
                        frame.detached =
                            !frame.transparent &&
                            segment.anchor !== undefined &&
                            (segment.head === undefined ||
                                !bytesEqual(segment.anchor, segment.head));
                    }
                    const judged = judgeFraming(
                        data,
                        next,
                        segment.framing,
                        walk,
                        observed,
                    );
                    lost = judged.lost;
                    framingLink = judged.link;
                } catch (error) {
                    if (!(error instanceof FramingError)) throw error;
                    result.stop = {
                        kind: "framing",
                        reason: error.reason,
                        offset: next.offset,
                    };
                    break;
                }
            } else if (
                (kind.kind === "locator" || kind.kind === "offsets") &&
                segment.framing !== undefined
            ) {
                try {
                    checkClosingGrammar(data, {
                        kind: kind.kind,
                        offset: next.offset,
                        end: next.end,
                    });
                } catch (error) {
                    if (!(error instanceof HeaderError)) throw error;
                    lost = true;
                }
            }
        }
        if (lost) {
            const recovered = recoverLostItem(
                segment,
                walk,
                scanner,
                budget,
                next,
                data,
                recovery,
            );
            if (recovered?.kind === "accepted") {
                finish(segment, data, capacity, budget, verifier, recovery);
                result.segments.push(segment);
                segment = recoveredSegment(recovered.offset, recovered);
                continue;
            }
            if (recovered?.kind === "parity") continue;
        }
        if (next.failure !== undefined) {
            result.stop = {
                kind: "framing",
                reason: next.failure,
                offset: next.offset,
            };
            break;
        }
        if (kind.kind === "header" || kind.kind === "resync") {
            if (begun === undefined)
                throw new V2InvariantError("an opener is classified");
            segment.endOffset = next.offset;
            finish(segment, data, capacity, budget, verifier, recovery);
            result.segments.push(segment);
            segment = emptySegment(begun, framingOpener);
            segment.items.push({
                kind: kind.kind,
                offset: next.offset,
                end: next.end,
            });
            segment.endOffset = next.end;
            continue;
        }
        if (segment.framing !== undefined) {
            segment.framing.healed = framingLink?.state === "healed";
            segment.framing.predecessor =
                framingLink?.effectiveIdentifier ?? segment.framing.predecessor;
        }
        if (frame !== undefined) {
            if (frame.link.effectiveIdentifier !== undefined) {
                segment.head = frame.link.effectiveIdentifier;
                segment.anchor = undefined;
            }
            rememberParity(
                segment,
                data,
                next,
                frame,
                registryVersion > readerVersion,
            );
            segment.frames.push(frame);
            if (
                !frame.transparent &&
                frame.link.effectiveIdentifier !== undefined
            ) {
                segment.ordinary.push({
                    frameType: frame.frameType,
                    direct:
                        "frame" in frame.envelope &&
                        frame.envelope.frame.storage.kind !== "reference",
                    link: frame.link.state,
                    payload: frame.payload,
                });
            }
        }
        segment.items.push({
            kind: blind ? "unchecked" : kind.kind,
            offset: next.offset,
            end: next.end,
            reason:
                !blind && kind.kind === "malformed" ? kind.reason : undefined,
            code: !blind && kind.kind === "unknown" ? kind.code : undefined,
        });
        segment.endOffset = next.end;
    }
    result.stop ??=
        walk.limitOffset === undefined
            ? undefined
            : { kind: "item_limit", offset: walk.limitOffset };
    finish(segment, data, capacity, budget, verifier, recovery);
    result.segments.push(segment);
    return result;
}
