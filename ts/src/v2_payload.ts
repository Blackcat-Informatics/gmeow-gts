// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Stored and decoded checks of a frame's payload under a file-wide capacity (P1 sections
//! 5.3 and 5.4). The classifier reads a parsed frame; the budget is shared by all frames of
//! one read, and the scan of resync candidates charges against the same total.

import { type Frame, type Storage } from "./v2_frame.js";

/** The fields of a frame that its payload check reads: a decoded frame has them all. */
export type PayloadFields = Pick<
    Frame,
    | "storage"
    | "storedPayload"
    | "decodedLength"
    | "payloadDigest"
    | "encodedSignaturesSize"
> & { content: { length: number }; frameType?: bigint };
import {
    contextHash,
    contextHashParts,
    decodeZstd,
    zstdHeader,
} from "./v2_integrity.js";
import {
    CBOR_PAYLOAD_TYPES,
    depthRefusal,
    NESTING_LIMIT,
    SHALLOW_PAYLOAD_TYPES,
} from "./v2_framing.js";
import { REGISTRY_VERSION } from "./v2_header.js";
import { firstTypedFailure } from "./v2_records.js";
import { mustEncode } from "./wire.js";

/** The capacity of one read (P1 section 5.4). */
export interface ReadCapacity {
    storedBytesPerFrame: bigint;
    decodedBytesPerFrame: bigint;
    decodedBytesPerRead: bigint;
    itemsPerRead: bigint;
}

/** The capacity that a reader applies when its caller gives none. */
export const DEFAULT_CAPACITY: ReadCapacity = {
    storedBytesPerFrame: 1n << 26n,
    decodedBytesPerFrame: 1n << 26n,
    decodedBytesPerRead: 1n << 36n,
    itemsPerRead: 1n << 26n,
};

/** Why a payload that is present was not checked. */
export type PayloadRefusal =
    | { kind: "stored_size"; count: bigint }
    | { kind: "decoded_size"; count: bigint }
    | { kind: "total_decoded"; count: bigint }
    | { kind: "nesting_depth"; count: bigint }
    /** `code` is the storage tag, or the codec of a compressed storage (P2-60). */
    | { kind: "unknown_codec"; code: bigint };

/** Why a payload that was checked does not hold. */
export type PayloadDamage =
    | "codec_constraint"
    | "decode_failed"
    | "decoded_length"
    | "payload_digest"
    | "malformed_fields"
    | "reference_target";

/** The outcome of a payload check. */
export type PayloadState =
    | { kind: "verified"; decoded: Uint8Array }
    | { kind: "damaged"; damage: PayloadDamage }
    | {
          kind: "unchecked";
          refusal: PayloadRefusal;
          /**
           * The decoded bytes of a payload that its own depth refuses, kept for the rules that the
           * content phase judges before the refusal.
           */
          decoded?: Uint8Array;
      };

/**
 * The result of the lookup of the target of a `stored_reference` (P1 section 3.1a): the decoded
 * bytes of a verified target, the refusal of an unchecked one that the referring frame repeats,
 * or damage.
 */
export type ReferenceTarget =
    | { kind: "verified"; decoded: Uint8Array }
    | { kind: "unchecked"; refusal: PayloadRefusal }
    | { kind: "damaged" };

/** The payload check of one frame: the stored-check outcome, and the payload outcome. */
export interface PayloadCheck {
    storedMatches: boolean | undefined;
    state: PayloadState;
    /** Whether the refusal is that of the target of a `stored_reference`, which reports it (P1-40c). */
    inherited?: boolean;
}

/**
 * Whether the stored check of a compressed frame matches its stored chunks (P1 section
 * 5.3). `undefined` for plain storage, which has no stored check.
 */
export function storedMatches(
    storage: Storage,
    chunks: readonly Uint8Array[],
): boolean | undefined {
    if (storage.kind !== "compressed") return undefined;
    const digest = contextHashParts("gts2 stored", [
        mustEncode([storage.codec]),
        ...chunks,
    ]);
    return equal(digest.subarray(0, 16), storage.storedCheck);
}

function equal(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
    return (
        data.length >= prefix.length &&
        equal(data.subarray(0, prefix.length), prefix)
    );
}

/**
 * The depth refusal of a decoded payload that is a CBOR root of its own with an item at depth
 * 1025 (P1 section 6.3a). The scan only locates the refused item; a typed failure that the
 * grammar finds at an earlier offset stands, and no refusal is made for the payload.
 */
function nestingRefusal(
    frameType: bigint,
    decoded: Uint8Array,
    content: Uint8Array | undefined,
    registryVersion: bigint,
    readerVersion: bigint,
): PayloadState | undefined {
    if (
        !CBOR_PAYLOAD_TYPES.has(frameType) ||
        SHALLOW_PAYLOAD_TYPES.has(frameType)
    ) {
        return undefined;
    }
    const refused = depthRefusal(decoded, NESTING_LIMIT);
    if (refused === undefined) return undefined;
    // A typed failure decided before the refused item stands; the payload is then not refused.
    if (
        firstTypedFailure(
            frameType,
            decoded,
            refused,
            content,
            registryVersion,
            readerVersion,
        ) !== undefined
    ) {
        return undefined;
    }
    return depthOutcome(decoded);
}

/** The refusal of the decoded payload `decoded` for its depth, without any typed finding. */
function depthOutcome(decoded: Uint8Array): PayloadState {
    return {
        kind: "unchecked",
        refusal: { kind: "nesting_depth", count: BigInt(NESTING_LIMIT + 1) },
        decoded,
    };
}

/**
 * Refuses the payload of a frame that no rule of a part judges: a verified payload of a CBOR type
 * with an item deeper than the limit is refused for its depth, whatever typed failure stands before
 * that item (P1 6.3a, "Shallow findings"). Every other state is kept.
 */
export function refuseDeep(
    frameType: bigint | undefined,
    payload: PayloadCheck,
    readerVersion: bigint,
): void {
    const state = payload.state;
    if (
        readerVersion >= 3n &&
        state.kind === "verified" &&
        frameType !== undefined &&
        CBOR_PAYLOAD_TYPES.has(frameType) &&
        depthRefusal(state.decoded, NESTING_LIMIT) !== undefined
    ) {
        payload.state = depthOutcome(state.decoded);
    }
}

/**
 * Gives a `stored_reference` the refusal of its target for depth, unless a step before the lookup
 * or the lookup itself decides its outcome (P1-40c). The checks of its length and its digest come
 * after the state of the target, so they decide nothing here. Returns whether it is inherited.
 */
export function inheritDepth(
    payload: PayloadCheck,
    refusal: PayloadRefusal,
): boolean {
    const state = payload.state;
    const lookedUp =
        state.kind === "verified" ||
        (state.kind === "unchecked" &&
            state.refusal.kind === "nesting_depth") ||
        (state.kind === "damaged" &&
            (state.damage === "decoded_length" ||
                state.damage === "payload_digest"));
    if (!lookedUp) return false;
    payload.state = { kind: "unchecked", refusal };
    payload.inherited = true;
    return true;
}

/** The decoded bytes of a frame's payload, or the reason it does not hold (P1 section 5.4). */
export function checkPayload(
    frame: PayloadFields,
    readerVersion: bigint,
    registryVersion: bigint,
    target?: ReferenceTarget,
): PayloadState {
    const stored = frame.storedPayload;
    const length = frame.decodedLength;
    let decoded: Uint8Array;
    // The payload check of a sealed frame runs no codec: the stored bytes are `C` (P8 7.2, step 1).
    const sealed =
        frame.frameType === 18n && readerVersion >= 2n && registryVersion >= 2n;
    const storage = sealed ? ({ kind: "plain" } as const) : frame.storage;
    if (storage.kind === "plain") {
        if (BigInt(stored.length) !== length) {
            return { kind: "damaged", damage: "decoded_length" };
        }
        decoded = stored;
    } else if (storage.kind === "compressed" && storage.codec === 1n) {
        const header = zstdHeader(Number(length));
        if (length === 0n || !startsWith(stored, header)) {
            return { kind: "damaged", damage: "codec_constraint" };
        }
        const output = decodeZstd(stored, header.length, Number(length));
        if (output === undefined) {
            return { kind: "damaged", damage: "decode_failed" };
        }
        decoded = output;
    } else if (storage.kind === "reference") {
        if (target === undefined || target.kind === "damaged") {
            return { kind: "damaged", damage: "reference_target" };
        }
        if (target.kind === "unchecked") {
            return { kind: "unchecked", refusal: target.refusal };
        }
        decoded = target.decoded;
        if (BigInt(decoded.length) !== length) {
            return { kind: "damaged", damage: "decoded_length" };
        }
    } else {
        const code = storage.kind === "unknown" ? storage.tag : storage.codec;
        return { kind: "unchecked", refusal: { kind: "unknown_codec", code } };
    }
    if (!equal(contextHash("gts2 payload", decoded), frame.payloadDigest)) {
        return { kind: "damaged", damage: "payload_digest" };
    }
    if (readerVersion >= 3n && frame.frameType !== undefined) {
        const refused = nestingRefusal(
            frame.frameType,
            decoded,
            frame.content instanceof Uint8Array ? frame.content : undefined,
            registryVersion,
            readerVersion,
        );
        if (refused !== undefined) return refused;
    }
    return { kind: "verified", decoded };
}

/** Why the charge of a parity candidate was refused (P5 section 7.2, step 6). */
export type ChargeRefusal =
    { kind: "frame" } | { kind: "total"; count: bigint | undefined };

/**
 * The file-wide budget of decoded bytes for one read. A charge that the total refuses
 * is refused from then on: every later charge and check in the read is unchecked.
 */
export class PayloadBudget {
    #total = 0n;
    #refused = false;
    #prepaid: bigint | undefined;

    /**
     * `readerVersion` is the registry version that the reader declares. From version 3 it applies
     * the nesting bound to decoded payloads (P1 section 6.3a), and it is the version that a
     * code of a segment is judged against (P1 section 2.7).
     */
    constructor(
        readonly capacity: ReadCapacity = DEFAULT_CAPACITY,
        readonly readerVersion = 1n,
    ) {}

    /** The decoded bytes charged to the total so far. */
    get total(): bigint {
        return this.#total;
    }

    /** Whether a charge has refused the total of the read. */
    get totalRefused(): boolean {
        return this.#refused;
    }

    /**
     * Charges `length` decoded bytes to the total. Returns the total that the charge would
     * have made when it is refused, or `undefined` when it is admitted.
     */
    charge(length: bigint): bigint | undefined {
        const next = this.#total + length;
        if (!this.#refused && next <= this.capacity.decodedBytesPerRead) {
            this.#total = next;
            return undefined;
        }
        this.#refused = true;
        return next;
    }

    /**
     * Charges one parity candidate of `stored` and `decoded` bytes (P5 section 7.2, step 6). A
     * candidate above the size of one frame is refused without a charge; a candidate that the
     * total refuses reports the total it would make, or none when the total was refused before.
     */
    chargeCandidate(
        stored: bigint,
        decoded: bigint,
    ): ChargeRefusal | undefined {
        if (this.#refused) return { kind: "total", count: undefined };
        if (
            stored > this.capacity.storedBytesPerFrame ||
            decoded > this.capacity.decodedBytesPerFrame
        ) {
            return { kind: "frame" };
        }
        const count = this.charge(decoded);
        return count === undefined ? undefined : { kind: "total", count };
    }

    /** Records that the decoded length of the next frame was already charged. */
    prepay(decoded: bigint): void {
        this.#prepaid = decoded;
    }

    private admit(frame: PayloadFields): PayloadRefusal | undefined {
        if (!this.#refused) {
            const sizes = [
                frame.storedPayload.length,
                frame.content.length,
                frame.encodedSignaturesSize,
            ];
            for (const size of sizes) {
                if (BigInt(size) > this.capacity.storedBytesPerFrame) {
                    return { kind: "stored_size", count: BigInt(size) };
                }
            }
            if (frame.decodedLength > this.capacity.decodedBytesPerFrame) {
                return { kind: "decoded_size", count: frame.decodedLength };
            }
        }
        const prepaid = this.#prepaid;
        this.#prepaid = undefined;
        const owed = prepaid === frame.decodedLength ? 0n : frame.decodedLength;
        const count = this.charge(owed);
        return count === undefined
            ? undefined
            : { kind: "total_decoded", count };
    }

    /** The payload check of `frame`, charged against this budget. */
    check(
        frame: PayloadFields,
        storedMatches: boolean | undefined,
        registryVersion: bigint = REGISTRY_VERSION,
        target?: ReferenceTarget,
    ): PayloadCheck {
        const refusal = this.admit(frame);
        const state =
            refusal === undefined
                ? checkPayload(
                      frame,
                      this.readerVersion,
                      registryVersion,
                      target,
                  )
                : { kind: "unchecked" as const, refusal };
        return {
            storedMatches,
            state,
            inherited:
                refusal === undefined &&
                frame.storage.kind === "reference" &&
                target?.kind === "unchecked",
        };
    }
}
