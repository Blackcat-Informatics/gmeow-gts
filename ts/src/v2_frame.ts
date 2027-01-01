// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Frame envelopes (P1 sections 3 and 4): the decode of one deterministic frame
//! at a known item boundary, reporting the first malformed field and its offset.

import {
    compareBytes,
    Decoder,
    HeaderError,
    signatureOrderKey,
    type HeaderReason,
} from "./v2_decoder.js";
import { contextHash } from "./v2_integrity.js";

const FRAME = 2n;
const CHUNK = 8n;
const EXTERNAL = 12n;
const KEYS = 17n;
export const SEALED = 18n;
export const COMMIT = 14n;
export const INDEX = 15n;
export const STRUCTURAL_INDEX = 21n;
/** The registry version 3 frame types that follow the structural index (P2 section 3). */
export const SNAPSHOT = 19n;
export const CERTIFICATION = 20n;
export const SUMMARY = 22n;
export const STATE_PAGE = 23n;
export const EXECUTABLE = 24n;
export const STRING_INDEX = 25n;
export const SOURCE_INDEX = 26n;
export function lastFrameType(version: bigint): bigint {
    return version >= 3n ? 26n : version === 2n ? 18n : 16n;
}

/** Whether a frame type may refer to an earlier payload of its segment (P1 section 3.1a). */
export function referenceEligible(frameType: bigint): boolean {
    return (frameType >= 1n && frameType <= 11n) || frameType === 13n;
}

/** The frame types of registry version 3 that are not critical, ordinary and unsealed. */
function versionThree(frameType: bigint, version: bigint): boolean {
    return (
        version >= 3n &&
        (frameType === SNAPSHOT ||
            frameType === CERTIFICATION ||
            frameType === STRUCTURAL_INDEX ||
            frameType === SUMMARY ||
            frameType === STATE_PAGE ||
            frameType === EXECUTABLE ||
            frameType === STRING_INDEX ||
            frameType === SOURCE_INDEX)
    );
}

export function closingIndex(
    type: bigint | undefined,
    version: bigint,
): boolean {
    return type === INDEX || (version >= 3n && type === STRUCTURAL_INDEX);
}
export const PARITY = 16n;

/** The first malformed field of a frame and its absolute input offset. */
export class FrameError extends Error {
    constructor(
        readonly reason: HeaderReason,
        readonly offset: number,
    ) {
        super(`${reason} at offset ${offset}`);
    }
}

/** The storage record, including the original bytes of a future storage form. */
export type Storage =
    | { kind: "plain" }
    | { kind: "compressed"; codec: bigint; storedCheck: Uint8Array }
    /** `stored_reference`: the payload of the ordinary frame `target` (P1 section 3.1a). */
    | { kind: "reference"; target: bigint }
    | { kind: "unknown"; tag: bigint; encoded: Uint8Array };

/** One signature of a frame, in envelope order. */
export interface Signature {
    algorithm: bigint;
    keyId: Uint8Array;
    value: Uint8Array;
}

/** A parsed frame, borrowing the original encoded fields and stored payload. */
export interface Frame {
    frameType: bigint;
    /** Whether a reader must refuse the frame if it does not understand it. */
    critical: boolean;
    /** Whether the frame is transparent to readers of its content. */
    transparent: boolean;
    content: Uint8Array;
    decodedLength: bigint;
    payloadDigest: Uint8Array;
    storage: Storage;
    storedPayload: Uint8Array;
    identifier: Uint8Array;
    signatures: Signature[];
    /** The encoded size of the signatures element in bytes. */
    encodedSignaturesSize: number;
    /** The encoded identity fields of the frame. */
    identityFields: Uint8Array;
    /** The offset of the first byte after the frame. */
    nextOffset: number;
}

function validDecodedLength(frameType: bigint, length: bigint): boolean {
    if (frameType === COMMIT || frameType === EXTERNAL) return length === 0n;
    if (frameType === CHUNK) return length !== 0n;
    return true;
}

function registryCode(decoder: Decoder, last: bigint, newer: boolean): bigint {
    return decoder.code(newer ? (1n << 64n) - 1n : last);
}

/**
 * The shape of an option whose tag is judged with the values of its record: `[1]`, `[2, value]`
 * read by `read`, or an array of closed items after any other tag.
 */
function optionShape(decoder: Decoder, read: (decoder: Decoder) => void): void {
    const error = decoder.error("wrong_length");
    const size = decoder.head(4);
    if (size === 0n) throw error;
    const tag = decoder.uint();
    if ((tag === 1n || tag === 2n) && size !== tag) throw error;
    if (tag === 2n) {
        read(decoder);
    } else if (tag !== 1n) {
        for (let index = 1n; index < size; index++) decoder.closedItem();
    }
}

/** The content record of a frame of `frameType`, or any closed item of a later type. */
export function frameContent(
    decoder: Decoder,
    frameType: bigint,
    version = 1n,
    readerVersion = 1n,
): void {
    // A reader of registry 2 or later judges the content of a keys or sealed frame whatever the
    // version of the segment (P1 section 3.1).
    if (readerVersion >= 2n && (frameType === 17n || frameType === 18n)) {
        decoder.record(frameType === 17n ? 2 : 3);
        decoder.uint();
        decoder.uint();
        if (frameType === 18n) decoder.byteString(32);
        return;
    }
    if (frameType === 1n) {
        decoder.record(4);
        decoder.uint();
        const count = decoder.head(4);
        for (let index = 0n; index < count; index++) {
            decoder.record(2);
            decoder.uint();
            decoder.uint();
        }
        decoder.uint();
        decoder.uint();
        return;
    }
    if (frameType === STRING_INDEX && version >= 3n) {
        decoder.record(6);
        decoder.uint();
        optionShape(decoder, (reader) => reader.uint());
        decoder.record(2);
        const algorithm = decoder.uint();
        decoder.byteString(algorithm === 1n ? 32 : undefined);
        decoder.uint();
        decoder.uint();
        decoder.uint();
        return;
    }
    if (version >= 3n) {
        if (frameType === SNAPSHOT || frameType === CERTIFICATION) {
            decoder.record(0);
            return;
        }
        if (frameType === SUMMARY) {
            decoder.record(2);
            decoder.uint();
            decoder.uint();
            return;
        }
        if (frameType === STATE_PAGE) {
            decoder.record(6);
            decoder.uint();
            decoder.byteString(32);
            decoder.record(2);
            decoder.record(2);
            const algorithm = decoder.uint();
            decoder.byteString(algorithm === 1n ? 32 : undefined);
            decoder.uint();
            decoder.uint();
            decoder.uint();
            decoder.uint();
            return;
        }
        if (frameType === EXECUTABLE) {
            decoder.record(1);
            decoder.uint();
            return;
        }
        if (frameType === SOURCE_INDEX) {
            decoder.record(5);
            for (let field = 0; field < 5; field++) decoder.uint();
            return;
        }
    }
    let shape: string;
    if ((frameType >= 2n && frameType <= 4n) || frameType === 13n) shape = "uu";
    else if (frameType >= 5n && frameType <= 7n) shape = "u";
    else if (frameType === 8n) shape = "d";
    else if (frameType === 9n) shape = "dm";
    else if (frameType === 10n) shape = "dumu";
    else if (frameType === 11n) shape = "duu";
    else if (frameType === 12n) shape = "num";
    else if (frameType === 14n || closingIndex(frameType, version))
        shape = "ud";
    else if (frameType === 16n) shape = "uuudd";
    else {
        decoder.closedItem();
        return;
    }
    decoder.record(shape.length);
    for (const field of shape) {
        if (field === "u") {
            decoder.uint();
        } else if (field === "d") {
            decoder.byteString(32);
        } else if (field === "m") {
            optionShape(decoder, (reader) => reader.text());
        } else {
            decoder.record(2);
            const algorithm = decoder.uint();
            decoder.byteString(algorithm === 1n ? 32 : undefined);
        }
    }
}

/**
 * The storage record. `reference` tells whether the reader holds the tag of `stored_reference`, and
 * `forbidden` whether the segment is of an earlier version than that tag (P2-57).
 */
export function readStorage(
    decoder: Decoder,
    newer: boolean,
    decodedLength: bigint,
    reference = false,
    forbidden = false,
): Storage {
    const error = decoder.error("wrong_length");
    const size = decoder.head(4);
    if (size === 0n) throw error;
    // A reader that holds tag 3 judges its registry version before the shape of the record (P1-40b).
    const tag = registryCode(decoder, reference ? 3n : 2n, newer);
    if (tag === 3n && forbidden) {
        throw new HeaderError("forbidden_combination", error.offset);
    }
    if (tag === 1n && size === 1n) return { kind: "plain" };
    if (tag === 2n && size === 3n) {
        const codec = registryCode(decoder, 1n, newer);
        const storedCheck = decoder.byteString(16);
        if (decodedLength === 0n) {
            throw new HeaderError("forbidden_combination", error.offset);
        }
        return { kind: "compressed", codec, storedCheck };
    }
    if (tag === 1n || tag === 2n) throw error;
    if (tag === 3n && reference) {
        if (size !== 2n) throw error;
        return { kind: "reference", target: decoder.uint() };
    }
    for (let index = 1n; index < size; index++) decoder.closedItem();
    return {
        kind: "unknown",
        tag,
        encoded: decoder.bytes.subarray(error.offset, decoder.offset),
    };
}

/** The signatures list, in strictly increasing P6 order. */
export function readSignatures(decoder: Decoder, newer: boolean): Signature[] {
    let previous = decoder.bytes.subarray(0, 0);
    const signatures: Signature[] = [];
    const count = decoder.head(4);
    for (let index = 0n; index < count; index++) {
        const error = decoder.error("unordered_or_repeated");
        decoder.record(3);
        const algorithmError = decoder.error("unregistered_value");
        const algorithm = registryCode(decoder, 2n, newer);
        if (algorithm < 2n) throw algorithmError;
        const keyId = decoder.byteString(32);
        const value = decoder.byteString();
        const orderKey = signatureOrderKey(
            decoder.bytes.subarray(error.offset, decoder.offset),
            value.length,
        );
        if (compareBytes(orderKey, previous) <= 0) throw error;
        previous = orderKey;
        signatures.push({ algorithm, keyId, value });
    }
    return signatures;
}

export interface Identity {
    frameType: bigint;
    critical: boolean;
    transparent: boolean;
    content: Uint8Array;
    lengthOffset: number;
    decodedLength: bigint;
    payloadDigest: Uint8Array;
    encoded: Uint8Array;
}

/** The registry version that first registers a frame type above the parity frame (P2 section 3). */
function typeSince(frameType: bigint): bigint {
    if (frameType === 17n || frameType === 18n) return 2n;
    return frameType >= 19n && frameType <= 26n ? 3n : 0n;
}

/**
 * The frame type of a frame. A segment at or below the version of the reader holds only the types of
 * its own version: a type of a later version that the reader holds is a forbidden combination, and
 * any other is unregistered (P2-57).
 */
function registeredType(
    decoder: Decoder,
    registryVersion: bigint,
    readerVersion: bigint,
): bigint {
    const start = decoder.offset;
    const frameType = registryCode(decoder, PARITY, true);
    if (frameType <= PARITY || registryVersion > readerVersion) {
        return frameType;
    }
    const since = typeSince(frameType);
    if (since === 0n || since > readerVersion) {
        throw new HeaderError("unregistered_value", start);
    }
    if (since > registryVersion) {
        throw new HeaderError("forbidden_combination", start);
    }
    return frameType;
}

/**
 * The identity fields of a frame. `newer` is undefined when the fields are read from a
 * frame whose envelope failed: the type is then any `uint` and no flag is checked.
 */
export function frameIdentity(
    decoder: Decoder,
    newer: boolean | undefined,
    version = 1n,
    registryVersion = version,
    readerVersion = version,
): Identity {
    const start = decoder.offset;
    const frameType =
        newer === undefined
            ? decoder.uint()
            : registeredType(decoder, registryVersion, readerVersion);
    const checkFlags =
        newer !== undefined &&
        (frameType <= PARITY ||
            closingIndex(frameType, version) ||
            (readerVersion >= 2n &&
                (frameType === KEYS || frameType === SEALED)) ||
            (newer && versionThree(frameType, readerVersion)));
    let error = decoder.error("forbidden_combination");
    const critical = decoder.boolean();
    if (checkFlags && critical !== (frameType < COMMIT || frameType === SEALED))
        throw error;
    error = decoder.error("forbidden_combination");
    const transparent = decoder.boolean();
    if (
        checkFlags &&
        transparent !== (frameType === PARITY || frameType === STATE_PAGE)
    )
        throw error;
    const contentStart = decoder.offset;
    frameContent(decoder, frameType, version, readerVersion);
    const content = decoder.bytes.subarray(contentStart, decoder.offset);
    const lengthOffset = decoder.offset;
    const decodedLength = decoder.uint();
    const payloadDigest = decoder.byteString(32);
    return {
        frameType,
        critical,
        transparent,
        content,
        lengthOffset,
        decodedLength,
        payloadDigest,
        encoded: decoder.bytes.subarray(start, decoder.offset),
    };
}

/** The bytes that begin the plain storage of a parity frame (`storage` of `[1]`). */
const PLAIN_STORAGE = Uint8Array.of(0x81, 0x01);
/** The bytes of an empty `signatures` list. */
const NO_SIGNATURES = Uint8Array.of(0x80);

function startsWithAt(
    data: Uint8Array,
    offset: number,
    bytes: Uint8Array,
): boolean {
    return bytes.every((byte, index) => data[offset + index] === byte);
}

export function decodeEnvelope(
    data: Uint8Array,
    offset: number,
    registryVersion: bigint,
    parityOnly: boolean,
    readerVersion = 1n,
): { frame: Frame; lengthOffset: number } {
    const decoder = new Decoder(data, offset);
    const newer = registryVersion > 1n;
    decoder.record(11);
    const kindError = decoder.error("unregistered_value");
    if (decoder.uint() !== FRAME) throw kindError;
    const identity = frameIdentity(
        decoder,
        newer,
        registryVersion < readerVersion ? registryVersion : readerVersion,
        registryVersion,
        readerVersion,
    );
    let error = decoder.error("forbidden_combination");
    if (
        parityOnly &&
        (identity.frameType !== PARITY ||
            !startsWithAt(data, decoder.offset, PLAIN_STORAGE))
    ) {
        throw error;
    }
    const storage = readStorage(
        decoder,
        registryVersion > readerVersion,
        identity.decodedLength,
        readerVersion >= 3n,
        readerVersion >= 3n && registryVersion < 3n,
    );
    // The storage rules of a sealed frame are those of P8-19, judged after its payload check.
    const sealedFrame = readerVersion >= 2n && identity.frameType === SEALED;
    if (
        storage.kind === "reference" &&
        !sealedFrame &&
        (!referenceEligible(identity.frameType) ||
            identity.decodedLength === 0n)
    ) {
        throw error;
    }
    // A storage tag of a later version is no field failure but for parity (P1 section 3.3).
    if (
        storage.kind !== "plain" &&
        (identity.frameType === PARITY ||
            (storage.kind !== "unknown" &&
                readerVersion >= 3n &&
                (identity.frameType === CERTIFICATION ||
                    identity.frameType === STATE_PAGE ||
                    identity.frameType === EXECUTABLE ||
                    identity.frameType === STRING_INDEX ||
                    identity.frameType === SOURCE_INDEX)))
    ) {
        throw error;
    }
    const payloadError = decoder.error("forbidden_combination");
    const storedPayload = decoder.byteString();
    if (
        storage.kind === "reference" &&
        !sealedFrame &&
        storedPayload.length !== 0
    ) {
        throw payloadError;
    }
    // A sealed frame is stored plain (P8-19). The rule is judged once the payload check of its
    // bytes holds, and a frame that fails that check is judged no further (P8 7.2 step 1).
    // From version 2 the opening of the segment judges it, which leaves a stopped frame alone.
    if (
        storage.kind !== "plain" &&
        sealedFrame &&
        registryVersion < 2n &&
        BigInt(storedPayload.length) === identity.decodedLength &&
        compareBytes(
            contextHash("gts2 payload", storedPayload),
            identity.payloadDigest,
        ) === 0
    ) {
        throw error;
    }
    const identifier = decoder.byteString(32);
    error = decoder.error("forbidden_combination");
    if (parityOnly && !startsWithAt(data, decoder.offset, NO_SIGNATURES)) {
        throw error;
    }
    const signatures = readSignatures(decoder, registryVersion > readerVersion);
    if (
        (identity.frameType === PARITY ||
            (readerVersion >= 3n &&
                (identity.frameType === CERTIFICATION ||
                    identity.frameType === STATE_PAGE))) &&
        signatures.length !== 0
    ) {
        throw error;
    }
    return {
        frame: {
            frameType: identity.frameType,
            critical: identity.critical,
            transparent: identity.transparent,
            content: identity.content,
            decodedLength: identity.decodedLength,
            payloadDigest: identity.payloadDigest,
            storage,
            storedPayload,
            identifier,
            signatures,
            encodedSignaturesSize: decoder.offset - error.offset,
            identityFields: identity.encoded,
            nextOffset: decoder.offset,
        },
        lengthOffset: identity.lengthOffset,
    };
}

export function checkTypeLength(frame: Frame, offset: number): Frame {
    if (!validDecodedLength(frame.frameType, frame.decodedLength)) {
        throw new FrameError("out_of_range", offset);
    }
    return frame;
}

export function asFrameError<T>(read: () => T): T {
    try {
        return read();
    } catch (error) {
        if (error instanceof HeaderError) {
            throw new FrameError(error.reason, error.offset);
        }
        throw error;
    }
}

/**
 * Reads one deterministic frame envelope at a known item boundary. Links, payloads,
 * capacity and the meaning of the content are the reader's, after the envelope.
 *
 * @throws FrameError at the first malformed field, or at the decoded length when it
 * is not valid for the frame type.
 */
export function decodeFrame(
    data: Uint8Array,
    offset: number,
    registryVersion: bigint,
    readerVersion = 1n,
): Frame {
    const { frame, lengthOffset } = asFrameError(() =>
        decodeEnvelope(data, offset, registryVersion, false, readerVersion),
    );
    return checkTypeLength(frame, lengthOffset);
}

/**
 * Reads the envelope of a candidate parity frame at `offset` (P5 section 6.5): a frame of type
 * parity with plain storage and no signatures. Nothing else of the envelope is judged here.
 *
 * @throws FrameError at the first field that is not as the type states.
 */
export function decodeParityCandidate(
    data: Uint8Array,
    offset: number,
    registryVersion: bigint,
): { frame: Frame; lengthOffset: number } {
    return asFrameError(() =>
        decodeEnvelope(data, offset, registryVersion, true),
    );
}
