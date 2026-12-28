// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The grammar walk of the binding and suppression payloads (P3 sections 6.3, 7.1 and 9.1),
//! used to find the first typed failure in byte order. The walk reads records only; the checks
//! that need the whole payload (the count of records, the pairs of triple leaves) are decided
//! after every byte and are not part of it.

import { Decoder, HeaderError, type HeaderReason } from "./v2_decoder.js";
import { admittedPayloadFailure, operationContent } from "./v2_admission.js";
import { EXECUTABLE, SNAPSHOT, SUMMARY } from "./v2_frame.js";
import {
    firstPayloadFailure,
    payloadJudge,
    UnknownCode,
    unknownCode,
} from "./v2_typed_judge.js";

export const BINDINGS = 6n;
export const SUPPRESSION = 7n;

function tag(decoder: Decoder, last: number): number {
    const start = decoder.offset;
    const size = decoder.head(4);
    if (size === 0n) throw new HeaderError("wrong_length", start);
    const code = decoder.uint();
    if (code < 1n) throw new HeaderError("unregistered_value", start + 1);
    if (code > BigInt(last)) throw new UnknownCode(start + 1);
    if (size !== 2n) throw new HeaderError("wrong_length", start);
    return Number(code);
}

function leaf(decoder: Decoder): void {
    for (let pending = 1; pending > 0; pending--) {
        switch (tag(decoder, 3)) {
            case 1:
                decoder.uint();
                break;
            case 2:
                decoder.record(2);
                decoder.byteString(32);
                decoder.byteString();
                break;
            default:
                decoder.record(3);
                pending += 3;
        }
    }
}

function blob(decoder: Decoder): void {
    decoder.record(2);
    const start = decoder.offset;
    const code = decoder.uint();
    if (code < 1n) throw new HeaderError("unregistered_value", start);
    if (code > 1n) throw new UnknownCode(start);
    decoder.byteString(32);
}

function referent(decoder: Decoder): void {
    if (tag(decoder, 3) === 1) blob(decoder);
    else decoder.byteString(32);
}

function binding(decoder: Decoder): void {
    decoder.record(2);
    leaf(decoder);
    referent(decoder);
}

function suppression(decoder: Decoder): void {
    const kind = tag(decoder, 8);
    if (kind === 1 || kind === 3 || kind === 4) leaf(decoder);
    else if (kind === 5) blob(decoder);
    else if (kind === 8) binding(decoder);
    else {
        const width = kind === 6 ? 2 : 3;
        decoder.record(width + 1);
        for (let index = 0; index < width; index++) leaf(decoder);
        decoder.option(leaf);
    }
}

/** Walks the list of a binding or suppression payload. */
function records(decoder: Decoder, frameType: bigint): void {
    const count = decoder.head(4);
    for (let index = 0n; index < count; index++) {
        if (frameType === BINDINGS) binding(decoder);
        else suppression(decoder);
    }
}

/**
 * Whether the first value that decides a content frame of types 1 to 7, in its content record and
 * then in its verified payload, is one that a segment above the reader's version may hold and the
 * reader does not (P2-62). The rules that need the segment are not judged here.
 */
export function holdsNewerValue(
    frameType: bigint,
    content: Uint8Array,
    payload: Uint8Array,
    registryVersion: bigint,
    readerVersion: bigint,
): boolean {
    try {
        if (frameType === BINDINGS || frameType === SUPPRESSION) {
            records(new Decoder(payload, 0), frameType);
        } else {
            payloadJudge(
                frameType,
                content,
                registryVersion,
                readerVersion,
            )?.(payload);
        }
    } catch (error) {
        if (error instanceof HeaderError) return false;
        if (error instanceof UnknownCode) {
            return (
                unknownCode(error, registryVersion, readerVersion) === undefined
            );
        }
        throw error;
    }
    return false;
}

/**
 * Whether the first value of the content record that decides the frame is one of a later registry
 * version than the reader's: P2-62 gives the frame its outcome there, before its payload is judged.
 */
export function holdsNewerContentValue(
    frameType: bigint,
    content: Uint8Array | undefined,
    registryVersion: bigint,
    readerVersion: bigint,
): boolean {
    try {
        if (frameType === EXECUTABLE) {
            if (content !== undefined) {
                operationContent(
                    frameType,
                    content,
                    registryVersion > readerVersion,
                );
            }
        } else {
            payloadJudge(frameType, content, registryVersion, readerVersion);
        }
    } catch (error) {
        if (error instanceof HeaderError) return false;
        if (error instanceof UnknownCode) {
            return (
                unknownCode(error, registryVersion, readerVersion) === undefined
            );
        }
        throw error;
    }
    return false;
}

/** A typed failure of the grammar: its reason and the payload-relative offset where it is decided. */
export interface TypedFailure {
    reason: HeaderReason;
    offset: number;
}

/**
 * The first typed failure that the grammar of a binding or suppression payload
 * finds in byte order, among the bytes before `refused`, the offset of the first item deeper
 * than the nesting limit, or the payload length when there is none. The walk reads no byte at or after `refused`: a read that needs one
 * stops without a finding, as does a code of a later registry version. The other frame types
 * whose payload is CBOR are judged by the grammar of `v2_typed_judge.ts`, which also reads the
 * content record when `content` is given; a frame type with no grammar gives `undefined`.
 */
export function firstTypedFailure(
    frameType: bigint,
    payload: Uint8Array,
    refused: number,
    content: Uint8Array | undefined,
    registryVersion: bigint,
    readerVersion: bigint,
): TypedFailure | undefined {
    if (
        frameType === SNAPSHOT ||
        frameType === SUMMARY ||
        frameType === EXECUTABLE
    ) {
        return admittedPayloadFailure(
            frameType,
            content,
            payload,
            refused,
            registryVersion,
            readerVersion,
        );
    }
    if (frameType !== BINDINGS && frameType !== SUPPRESSION) {
        return firstPayloadFailure(
            frameType,
            content,
            payload,
            refused,
            registryVersion,
            readerVersion,
        );
    }
    const decoder = new Decoder(payload, 0);
    decoder.readLimit = refused;
    try {
        records(decoder, frameType);
    } catch (error) {
        if (error instanceof HeaderError) {
            return error.reason === "out_of_range"
                ? undefined
                : { reason: error.reason, offset: error.offset };
        }
        if (error instanceof UnknownCode)
            return unknownCode(error, registryVersion, readerVersion);
        throw error;
    }
    return undefined;
}
