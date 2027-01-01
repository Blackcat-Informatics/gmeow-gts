// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealing of registry version 2 (P8 sections 5, 6 and 7.2): the key schedule, the
//! padding, the associated data, the synthetic value, the AES-256-GCM-SIV cipher, the clear
//! content of a sealed frame, the sealed inner record and the check of its inner payload.
//!
//! These functions hold no budget and no file. The segment opener (`v2_sealed_segment.ts`)
//! judges the frame's place and key, makes the opening debit and then calls them.

import { hmac } from "@noble/hashes/hmac.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { encodeCanonical } from "./browser_wire.js";
import { contextHash } from "./v2_integrity.js";
import { decodeZstd, zstdHeader } from "./v2_integrity.js";
import { READER_REGISTRY_VERSION } from "./v2_scope.js";
import { Decoder, HeaderError, type HeaderReason } from "./v2_decoder.js";
import { frameContent } from "./v2_frame.js";
import { FramingError, itemEnd, NESTING_LIMIT } from "./v2_framing.js";

/** The one sealing cipher of registry version 2, `aes256_gcm_siv` (P8 3.2). */
export const AES_256_GCM_SIV = 1n;
/** The purpose `aead` of the key schedule, `K_aead` (P8 3.2). */
export const SEAL_PURPOSE_AEAD = 1n;
/** The purpose `commit` of the key schedule, `K_commit` (P8 3.2). */
export const SEAL_PURPOSE_COMMIT = 2n;
/** The zstd codec, the one `codec` that the inner payload of a sealed frame may hold (P1). */
export const ZSTD_CODEC = 1n;
/** `max_sealed_plaintext`: `2^27` bytes of padded plaintext (P8 7.1). */
export const MAX_SEALED_PLAINTEXT = 1 << 27;
/** The least length of a sealed frame's payload, the 16-byte tag and one byte (P8-22). */
export const MIN_SEALED_PAYLOAD = 17;
/** The greatest length of a sealed frame's payload, `2^27 + 16` bytes (P8-22). */
export const MAX_SEALED_PAYLOAD = (1 << 27) + 16;
/** `max_key_context`: the longest key context, in bytes (P8 7.1). */
export const MAX_KEY_CONTEXT = 64;
/** `max_failed_openings`: the failed openings per segment key within one read (P8 7.1). */
export const MAX_FAILED_OPENINGS = 1 << 10;

const DIGEST_LENGTH = 32;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/** The keys of the seal, derived from one segment key (P8 5). */
export interface SealKeys {
    aead: Uint8Array;
    commit: Uint8Array;
}

function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
    if (left.length !== right.length) return false;
    let difference = 0;
    for (let index = 0; index < left.length; index++) {
        difference |= left[index] ^ right[index];
    }
    return difference === 0;
}

/**
 * `K_aead` and `K_commit` of P8 5: `PRK = HMAC(0^32, SK)`, then the expansion of 32 bytes
 * with `info(p) = E([cipher, purpose])`.
 *
 * @throws RangeError when the segment key is not 32 bytes (P8 4.1).
 */
export function deriveSealKeys(segmentKey: Uint8Array): SealKeys {
    if (segmentKey.length !== DIGEST_LENGTH) {
        throw new RangeError("a segment key is 32 bytes");
    }
    const prk = extract(sha256, segmentKey, new Uint8Array(DIGEST_LENGTH));
    const info = (purpose: bigint): Uint8Array =>
        encodeCanonical([AES_256_GCM_SIV, purpose]);
    return {
        aead: expand(sha256, prk, info(SEAL_PURPOSE_AEAD), DIGEST_LENGTH),
        commit: expand(sha256, prk, info(SEAL_PURPOSE_COMMIT), DIGEST_LENGTH),
    };
}

/** The bit length of a positive integer `n`, the number of binary digits it has. */
function bitLength(n: number): number {
    return n.toString(2).length;
}

/**
 * `padme(n)` of P8 6.5: the smallest multiple of `2^z` that is not below `n`, where
 * `e = floor(log2 n)`, `s = floor(log2 e) + 1` and `z = e - s`.
 *
 * @throws RangeError when `n` is not a non-negative safe integer.
 */
export function padmeLength(n: number): number {
    if (!Number.isSafeInteger(n) || n < 0) {
        throw new RangeError("a length is a non-negative integer");
    }
    if (n < 2) return n;
    const e = bitLength(n) - 1;
    const s = bitLength(e);
    const z = e - s;
    const quantum = 2 ** z;
    return Math.ceil(n / quantum) * quantum;
}

/** `pad(x)`: the item followed by zero bytes up to `padme(len(x))` (P8 6.5, P8-30). */
export function padPlaintext(item: Uint8Array): Uint8Array {
    const length = padmeLength(item.length);
    const out = new Uint8Array(length);
    out.set(item);
    return out;
}

/**
 * `AD = E([header_identifier, key_id, context, key_index, ordinal])` (P8 6.2, P8-23).
 *
 * @throws RangeError when `key_id` is not 32 bytes or `context` is longer than 64 bytes.
 */
export function sealAssociatedData(
    headerIdentifier: Uint8Array,
    keyId: Uint8Array,
    context: Uint8Array,
    keyIndex: bigint,
    ordinal: bigint,
): Uint8Array {
    if (keyId.length !== DIGEST_LENGTH) {
        throw new RangeError("a key identifier is 32 bytes");
    }
    if (context.length > MAX_KEY_CONTEXT) {
        throw new RangeError("a key context is at most 64 bytes");
    }
    return encodeCanonical([
        headerIdentifier,
        keyId,
        context,
        keyIndex,
        ordinal,
    ]);
}

/** `sv = HMAC(K_commit, AD || P)`, all 32 bytes (P8 6.3). */
export function syntheticValue(
    commitKey: Uint8Array,
    associatedData: Uint8Array,
    plaintext: Uint8Array,
): Uint8Array {
    return hmac(sha256, commitKey, concat(associatedData, plaintext));
}

/**
 * `AES-256-GCM-SIV.Encrypt` of RFC 8452 with a 32-byte key, a 12-byte nonce and the
 * associated data, returning the ciphertext followed by the 16-byte tag.
 *
 * @throws RangeError when the key or the nonce has the wrong length.
 */
export function gcmsivEncrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    associatedData: Uint8Array,
    plaintext: Uint8Array,
): Uint8Array {
    checkCipherArguments(key, nonce);
    return gcmsiv(key, nonce, associatedData).encrypt(plaintext);
}

/**
 * `AES-256-GCM-SIV.Decrypt` of RFC 8452. Returns `undefined` when the tag does not verify.
 *
 * @throws RangeError when the key or the nonce has the wrong length, or the input is shorter
 *   than the tag.
 */
export function gcmsivDecrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    associatedData: Uint8Array,
    ciphertext: Uint8Array,
): Uint8Array | undefined {
    checkCipherArguments(key, nonce);
    if (ciphertext.length < TAG_LENGTH) {
        throw new RangeError("a ciphertext holds its 16-byte tag");
    }
    try {
        return gcmsiv(key, nonce, associatedData).decrypt(ciphertext);
    } catch (error) {
        if (error instanceof RangeError) throw error;
        return undefined;
    }
}

function checkCipherArguments(key: Uint8Array, nonce: Uint8Array): void {
    if (key.length !== 32) throw new RangeError("an AES-256 key is 32 bytes");
    if (nonce.length !== NONCE_LENGTH) {
        throw new RangeError("an AES-GCM-SIV nonce is 12 bytes");
    }
}

/** The clear content of a sealed frame, `[key_index, ordinal, sv]` (P8 6.1). */
export interface SealedContent {
    keyIndex: bigint;
    ordinal: bigint;
    sv: Uint8Array;
}

/**
 * Judges the clear content of a sealed frame against `sealed_content` (P8 6.1, P8-19): the
 * first violation in the order of its bytes, with the reason of the container's decoder.
 */
export function decodeSealedContent(
    content: Uint8Array,
):
    | { tag: "ok"; content: SealedContent }
    | { tag: "malformed"; reason: HeaderReason } {
    const decoder = new Decoder(content, 0);
    try {
        decoder.record(3);
        const keyIndex = decoder.uint();
        const ordinal = decoder.uint();
        const sv = decoder.byteString(DIGEST_LENGTH);
        if (decoder.offset !== content.length) {
            return { tag: "malformed", reason: "wrong_length" };
        }
        return { tag: "ok", content: { keyIndex, ordinal, sv } };
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
}

/** The outcome of steps 5 to 7 of P8 7.2 for one ciphertext. */
export type OpeningOutcome =
    | { tag: "opened"; plaintext: Uint8Array }
    | { tag: "refused"; reason: "aead" | "commitment" };

/**
 * Steps 5 to 7 of P8 7.2: derives the keys and the associated data, decrypts with the nonce
 * `sv[0..12]`, and recomputes the synthetic value over `AD || P` and compares all 32 bytes.
 * A failed tag is `aead`; a tag that verifies with a different synthetic value is
 * `commitment` (P8 7.3). The caller makes the opening debit first (P7 tag 2).
 *
 * @throws RangeError when the segment key, identifiers or content lengths are malformed.
 */
export function openSealed(args: {
    segmentKey: Uint8Array;
    headerIdentifier: Uint8Array;
    keyId: Uint8Array;
    context: Uint8Array;
    content: SealedContent;
    ciphertext: Uint8Array;
}): OpeningOutcome {
    const keys = deriveSealKeys(args.segmentKey);
    const associatedData = sealAssociatedData(
        args.headerIdentifier,
        args.keyId,
        args.context,
        args.content.keyIndex,
        args.content.ordinal,
    );
    const nonce = args.content.sv.subarray(0, NONCE_LENGTH);
    const plaintext = gcmsivDecrypt(
        keys.aead,
        nonce,
        associatedData,
        args.ciphertext,
    );
    if (plaintext === undefined) return { tag: "refused", reason: "aead" };
    const expected = syntheticValue(keys.commit, associatedData, plaintext);
    if (!equalBytes(expected, args.content.sv)) {
        return { tag: "refused", reason: "commitment" };
    }
    return { tag: "opened", plaintext };
}

/**
 * The writer's seal of P8 6.4 steps 3 to 6 for a padded plaintext: the sealed content and the
 * ciphertext with its tag. It is deterministic; a caller applies the length and count
 * refusals of steps 1 and 2 before the call.
 *
 * @throws RangeError when the plaintext is not padded to `padme`, is longer than the bound, or
 *   a key, identifier or context is malformed.
 */
export function sealPlaintext(args: {
    segmentKey: Uint8Array;
    headerIdentifier: Uint8Array;
    keyId: Uint8Array;
    context: Uint8Array;
    keyIndex: bigint;
    ordinal: bigint;
    plaintext: Uint8Array;
}): { content: SealedContent; ciphertext: Uint8Array } {
    if (args.plaintext.length > MAX_SEALED_PLAINTEXT) {
        throw new RangeError("a sealed plaintext is at most 2^27 bytes");
    }
    if (args.plaintext.length !== padmeLength(args.plaintext.length)) {
        throw new RangeError("a sealed plaintext is padded by padme (P8-30)");
    }
    const keys = deriveSealKeys(args.segmentKey);
    const associatedData = sealAssociatedData(
        args.headerIdentifier,
        args.keyId,
        args.context,
        args.keyIndex,
        args.ordinal,
    );
    const sv = syntheticValue(keys.commit, associatedData, args.plaintext);
    const ciphertext = gcmsivEncrypt(
        keys.aead,
        sv.subarray(0, NONCE_LENGTH),
        associatedData,
        args.plaintext,
    );
    return {
        content: { keyIndex: args.keyIndex, ordinal: args.ordinal, sv },
        ciphertext,
    };
}

/** The `inner_type` of the sealed member index (P8 3.2). */
export const INNER_SEALED_MEMBERS = 10n;
/** The `inner_type` of a snapshot, a value of registry version 3 (P8 3.2, 6.8). */
export const INNER_SNAPSHOT = 11n;

/** The frame type that each inner type of 1 to 9 names (P8 3.2, 6.6). */
const INNER_FRAME_TYPE: Record<number, bigint> = {
    1: 1n,
    2: 2n,
    3: 3n,
    4: 4n,
    5: 5n,
    6: 6n,
    7: 7n,
    8: 12n,
    9: 13n,
};

/** The reasons P8 6.6 to 6.8 and 8 give to a malformed sealed inner record (P8 3.5). */
export type InnerReason =
    | HeaderReason
    | "forbidden_combination"
    | "padding"
    | "sealed_ordinal"
    | "sealed_members";

/**
 * A sealed inner record of P8 6.6, judged by its grammar: the inner type, the content record,
 * the decoded length, the payload digest, the storage and the payload. `codec` is `undefined`
 * for `stored_plain`, and the tag itself for a storage that the reader does not hold.
 */
export interface InnerRecord {
    innerType: bigint;
    /** The content record of the inner type, as its own deterministic bytes. */
    content: Uint8Array;
    decodedLength: bigint;
    payloadDigest: Uint8Array;
    codec: bigint | undefined;
    payload: Uint8Array;
}

/**
 * The first judgement of the padded plaintext `P` (P8 7.2 step 8): the item decodes as
 * `sealed_inner` (P8-32), the bytes after it are exactly `padme(n) - n` zeros (P8-31), and the
 * field rules that read the envelope alone hold (P8-33).
 *
 * When the segment declares a registry above the reader's, an inner type the reader does not hold
 * is `unknown` and gives no violation (P8-32); its content is skipped as an item. A storage tag
 * that the reader does not hold is then the `codec` of the record, which step 9 does not hold
 * either. A reader of registry version 3 or later refuses a record whose first item deeper than
 * the nesting limit is not preceded by a violation (`too_deep`; P8 7.2, DEPTH).
 */
export type InnerParse =
    | { tag: "record"; record: InnerRecord }
    | { tag: "unknown"; record: InnerRecord }
    | { tag: "malformed"; reason: InnerReason }
    | { tag: "too_deep" };

/** The inner record at the start of `bytes`, and whether the reader holds its type and storage. */
function innerFields(
    bytes: Uint8Array,
    registryVersion: bigint,
    readerVersion: bigint,
): { record: InnerRecord; unknown: boolean; knownStorage: boolean } {
    const newer = registryVersion > readerVersion;
    const decoder = new Decoder(bytes, 0);
    let unknown = false;
    decoder.record(6);
    // The errors of a value stand at the value, so each is formed before the value is read.
    const unregisteredType = decoder.error("unregistered_value");
    const forbiddenType = decoder.error("forbidden_combination");
    const innerType = decoder.uint();
    const contentStart = decoder.offset;
    if (innerType >= 1n && innerType <= 9n) {
        frameContent(decoder, INNER_FRAME_TYPE[Number(innerType)]);
    } else if (innerType === INNER_SEALED_MEMBERS) {
        decoder.record(2);
        decoder.uint();
        decoder.uint();
    } else if (innerType === INNER_SNAPSHOT && readerVersion >= 3n) {
        if (registryVersion < 3n) throw forbiddenType;
        decoder.record(0);
    } else if (innerType === 0n || !newer) {
        throw unregisteredType;
    } else {
        // A type this reader does not hold, in a newer segment: its content is an item.
        unknown = true;
        decoder.closedItem();
    }
    const content = new Uint8Array(
        bytes.subarray(contentStart, decoder.offset),
    );
    const decodedLength = decoder.uint();
    const payloadDigest = decoder.byteString(DIGEST_LENGTH);
    const { codec, knownStorage } = innerStorage(decoder, newer, readerVersion);
    const payload = decoder.byteString();
    return {
        record: {
            innerType,
            content,
            decodedLength,
            payloadDigest,
            codec,
            payload,
        },
        unknown,
        knownStorage,
    };
}

/** The `sealed_storage` of an inner record (P8 6.6, P8-32). */
function innerStorage(
    decoder: Decoder,
    newer: boolean,
    readerVersion: bigint,
): { codec: bigint | undefined; knownStorage: boolean } {
    const wrongLength = decoder.error("wrong_length");
    const arity = decoder.head(4);
    if (arity === 0n) throw wrongLength;
    const unregistered = decoder.error("unregistered_value");
    const forbidden = decoder.error("forbidden_combination");
    const tag = decoder.uint();
    if (tag === 1n || tag === 2n) {
        if (arity !== tag) throw wrongLength;
        if (tag === 1n) return { codec: undefined, knownStorage: true };
        const unregisteredCodec = decoder.error("unregistered_value");
        const codec = decoder.uint();
        if (codec === 0n || (codec > ZSTD_CODEC && !newer))
            throw unregisteredCodec;
        return { codec, knownStorage: true };
    }
    // An inner record has no `stored_reference`, which registry version 3 adds (P1-40b).
    if (tag === 3n && readerVersion >= 3n) throw forbidden;
    if (tag > 2n && newer) {
        for (let index = 1n; index < arity; index++) decoder.closedItem();
        return { codec: tag, knownStorage: false };
    }
    throw unregistered;
}

export function parseSealedInner(
    plaintext: Uint8Array,
    registryVersion: bigint,
    readerVersion: bigint = READER_REGISTRY_VERSION,
): InnerParse {
    let end: number;
    try {
        end = itemEnd(
            plaintext,
            0,
            readerVersion >= 3n ? NESTING_LIMIT : undefined,
        );
    } catch (error) {
        if (!(error instanceof FramingError)) throw error;
        // The plaintext holds no complete item, whatever keeps its first item from an end.
        if (error.reason !== "nesting_depth")
            return { tag: "malformed", reason: "wrong_length" };
        // A read that needs the refused item or a later byte fails at the end of the prefix.
        const refused = error.examinedEnd;
        try {
            innerFields(
                plaintext.subarray(0, refused),
                registryVersion,
                readerVersion,
            );
        } catch (failure) {
            if (!(failure instanceof HeaderError)) throw failure;
            // A violation that the bytes before the refused item decide stands.
            if (failure.offset < refused)
                return { tag: "malformed", reason: failure.reason };
        }
        return { tag: "too_deep" };
    }
    let parsed: ReturnType<typeof innerFields>;
    try {
        parsed = innerFields(
            plaintext.subarray(0, end),
            registryVersion,
            readerVersion,
        );
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
    const { record, unknown, knownStorage } = parsed;
    const rest = plaintext.subarray(end);
    if (
        rest.length !== padmeLength(end) - end ||
        rest.some((byte) => byte !== 0)
    ) {
        return { tag: "malformed", reason: "padding" };
    }
    if (record.innerType === 8n && record.decodedLength !== 0n) {
        return { tag: "malformed", reason: "out_of_range" };
    }
    // A compressed payload is not empty (P1-35), and that of a snapshot is refused before it is
    // decoded (P8-66).
    if (
        knownStorage &&
        record.codec !== undefined &&
        (record.decodedLength === 0n || record.innerType === INNER_SNAPSHOT)
    ) {
        return { tag: "malformed", reason: "forbidden_combination" };
    }
    return { tag: unknown ? "unknown" : "record", record };
}

/** The outcome of step 9 of P8 7.2 for an inner payload, in the reasons of P1. */
export type InnerPayloadOutcome =
    | { tag: "verified"; decoded: Uint8Array }
    | {
          tag: "exceeds_capacity";
          reason: "decoded_size" | "total_decoded" | "nesting_depth";
          count: bigint;
      }
    | { tag: "unknown_codec" }
    | { tag: "codec_constraint" }
    | {
          tag: "damaged";
          reason: "decode_failed" | "decoded_length" | "payload_digest";
      };

/**
 * Step 9 of P8 7.2: the payload check of P1 (steps 1, 5 and 7 for the inner values; the
 * stored lengths are judged on the sealed frame), for the inner record's `storage`,
 * `payload`, `decoded_length` and `payload_digest`. A zstd payload is decoded only after its
 * generated header has matched (P1 5.4).
 *
 * `decodedLimit` is the reader's decoded bytes per frame. `total.before` is the decoded length charged to
 * the read at the sealed frame and `total.limit` the reader's decoded bytes per read (P8 7.2, step 9).
 */
export function checkInnerPayload(
    record: InnerRecord,
    decodedLimit: bigint,
    total: { readonly before: bigint; readonly limit: bigint },
): InnerPayloadOutcome {
    if (record.decodedLength > decodedLimit) {
        return {
            tag: "exceeds_capacity",
            reason: "decoded_size",
            count: record.decodedLength,
        };
    }
    const next = total.before + record.decodedLength;
    if (next > total.limit) {
        return {
            tag: "exceeds_capacity",
            reason: "total_decoded",
            count: next,
        };
    }
    const length = Number(record.decodedLength);
    let decoded: Uint8Array;
    if (record.codec === undefined) {
        if (record.payload.length !== length) {
            return { tag: "damaged", reason: "decoded_length" };
        }
        decoded = record.payload;
    } else if (record.codec === ZSTD_CODEC) {
        if (length === 0) return { tag: "codec_constraint" };
        const header = zstdHeader(length);
        const matches = header.every(
            (byte, index) => record.payload[index] === byte,
        );
        if (!matches) {
            return { tag: "codec_constraint" };
        }
        const output = decodeZstd(record.payload, header.length, length);
        if (output === undefined) {
            return { tag: "damaged", reason: "decode_failed" };
        }
        decoded = output;
    } else {
        return { tag: "unknown_codec" };
    }
    if (
        !equalBytes(contextHash("gts2 payload", decoded), record.payloadDigest)
    ) {
        return { tag: "damaged", reason: "payload_digest" };
    }
    return { tag: "verified", decoded };
}

/**
 * One entry of a sealed member index (P8 8.3): `[unit_digest, ordinal, member_index]`.
 */
export interface MemberEntry {
    unitDigest: Uint8Array;
    ordinal: bigint;
    memberIndex: bigint;
}

/**
 * Step 10 of P8 7.2 for an inner `sealed_members` frame: the grammar of its payload, the
 * count, the first and the order of its entries (P8 8.3, P8-43). `ordinal` is the frame's own
 * ordinal; the claims of P8-44 and the layout of P8-62 are not judged here.
 */
export function judgeMemberIndex(
    content: Uint8Array,
    payload: Uint8Array,
    ordinal: bigint,
):
    | { tag: "ok"; first: bigint; entries: MemberEntry[] }
    | { tag: "malformed"; reason: InnerReason } {
    let first: bigint;
    let entryCount: bigint;
    try {
        const head = new Decoder(content, 0);
        head.record(2);
        first = head.uint();
        entryCount = head.uint();
        if (head.offset !== content.length) {
            return { tag: "malformed", reason: "wrong_length" };
        }
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
    const entries: MemberEntry[] = [];
    const decoder = new Decoder(payload, 0);
    try {
        const count = decoder.head(4);
        for (let index = 0n; index < count; index++) {
            decoder.record(3);
            const unitDigest = decoder.byteString(DIGEST_LENGTH);
            const entryOrdinal = decoder.uint();
            const memberIndex = decoder.uint();
            entries.push({ unitDigest, ordinal: entryOrdinal, memberIndex });
        }
        if (decoder.offset !== payload.length) {
            return { tag: "malformed", reason: "wrong_length" };
        }
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
    if (BigInt(entries.length) !== entryCount) {
        return { tag: "malformed", reason: "inconsistent_counts" };
    }
    if (first >= ordinal) {
        return { tag: "malformed", reason: "out_of_range" };
    }
    for (let index = 1; index < entries.length; index++) {
        if (compareEntries(entries[index - 1], entries[index]) >= 0) {
            return { tag: "malformed", reason: "unordered_or_repeated" };
        }
    }
    return { tag: "ok", first, entries };
}

/** One member of a pack directory (P4 3.4, `pack_payload`): its kind and, for kinds 1 to 4, its digest. */
export interface PackMember {
    /** The `member_kind` code: `1` chunk, `2` blob, `3` recipe, `4` value. */
    kind: bigint;
    digest: Uint8Array;
}

/**
 * Parses the decoded payload of a pack `[directory, bodies]` (P4 3.4) into its members in
 * directory order, for the kinds and digests that the sealed member index names (P8 8.3). Only
 * the grammar is judged here; the counts and bodies are judged by the rules of P4.
 */
export function parsePackDirectory(
    payload: Uint8Array,
):
    | { tag: "ok"; members: PackMember[] }
    | { tag: "malformed"; reason: HeaderReason } {
    const decoder = new Decoder(payload, 0);
    try {
        decoder.record(2);
        const count = decoder.head(4);
        const members: PackMember[] = [];
        for (let index = 0n; index < count; index++) {
            decoder.record(3);
            const kind = decoder.code(4);
            if (kind === 1n) {
                decoder.record(1);
            } else if (kind === 2n) {
                decoder.record(2);
            } else if (kind === 3n) {
                decoder.record(4);
            } else {
                decoder.record(3);
            }
            const digest = decoder.byteString(DIGEST_LENGTH);
            if (kind === 2n) {
                decoder.option((reader) => reader.text());
            } else if (kind === 3n) {
                decoder.uint();
                decoder.option((reader) => reader.text());
                decoder.uint();
            } else if (kind === 4n) {
                decoder.uint();
                decoder.uint();
            }
            decoder.uint();
            members.push({ kind, digest });
        }
        decoder.byteString();
        if (decoder.offset !== payload.length) {
            throw decoder.error("wrong_length");
        }
        return { tag: "ok", members };
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
}

/**
 * The order of P8 8.3: the digest bytewise (`E(unit_digest)` orders the same, the digests
 * having one length), then `ordinal`, then `member_index`.
 */
function compareEntries(left: MemberEntry, right: MemberEntry): number {
    const digests = compareBytesOf(left.unitDigest, right.unitDigest);
    if (digests !== 0) return digests;
    if (left.ordinal !== right.ordinal) {
        return left.ordinal < right.ordinal ? -1 : 1;
    }
    if (left.memberIndex !== right.memberIndex) {
        return left.memberIndex < right.memberIndex ? -1 : 1;
    }
    return 0;
}

function compareBytesOf(left: Uint8Array, right: Uint8Array): number {
    const common = Math.min(left.length, right.length);
    for (let index = 0; index < common; index++) {
        if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
}
