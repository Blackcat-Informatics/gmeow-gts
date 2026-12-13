// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The key wrap of registry version 2 (P8 section 9.2): HPKE base mode with the X-Wing
//! KEM, HKDF-SHA256 and AES-256-GCM (`hpke_base_xwing`), written out from RFC 9180 sections
//! 4 and 5.1 with the single-shot interface. The wrap carries one 32-byte segment key; its
//! `info` is the 104-byte `wrap_info` of the segment, the suite, the recipient key identifier
//! and the target key entry.

import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { gcm } from "@noble/ciphers/aes.js";
import { encodeCanonical } from "./browser_wire.js";
import { xwingDecapsulate, xwingEncapsulate } from "./v2_xwing.js";

/** The length of a segment key `SK`, the plaintext of the wrap (P8 4.1). */
export const SEGMENT_KEY_LENGTH = 32;
/** The length of the wrapped key of a recipient entry: `SK` and the 16-byte tag (P8 9.1). */
export const WRAPPED_LENGTH = 48;

const encoder = new TextEncoder();
const HPKE_V1 = encoder.encode("HPKE-v1");
/** `suite_id` of `hpke_base_xwing`: `HPKE`, KEM `0x647A`, KDF `0x0001`, AEAD `0x0002` (P8 9.1). */
const SUITE_ID = Uint8Array.of(
    0x48,
    0x50,
    0x4b,
    0x45,
    0x64,
    0x7a,
    0x00,
    0x01,
    0x00,
    0x02,
);
const MODE_BASE = Uint8Array.of(0x00);
const EMPTY = new Uint8Array(0);
const NONCE_LENGTH = 12;

function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

/** `LabeledExtract(salt, label, ikm)` of RFC 9180 section 4 with the suite of P8 9.1. */
function labeledExtract(
    salt: Uint8Array,
    label: string,
    ikm: Uint8Array,
): Uint8Array {
    return extract(
        sha256,
        concat(HPKE_V1, SUITE_ID, encoder.encode(label), ikm),
        salt,
    );
}

/** `LabeledExpand(prk, label, info, L)` of RFC 9180 section 4 with the suite of P8 9.1. */
function labeledExpand(
    prk: Uint8Array,
    label: string,
    info: Uint8Array,
    length: number,
): Uint8Array {
    const labelled = concat(
        Uint8Array.of(length >> 8, length & 0xff),
        HPKE_V1,
        SUITE_ID,
        encoder.encode(label),
        info,
    );
    return expand(sha256, prk, labelled, length);
}

/** The AEAD key and base nonce of the base-mode key schedule (RFC 9180 section 5.1). */
function keySchedule(
    sharedSecret: Uint8Array,
    info: Uint8Array,
): { key: Uint8Array; nonce: Uint8Array } {
    const pskIdHash = labeledExtract(EMPTY, "psk_id_hash", EMPTY);
    const infoHash = labeledExtract(EMPTY, "info_hash", info);
    const context = concat(MODE_BASE, pskIdHash, infoHash);
    const secret = labeledExtract(sharedSecret, "secret", EMPTY);
    return {
        key: labeledExpand(secret, "key", context, 32),
        nonce: labeledExpand(secret, "base_nonce", context, NONCE_LENGTH),
    };
}

/**
 * The `wrap_info` of P8 9.2, the HPKE `info` of a wrap: `E([header_identifier, suite,
 * recipient_key_id, target_key_id])`, 104 bytes for the registry's digest and identifier
 * lengths.
 */
export function wrapInfo(
    headerIdentifier: Uint8Array,
    suite: bigint,
    recipientKeyId: Uint8Array,
    targetKeyId: Uint8Array,
): Uint8Array {
    return encodeCanonical([
        headerIdentifier,
        suite,
        recipientKeyId,
        targetKeyId,
    ]);
}

/**
 * Wraps a segment key to a recipient (P8 9.2, WRAP): `(encapsulation, wrapped)` with the
 * encapsulation randomness given by the caller, which draws it from a cryptographic random
 * generator and never reuses it (P8-47).
 *
 * @throws RangeError when the public key is not 1,216 bytes, the encapsulation seed is not
 *   64 bytes or the segment key is not 32 bytes (P8-60).
 */
export function wrapSegmentKey(
    publicKey: Uint8Array,
    encapsulationSeed: Uint8Array,
    info: Uint8Array,
    segmentKey: Uint8Array,
): { encapsulation: Uint8Array; wrapped: Uint8Array } {
    if (segmentKey.length !== SEGMENT_KEY_LENGTH) {
        throw new RangeError("a segment key is 32 bytes");
    }
    const { ciphertext, sharedSecret } = xwingEncapsulate(
        publicKey,
        encapsulationSeed,
    );
    const { key, nonce } = keySchedule(sharedSecret, info);
    return {
        encapsulation: ciphertext,
        wrapped: gcm(key, nonce, EMPTY).encrypt(segmentKey),
    };
}

/**
 * Unwraps a segment key with the recipient's seed (P8 9.2, UNWRAP). Returns `undefined` when
 * the decapsulation or the AEAD refuses, which is the failure of the entry (P8 9.4).
 *
 * The lengths are judged by the caller first (P8 9.3); a wrong length here is a programming
 * error and throws, while a failure of the KEM or of the AEAD is the refusal.
 *
 * @throws RangeError when the seed, the encapsulation or the wrapped key has a wrong length.
 */
export function unwrapSegmentKey(
    seed: Uint8Array,
    encapsulation: Uint8Array,
    wrapped: Uint8Array,
    info: Uint8Array,
): Uint8Array | undefined {
    if (wrapped.length !== WRAPPED_LENGTH) {
        throw new RangeError("a wrapped segment key is 48 bytes");
    }
    try {
        const sharedSecret = xwingDecapsulate(seed, encapsulation);
        const { key, nonce } = keySchedule(sharedSecret, info);
        return gcm(key, nonce, EMPTY).decrypt(wrapped);
    } catch (error) {
        if (error instanceof RangeError) throw error;
        return undefined;
    }
}
