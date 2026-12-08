// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The X-Wing KEM of `draft-connolly-cfrg-xwing-kem-11` (the KEM of the wrap suite,
//! P8 section 9.1): key generation from a 32-byte seed, encapsulation and decapsulation.
//!
//! The ML-KEM-768 component is `@noble/post-quantum`, the X25519 component is
//! `@noble/curves` and the combiner is SHA3-256 from `@noble/hashes`. The module is
//! checked against the first KAT of the draft (`P8/xwing-kat`).

import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";

/** The length of the X-Wing seed, which is the recipient's decapsulation key (P8 9.1). */
export const XWING_SEED_LENGTH = 32;
/** The length of an X-Wing public key, `Npk` (P8 9.1). */
export const XWING_PUBLIC_KEY_LENGTH = 1216;
/** The length of an X-Wing ciphertext, `Nenc` (P8 9.1). */
export const XWING_CIPHERTEXT_LENGTH = 1120;
/** The length of an X-Wing shared secret, `Nsecret` (P8 9.1). */
export const XWING_SHARED_SECRET_LENGTH = 32;
/** The encapsulation seed length of the draft: 32 bytes for ML-KEM and 32 for X25519. */
export const XWING_ENCAPSULATION_SEED_LENGTH = 64;

/** The label of the X-Wing combiner, `\.//^\` in the draft. */
const XWING_LABEL = Uint8Array.from([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);

interface Expanded {
    mlkemSeed: Uint8Array;
    x25519Secret: Uint8Array;
}

/** `SHAKE256(seed, 96)` split into the ML-KEM seed (64 bytes) and the X25519 secret (32 bytes). */
function expand(seed: Uint8Array): Expanded {
    if (seed.length !== XWING_SEED_LENGTH) {
        throw new RangeError("an X-Wing seed is 32 bytes");
    }
    const bytes = shake256(seed, { dkLen: 96 });
    return {
        mlkemSeed: bytes.slice(0, 64),
        x25519Secret: bytes.slice(64, 96),
    };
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

/** The combiner of the draft: `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`. */
function combine(
    mlkemShared: Uint8Array,
    x25519Shared: Uint8Array,
    ctX: Uint8Array,
    pkX: Uint8Array,
): Uint8Array {
    return sha3_256(concat(mlkemShared, x25519Shared, ctX, pkX, XWING_LABEL));
}

/**
 * The X-Wing public key of a seed: the ML-KEM-768 encapsulation key followed by the
 * X25519 public key (1,216 bytes).
 *
 * @throws RangeError when the seed is not 32 bytes.
 */
export function xwingPublicKey(seed: Uint8Array): Uint8Array {
    const { mlkemSeed, x25519Secret } = expand(seed);
    const mlkem = ml_kem768.keygen(mlkemSeed);
    const pkX = x25519.getPublicKey(x25519Secret);
    return concat(mlkem.publicKey, pkX);
}

/**
 * Encapsulates to a public key with an explicit 64-byte encapsulation seed, returning the
 * 1,120-byte ciphertext and the 32-byte shared secret.
 *
 * @throws RangeError when the key or the seed has the wrong length.
 */
export function xwingEncapsulate(
    publicKey: Uint8Array,
    encapsulationSeed: Uint8Array,
): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
    if (publicKey.length !== XWING_PUBLIC_KEY_LENGTH) {
        throw new RangeError("an X-Wing public key is 1216 bytes");
    }
    if (encapsulationSeed.length !== XWING_ENCAPSULATION_SEED_LENGTH) {
        throw new RangeError("an X-Wing encapsulation seed is 64 bytes");
    }
    const pkM = publicKey.slice(0, 1184);
    const pkX = publicKey.slice(1184);
    const mlkem = ml_kem768.encapsulate(pkM, encapsulationSeed.slice(0, 32));
    const ekX = encapsulationSeed.slice(32, 64);
    const ctX = x25519.getPublicKey(ekX);
    const ssX = x25519.getSharedSecret(ekX, pkX);
    return {
        ciphertext: concat(mlkem.cipherText, ctX),
        sharedSecret: combine(mlkem.sharedSecret, ssX, ctX, pkX),
    };
}

/**
 * Decapsulates a 1,120-byte ciphertext with the seed of the recipient, returning the shared
 * secret.
 *
 * @throws RangeError when the seed or the ciphertext has the wrong length.
 */
export function xwingDecapsulate(
    seed: Uint8Array,
    ciphertext: Uint8Array,
): Uint8Array {
    if (ciphertext.length !== XWING_CIPHERTEXT_LENGTH) {
        throw new RangeError("an X-Wing ciphertext is 1120 bytes");
    }
    const { mlkemSeed, x25519Secret } = expand(seed);
    const mlkem = ml_kem768.keygen(mlkemSeed);
    const pkX = x25519.getPublicKey(x25519Secret);
    const ctM = ciphertext.slice(0, 1088);
    const ctX = ciphertext.slice(1088);
    const ssM = ml_kem768.decapsulate(ctM, mlkem.secretKey);
    const ssX = x25519.getSharedSecret(x25519Secret, ctX);
    return combine(ssM, ssX, ctX, pkX);
}
