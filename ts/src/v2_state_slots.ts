// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Fixed slot envelopes and private protection for P12 working files: the slot geometry, the
//! checks of a slot's identity and the opening of its protected payload under a metered key.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { gcmsiv } from "@noble/ciphers/aes.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { encodeCanonical } from "./browser_wire.js";
import { contextHash } from "./v2_integrity.js";
import {
    concat,
    equalBytes,
    octets,
    require,
    StateCapacity,
    type Pin,
} from "./v2_state_image.js";

/**
 * Atomic per-secret accounting in nonrollbackable host storage.
 *
 * Reservations survive failure. A ledger denies unknown, exhausted or unavailable counters before
 * the key is used. A successful open releases only its own reservation.
 */
export interface KeyLedger {
    reserveEncryptions(count: number): void;
    reserveFailedOpen(): void;
    releaseSuccessfulOpen(): void;
}

/** A page key: its identifier, its secret and the ledger that counts its uses. */
export class Protection {
    constructor(
        readonly keyId: Uint8Array,
        readonly secret: Uint8Array,
        readonly ledger: KeyLedger,
    ) {
        octets(secret);
        octets(keyId);
    }

    withLedger(ledger: KeyLedger): Protection {
        return new Protection(this.keyId, this.secret, ledger);
    }
}

/** Maximum cumulative operation costs, in bytes or primitive calls. */
export interface Resources {
    read: number;
    write: number;
    hashed: number;
    crypto: number;
}

type Amounts = Partial<Record<keyof Resources, number>>;

/** The running cost of a pass against its ceilings. */
export class Meter {
    read = 0;
    write = 0;
    hashed = 0;
    crypto = 0;
    /** Successful protected opens and their protected payload bytes. */
    opened = 0;
    openedBytes = 0;

    constructor(readonly limits: Resources) {}

    /** @throws StateCapacity when any amount would pass its ceiling. */
    reserve(amounts: Amounts): void {
        for (const [name, amount] of Object.entries(amounts) as [
            keyof Resources,
            number,
        ][]) {
            const total = this[name] + amount;
            if (total > this.limits[name]) throw new StateCapacity(name, total);
        }
    }

    /** Reserve every amount, then charge it. */
    debit(amounts: Amounts): void {
        this.reserve(amounts);
        for (const [name, amount] of Object.entries(amounts) as [
            keyof Resources,
            number,
        ][]) {
            this[name] += amount;
        }
    }
}

const PREFIX_HEAD = Uint8Array.of(0x8b, 0x02, 0x17, 0xf4, 0xf5);
const BYTES_32 = Uint8Array.of(0x58, 0x20);
const FRAME_HEAD = Uint8Array.of(0x87, 0x58, 0x20);

function uintHead(value: number): Uint8Array {
    return encodeCanonical(value);
}

/** The geometry and checks of one fixed slot of a working file. */
export class Slot {
    readonly prefix: Uint8Array;
    readonly middle: Uint8Array;
    readonly size: number;
    readonly aad: Uint8Array;

    constructor(
        readonly offset: number,
        readonly opener: Uint8Array,
        release: Uint8Array,
        definition: Pin,
        revision: number,
        bank: number,
        index: number,
        readonly plainSize: number,
        protection: Protection | null,
    ) {
        this.size =
            protection === null
                ? plainSize
                : Math.floor((plainSize + 255) / 256) * 256 + 80;
        const content = [
            BigInt(revision),
            release,
            definition.record(),
            BigInt(bank),
            BigInt(index),
            BigInt(this.size),
        ];
        const sizeHead = uintHead(this.size);
        this.prefix = concat(
            PREFIX_HEAD,
            encodeCanonical(content),
            sizeHead,
            BYTES_32,
        );
        const bytesHead = sizeHead.slice();
        bytesHead[0] |= 0x40;
        this.middle = concat(Uint8Array.of(0x81, 0x01), bytesHead);
        this.aad =
            protection === null
                ? new Uint8Array(0)
                : encodeCanonical([
                      "gts2 private page",
                      opener,
                      content,
                      protection.keyId,
                  ]);
    }

    get digestAt(): number {
        return this.offset + this.prefix.length;
    }

    get payloadAt(): number {
        return this.digestAt + 32 + this.middle.length;
    }

    get idAt(): number {
        return this.payloadAt + this.size + 2;
    }

    get end(): number {
        return this.idAt + 33;
    }

    /** Require the fixed bytes of the envelope around the payload. */
    checkShape(raw: Uint8Array): void {
        require(
            equalBytes(raw.subarray(this.offset, this.digestAt), this.prefix),
        );
        require(
            equalBytes(
                raw.subarray(this.digestAt + 32, this.payloadAt),
                this.middle,
            ),
        );
        require(equalBytes(raw.subarray(this.idAt - 2, this.idAt), BYTES_32));
        require(raw[this.end - 1] === 0x80);
    }

    /** P1 frame hashes include the record head, the opener and six identity fields. */
    get hashCost(): number {
        return this.size + 35 + this.prefix.length - 2 + 32;
    }

    get protectionCost(): number {
        // HKDF extract, three expand blocks, AEAD and the outer commitment.
        return this.aad.length === 0
            ? 0
            : 32 +
                  3 * (this.aad.length + 1) +
                  64 +
                  this.aad.length +
                  this.size -
                  80 +
                  this.aad.length +
                  this.size -
                  32;
    }

    private identity(
        stored: Uint8Array,
        meter: Meter,
    ): [Uint8Array, Uint8Array] {
        meter.debit({ hashed: this.hashCost, crypto: 2 });
        const digest = contextHash("gts2 payload", stored);
        const identifier = contextHash(
            "gts2 frame",
            FRAME_HEAD,
            this.opener,
            this.prefix.subarray(2),
            digest,
        );
        return [digest, identifier];
    }

    /**
     * Open the slot and return its clear bytes and its frame identifier.
     *
     * Returns `null` only for a failed integrity check, never for a denied read.
     *
     * @throws StateCapacity when a charge or the key ledger refuses.
     * @throws InvalidState when the key use contradicts the slot's protection.
     */
    open(
        raw: Uint8Array,
        key: Protection | null,
        meter: Meter,
    ): [Uint8Array, Uint8Array] | null {
        const stored = raw.subarray(this.payloadAt, this.idAt - 2);
        const [digest, identifier] = this.identity(stored, meter);
        if (
            !equalBytes(
                digest,
                raw.subarray(this.digestAt, this.digestAt + 32),
            ) ||
            !equalBytes(identifier, raw.subarray(this.idAt, this.idAt + 32))
        ) {
            return null;
        }
        if (key === null) {
            require(this.aad.length === 0);
            return [stored.slice(), identifier];
        }
        require(this.aad.length > 0);
        meter.reserve({ crypto: 6, hashed: this.protectionCost });
        key.ledger.reserveFailedOpen();
        const salt = stored.subarray(0, 32);
        meter.debit({
            crypto: 4,
            hashed: 32 + 3 * (this.aad.length + 1) + 64,
        });
        const material = expand(
            sha256,
            extract(sha256, key.secret, salt),
            this.aad,
            76,
        );
        meter.debit({ crypto: 1, hashed: this.aad.length + this.size - 32 });
        const tag = hmac(
            sha256,
            material.subarray(44),
            concat(this.aad, stored.subarray(0, stored.length - 32)),
        );
        const stamp = stored.subarray(stored.length - 32);
        if (!timingSafeEqual(tag, stamp)) return null;
        meter.debit({ crypto: 1, hashed: this.aad.length + this.size - 80 });
        let clear: Uint8Array;
        try {
            clear = gcmsiv(
                material.subarray(0, 32),
                material.subarray(32, 44),
                this.aad,
            ).decrypt(stored.subarray(32, stored.length - 32));
        } catch {
            return null;
        }
        if (clear.subarray(this.plainSize).some((byte) => byte !== 0))
            return null;
        key.ledger.releaseSuccessfulOpen();
        meter.opened += 1;
        meter.openedBytes += this.size;
        return [clear.slice(0, this.plainSize), identifier];
    }

    /**
     * Encode the clear bytes of the slot after the caller reserves the entire transaction's
     * encryptions. Returns the payload digest, the stored payload and the frame identifier.
     *
     * @throws StateCapacity when a charge refuses.
     */
    prepare(
        clear: Uint8Array,
        key: Protection | null,
        meter: Meter,
    ): [Uint8Array, Uint8Array, Uint8Array] {
        require(
            clear.length === this.plainSize &&
                this.aad.length > 0 === (key !== null),
        );
        let stored = clear;
        if (key !== null) {
            meter.reserve({
                crypto: 8,
                hashed: this.protectionCost + this.hashCost,
            });
            const salt = new Uint8Array(randomBytes(32));
            meter.debit({
                crypto: 4,
                hashed: 32 + 3 * (this.aad.length + 1) + 64,
            });
            const material = expand(
                sha256,
                extract(sha256, key.secret, salt),
                this.aad,
                76,
            );
            meter.debit({
                crypto: 1,
                hashed: this.aad.length + this.size - 80,
            });
            const padded = new Uint8Array(this.size - 80);
            padded.set(clear);
            const sealed = gcmsiv(
                material.subarray(0, 32),
                material.subarray(32, 44),
                this.aad,
            ).encrypt(padded);
            meter.debit({
                crypto: 1,
                hashed: this.aad.length + this.size - 32,
            });
            stored = concat(
                salt,
                sealed,
                hmac(
                    sha256,
                    material.subarray(44),
                    concat(this.aad, salt, sealed),
                ),
            );
        }
        const [digest, identifier] = this.identity(stored, meter);
        return [digest, stored, identifier];
    }

    /** The bytes of the whole slot for prepared parts. */
    envelope(parts: [Uint8Array, Uint8Array, Uint8Array]): Uint8Array {
        const [digest, stored, identifier] = parts;
        return concat(
            this.prefix,
            digest,
            this.middle,
            stored,
            BYTES_32,
            identifier,
            Uint8Array.of(0x80),
        );
    }
}
