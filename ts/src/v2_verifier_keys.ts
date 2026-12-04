// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { contextHash } from "./v2_integrity.js";
import { mustEncode } from "./wire.js";

export const COMPOSITE_ALGORITHM = 2n;
const UINT_MAX = (1n << 64n) - 1n;

/** A verifier key offered under its P6 identifier. */
export interface HeldKey {
    keyId: Uint8Array;
    algorithm: bigint;
    publicKey: Uint8Array;
}

export interface WireWorkOptions {
    /** P6 key identifiers the caller trusts to authenticate ordinary frames. */
    trustedKeys?: readonly Uint8Array[];
    /** The credit for verifier key admission and ordinary signatures. Defaults to the maximum uint64. */
    cryptographicUnits?: bigint;
    /** The live P7 signal, observed at stage boundaries and before every debit. */
    cancelled?: () => boolean;
}

/** The two P7 outcomes that replace the entire read. */
export type WireWorkStop =
    | { kind: "budget"; resource: "cryptographic"; stage: 5 | 9 }
    | { kind: "cancelled" };

export class WireWorkStopped extends Error {
    constructor(readonly outcome: WireWorkStop) {
        super(
            outcome.kind === "budget"
                ? "wire cryptographic credit exhausted"
                : "wire read cancelled",
        );
    }
}

/** The P6 key identifier over the complete deterministic encoding, including its byte-string head. */
export function heldKeyIdentifier(
    algorithm: bigint,
    publicKey: Uint8Array,
): Uint8Array {
    return contextHash("gts2 key id", mustEncode([algorithm, publicKey]));
}

function headSize(value: bigint): bigint {
    if (value < 0n || value > UINT_MAX)
        throw new RangeError("expected a CBOR unsigned 64-bit integer");
    if (value < 24n) return 1n;
    if (value <= 0xffn) return 2n;
    if (value <= 0xffffn) return 3n;
    return value <= 0xffffffffn ? 5n : 9n;
}

function blocks(size: bigint): bigint {
    return (size + 7n) / 8n;
}

function sortRounds(count: number): bigint {
    return count < 2 ? 0n : BigInt((count - 1).toString(2).length);
}

// Deterministic byte-string heads compare by length before the content bytes.
function compareBytes(a: Uint8Array, b: Uint8Array): number {
    return a.length - b.length || Buffer.compare(a, b);
}

function compareKeys(a: HeldKey, b: HeldKey): number {
    return (
        compareBytes(a.keyId, b.keyId) ||
        (a.algorithm < b.algorithm ? -1 : a.algorithm > b.algorithm ? 1 : 0) ||
        compareBytes(a.publicKey, b.publicKey)
    );
}

/** One read owns its remaining credits and its canonical held-key index. */
export class WireVerifier {
    readonly #cancelled?: () => boolean;
    readonly #trusted: Set<string>;
    #remaining: bigint;
    readonly #keys = new Map<string, Uint8Array | null>();

    constructor(
        keys: readonly HeldKey[],
        options: WireWorkOptions = {},
        readerVersion = 1n,
    ) {
        this.#cancelled = options.cancelled;
        this.#remaining = options.cryptographicUnits ?? UINT_MAX;
        if (
            typeof this.#remaining !== "bigint" ||
            this.#remaining < 0n ||
            this.#remaining > UINT_MAX
        )
            throw new RangeError(
                "cryptographicUnits must be an unsigned 64-bit integer",
            );
        this.boundary();
        const trusted: string[] = [];
        // The deterministic encoding of a trusted digest is a 34-byte CBOR byte string.
        const ids = options.trustedKeys ?? [];
        for (let i = 0; i < ids.length; i++) {
            this.debit(9, 6n);
            const id = ids[i];
            if (!(id instanceof Uint8Array) || id.length !== 32)
                throw new RangeError(
                    "expected a 32-byte trusted key identifier",
                );
            trusted.push(Buffer.from(id).toString("hex"));
        }
        this.debit(9, sortRounds(trusted.length) * 6n * BigInt(trusted.length));
        this.#trusted = new Set(trusted);
        const offered: HeldKey[] = [];
        let scan = 0n;
        for (const { keyId, algorithm, publicKey } of keys) {
            const idLength = BigInt(keyId.length);
            const keyLength = BigInt(publicKey.length);
            const size =
                1n +
                headSize(idLength) +
                idLength +
                headSize(algorithm) +
                headSize(keyLength) +
                keyLength;
            const charge = 1n + blocks(size);
            this.debit(9, charge);
            offered.push({
                keyId: new Uint8Array(keyId),
                algorithm,
                publicKey: new Uint8Array(publicKey),
            });
            scan += charge;
        }
        this.debit(9, sortRounds(offered.length) * scan);
        offered.sort(compareKeys);
        let previous: HeldKey | undefined;
        for (const key of offered) {
            if (previous !== undefined && compareKeys(previous, key) === 0)
                continue;
            previous = key;
            const id = Buffer.from(key.keyId).toString("hex");
            if (!this.#keys.has(id)) this.#keys.set(id, null);
            if (key.algorithm !== COMPOSITE_ALGORITHM) continue;
            this.debit(9, 64n + blocks(BigInt(key.publicKey.length)));
            const actual = heldKeyIdentifier(key.algorithm, key.publicKey);
            if (
                this.#keys.get(id) === null &&
                Buffer.compare(actual, key.keyId) === 0
            )
                this.#keys.set(id, key.publicKey);
        }
        if (readerVersion >= 2n) {
            // The implicit segment-key and recipient-key lists are both empty.
            this.debit(9, 0n);
            this.debit(9, 0n);
        }
    }

    boundary(): void {
        if (this.#cancelled?.())
            throw new WireWorkStopped({ kind: "cancelled" });
    }

    /** Undefined means no key is filed under the ID. Null means no consistent key. */
    lookup(id: Uint8Array): Uint8Array | null | undefined {
        return this.#keys.get(Buffer.from(id).toString("hex"));
    }

    trusts(id: Uint8Array): boolean {
        return this.#trusted.has(Buffer.from(id).toString("hex"));
    }

    chargeVerification(): void {
        this.debit(5, 68n);
    }

    private debit(stage: 5 | 9, units: bigint): void {
        this.boundary();
        if (units > this.#remaining)
            throw new WireWorkStopped({
                kind: "budget",
                resource: "cryptographic",
                stage,
            });
        this.#remaining -= units;
    }
}
