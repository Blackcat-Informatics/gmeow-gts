// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Fixture tooling for the P12 handoff tests: the writer of the sealed, signed release that
//! carries state assets, and the deterministic composite signer of the public fixture key. The
//! shipped engine reads releases only.
//!
//! The release is one segment: a keys frame, one sealed pack of the assets, one sealed member
//! index, one sealed terms frame binding `urn:handoff:` names, one sealed bindings frame and a
//! commit that carries a direct P6 signature.

import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { encodeCanonical } from "../src/browser_wire.js";
import { decodeHeader } from "../src/v2_header.js";
import { contextHash } from "../src/v2_integrity.js";
import { V2Range } from "../src/v2_range.js";
import { padPlaintext, sealPlaintext } from "../src/v2_sealed.js";
import { signatureSubject } from "../src/v2_signature.js";
import { concat, Pin, unitDigest, hexOf } from "../src/v2_state_image.js";

ed.hashes.sha512 = sha512;

const NAMESPACE = "urn:handoff:";
const COMPOSITE = 2n;
const encoder = new TextEncoder();
const PREFIX = encoder.encode("CompositeAlgorithmSignatures2025");
const LABEL = encoder.encode("COMPSIG-MLDSA65-Ed25519-SHA512");
/** Inner frame types of a sealed frame (P8 section 3.2). */
const TERMS = 1n;
const BINDINGS = 6n;
const PACK = 9n;
const MEMBERS = 10n;

/** Deterministic P6 composite signatures from a public 64-byte fixture seed split in P6 order. */
export class FixtureCompositeKey {
    readonly #ml: { publicKey: Uint8Array; secretKey: Uint8Array };
    readonly #ed: Uint8Array;

    constructor(seed: Uint8Array) {
        if (seed.length !== 64)
            throw new Error("composite fixture seed must be 64 bytes");
        this.#ml = ml_dsa65.keygen(seed.slice(0, 32));
        this.#ed = seed.slice(32);
    }

    publicBytes(): Uint8Array {
        return concat(this.#ml.publicKey, ed.getPublicKey(this.#ed));
    }

    sign(message: Uint8Array): Uint8Array {
        const representative = concat(
            PREFIX,
            LABEL,
            Uint8Array.of(0),
            sha512(message),
        );
        const post = ml_dsa65.sign(representative, this.#ml.secretKey, {
            context: LABEL,
            extraEntropy: false,
        });
        return concat(post, ed.sign(representative, this.#ed));
    }
}

/** Encode a P12-3 definition. Epoch zero has no migration. */
export function definitionRecord(parts: {
    instance: Uint8Array;
    epoch: bigint;
    schema: Pin;
    layout: Pin;
    initial: Pin;
    pages: bigint[];
    keyId: Uint8Array | null;
    migration: Pin | null;
}): Uint8Array {
    return encodeCanonical([
        "gts2 state",
        1n,
        parts.instance,
        parts.epoch,
        parts.schema.record(),
        parts.layout.record(),
        parts.initial.record(),
        parts.pages,
        parts.keyId === null ? ["clear", [1n]] : ["private", [2n, parts.keyId]],
        parts.migration === null ? [1n] : [2n, parts.migration.record()],
    ]);
}

/** Bind the preceding definition and manifest to the new initial image. */
export function migrationRecord(
    definition: Pin,
    manifest: Pin,
    initial: Pin,
): Uint8Array {
    return encodeCanonical([
        definition.record(),
        manifest.record(),
        initial.record(),
    ]);
}

export interface WrittenRelease {
    prefix: Uint8Array;
    release: Uint8Array;
    assets: Map<string, Pin>;
}

function header(registry: bigint): Uint8Array {
    return encodeCanonical([1n, 2n, registry, 1n, [1n], [1n], [1n]]);
}

/** One segment written frame by frame, with sealed frames under one segment key at index 0. */
export class Segment {
    readonly opener: Uint8Array;
    data: Uint8Array;
    previous: Uint8Array;
    readonly range = new V2Range();
    ordinal = 0n;

    constructor(
        readonly key: { keyId: Uint8Array; segmentKey: Uint8Array },
        readonly context: Uint8Array,
        registry: bigint,
    ) {
        const bytes = header(registry);
        const opener = decodeHeader(bytes, 0).identifier;
        if (opener === undefined) throw new Error("unsupported header");
        this.opener = opener;
        this.data = bytes;
        this.previous = opener;
        this.range.push(opener);
    }

    put(
        kind: bigint,
        content: unknown[],
        payload: Uint8Array,
        sign?: (identifier: Uint8Array) => unknown[],
        /** A `critical` other than the registered one, or the target of a `stored_reference`. */
        envelope: { critical?: boolean; reference?: bigint } = {},
    ): Uint8Array {
        const { reference } = envelope;
        const fields = concat(
            ...[
                kind,
                envelope.critical ?? (kind < 14n || kind === 18n),
                false,
                content,
                BigInt(payload.length),
                contextHash("gts2 payload", payload),
            ].map((field) => encodeCanonical(field)),
        );
        const identifier = contextHash(
            "gts2 frame",
            Uint8Array.of(0x87, 0x58, 0x20),
            this.previous,
            fields,
        );
        const signatures = sign === undefined ? [] : [sign(identifier)];
        this.data = concat(
            this.data,
            Uint8Array.of(0x8b),
            encodeCanonical(2n),
            fields,
            encodeCanonical(reference === undefined ? [1n] : [3n, reference]),
            encodeCanonical(
                reference === undefined ? payload : new Uint8Array(0),
            ),
            encodeCanonical(identifier),
            encodeCanonical(signatures),
        );
        this.previous = identifier;
        this.range.push(identifier);
        this.ordinal++;
        return identifier;
    }

    seal(innerType: bigint, content: unknown[], payload: Uint8Array): void {
        const inner = encodeCanonical([
            innerType,
            content,
            BigInt(payload.length),
            contextHash("gts2 payload", payload),
            [1n],
            payload,
        ]);
        const sealed = sealPlaintext({
            segmentKey: this.key.segmentKey,
            headerIdentifier: this.opener,
            keyId: this.key.keyId,
            context: this.context,
            keyIndex: 0n,
            ordinal: this.ordinal,
            plaintext: padPlaintext(inner),
        });
        this.put(18n, [0n, this.ordinal, sealed.content.sv], sealed.ciphertext);
    }
}

/**
 * Write one sealed release binding each asset under `urn:handoff:<name>`.
 *
 * `assets` lists names and complete P4 bodies in pack order. Each name is bound once to the unit
 * digest of its body. Equal bodies share one member. `sign` receives the P6 signature subject of
 * the commit and returns the composite signature value of the key named by `signer`.
 */
export function writeRelease(
    assets: [string, Uint8Array][],
    options: {
        segmentKey: { keyId: Uint8Array; segmentKey: Uint8Array };
        context: Uint8Array;
        signer: Uint8Array;
        sign: (message: Uint8Array) => Uint8Array;
        registry?: bigint;
    },
): WrittenRelease {
    const names = assets.map(([name]) => name);
    if (assets.length === 0 || new Set(names).size !== names.length) {
        throw new Error("assets need distinct names");
    }
    if (assets.some(([, body]) => body.length === 0))
        throw new Error("empty asset");
    const segment = new Segment(
        options.segmentKey,
        options.context,
        options.registry ?? 3n,
    );
    segment.put(
        17n,
        [1n, 0n],
        encodeCanonical([
            [[options.segmentKey.keyId, 1n, options.context]],
            [],
        ]),
    );
    // One member for each distinct body, in order of first use.
    const members = new Map<string, Uint8Array>();
    for (const [, body] of assets) {
        const digest = hexOf(unitDigest(body));
        if (!members.has(digest)) members.set(digest, body);
    }
    const digests = [...members.keys()];
    const bodies = [...members.values()];
    const directory = digests.map((d, i) => [
        2n,
        [Buffer.from(d, "hex"), [1n]],
        BigInt(bodies[i].length),
    ]);
    const pack = segment.ordinal;
    segment.seal(
        PACK,
        [
            BigInt(bodies.length),
            BigInt(bodies.reduce((sum, b) => sum + b.length, 0)),
        ],
        encodeCanonical([directory, concat(...bodies)]),
    );
    const entries = digests
        .map((d, i): [string, bigint] => [d, BigInt(i)])
        .sort(([a], [b]) =>
            Buffer.compare(Buffer.from(a, "hex"), Buffer.from(b, "hex")),
        )
        .map(([d, i]) => [Buffer.from(d, "hex"), pack, i]);
    segment.seal(
        MEMBERS,
        [0n, BigInt(entries.length)],
        encodeCanonical(entries),
    );
    // Restart every term so that no name shares a prefix with another.
    const texts = names.map((name) => encoder.encode(NAMESPACE + name));
    segment.seal(
        TERMS,
        [0n, [[1n, BigInt(texts.length)]], 2n, 1n],
        encodeCanonical([
            [
                [
                    1n,
                    texts.map(() => 0n),
                    texts.map((t) => BigInt(t.length)),
                    concat(...texts),
                ],
            ],
            [],
        ]),
    );
    const bindings = assets.map(([, body], i) => [
        [1n, BigInt(i)],
        [1n, [1n, unitDigest(body)]],
    ]);
    segment.seal(
        BINDINGS,
        [BigInt(bindings.length)],
        encodeCanonical(bindings),
    );
    const release = segment.put(
        14n,
        [segment.ordinal, segment.range.root()],
        new Uint8Array(0),
        (identifier) => [
            COMPOSITE,
            options.signer,
            options.sign(
                signatureSubject(
                    {
                        algorithm: COMPOSITE,
                        keyId: options.signer,
                        value: new Uint8Array(0),
                    },
                    segment.opener,
                    identifier,
                ),
            ),
        ],
    );
    return {
        prefix: segment.data,
        release,
        assets: new Map(assets.map(([name, body]) => [name, Pin.of(body)])),
    };
}
