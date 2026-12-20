// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { Buffer } from "node:buffer";
import {
    CBOR_PAYLOAD_TYPES,
    depthRefusal,
    frameContentProblem,
    framePayloadLengthProblem,
    NESTING_LIMIT,
} from "./v2_framing.js";
import { contextHash, frameIdentifier } from "./v2_integrity.js";
import { CoveredClaims } from "./v2_index_claims.js";
import { V2Range } from "./v2_range.js";
import { mustEncode } from "./wire.js";

export interface V2SegmentOptions {
    profile?: number;
    /** Use registry 3 and require a structural index before finalization. */
    structuralIndex?: boolean;
    canonical?: boolean;
    lineage?: { previousHead: Uint8Array; ordinal: bigint };
}

const maxUint64 = (1n << 64n) - 1n;
const frameHeader = Uint8Array.of(0x8b, 0x02);
const plainStorage = mustEncode([1]);
const noSignatures = mustEncode([]);
const emptyPayload = new Uint8Array();

function encodeHeader(options: V2SegmentOptions): Uint8Array {
    const profile = options.profile ?? 0;
    if (!Number.isInteger(profile) || profile < 0 || profile > 6) {
        throw new RangeError(`invalid GTS v2 profile ${profile}`);
    }
    const lineage = options.lineage;
    if (
        lineage !== undefined &&
        (!(lineage.previousHead instanceof Uint8Array) ||
            lineage.previousHead.byteLength !== 32 ||
            typeof lineage.ordinal !== "bigint" ||
            lineage.ordinal <= 0n ||
            lineage.ordinal > maxUint64)
    ) {
        throw new RangeError(
            "GTS v2 lineage requires a 32-byte digest and a positive uint64 ordinal",
        );
    }
    return mustEncode([
        1,
        2,
        options.structuralIndex ? 3 : 1,
        1,
        profile === 0 ? [1] : [2, profile],
        options.canonical === true ? [2, 1] : [1],
        lineage === undefined
            ? [1]
            : [2, [lineage.previousHead, lineage.ordinal]],
    ]);
}

function byteStringHead(length: number): Uint8Array {
    const encoded = mustEncode(length);
    // A byte string uses the same length argument as an unsigned integer.
    encoded[0] |= 0x40;
    return encoded;
}

/**
 * The item of an unsigned frame with plain storage after the frame whose identifier is
 * `predecessor`, and its identifier.
 */
export function encodePlainFrame(
    predecessor: Uint8Array,
    type: number,
    content: Uint8Array,
    payload: Uint8Array,
): { item: Uint8Array; identifier: Uint8Array } {
    const identity = Buffer.concat([
        mustEncode(type),
        mustEncode(type < 14),
        mustEncode(type === 16),
        content,
        mustEncode(payload.length),
        mustEncode(contextHash("gts2 payload", payload)),
    ]);
    const identifier = frameIdentifier(predecessor, identity);
    const item = Buffer.concat([
        frameHeader,
        identity,
        plainStorage,
        byteStringHead(payload.length),
        payload,
        mustEncode(identifier),
        noSignatures,
    ]);
    return { item, identifier };
}

/** Writes a registry version 1 or structural segment with plain, unsigned frames. */
export class V2SegmentWriter {
    readonly #items: Uint8Array[];
    readonly #range = new V2Range();
    #head: Uint8Array;
    readonly #covered?: CoveredClaims;
    readonly #runs: [number, number][] = [];
    #indexAt?: number;

    constructor(options: V2SegmentOptions = {}) {
        if (options.structuralIndex) {
            if (options.canonical)
                throw new RangeError("canonical segments require a full index");
            this.#covered = new CoveredClaims();
        }
        const header = encodeHeader(options);
        this.#items = [header];
        this.#head = contextHash("gts2 header", header);
        this.#range.push(this.#head);
    }

    /** A copy of the current ordinary head identifier. */
    get head(): Uint8Array {
        return this.#head.slice();
    }

    /** Snapshot of the prefix, including any unfinished structural segment. */
    bytes(): Uint8Array {
        return Buffer.concat(this.#items);
    }

    /**
     * Append an encoded content record and its decoded payload. The caller
     * supplies the content semantics, including any parity placement rules.
     */
    append(type: number, content: Uint8Array, payload: Uint8Array): Uint8Array {
        if (type === 14)
            throw new RangeError("use commit() to append a GTS v2 commit");
        if (!Number.isInteger(type) || type < 1 || type > 16) {
            throw new RangeError(`invalid GTS v2 frame type ${type}`);
        }
        if (
            !(content instanceof Uint8Array) ||
            !(payload instanceof Uint8Array)
        ) {
            throw new TypeError(
                "GTS v2 content and payload must be byte arrays",
            );
        }
        const ownedContent = Buffer.from(content);
        const problem = frameContentProblem(BigInt(type), ownedContent);
        if (problem !== undefined) {
            throw new TypeError(
                `GTS v2 frame type ${type} content: ${problem}`,
            );
        }
        const stored = Buffer.from(payload);
        const lengthProblem = framePayloadLengthProblem(
            BigInt(type),
            BigInt(stored.length),
        );
        if (lengthProblem !== undefined) {
            throw new RangeError(
                `GTS v2 frame type ${type} payload length: ${lengthProblem}`,
            );
        }
        // P1 section 6.3a: the content record stands at depth 2 of the envelope, and the
        // payload of a frame whose payload is CBOR is a root of its own.
        if (
            depthRefusal(ownedContent, NESTING_LIMIT - 1) !== undefined ||
            (CBOR_PAYLOAD_TYPES.has(BigInt(type)) &&
                depthRefusal(stored, NESTING_LIMIT) !== undefined)
        ) {
            throw new RangeError(
                `GTS v2 frame type ${type} nests deeper than ${NESTING_LIMIT}`,
            );
        }
        return this.#append(type, ownedContent, stored);
    }

    /** Commit the opener and preceding ordinary frames, then advance the head. */
    commit(): Uint8Array {
        return this.#append(
            14,
            mustEncode([this.#range.leafCount - 1n, this.#range.root()]),
            emptyPayload,
        );
    }

    /** Append the P5 four-field index over the ordinary prefix. */
    appendStructuralIndex(): Uint8Array {
        const claims = this.#covered;
        if (!claims)
            throw new RangeError(
                "structural index requires a registry 3 opener",
            );
        if (!claims.rowsKnown || !claims.packsKnown)
            throw new RangeError(
                "cannot derive structural claims from malformed rows or packs",
            );
        return this.#append(
            21,
            mustEncode([this.#range.leafCount - 1n, this.#head]),
            mustEncode([
                this.#runs,
                claims.directory(),
                this.#range.root(),
                claims.members(),
            ]),
        );
    }

    /** Return a closed snapshot with an offsets item and a locator to the last index. */
    finishIndexed(): Uint8Array {
        if (this.#indexAt === undefined)
            throw new RangeError("missing closing index");
        if (this.#indexAt !== this.#items.length - 1)
            throw new RangeError("index must close the segment");
        const lengths = this.#items.map((item) => item.length);
        const offsets = mustEncode([4, lengths]);
        const locator = Buffer.alloc(11);
        locator.set([0x82, 3, 0x1b]);
        locator.writeBigUInt64BE(
            lengths
                .slice(this.#indexAt)
                .reduce((n, len) => n + BigInt(len), BigInt(offsets.length)),
            3,
        );
        return Buffer.concat([...this.#items, offsets, locator]);
    }

    #append(
        type: number,
        content: Uint8Array,
        payload: Uint8Array,
    ): Uint8Array {
        if (this.#covered && type === 15)
            throw new RangeError(
                "use appendStructuralIndex() in structural mode",
            );
        const transparent = type === 16;
        if (!transparent && this.#range.leafCount === maxUint64) {
            throw new RangeError(
                "GTS v2 segment exceeds the uint64 leaf limit",
            );
        }
        const { item, identifier: id } = encodePlainFrame(
            this.#head,
            type,
            content,
            payload,
        );
        if (!transparent) {
            if (this.#covered) {
                this.#covered.observe(BigInt(type), content, payload);
                const last = this.#runs.at(-1);
                if (last?.[0] === type) last[1]++;
                else this.#runs.push([type, 1]);
            }
            if (type === 15 || type === 21) this.#indexAt = this.#items.length;
            this.#range.push(id);
            this.#head = id;
        }
        this.#items.push(item);
        return id.slice();
    }
}
