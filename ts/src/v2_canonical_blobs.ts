// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The canonical blob region of the own fold of a segment: the chunker of P4 2, the packs, and
//! the `external` frames (P4 "The canonical value region and blob region").

import { Buffer } from "node:buffer";
import { blake3 } from "@noble/hashes/blake3.js";
import { contextHash } from "./v2_integrity.js";
import type { EncodedFrame } from "./v2_canonical_graph.js";
import { mustEncode } from "./wire.js";

const WINDOW = 64;
const MINIMUM = 1 << 14;
const SCALE = 1 << 16;
const MAXIMUM = 1 << 18;
const STRICT = 1n << 46n;
const LOOSE = 1n << 50n;
const REGISTER = (1n << 64n) - 1n;
const PACK_BYTES = 1 << 24;

const GEAR: readonly bigint[] = (() => {
    const bytes = blake3(new Uint8Array(0), {
        context: new TextEncoder().encode("gts2 gear table"),
        dkLen: 2048,
    });
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return Array.from({ length: 256 }, (_, index) =>
        view.getBigUint64(index * 8, false),
    );
})();

/** The canonical chunks of `data`: non-empty spans of it (P4 2). */
export function chunks(data: Uint8Array): Uint8Array[] {
    const spans: Uint8Array[] = [];
    let start = 0;
    while (data.length - start > MINIMUM) {
        const first = start + MINIMUM - 1;
        const limit = Math.min(start + MAXIMUM, data.length);
        let fingerprint = 0n;
        for (let at = first - WINDOW + 1; at < first; at++) {
            fingerprint = ((fingerprint << 1n) + GEAR[data[at]]) & REGISTER;
        }
        let end = limit;
        for (let at = first; at < limit; at++) {
            fingerprint = ((fingerprint << 1n) + GEAR[data[at]]) & REGISTER;
            end = at + 1;
            if (end === limit) break;
            if (fingerprint < (end - start < SCALE ? STRICT : LOOSE)) break;
        }
        spans.push(data.subarray(start, end));
        start = end;
    }
    if (start < data.length) spans.push(data.subarray(start));
    return spans;
}

/** One blob of the fold: its name, length and media types, and its bytes when it is present. */
export interface CanonicalBlob {
    readonly algorithm: bigint;
    readonly digest: Uint8Array;
    readonly length: bigint;
    readonly mediaTypes: readonly string[];
    readonly bytes: Uint8Array | undefined;
}

type Media = readonly [number] | readonly [number, string];

interface Member {
    readonly kind: number;
    readonly content: readonly unknown[];
    readonly body: Uint8Array;
}

interface Unit {
    readonly digest: Uint8Array;
    readonly part: Uint8Array;
}

interface Plan {
    readonly blob: CanonicalBlob;
    readonly units: readonly Unit[];
    readonly media: readonly Media[];
}

function hex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex");
}

function entries(units: readonly Unit[]): Uint8Array {
    return mustEncode(units.map(({ digest, part }) => [digest, part.length]));
}

function pack(members: readonly Member[]): EncodedFrame {
    const unitLength = members
        .filter((member) => member.kind <= 2)
        .reduce((sum, member) => sum + member.body.length, 0);
    return {
        type: 13,
        content: [members.length, unitLength],
        payload: mustEncode([
            members.map((member) => [
                member.kind,
                member.content,
                member.body.length,
            ]),
            Buffer.concat(members.map((member) => member.body)),
        ]),
    };
}

function packs(members: Iterable<Member>): EncodedFrame[] {
    const frames: EncodedFrame[] = [];
    let batch: Member[] = [];
    let used = 0;
    for (const member of members) {
        if (batch.length > 0 && used + member.body.length > PACK_BYTES) {
            frames.push(pack(batch));
            batch = [];
            used = 0;
        }
        batch.push(member);
        used += member.body.length;
    }
    if (batch.length > 0) frames.push(pack(batch));
    return frames;
}

function plan(blobs: readonly CanonicalBlob[]): Plan[] {
    return blobs.map((blob) => {
        const media: Media[] =
            blob.mediaTypes.length > 0
                ? blob.mediaTypes.map((text) => [2, text] as const)
                : [[1]];
        let units: Unit[] = [];
        if (blob.bytes !== undefined) {
            units = chunks(blob.bytes).map((part) => ({
                digest: contextHash("gts2 unit", part),
                part,
            }));
            if (units.length === 0) {
                units = [{ digest: blob.digest, part: blob.bytes }];
            }
        }
        return { blob, units, media };
    });
}

function* members(plans: readonly Plan[]): Generator<Member> {
    const live = plans.filter((item) => item.blob.bytes !== undefined);
    const single = new Map<string, Media>();
    for (const item of live) {
        if (item.units.length === 1) {
            single.set(hex(item.blob.digest), item.media[0]);
        }
    }
    const emitted = new Set<string>();
    for (const item of live) {
        for (const { digest, part } of item.units) {
            const key = hex(digest);
            if (emitted.has(key)) continue;
            emitted.add(key);
            const media = single.get(key);
            yield media === undefined
                ? { kind: 1, content: [digest], body: part }
                : { kind: 2, content: [digest, media], body: part };
        }
        if (item.units.length > 1) {
            yield {
                kind: 3,
                content: [
                    item.blob.digest,
                    item.blob.length,
                    item.media[0],
                    item.units.length,
                ],
                body: entries(item.units),
            };
        }
    }
}

/**
 * The packs and `external` frames of the canonical blob region: each present blob in the order of
 * its name with its chunks and recipe, and an `external` frame for every media type that a pack
 * does not state (P4-50).
 */
export function canonicalBlobFrames(
    blobs: readonly CanonicalBlob[],
): EncodedFrame[] {
    const plans = plan(blobs);
    const frames = packs(members(plans));
    for (const item of plans) {
        const media =
            item.blob.bytes !== undefined ? item.media.slice(1) : item.media;
        for (const option of media) {
            frames.push({
                type: 12,
                content: [
                    [item.blob.algorithm, item.blob.digest],
                    item.blob.length,
                    option,
                ],
                payload: new Uint8Array(0),
            });
        }
    }
    return frames;
}
