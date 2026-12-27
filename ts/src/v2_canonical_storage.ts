// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The storage level of a claimed segment: the stored and the canonical bytes (P7 4.4).

import { Buffer } from "node:buffer";
import { contextHashParts } from "./v2_integrity.js";
import { compressedPayload } from "./v2_reference_encoder.js";
import { placeParity } from "./v2_parity_write.js";
import type { WireSegment } from "./v2_segment.js";
import { mustEncode } from "./wire.js";

const COMMIT = 14n;
const INDEX = 15n;
const PARITY = 16n;
const ZSTD_CODEC = 1;
const FRAME_HEAD = Uint8Array.of(0x8b, 0x02);
const PLAIN_STORAGE = Uint8Array.of(0x81, 0x01);
const NO_SIGNATURES = Uint8Array.of(0x80);

/**
 * Whether every stored form of the segment equals its canonical bytes: each frame's storage and
 * payload by the choice of P7 4.2 with the reference encoder, the parity frames of P5, the `offsets`
 * item and the locator (P7 4.3, steps 13 to 15). The identity fields and the identifier of each
 * frame stay as stored, the last `commit` keeps its `signatures` and every other frame has none.
 * A frame whose payload is not verified has no decoded payload to encode, so the level differs.
 *
 * @param program the reference encoder, held by the caller.
 */
export function storageVerified(
    data: Uint8Array,
    segment: WireSegment,
    program: string,
): boolean {
    const opener = segment.opener;
    if (
        opener.kind !== "header" ||
        opener.identifier === undefined ||
        segment.items.length === 0 ||
        segment.items[0].kind !== "header"
    ) {
        return false;
    }
    const frames = new Map(
        segment.frames.map((frame) => [frame.position, frame]),
    );
    const lastCommit = Math.max(
        -1,
        ...segment.frames
            .filter(
                (frame) =>
                    "frame" in frame.envelope &&
                    frame.envelope.frame.frameType === COMMIT,
            )
            .map((frame) => frame.position),
    );
    const first = segment.items[0];
    const rebuilt: Uint8Array[] = [data.subarray(first.offset, first.end)];
    const identifiers: Uint8Array[] = [opener.identifier];
    let closing = -1;
    for (let position = 1; position < segment.items.length; position++) {
        const item = segment.items[position];
        if (item.kind === "offsets" || item.kind === "locator") continue;
        const frame = frames.get(position);
        if (item.kind !== "frame" || frame === undefined) return false;
        if (!("frame" in frame.envelope)) return false;
        const envelope = frame.envelope.frame;
        if (envelope.frameType === PARITY) continue;
        const state = frame.payload.state;
        if (state.kind !== "verified") return false;
        if (envelope.frameType === INDEX) closing = rebuilt.length;
        const signatures =
            position === lastCommit
                ? data.subarray(
                      item.end - envelope.encodedSignaturesSize,
                      item.end,
                  )
                : NO_SIGNATURES;
        rebuilt.push(
            canonicalFrame(
                envelope.identityFields,
                envelope.identifier,
                state.decoded,
                signatures,
                program,
            ),
        );
        identifiers.push(envelope.identifier);
    }
    if (closing < 0) return false;
    const placed = placeParity(
        rebuilt,
        identifiers,
        opener.identifier,
        closing,
    );
    if (placed.closing < 0) return false;
    const offsets = mustEncode([4, placed.items.map((item) => item.length)]);
    let distance = offsets.length;
    for (const item of placed.items.slice(placed.closing))
        distance += item.length;
    const locator = Buffer.alloc(11);
    locator.set([0x82, 3, 0x1b]);
    locator.writeBigUInt64BE(BigInt(distance), 3);
    const canonical = Buffer.concat([...placed.items, offsets, locator]);
    const last = segment.items[segment.items.length - 1];
    return Buffer.from(data.subarray(first.offset, last.end)).equals(canonical);
}

/** One frame with the storage choice of P7 4.2 for its decoded payload. */
function canonicalFrame(
    identityFields: Uint8Array,
    identifier: Uint8Array,
    decoded: Uint8Array,
    signatures: Uint8Array,
    program: string,
): Uint8Array {
    const compressed = compressedPayload(decoded, program);
    const stored = compressed ?? decoded;
    const storage =
        compressed === undefined
            ? PLAIN_STORAGE
            : mustEncode([
                  2,
                  ZSTD_CODEC,
                  contextHashParts("gts2 stored", [
                      mustEncode([ZSTD_CODEC]),
                      compressed,
                  ]).subarray(0, 16),
              ]);
    return Buffer.concat([
        FRAME_HEAD,
        identityFields,
        storage,
        mustEncode(stored),
        mustEncode(identifier),
        signatures,
    ]);
}
