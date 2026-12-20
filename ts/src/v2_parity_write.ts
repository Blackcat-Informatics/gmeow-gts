// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The parity frames of geometry 1 over the stored items of one segment (P5 6.1 to 6.6), and the
//! places where they stand (P5 7.1).

import { Buffer } from "node:buffer";
import { contextHash } from "./v2_integrity.js";
import { shapeOf, SPAN } from "./v2_parity.js";
import { combine, ROWS, shardAt, shardDigest } from "./v2_shards.js";
import { encodePlainFrame } from "./v2_writer.js";
import { mustEncode } from "./wire.js";

const COLUMNS = 64;
const SPAN_LENGTH = Number(SPAN);

/** The parity frame of one span of `span` bytes that begins at `first`, linked to `anchor`. */
function parityFrame(
    span: Uint8Array,
    first: number,
    opener: Uint8Array,
    anchor: Uint8Array,
): Uint8Array {
    const { shard: size, shards: count } = shapeOf(span.length);
    const data = Array.from({ length: count }, (_, index) =>
        shardAt(span, index, size),
    );
    const depth = Math.ceil(count / COLUMNS);
    const parity: Uint8Array[] = [];
    for (let stripe = 0; stripe < depth; stripe++) {
        const columns = data.filter((_, index) => index % depth === stripe);
        for (let row = 0; row < ROWS; row++) {
            parity.push(combine(columns, row, size));
        }
    }
    const dataDigests = data.map(shardDigest);
    const parityDigests = parity.map(shardDigest);
    const table = contextHash(
        "gts2 parity table",
        mustEncode([opener, dataDigests, parityDigests]),
    );
    return encodePlainFrame(
        anchor,
        16,
        mustEncode([1, first, first + span.length, anchor, table]),
        mustEncode([dataDigests, parityDigests, Buffer.concat(parity)]),
    ).item;
}

/**
 * The items with the parity frames of P5 7.1 over the stream of the segment, and the new place of
 * the item at `closing`. Every item after the opener is an ordinary frame of the segment, and
 * `identifiers` gives the identifier of each. A span of the stream that the closing index leaves
 * short ends at the index and the later items add no parity.
 */
export function placeParity(
    items: readonly Uint8Array[],
    identifiers: readonly Uint8Array[],
    opener: Uint8Array,
    closing: number,
): { items: Uint8Array[]; closing: number } {
    const result = [items[0]];
    let pending = Buffer.from(items[0]);
    let first = 0;
    let index = -1;
    let short = false;
    for (let position = 1; position < items.length; position++) {
        const item = items[position];
        if (position === closing) index = result.length;
        result.push(item);
        if (short) continue;
        let offset = 0;
        while (offset < item.length) {
            const end = Math.min(
                item.length,
                offset + SPAN_LENGTH - pending.length,
            );
            pending = Buffer.concat([pending, item.subarray(offset, end)]);
            offset = end;
            if (pending.length === SPAN_LENGTH) {
                result.push(
                    parityFrame(pending, first, opener, identifiers[position]),
                );
                first += SPAN_LENGTH;
                pending = Buffer.alloc(0);
            }
        }
        if (position === closing && pending.length > 0) {
            result.push(
                parityFrame(pending, first, opener, identifiers[position]),
            );
            pending = Buffer.alloc(0);
            short = true;
        }
    }
    return { items: result, closing: index };
}
