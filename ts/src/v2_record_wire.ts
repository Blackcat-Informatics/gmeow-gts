// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The wire records of the `bindings` and `suppress` frames (P3 sections 6.3, 7.1 and 9.1): the
//! leaf, the referent, the binding and the suppression entry, judged in the order of the bytes, and
//! the payload of the record line that each gives the labelled set (P3 6.2).

import { Buffer } from "node:buffer";
import { encodeCanonical } from "./browser_wire.js";
import { RdfCursor, requireRdf } from "./v2_rdf_cursor.js";

/** The leaf of a binding or an entry (P3 6.3). */
export type Leaf =
    | { readonly tag: 1; readonly id: bigint }
    | {
          readonly tag: 2;
          readonly frame: Uint8Array;
          readonly label: Uint8Array;
      }
    | { readonly tag: 3; readonly parts: readonly [Leaf, Leaf, Leaf] };

/** The referent of a binding (P3 7.1): a blob name, a frame identifier or a state identifier. */
export type Referent =
    | { readonly tag: 1; readonly digest: Uint8Array }
    | { readonly tag: 2; readonly digest: Uint8Array }
    | { readonly tag: 3; readonly digest: Uint8Array };

/** The `suppression_kind` of a binding is `0`: a binding is not a suppression entry. */
export const KIND_BINDING_FRAME = 0;

/** The names of the `suppression_kind` values, in the order of their tags (P2 4.3). */
export const SUPPRESSION_KINDS = [
    "term",
    "quad",
    "reifier",
    "graph",
    "blob",
    "reifier_binding",
    "annotation",
    "binding",
] as const;

/**
 * A binding or a suppression entry as the wire writes it: its `kind` (`0` for a binding, else the
 * `suppression_kind`), its leaves in the order of the wire record (an absent graph is `null`), and
 * its referent or, for a `blob` entry, its name.
 */
export interface WireEntry {
    readonly kind: number;
    readonly leaves: readonly (Leaf | null)[];
    readonly referent: Referent | undefined;
}

function tagOf(cursor: RdfCursor, last: bigint): number {
    const arity = cursor.array();
    requireRdf(arity > 0n, "wrong_length");
    const code = cursor.code(last);
    requireRdf(arity === 2n, "wrong_length");
    return code;
}

function digestOf(cursor: RdfCursor): Uint8Array {
    const bytes = cursor.body(2);
    requireRdf(bytes.length === 32, "wrong_length");
    return Uint8Array.from(bytes);
}

function readLeaf(cursor: RdfCursor): Leaf {
    const tag = tagOf(cursor, 3n) as 1 | 2 | 3;
    if (tag === 1) return { tag, id: cursor.uint() };
    if (tag === 2) {
        cursor.record(2);
        const frame = digestOf(cursor);
        return { tag, frame, label: Uint8Array.from(cursor.body(2)) };
    }
    cursor.record(3);
    return {
        tag,
        parts: [readLeaf(cursor), readLeaf(cursor), readLeaf(cursor)],
    };
}

function readOption(cursor: RdfCursor): Leaf | null {
    const arity = cursor.array();
    requireRdf(arity > 0n, "wrong_length");
    const code = cursor.optionTag();
    requireRdf(arity === BigInt(code), "wrong_length");
    return code === 1 ? null : readLeaf(cursor);
}

function readName(cursor: RdfCursor): Referent {
    cursor.record(2);
    cursor.code(1n);
    return { tag: 1, digest: digestOf(cursor) };
}

function readReferent(cursor: RdfCursor): Referent {
    const tag = tagOf(cursor, 3n);
    if (tag === 1) return readName(cursor);
    return { tag: tag as 2 | 3, digest: digestOf(cursor) };
}

/** One binding of a `bindings` payload (P3 7.1). */
function readBinding(cursor: RdfCursor): WireEntry {
    cursor.record(2);
    const leaf = readLeaf(cursor);
    return {
        kind: KIND_BINDING_FRAME,
        leaves: [leaf],
        referent: readReferent(cursor),
    };
}

/** One entry of a `suppress` payload (P3 9.1). */
function readEntry(cursor: RdfCursor): WireEntry {
    const kind = tagOf(cursor, 8n);
    switch (kind) {
        case 1:
        case 3:
        case 4:
            return { kind, leaves: [readLeaf(cursor)], referent: undefined };
        case 2: {
            cursor.record(4);
            const leaves = [
                readLeaf(cursor),
                readLeaf(cursor),
                readLeaf(cursor),
            ];
            return {
                kind,
                leaves: [...leaves, readOption(cursor)],
                referent: undefined,
            };
        }
        case 5:
            return { kind, leaves: [], referent: readName(cursor) };
        case 6: {
            cursor.record(3);
            const leaves = [readLeaf(cursor), readLeaf(cursor)];
            return {
                kind,
                leaves: [...leaves, readOption(cursor)],
                referent: undefined,
            };
        }
        case 7: {
            cursor.record(4);
            const leaves = [
                readLeaf(cursor),
                readLeaf(cursor),
                readLeaf(cursor),
            ];
            return {
                kind,
                leaves: [...leaves, readOption(cursor)],
                referent: undefined,
            };
        }
        default: {
            cursor.record(2);
            const leaf = readLeaf(cursor);
            return { kind, leaves: [leaf], referent: readReferent(cursor) };
        }
    }
}

/** Whether a leaf holds a leaf of tag `2` at some depth (P3 6.3). */
function holdsPair(leaf: Leaf): boolean {
    return leaf.tag === 2 || (leaf.tag === 3 && leaf.parts.some(holdsPair));
}

/**
 * Judges the payload of a `bindings` or a `suppress` frame in the order of 1.4 (P3 7.1, P3-46): the
 * grammar in the order of the bytes, then `entry_count` against the number of entries, then a leaf of
 * tag `3` that holds no leaf of tag `2`.
 *
 * @throws RdfProjectionError with the reason of the first failure.
 */
export function readRecordFrame(
    suppression: boolean,
    payload: Uint8Array,
    entryCount: bigint,
): WireEntry[] {
    const cursor = new RdfCursor(payload);
    const entries = cursor.list(() =>
        suppression ? readEntry(cursor) : readBinding(cursor),
    );
    cursor.end();
    requireRdf(BigInt(entries.length) === entryCount, "inconsistent_counts");
    const leaves = (leaf: Leaf | null): Leaf[] =>
        leaf === null
            ? []
            : leaf.tag === 3
              ? [leaf, ...leaf.parts.flatMap(leaves)]
              : [];
    for (const entry of entries) {
        for (const leaf of entry.leaves.flatMap(leaves)) {
            requireRdf(holdsPair(leaf), "forbidden_combination");
        }
    }
    return entries;
}

/** The name of a referent for comparison: its kind and digest. */
export function referentKey(referent: Referent): string {
    return `${referent.tag}:${Buffer.from(referent.digest).toString("hex")}`;
}

/** The wire form of a referent, in a record payload (P3 6.2). */
export function referentValue(referent: Referent): unknown {
    return referent.tag === 1
        ? [1, nameValue(referent)]
        : [referent.tag, referent.digest];
}

/** The wire form of a `qualified_name` (P1): the algorithm and the digest. */
export function nameValue(referent: Referent): unknown {
    return [1, referent.digest];
}

/** The deterministic encoding of a record payload (P3-35). */
export function encodePayload(recordKind: number, body: unknown): Uint8Array {
    return encodeCanonical([recordKind, body]);
}
