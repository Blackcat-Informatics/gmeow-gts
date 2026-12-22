// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The opener of a segment result (P7 section 1.2, `segment_result` and `opener`): the outcome of
//! the opener, how a resync opener was reached, whether it is displaced, the check of its `past`
//! bytes and the number of its marks that do not apply to the reader.

import { V2InvariantError } from "./v2_invariant.js";
import { decodePrefixOf } from "./v2_resync.js";
import { Decoder, HeaderError } from "./v2_decoder.js";
import { contextHash } from "./v2_integrity.js";
import type { Opener, PastState } from "./v2_read_result.js";
import type { WireSegment } from "./v2_segment.js";

/** The outcome of a segment's opener (P1 section 2.4, the header outcome). */
export type OpenerOutcome = "readable" | "unreadable" | "links_unavailable";

export function openerOutcome(segment: WireSegment): OpenerOutcome {
    const opener = segment.opener;
    if (opener.kind === "unreadable") return "unreadable";
    const identifier =
        opener.kind === "header" ? opener.identifier : opener.value.identifier;
    return identifier === undefined ? "links_unavailable" : "readable";
}

/**
 * The bytes hashed for the past checks, kept apart from every total of the read (P7 1.2, the past
 * count): the charge of an item is the number of bytes of its range that no earlier checked item
 * with the same first byte covers.
 */
export class PastCount {
    private total = 0n;
    private readonly reach = new Map<number, number>();
    private exhausted = false;

    constructor(
        private readonly limit: bigint,
        /** Under `forward` only an item whose stated offset is its place is checked. */
        readonly forward: boolean,
    ) {}

    /** Charges the range `[start, place)`; false, for this item and every later one, once the limit is passed. */
    admit(start: number, place: number): boolean {
        if (this.exhausted) return false;
        const covered = Math.max(this.reach.get(start) ?? start, start);
        const charge = BigInt(place - Math.min(covered, place));
        if (this.total + charge > this.limit) {
            this.exhausted = true;
            return false;
        }
        this.total += charge;
        this.reach.set(start, Math.max(covered, place));
        return true;
    }
}

/** The mark tags and the capacity fields that a mark may name (P1 section 2.4b). */
const CAPACITY_FIELDS = 9n;

/** The highest finding and reason codes of the reader's registry version (P2 5.1 and 6.1, P8 3.4 and 3.5, the log of P2 "Registry versions"). */
function registryLimits(registry: bigint): {
    findings: bigint;
    reasons: bigint;
} {
    if (registry >= 3n) return { findings: 53n, reasons: 104n };
    if (registry >= 2n) return { findings: 53n, reasons: 98n };
    return { findings: 48n, reasons: 92n };
}

/** Reads a mark target: the scope `[1]`, or a byte target `[2, offset, length]` below `stated`. */
function markTarget(cursor: Decoder, stated: bigint): "scope" | "bytes" {
    const size = cursor.head(4);
    const tag = cursor.uint();
    if (size === 1n && tag === 1n) return "scope";
    if (size !== 3n || tag !== 2n) throw cursor.error("wrong_type");
    const offset = cursor.uint();
    const length = cursor.uint();
    if (length < 1n || offset + length > stated) {
        throw cursor.error("out_of_range");
    }
    return "bytes";
}

/** Whether one mark, a complete item of the closed grammar, applies to the reader. */
function markApplies(
    encoded: Uint8Array,
    stated: bigint,
    limits: { findings: bigint; reasons: bigint },
): boolean {
    try {
        const cursor = new Decoder(encoded, 0);
        const size = cursor.head(4);
        const tag = cursor.uint();
        if (tag < 1n || tag > 3n || size !== [4n, 5n, 2n][Number(tag) - 1]) {
            return false;
        }
        const target = markTarget(cursor, stated);
        if (tag === 1n) {
            const strains = cursor.uint();
            if (strains < 1n || strains > CAPACITY_FIELDS) return false;
            const measures = cursor.head(4);
            let last = 0n;
            for (let index = 0n; index < measures; index++) {
                cursor.record(2);
                const field = cursor.uint();
                if (field <= last || field > CAPACITY_FIELDS) return false;
                cursor.uint();
                last = field;
            }
            return true;
        }
        if (target === "scope") return false;
        if (tag === 2n) {
            const finding = cursor.uint();
            if (finding < 1n || finding > limits.findings) return false;
            const reason = cursor.option((d) => d.uint());
            if (
                reason !== undefined &&
                (reason < 1n || reason > limits.reasons)
            ) {
                return false;
            }
            cursor.uint();
        }
        return true;
    } catch (error) {
        if (error instanceof HeaderError) return false;
        throw error;
    }
}

/** The number of marks of a resync item that do not apply to a reader of `registry` (P1 section 2.4a). */
function marksIgnored(
    marks: Uint8Array,
    stated: bigint,
    registry: bigint,
): bigint {
    const cursor = new Decoder(marks, 0);
    const count = cursor.head(4);
    const limits = registryLimits(registry);
    let ignored = 0n;
    for (let index = 0n; index < count; index++) {
        const start = cursor.offset;
        const fields = cursor.head(4);
        for (let field = 0n; field < fields; field++) cursor.closedItem();
        if (
            !markApplies(marks.subarray(start, cursor.offset), stated, limits)
        ) {
            ignored++;
        }
    }
    return ignored;
}

/** The `opener` of a segment result (P7 section 1.2). */
export function openerResult(
    data: Uint8Array,
    segment: WireSegment,
    outcome: OpenerOutcome,
    count: PastCount,
    registry: bigint,
): Opener {
    const opener = segment.opener;
    const item = segment.items[0];
    if (
        opener.kind === "header" ||
        (opener.kind === "unreadable" && opener.opener === "header")
    ) {
        return { kind: "header" };
    }
    const reached = segment.scanned ? "scanned" : "walked";
    if (opener.kind === "unreadable") {
        // An item unreadable before its `offset` field is displaced (P7 1.2).
        const stated = statedOffset(data, item.offset, item.end, registry);
        return {
            kind: "resync",
            reached,
            displaced: stated !== BigInt(item.offset),
            past: "absent",
            marksIgnored: 0n,
        };
    }
    if (opener.kind !== "resync")
        throw new V2InvariantError("an opener is classified");
    const value = opener.value;
    return {
        kind: "resync",
        reached,
        displaced: value.claimedOffset !== BigInt(item.offset),
        past: pastOf(data, segment, outcome, count),
        marksIgnored: marksIgnored(value.marks, value.claimedOffset, registry),
    };
}

/** The `offset` field of a resync item that breaks its grammar, when the grammar before it held. */
function statedOffset(
    data: Uint8Array,
    offset: number,
    end: number,
    readerVersion: bigint,
): bigint | undefined {
    try {
        return decodePrefixOf(data, offset, end, readerVersion);
    } catch (error) {
        if (error instanceof HeaderError) return undefined;
        throw error;
    }
}

/** The check of the bytes before a resync item against its `past` field (P7 1.2, `opener.past`). */
function pastOf(
    data: Uint8Array,
    segment: WireSegment,
    outcome: OpenerOutcome,
    count: PastCount,
): PastState {
    const opener = segment.opener;
    if (opener.kind !== "resync" || opener.value.past === undefined) {
        return "absent";
    }
    const place = segment.items[0].offset;
    const stated = opener.value.claimedOffset;
    if (
        outcome === "links_unavailable" ||
        BigInt(place) < stated ||
        (count.forward && stated !== BigInt(place))
    ) {
        return "not_checked";
    }
    const start = place - Number(stated);
    if (!count.admit(start, place)) return "not_checked";
    const digest = contextHash("gts2 unit", data.subarray(start, place));
    return digest.length === opener.value.past.length &&
        digest.every((byte, index) => byte === opener.value.past?.[index])
        ? "matches"
        : "differs";
}
