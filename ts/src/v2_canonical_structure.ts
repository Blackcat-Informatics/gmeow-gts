// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The structure level of the canonical check: the items of a claimed segment compared with the
//! frames that P7 4.3 forms from its own fold (P7 4.6, WHERE A DIFFERENCE STANDS).

import { Buffer } from "node:buffer";
import { Decoder } from "./v2_decoder.js";
import { CoveredClaims } from "./v2_index_claims.js";
import { V2Range } from "./v2_range.js";
import type { EncodedFrame } from "./v2_canonical_graph.js";
import { SPAN } from "./v2_parity.js";
import { mustEncode } from "./wire.js";

/** The checks of the structure level, in the order of their codes. */
export type StructureCheck =
    | "header"
    | "frame_sequence"
    | "terms"
    | "rows"
    | "value_region"
    | "blob_region"
    | "bindings"
    | "suppression"
    | "commit"
    | "index";

/** The first difference of the structure level. */
export interface StructureDifference {
    readonly position: number;
    readonly check: StructureCheck;
}

const COMMIT = 14;
const PARITY = 16;
const INDEX = 15;
const PACK = 13;
/** The region kind of a pack of values: it stands before every other kind. */
const VALUE_PACK = 0;
const SPAN_LENGTH = Number(SPAN);
const ORDER = new Map<number | string, number>(
    [
        VALUE_PACK,
        PACK,
        12,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        COMMIT,
        INDEX,
        "offsets",
        "locator",
    ].map((kind, rank) => [kind, rank]),
);
const REQUIRED_AFTER = new Map<number | string, number | string>([
    [INDEX, COMMIT],
    ["offsets", INDEX],
    ["locator", "offsets"],
]);
const CHECKS = new Map<number, StructureCheck>([
    [VALUE_PACK, "value_region"],
    [1, "terms"],
    [2, "rows"],
    [3, "rows"],
    [4, "rows"],
    [5, "rows"],
    [6, "bindings"],
    [7, "suppression"],
    [8, "blob_region"],
    [9, "blob_region"],
    [10, "blob_region"],
    [11, "value_region"],
    [12, "blob_region"],
    [PACK, "blob_region"],
    [COMMIT, "commit"],
    [INDEX, "index"],
]);
const STANDALONE = new Set([8, 9, 10, 11]);

function wrongKind(kind: number | undefined): StructureCheck {
    return kind !== undefined && STANDALONE.has(kind)
        ? (CHECKS.get(kind) as StructureCheck)
        : "frame_sequence";
}

/** An item of the segment and what the whole read observed of it. */
export interface StructureItem {
    readonly kind: string;
    readonly size: number;
    readonly frameType: number | undefined;
    /** The content record of an ordinary frame whose envelope decoded. */
    readonly content: Uint8Array | undefined;
    readonly identifier: Uint8Array | undefined;
    readonly decoded: Uint8Array | undefined;
    /** The region of a pack that the members decide: `VALUE_PACK` or `PACK`. */
    readonly region: number | undefined;
    /** Whether the frame is not folded or has a finding that P7 4.6 counts. */
    readonly counted: boolean;
}

/** The region of each pack: the next decisive region after it, or the blob region (P4-50). */
export function packRegions(
    items: readonly {
        frameType: number | undefined;
        decisive: number | undefined;
    }[],
): Map<number, number> {
    const regions = new Map<number, number>();
    let region = PACK;
    for (let position = items.length - 1; position > 0; position--) {
        if (items[position].frameType !== PACK) continue;
        region = items[position].decisive ?? region;
        regions.set(position, region);
    }
    return regions;
}

class Mismatch extends Error {
    constructor(readonly difference: StructureDifference) {
        super("structure difference");
    }
}

function indexFields(payload: Uint8Array): Uint8Array[] | undefined {
    if (payload[0] !== 0x86) return undefined;
    const decoder = new Decoder(payload, 1);
    const fields: Uint8Array[] = [];
    try {
        for (let field = 0; field < 6; field++) {
            const start = decoder.offset;
            decoder.closedItem();
            fields.push(payload.subarray(start, decoder.offset));
        }
    } catch {
        return undefined;
    }
    return decoder.offset === payload.length ? fields : undefined;
}

/** Whether a stored `index` payload equals the canonical one, a stored digest compared only by form. */
function indexMatches(
    actual: Uint8Array,
    expected: Uint8Array,
    labelled: boolean,
): boolean {
    const fields = indexFields(actual);
    const canonical = indexFields(expected);
    if (fields === undefined || canonical === undefined) return false;
    if (
        labelled &&
        (!Buffer.from(fields[2]).equals(canonical[2]) ||
            fields[4].length !== 36 ||
            !Buffer.from(fields[4].subarray(0, 4)).equals(
                Buffer.from([0x82, 0x02, 0x58, 0x20]),
            ))
    ) {
        return false;
    }
    return [0, 1, 3, 5].every((index) =>
        Buffer.from(fields[index]).equals(canonical[index]),
    );
}

class Comparison {
    position = 1;
    pending: number;
    private readonly regions: ReadonlyMap<number, number>;

    constructor(readonly items: readonly StructureItem[]) {
        this.pending = items[0].size;
        this.regions = new Map(
            items.flatMap((item, position) =>
                item.region === undefined
                    ? []
                    : [[position, item.region] as const],
            ),
        );
    }

    kind(position: number, item: StructureItem): number | undefined {
        return this.regions.get(position) ?? item.frameType;
    }

    take(kind: string, frameKind?: number): StructureItem {
        const position = this.position;
        if (position === this.items.length) {
            throw new Mismatch({ position, check: "frame_sequence" });
        }
        const item = this.items[position];
        const actual = this.kind(position, item);
        if (item.kind !== kind || actual !== frameKind) {
            throw new Mismatch({ position, check: wrongKind(actual) });
        }
        this.position++;
        return item;
    }

    parityDue(size: number, closing: boolean): number {
        let spans = Math.floor((this.pending + size) / SPAN_LENGTH);
        this.pending = (this.pending + size) % SPAN_LENGTH;
        if (closing && this.pending > 0) {
            spans++;
            this.pending = 0;
        }
        return spans;
    }

    frame(kind: number, encoded: EncodedFrame, labelled = false): Uint8Array {
        const position = this.position;
        const item = this.take("frame", kind);
        if (
            item.content === undefined ||
            item.identifier === undefined ||
            item.decoded === undefined
        ) {
            throw new Mismatch({
                position,
                check: CHECKS.get(kind) as StructureCheck,
            });
        }
        const matches =
            kind === INDEX
                ? indexMatches(item.decoded, encoded.payload, labelled)
                : Buffer.from(item.decoded).equals(encoded.payload);
        if (
            !Buffer.from(item.content).equals(mustEncode(encoded.content)) ||
            !matches
        ) {
            throw new Mismatch({
                position,
                check: CHECKS.get(kind) as StructureCheck,
            });
        }
        for (
            let span = this.parityDue(item.size, kind === INDEX);
            span > 0;
            span--
        ) {
            this.take("frame", PARITY);
        }
        return item.identifier;
    }

    finish(): void {
        this.take("offsets");
        this.take("locator");
        if (this.position < this.items.length) {
            const kind = this.kind(this.position, this.items[this.position]);
            throw new Mismatch({
                position: this.position,
                check: wrongKind(kind),
            });
        }
    }
}

/** The first difference when some frame is not folded or has a counted finding (P7 4.6). */
function firstWithIncompleteFold(
    comparison: Comparison,
    failed: number,
): StructureDifference {
    const items = comparison.items;
    let closing: number | undefined;
    for (let position = items.length - 1; position > 0; position--) {
        if (items[position].frameType === INDEX) {
            closing = position;
            break;
        }
    }
    let previous: number | string = "header";
    let spans = 0;
    for (let position = 1; position < failed; position++) {
        const item = items[position];
        const frameKind = comparison.kind(position, item);
        if (spans > 0) {
            if (item.kind !== "frame" || frameKind !== PARITY) {
                return { position, check: wrongKind(frameKind) };
            }
            spans--;
            continue;
        }
        if (
            frameKind === PARITY &&
            item.kind === "frame" &&
            previous === INDEX &&
            comparison.pending > 0
        ) {
            // An append can preserve the short span after its earlier index.
            comparison.pending = 0;
            continue;
        }
        if (frameKind !== undefined && STANDALONE.has(frameKind)) {
            return { position, check: wrongKind(frameKind) };
        }
        const kind: number | string | undefined =
            item.kind === "frame" ? frameKind : item.kind;
        if (
            kind === undefined ||
            !ORDER.has(kind) ||
            (ORDER.get(kind) as number) < (ORDER.get(previous) ?? -1) ||
            (kind === COMMIT && previous === COMMIT) ||
            (REQUIRED_AFTER.has(kind) && REQUIRED_AFTER.get(kind) !== previous)
        ) {
            return { position, check: "frame_sequence" };
        }
        previous = kind;
        if (item.kind === "frame") {
            spans = comparison.parityDue(item.size, position === closing);
        }
    }
    const kind = comparison.kind(failed, items[failed]);
    return {
        position: failed,
        check:
            (kind !== undefined ? CHECKS.get(kind) : undefined) ??
            "frame_sequence",
    };
}

/** What the structure level takes from the own fold. */
export interface StructureSource {
    /** The frames of the region and graph of 4.3 in order, before the `commit` and `index`. */
    readonly frames: readonly {
        region: number | undefined;
        frame: EncodedFrame;
    }[];
    readonly lines: bigint;
    readonly records: bigint;
    readonly blankNodes: bigint;
    readonly predicates: ReadonlyMap<number, number>;
    readonly labelled: boolean;
}

export { VALUE_PACK, PACK as BLOB_PACK };

function compare(
    comparison: Comparison,
    source: StructureSource,
    opener: Uint8Array,
): void {
    const claims = new CoveredClaims();
    const runs: [number, number][] = [];
    const leaves = new V2Range();
    leaves.push(opener);
    const observe = (frame: EncodedFrame): void => {
        claims.observe(
            BigInt(frame.type),
            mustEncode(frame.content),
            frame.payload,
        );
        const last = runs.at(-1);
        if (last?.[0] === frame.type) last[1]++;
        else runs.push([frame.type, 1]);
    };
    for (const { region, frame } of source.frames) {
        const observed =
            frame.type === PACK && region !== undefined ? region : frame.type;
        leaves.push(comparison.frame(observed, frame));
        observe(frame);
    }
    const commit: EncodedFrame = {
        type: COMMIT,
        content: [leaves.leafCount - 1n, leaves.root()],
        payload: new Uint8Array(0),
    };
    const head = comparison.frame(COMMIT, commit);
    leaves.push(head);
    observe(commit);
    const digest = source.labelled ? new Uint8Array(32) : undefined;
    const payload = mustEncode([
        runs,
        claims.directory(),
        [
            source.lines,
            source.records,
            source.blankNodes,
            [...source.predicates].sort(([a], [b]) => a - b),
        ],
        leaves.root(),
        digest === undefined ? [1] : [2, digest],
        claims.members(),
    ]);
    comparison.frame(
        INDEX,
        { type: INDEX, content: [leaves.leafCount - 1n, head], payload },
        source.labelled,
    );
    comparison.finish();
}

/**
 * Judges the items of a claimed segment once the whole read permits this level. A counted frame
 * failure permits a sequence check without forming the own fold.
 */
export function checkStructure(
    headerMatches: boolean,
    opener: Uint8Array | undefined,
    items: readonly StructureItem[],
    source: () => StructureSource,
): StructureDifference | undefined {
    if (
        !headerMatches ||
        items.length === 0 ||
        items[0].kind !== "header" ||
        opener === undefined
    ) {
        return { position: 0, check: "header" };
    }
    const comparison = new Comparison(items);
    for (const [position, item] of items.entries()) {
        // A finding of the header is no finding of a frame (P7-41).
        if (position > 0 && item.counted && item.frameType !== PARITY) {
            return firstWithIncompleteFold(comparison, position);
        }
    }
    try {
        compare(comparison, source(), opener);
    } catch (error) {
        if (error instanceof Mismatch) return error.difference;
        throw error;
    }
    return undefined;
}
