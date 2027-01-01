// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The blob frames of a read (P4 sections 3 to 6): chunk, blob, recipe, value, external and pack.
//! A frame is judged against its content record; the folded ones index their units, declare their
//! blobs and values, and are rebuilt under the total rebuilt length of the read.

import { Buffer, isUtf8 } from "node:buffer";
import { compareBytes } from "./v2_decoder.js";
import { encodeCanonical } from "./browser_wire.js";
import { contextHash, contextHashParts } from "./v2_integrity.js";
import { RdfCursor, requireRdf } from "./v2_rdf_cursor.js";
import {
    decodePack,
    readEntries,
    readRecord,
    type Kind,
    type RecordFields,
} from "./v2_rdf_rebuild.js";

const UNIT_CONTEXT = "gts2 unit";
const MAX_UINT = (1n << 64n) - 1n;

/** The frame types of this part (P2 4.1). */
export const CHUNK_FRAME = 8n;
export const BLOB_FRAME = 9n;
export const RECIPE_FRAME = 10n;
export const VALUE_FRAME = 11n;
export const EXTERNAL_FRAME = 12n;
export const PACK_FRAME = 13n;

/** Whether `type` is a frame type of this part. */
export function isBlobFrame(type: bigint | undefined): boolean {
    return type !== undefined && type >= CHUNK_FRAME && type <= PACK_FRAME;
}

/** An entry of a recipe or a value (P4 3). */
export interface Entry {
    readonly digest: string;
    readonly length: bigint;
}

/** A unit, a blob, a recipe or a value: a frame of this part or a member of a pack. */
export interface Member {
    readonly kind: Kind;
    readonly digest: Uint8Array;
    readonly mediaType: string | undefined;
    /** The length of the blob or the value; the length of the bytes of a chunk or a blob. */
    readonly length: bigint;
    readonly body: Uint8Array;
    readonly entries: readonly Entry[];
}

/** The content of a frame of this part, once judged. */
export type BlobContent =
    | {
          readonly tag: "external";
          readonly algorithm: bigint;
          readonly digest: Uint8Array;
          readonly length: bigint;
          readonly mediaType: string | undefined;
      }
    | {
          readonly tag: "members";
          readonly pack: boolean;
          readonly members: readonly Member[];
      };

function hexBytes(hex: string): Uint8Array {
    return Uint8Array.from(Buffer.from(hex, "hex"));
}

function memberOf(
    record: RecordFields,
    body: Uint8Array,
    entries: readonly { digest: string; length: bigint }[] | undefined,
): Member {
    return {
        kind: record.kind,
        digest: hexBytes(record.digest),
        mediaType: record.mediaType,
        length: record.kind >= 10 ? record.length : BigInt(body.length),
        body,
        entries: entries ?? [],
    };
}

/**
 * Judges the content record and the payload of a frame of this part (P4 3, 4).
 *
 * @throws RdfProjectionError with the reason of the first violation.
 */
export function judgeBlobFrame(
    type: bigint,
    content: Uint8Array,
    payload: Uint8Array,
): BlobContent {
    const cursor = new RdfCursor(content);
    if (type === EXTERNAL_FRAME) {
        cursor.record(3);
        cursor.record(2);
        const algorithm = BigInt(cursor.code(1n));
        const digest = cursor.body(2);
        requireRdf(digest.length === 32, "wrong_length");
        const length = cursor.uint();
        const mediaType = optionText(cursor);
        cursor.end();
        return {
            tag: "external",
            algorithm,
            digest: Uint8Array.from(digest),
            length,
            mediaType,
        };
    }
    if (type === PACK_FRAME) {
        const { members, bodies, entries } = decodePack(content, payload);
        return {
            tag: "members",
            pack: true,
            members: members.map(({ record }, index) =>
                memberOf(record, bodies[index], entries[index]),
            ),
        };
    }
    const record = readRecord(cursor, Number(type) as Kind);
    cursor.end();
    const entries =
        record.kind >= 10 ? readEntries(record, payload) : undefined;
    if (record.kind === 8) requireRdf(payload.length > 0, "out_of_range");
    return {
        tag: "members",
        pack: false,
        members: [memberOf(record, payload, entries)],
    };
}

function optionText(cursor: RdfCursor): string | undefined {
    const arity = cursor.array();
    requireRdf(arity > 0n, "wrong_length");
    const option = cursor.optionTag();
    requireRdf(arity === BigInt(option), "wrong_length");
    if (option === 1) return undefined;
    const text = cursor.body(3);
    requireRdf(isUtf8(text), "wrong_type");
    return Buffer.from(text).toString("utf8");
}

type External = Extract<BlobContent, { tag: "external" }>;

/** The place of a declaration: the position of its frame and the index of its member in a pack. */
export interface Location {
    readonly position: number;
    readonly member: number | undefined;
}

export type RebuildOutcome =
    | { readonly kind: "verified"; readonly parts: readonly Uint8Array[] }
    | {
          readonly kind: "incomplete";
          readonly reason: "chunk" | "blob_length" | "blob_digest";
      }
    | { readonly kind: "refused"; readonly count: bigint }
    | { readonly kind: "not_run" };

export type BlobState = "complete" | "incomplete" | "unchecked" | "external";

/** One declaration of a blob (P4 5). */
export interface BlobDeclaration {
    readonly location: Location;
    readonly algorithm: bigint;
    readonly digest: Uint8Array;
    readonly length: bigint;
    readonly mediaType: string | undefined;
    readonly state: BlobState;
    /** The bytes of a complete declaration, rebuilt on demand (P4 6). */
    readonly bytes?: () => Uint8Array;
}

/** A finding of the blob phase, with its place. */
export interface BlobFinding {
    readonly position: number;
    readonly code:
        | "damaged_frame"
        | "missing_dependency"
        | "exceeds_capacity"
        | "unreferenced_unit";
    readonly reason:
        | "payload_digest"
        | "chunk"
        | "blob_length"
        | "blob_digest"
        | "total_rebuilt"
        | undefined;
    readonly count: bigint | undefined;
    /** The positions of the frames that name the unit of an `unreferenced_unit` candidate. */
    readonly namers?: readonly number[];
}

/** Whether a refused rebuild stays refused in a graph state: all its units stand before the commit. */
export function refusedInState(
    one: { segment: number; unitEnd: number | undefined },
    state: StateScope,
): boolean {
    return (
        one.unitEnd !== undefined &&
        (one.segment < state.commit.segment ||
            (one.segment === state.commit.segment &&
                one.unitEnd < state.commit.position))
    );
}

/** The name of a location for a map. */
export function locationKey(location: Location): string {
    return `${location.position}/${location.member ?? ""}`;
}

/** What the blob phase of one segment gives. */
export interface BlobSegment {
    /**
     * For each recipe whose rebuild the total of the read refused, by `locationKey`, the greatest
     * position of the units of its entries, `undefined` when a unit is missing (P4 6.3).
     */
    readonly refusedUnits: ReadonlyMap<string, number | undefined>;
    readonly declarations: readonly BlobDeclaration[];
    readonly rebuilds: readonly (readonly [Location, RebuildOutcome])[];
    readonly findings: readonly BlobFinding[];
}

/** One `value` declaration that can provide the octets of a term (P4 6). */
export interface ValueCandidate {
    readonly segment: number;
    readonly position: number;
    readonly outcome: RebuildOutcome;
    /** For a refused rebuild, the greatest position of the units of its entries (see `refusedUnits`). */
    readonly unitEnd: number | undefined;
}

/** The part of a file that a graph state holds: the run of its segments and its commit (P3 7.2). */
export interface StateScope {
    readonly first: number;
    readonly commit: { readonly segment: number; readonly position: number };
}

function hex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex");
}

/** The blob phase of a whole read: one rebuild budget over every segment, charged in file order. */
export class BlobRead {
    private charged = 0n;

    /** The bytes charged to the rebuild budget so far. */
    get rebuilt(): bigint {
        return this.charged;
    }
    private refusing = false;
    /** The `value` declarations by digest and length, in file order. */
    readonly values = new Map<string, ValueCandidate[]>();

    constructor(
        private readonly limit: bigint,
        private readonly whole: boolean,
    ) {}

    /**
     * The value declarations that stand before the frame at `position` of segment `segment`: whether
     * any is declared and the octets of the first that rebuilt (P3 2.6).
     */
    valueBefore(
        digest: string,
        length: bigint,
        segment: number,
        position: number,
        state?: StateScope,
    ): {
        declared: boolean;
        octets: Uint8Array | undefined;
        own: boolean;
        refused: boolean;
    } {
        const before = (this.values.get(`${digest}/${length}`) ?? []).filter(
            (one) =>
                (state === undefined || one.segment >= state.first) &&
                (one.segment < segment ||
                    (one.segment === segment && one.position < position)),
        );
        const first = before.find((one) => one.outcome.kind === "verified");
        return {
            declared: before.length > 0,
            octets:
                first?.outcome.kind === "verified"
                    ? Buffer.concat(first.outcome.parts)
                    : undefined,
            own: before.some(
                (one) =>
                    one.segment === segment && one.outcome.kind === "verified",
            ),
            // In a graph state a refusal whose units do not all stand before the commit is incomplete.
            refused: before.some(
                (one) =>
                    one.outcome.kind === "refused" &&
                    (state === undefined || refusedInState(one, state)),
            ),
        };
    }

    private rebuild(
        units: ReadonlyMap<string, { position: number; data: Uint8Array }>,
        position: number,
        member: Member,
    ): RebuildOutcome {
        if (!this.whole) return { kind: "not_run" };
        const total = this.charged + member.length;
        if (this.refusing || total > this.limit) {
            this.refusing = true;
            return {
                kind: "refused",
                count: total < MAX_UINT ? total : MAX_UINT,
            };
        }
        this.charged = total;
        const parts: Uint8Array[] = [];
        for (const entry of member.entries) {
            const unit = units.get(entry.digest);
            if (unit === undefined || unit.position > position) {
                return { kind: "incomplete", reason: "chunk" };
            }
            if (BigInt(unit.data.length) !== entry.length) {
                return { kind: "incomplete", reason: "blob_length" };
            }
            parts.push(unit.data);
        }
        if (hex(contextHashParts(UNIT_CONTEXT, parts)) !== hex(member.digest)) {
            return { kind: "incomplete", reason: "blob_digest" };
        }
        return { kind: "verified", parts };
    }

    /**
     * The declarations, rebuilds and findings of the folded frames of one segment, in item order
     * (P4 6.1, 6.2, 6.3). Segments are given in file order.
     */
    foldSegment(
        segment: number,
        frames: readonly (readonly [number, BlobContent])[],
        algorithm: bigint,
    ): BlobSegment {
        const records: { location: Location; content: External | Member }[] =
            [];
        for (const [position, content] of frames) {
            if (content.tag === "external") {
                records.push({
                    location: { position, member: undefined },
                    content,
                });
            } else {
                content.members.forEach((member, index) => {
                    records.push({
                        location: {
                            position,
                            member: content.pack ? index : undefined,
                        },
                        content: member,
                    });
                });
            }
        }
        const units = new Map<string, { position: number; data: Uint8Array }>();
        const findings: BlobFinding[] = [];
        const chunks: { digest: string; position: number }[] = [];
        const namers = new Map<string, number[]>();
        const name = (digest: string, position: number): void => {
            const list = namers.get(digest);
            if (list === undefined) namers.set(digest, [position]);
            else list.push(position);
        };
        const verifiedBlobs = new Set<Location>();
        for (const { location, content } of records) {
            if ("tag" in content || content.kind > 9) continue;
            const digest = hex(content.digest);
            const verified =
                hex(contextHash(UNIT_CONTEXT, content.body)) === digest;
            if (!verified) {
                findings.push({
                    position: location.position,
                    code: "damaged_frame",
                    reason: "payload_digest",
                    count: undefined,
                });
            } else if (!units.has(digest)) {
                units.set(digest, {
                    position: location.position,
                    data: content.body,
                });
            }
            if (content.kind === 8) {
                chunks.push({ digest, position: location.position });
            } else {
                name(digest, location.position);
                if (verified) verifiedBlobs.add(location);
            }
        }
        const refusedUnits = new Map<string, number | undefined>();
        const declarations: BlobDeclaration[] = [];
        const rebuilds: (readonly [Location, RebuildOutcome])[] = [];
        for (const { location, content } of records) {
            if ("tag" in content) {
                declarations.push({
                    location,
                    algorithm: content.algorithm,
                    digest: content.digest,
                    length: content.length,
                    mediaType: content.mediaType,
                    state: "external",
                });
                continue;
            }
            if (content.kind === 8) continue;
            if (content.kind === 9) {
                declarations.push({
                    location,
                    algorithm,
                    digest: content.digest,
                    length: content.length,
                    mediaType: content.mediaType,
                    state: verifiedBlobs.has(location)
                        ? "complete"
                        : "incomplete",
                    bytes: () => content.body,
                });
                continue;
            }
            for (const entry of content.entries) {
                name(entry.digest, location.position);
            }
            const outcome = this.rebuild(units, location.position, content);
            rebuilds.push([location, outcome]);
            let state: BlobState;
            if (outcome.kind === "refused") {
                let end: number | undefined = 0;
                for (const entry of content.entries) {
                    const unit = units.get(entry.digest);
                    end =
                        unit === undefined || end === undefined
                            ? undefined
                            : Math.max(end, unit.position);
                }
                refusedUnits.set(locationKey(location), end);
                findings.push({
                    position: location.position,
                    code: "exceeds_capacity",
                    reason: "total_rebuilt",
                    count: outcome.count,
                });
                state = "unchecked";
            } else if (outcome.kind === "incomplete") {
                findings.push({
                    position: location.position,
                    code:
                        outcome.reason === "chunk"
                            ? "missing_dependency"
                            : "damaged_frame",
                    reason: outcome.reason,
                    count: undefined,
                });
                state = "incomplete";
            } else if (outcome.kind === "not_run") {
                state = "unchecked";
            } else {
                state = "complete";
            }
            if (content.kind === 10) {
                declarations.push({
                    location,
                    algorithm,
                    digest: content.digest,
                    length: content.length,
                    mediaType: content.mediaType,
                    state,
                    bytes:
                        outcome.kind === "verified"
                            ? () => Buffer.concat(outcome.parts)
                            : undefined,
                });
            } else {
                const key = `${hex(content.digest)}/${content.length}`;
                const list = this.values.get(key) ?? [];
                list.push({
                    segment,
                    position: location.position,
                    outcome,
                    unitEnd: refusedUnits.get(locationKey(location)),
                });
                this.values.set(key, list);
            }
        }
        if (this.whole) {
            // Whether a namer is folded is known only after the content fold (P4-41).
            for (const { digest, position } of chunks) {
                findings.push({
                    position,
                    code: "unreferenced_unit",
                    reason: undefined,
                    count: undefined,
                    namers: namers.get(digest) ?? [],
                });
            }
        }
        return { declarations, rebuilds, findings, refusedUnits };
    }
}

/** An entry of the blob set (P4 5). */
export interface BlobEntry {
    readonly algorithm: bigint;
    readonly digest: Uint8Array;
    readonly length: bigint;
    readonly mediaTypes: readonly string[];
    readonly state: BlobState;
}

/** The blob set of a fold and the declarations whose length is not the smallest of their name (P4-27 to P4-32). */
export function blobSet(
    declarations: readonly (BlobDeclaration & { segment: number })[],
): {
    entries: BlobEntry[];
    conflicts: { segment: number; position: number }[];
} {
    const byName = new Map<string, (BlobDeclaration & { segment: number })[]>();
    for (const declaration of declarations) {
        const key = `${declaration.algorithm}:${hex(declaration.digest)}`;
        const list = byName.get(key) ?? [];
        list.push(declaration);
        byName.set(key, list);
    }
    const entries: BlobEntry[] = [];
    const conflicts: { segment: number; position: number }[] = [];
    for (const group of byName.values()) {
        const shortest = group.reduce(
            (low, one) => (one.length < low ? one.length : low),
            group[0].length,
        );
        for (const one of group) {
            if (one.length !== shortest) {
                conflicts.push({
                    segment: one.segment,
                    position: one.location.position,
                });
            }
        }
        const media = [
            ...new Set(
                group
                    .map((one) => one.mediaType)
                    .filter((text): text is string => text !== undefined),
            ),
        ].sort((a, b) => compareBytes(encodeCanonical(a), encodeCanonical(b)));
        const states = new Set(group.map((one) => one.state));
        const state: BlobState = states.has("complete")
            ? "complete"
            : states.has("unchecked")
              ? "unchecked"
              : states.has("incomplete")
                ? "incomplete"
                : "external";
        entries.push({
            algorithm: group[0].algorithm,
            digest: group[0].digest,
            length: shortest,
            mediaTypes: media,
            state,
        });
    }
    entries.sort((a, b) =>
        compareBytes(
            encodeCanonical([a.algorithm, a.digest]),
            encodeCanonical([b.algorithm, b.digest]),
        ),
    );
    return { entries, conflicts };
}
