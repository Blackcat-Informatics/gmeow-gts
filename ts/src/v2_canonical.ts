// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The canonical check of a claimed segment (P7 4.6): the structure, labelling and storage levels,
//! and the first difference of the first two.

import { Buffer } from "node:buffer";
import { type BlobEntry, type BlobSegment } from "./v2_blobs.js";
import { WorkBudget } from "./v2_budget.js";
import {
    canonicalBlobFrames,
    type CanonicalBlob,
} from "./v2_canonical_blobs.js";
import {
    canonicalGraph,
    FoldTerms,
    storedLabel,
} from "./v2_canonical_graph.js";
import { storageVerified } from "./v2_canonical_storage.js";
import {
    BLOB_PACK,
    checkStructure,
    packRegions,
    VALUE_PACK,
    type StructureItem,
    type StructureSource,
} from "./v2_canonical_structure.js";
import {
    NESTED_TERM_PAYLOAD,
    type ContentFold,
    type ContentOutcome,
} from "./v2_content.js";
import type { Header } from "./v2_header.js";
import { contextHash } from "./v2_integrity.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import type {
    CanonicalResult,
    Difference,
    FindingCode,
    Reason,
} from "./v2_read_result.js";
import { LabellingMeter } from "./v2_labelling_budget.js";
import type { CanonicalNode } from "./v2_labelling_search.js";
import type { Bytes } from "./v2_labelling.js";
import type { WireSegment } from "./v2_segment.js";
import { decodeFirst, mustEncode } from "./wire.js";

const CANONICAL_STAGE = 6n;
/** The finding codes that make a frame fail the structure level (P7 4.6). */
const COUNTED: ReadonlySet<FindingCode> = new Set([
    "commit_count_mismatch",
    "commit_root_mismatch",
    "damaged_frame",
    "declared_order_violated",
    "forward_reference",
    "ill_formed_term",
    "malformed_value",
    "opaque_term",
    "position_constraint",
    "unreferenced_unit",
]);
const UNCOUNTED_INDEX: ReadonlySet<Reason | undefined> = new Set([
    "index_offsets",
    "index_locator",
    "index_digest",
]);

/** The labelling of the own fold that the canonical check reads. */
export interface CanonicalLabel {
    readonly digest: Uint8Array | undefined;
    readonly refusal: string | undefined;
    readonly counts:
        | (() => { lines: bigint; records: bigint; blankNodes: bigint })
        | undefined;
    /** The canonical position of each blank node of the labelled set, by its source. */
    readonly labels?: ReadonlyMap<Bytes, CanonicalNode> | undefined;
    /** The debits of the run of L1, which the check debits again at the stage tag 6. */
    readonly debits?: ReadonlyArray<readonly [string, bigint]> | undefined;
}

/** What the canonical check takes from the read of one segment. */
export interface CanonicalInput {
    readonly data: Uint8Array;
    readonly segment: WireSegment;
    readonly ordinal: number;
    readonly header: Header;
    readonly forward: boolean;
    /** Whether the read stopped at the item limit or the depth bound of the wire. */
    readonly stopped: boolean;
    readonly content: ContentOutcome;
    /** Forms the own fold of a segment that the size refuses. */
    readonly refold: () => ContentFold;
    readonly declarations: readonly BlobEntry[];
    readonly blobs: BlobSegment;
    readonly opaque: ReadonlyMap<number, unknown>;
    readonly findings: readonly {
        position: number;
        code: FindingCode;
        reason?: Reason;
    }[];
    readonly label: CanonicalLabel | undefined;
    readonly program: string | undefined;
    readonly budget: WorkBudget;
}

type State =
    | { state: "verified" }
    | { state: "failed" }
    | { state: "unchecked"; reason: "exceeds_capacity" | "labelling_refused" };

const PAYLOAD_REFUSALS: ReadonlySet<string> = new Set([
    "stored_size",
    "decoded_size",
    "total_decoded",
    "nesting_depth",
]);

/** The result of a segment that claims the canonical form under the access `forward` (P7 3.7). */
export const ACCESS_NOT_CHECKED: CanonicalResult = {
    claimed: true,
    structure: { state: "unchecked", reason: "access" },
    labelling: { state: "unchecked", reason: "access" },
    storage: { state: "unchecked", reason: "access" },
    firstDifference: undefined,
};

/** The result of a segment whose read stopped at the item limit (P7 4.6). */
export const ITEM_LIMIT: CanonicalResult = {
    claimed: true,
    structure: { state: "unchecked", reason: "exceeds_capacity" },
    labelling: { state: "unchecked", reason: "exceeds_capacity" },
    storage: { state: "unchecked", reason: "exceeds_capacity" },
    firstDifference: undefined,
};

/** The result of a segment that does not claim the canonical form (P7-25). */
export const NOT_CLAIMED: CanonicalResult = {
    claimed: false,
    structure: { state: "unchecked", reason: "not_claimed" },
    labelling: { state: "unchecked", reason: "not_claimed" },
    storage: { state: "unchecked", reason: "not_claimed" },
    firstDifference: undefined,
};

function notImplemented(what: string): RangeError {
    return new RangeError(`P7 read_result not implemented: ${what}`);
}

/** The blank terms of the own fold in dictionary order, with the position of the `terms` frame of each. */
function blankOrigins(
    input: CanonicalInput,
    fold: ContentFold,
): { label: Uint8Array; position: number }[] {
    const origins: { label: Uint8Array; position: number }[] = [];
    for (const frame of input.segment.frames) {
        if (frame.frameType !== 1n || !("frame" in frame.envelope)) continue;
        if (input.opaque.has(frame.position)) continue;
        const content = decodeFirst(frame.envelope.frame.content) as unknown[];
        let id = Number(content[0]);
        for (const run of content[1] as unknown[][]) {
            const count = Number(run[1]);
            if (Number(run[0]) === 3) {
                for (let at = id; at < id + count; at++) {
                    const definition = fold.dictionary.definitions[at];
                    if (definition?.kind === "blank") {
                        origins.push({
                            label: definition.label,
                            position: frame.position,
                        });
                    }
                }
            }
            id += count;
        }
    }
    return origins;
}

/** The labelling level: the stored labels name a labelling and the digest of the last index agrees. */
function labellingDifference(
    input: CanonicalInput,
    fold: ContentFold,
    label: CanonicalLabel,
    index: { position: number; digest: Uint8Array } | undefined,
): { position: number; check: "labelling" | "content_digest" } | undefined {
    const terms = new FoldTerms(fold.terms, fold.lines);
    const positions = new Map<string, number>();
    for (const [source, node] of label.labels ?? []) {
        const stored = storedLabel(source);
        if (stored !== undefined) {
            positions.set(Buffer.from(stored).toString("hex"), node.position);
        }
    }
    const stored = new Set(positions.keys());
    const images = new Map<string, string | undefined>();
    for (const [name, position] of positions) {
        const image = Buffer.from(mustEncode(position)).toString("hex");
        images.set(name, stored.has(image) ? image : undefined);
    }
    const moved = new Set(
        [...images]
            .filter(([name, image]) => image !== name)
            .map(([name]) => name),
    );
    let difference:
        { position: number; check: "labelling" | "content_digest" } | undefined;
    if (moved.size > 0) {
        const total = [...images.values()].every(
            (image) => image !== undefined,
        );
        if (!total || !preserved(terms, fold, images as Map<string, string>)) {
            const origin = blankOrigins(input, fold).find((item) =>
                moved.has(Buffer.from(item.label).toString("hex")),
            );
            if (origin === undefined) {
                throw new RangeError(
                    "canonical labelling requires the blank origins of the own fold",
                );
            }
            difference = { position: origin.position, check: "labelling" };
        }
    }
    if (
        index !== undefined &&
        !Buffer.from(index.digest).equals(label.digest as Uint8Array) &&
        (difference === undefined || index.position < difference.position)
    ) {
        return { position: index.position, check: "content_digest" };
    }
    return difference;
}

/** Whether every line of the fold, with each blank node replaced by its image, is a line of the fold. */
function preserved(
    terms: FoldTerms,
    fold: ContentFold,
    images: ReadonlyMap<string, string>,
): boolean {
    const keyOf = (ref: number, map: boolean): string => {
        const node = terms.node(ref);
        return nodeKey(node, map ? images : undefined);
    };
    const lineKey = (
        line: ContentFold["lines"][number],
        map: boolean,
    ): string =>
        JSON.stringify([
            line.kind,
            line.terms.map((ref) => keyOf(ref, map)),
            line.graph === undefined || line.graph === null
                ? null
                : keyOf(line.graph, map),
            line.count === undefined || line.count === null
                ? null
                : String(line.count),
            line.payload ?? null,
        ]);
    const lines = fold.lines.filter(
        (line) => line.kind !== 0x44 || line.payload !== NESTED_TERM_PAYLOAD,
    );
    const held = new Set(lines.map((line) => lineKey(line, false)));
    return lines.every((line) => held.has(lineKey(line, true)));
}

function nodeKey(
    node: ReturnType<FoldTerms["node"]>,
    images: ReadonlyMap<string, string> | undefined,
): string {
    if (node.kind === "blank" && images !== undefined) {
        const name = Buffer.from(node.label, "latin1").toString("hex");
        return `b|${images.get(name) ?? name}`;
    }
    if (node.kind === "triple") {
        return `t|${node.parts.map((part) => nodeKey(part, images)).join("|")}`;
    }
    return node.key;
}

/** The keys of the literals that the fold holds as typed values (P3 1.5). */
function typedKeys(fold: ContentFold): Set<string> {
    const keys = new Set<string>();
    for (const { id } of fold.dictionary.values) {
        const definition = fold.dictionary.definitions[id];
        if (definition?.kind === "literal") {
            keys.add(
                JSON.stringify([
                    "l",
                    definition.lexical,
                    definition.datatype,
                    null,
                    null,
                ]),
            );
        }
    }
    return keys;
}

/** The bodies of the units that the frames of the segment hold, by digest. */
function unitBodies(segment: WireSegment): Map<string, Uint8Array> {
    const units = new Map<string, Uint8Array>();
    const add = (body: Uint8Array): void => {
        units.set(
            Buffer.from(contextHash("gts2 unit", body)).toString("hex"),
            body,
        );
    };
    for (const frame of segment.frames) {
        const state = frame.payload.state;
        if (state.kind !== "verified" || !("frame" in frame.envelope)) continue;
        if (frame.frameType === 8n || frame.frameType === 9n) {
            add(state.decoded);
        } else if (frame.frameType === 13n) {
            try {
                decodePack(
                    frame.envelope.frame.content,
                    state.decoded,
                ).bodies.forEach(add);
            } catch {
                continue;
            }
        }
    }
    return units;
}

/** The blobs of the own fold with the bytes of each present blob. */
function canonicalBlobs(input: CanonicalInput): CanonicalBlob[] {
    const units = unitBodies(input.segment);
    return input.declarations.map((entry) => {
        const named = {
            algorithm: entry.algorithm,
            digest: entry.digest,
            length: entry.length,
            mediaTypes: entry.mediaTypes,
        };
        if (entry.state === "external") return { ...named, bytes: undefined };
        if (entry.state !== "complete") {
            throw notImplemented(
                "the canonical blob region of a blob that is not complete (P4)",
            );
        }
        const rebuild = input.blobs.rebuilds.find(
            ([location, outcome]) =>
                outcome.kind === "verified" &&
                input.blobs.declarations.some(
                    (item) =>
                        item.location === location &&
                        item.length === entry.length &&
                        Buffer.from(item.digest).equals(entry.digest),
                ),
        );
        if (rebuild !== undefined && rebuild[1].kind === "verified") {
            return { ...named, bytes: Buffer.concat(rebuild[1].parts) };
        }
        const unit = units.get(Buffer.from(entry.digest).toString("hex"));
        if (unit === undefined || BigInt(unit.length) !== entry.length) {
            throw notImplemented(
                "the canonical blob region of a blob with no rebuilt bytes (P4)",
            );
        }
        return { ...named, bytes: unit };
    });
}

/**
 * Runs the three levels of the canonical check on a segment whose header claims the canonical form
 * (P7 4.6, P7-23). The check debits the labelling credit at the stage tag 6.
 *
 * @throws RangeError when the own fold holds content that the construction of 4.3 does not form here.
 */
export function canonicalCheck(input: CanonicalInput): CanonicalResult {
    if (input.forward) return ACCESS_NOT_CHECKED;
    if (input.stopped) return ITEM_LIMIT;
    const { segment } = input;
    const fold =
        input.content.tag === "folded" ? input.content.fold : input.refold();
    const refused = segment.frames.some(
        (frame) =>
            frame.payload.state.kind === "unchecked" &&
            PAYLOAD_REFUSALS.has(frame.payload.state.refusal.kind),
    );
    const refusedRebuilds = input.blobs.rebuilds.filter(
        ([, outcome]) => outcome.kind === "refused",
    );
    const declared = new Set(
        input.blobs.declarations.map(
            (item) => `${item.location.position}:${item.location.member}`,
        ),
    );
    const formed = input.findings.some(
        (finding) =>
            finding.code === "exceeds_capacity" &&
            finding.reason === "total_formed",
    );
    const structureRefused = refused || refusedRebuilds.length > 0 || formed;
    const index = lastIndex(input);
    const contentRefused = segment.frames.some(
        (frame) =>
            frame.payload.state.kind === "unchecked" &&
            PAYLOAD_REFUSALS.has(frame.payload.state.refusal.kind) &&
            ![14n, 15n, 16n].includes(frame.frameType ?? 0n),
    );
    const labellingRefused =
        formed ||
        contentRefused ||
        refusedRebuilds.some(
            ([location]) =>
                !declared.has(`${location.position}:${location.member}`),
        ) ||
        (index !== undefined && index.digest === undefined);

    const label = input.label;
    const labelled = label?.digest !== undefined && label.refusal === undefined;
    let structure: State;
    let difference: Difference | undefined;
    let structureFailure: { position: number; check: string } | undefined;
    if (structureRefused) {
        structure = { state: "unchecked", reason: "exceeds_capacity" };
    } else {
        structureFailure = structureLevel(input, fold, labelled, label);
        structure =
            structureFailure === undefined
                ? { state: "verified" }
                : { state: "failed" };
    }
    let labelling: State;
    let labellingFailure:
        { position: number; check: "labelling" | "content_digest" } | undefined;
    if (labellingRefused) {
        labelling = { state: "unchecked", reason: "exceeds_capacity" };
    } else if (!labelled || label === undefined) {
        if (label?.refusal === undefined && label !== undefined) {
            throw notImplemented(
                "the canonical labelling of an own fold held by another segment (P3 2.6)",
            );
        }
        labelling = { state: "unchecked", reason: "labelling_refused" };
    } else {
        new LabellingMeter(input.budget, CANONICAL_STAGE).replay(
            label.debits as ReadonlyArray<readonly [string, bigint]>,
        );
        labellingFailure = labellingDifference(
            input,
            fold,
            label,
            index === undefined || index.digest === undefined
                ? undefined
                : { position: index.position, digest: index.digest },
        );
        labelling =
            labellingFailure === undefined
                ? { state: "verified" }
                : { state: "failed" };
    }
    let first: { position: number; check: string } | undefined =
        structureFailure;
    if (
        labellingFailure !== undefined &&
        (first === undefined || labellingFailure.position < first.position)
    ) {
        first = labellingFailure;
    }
    if (first !== undefined) {
        difference = {
            check: first.check as Difference["check"],
            itemPosition: BigInt(first.position),
        };
    }
    let storage: CanonicalResult["storage"];
    if (refused) {
        storage = { state: "unchecked", reason: "exceeds_capacity" };
    } else if (input.program === undefined) {
        storage = { state: "unchecked", reason: "encoder_not_held" };
    } else {
        storage = storageVerified(input.data, segment, input.program)
            ? { state: "verified" }
            : { state: "differs" };
    }
    return {
        claimed: true,
        structure,
        labelling,
        storage,
        firstDifference: difference,
    };
}

/** The last `index` frame whose content digest the labelling level compares (P7 4.6, LABELLING). */
function lastIndex(
    input: CanonicalInput,
): { position: number; digest: Uint8Array | undefined } | undefined {
    let found: { position: number; digest: Uint8Array | undefined } | undefined;
    for (const check of input.segment.indexes) {
        const frame = input.segment.frames.find(
            (item) => item.position === check.position,
        );
        if (frame?.frameType !== 15n) continue;
        const state = frame.payload.state;
        if (
            state.kind === "unchecked" &&
            PAYLOAD_REFUSALS.has(state.refusal.kind)
        ) {
            found = { position: check.position, digest: undefined };
            continue;
        }
        const outcome = check.outcome;
        if (outcome.kind !== "checked" || outcome.claims.own === undefined)
            continue;
        const digest = outcome.claims.own.contentDigest;
        if (digest !== undefined) found = { position: check.position, digest };
    }
    return found;
}

function structureLevel(
    input: CanonicalInput,
    fold: ContentFold,
    labelled: boolean,
    label: CanonicalLabel | undefined,
): { position: number; check: string } | undefined {
    const { segment, header } = input;
    const opener = segment.opener;
    const registry = header.registryVersion >= 3n ? 3n : 1n;
    const headerMatches =
        header.registryVersion === registry &&
        header.hashAlgorithm === 1n &&
        header.canonical === 1n &&
        header.lineage === undefined;
    const counted = new Set<number>(input.opaque.keys());
    for (const finding of input.findings) {
        if (
            COUNTED.has(finding.code) ||
            (finding.code === "index_claim_failed" &&
                !UNCOUNTED_INDEX.has(finding.reason)) ||
            (finding.code === "missing_dependency" &&
                (finding.reason === "chunk" || finding.reason === "value"))
        ) {
            counted.add(finding.position);
        }
    }
    for (const frame of segment.frames) {
        if (frame.link.state === "healed") counted.add(frame.position);
    }
    const frames = new Map(
        segment.frames.map((frame) => [frame.position, frame]),
    );
    const raw = segment.items.map((item, position) => {
        const frame = frames.get(position);
        const envelope =
            frame !== undefined && "frame" in frame.envelope
                ? frame.envelope.frame
                : undefined;
        const state = frame?.payload.state;
        let decisive: number | undefined;
        if (
            frame?.frameType === 13n &&
            envelope !== undefined &&
            state?.kind === "verified"
        ) {
            try {
                for (const { record } of decodePack(
                    envelope.content,
                    state.decoded,
                ).members) {
                    if (record.kind === 11) {
                        decisive = VALUE_PACK;
                        break;
                    }
                    if (record.kind === 9 || record.kind === 10) {
                        decisive = BLOB_PACK;
                        break;
                    }
                }
            } catch {
                decisive = undefined;
            }
        }
        return {
            frameType:
                frame?.frameType === undefined
                    ? undefined
                    : Number(frame.frameType),
            decisive,
        };
    });
    const regions = packRegions(raw);
    const items: StructureItem[] = segment.items.map((item, position) => {
        const frame = frames.get(position);
        const envelope =
            frame !== undefined && "frame" in frame.envelope
                ? frame.envelope.frame
                : undefined;
        const state = frame?.payload.state;
        return {
            kind: item.kind,
            size: item.end - item.offset,
            frameType: raw[position].frameType,
            content: envelope?.content,
            identifier: envelope?.identifier,
            decoded: state?.kind === "verified" ? state.decoded : undefined,
            region: regions.get(position),
            counted: counted.has(position),
        };
    });
    const opening = opener.kind === "header" ? opener.identifier : undefined;
    return checkStructure(headerMatches, opening, items, () =>
        structureSource(input, fold, labelled, label),
    );
}

function structureSource(
    input: CanonicalInput,
    fold: ContentFold,
    labelled: boolean,
    label: CanonicalLabel | undefined,
): StructureSource {
    const graph = canonicalGraph(
        new FoldTerms(fold.terms, fold.lines, typedKeys(fold)),
        fold.lines,
        fold.recordLines,
    );
    const blobFrames = canonicalBlobFrames(canonicalBlobs(input)).map(
        (frame) => ({
            region: frame.type === 13 ? BLOB_PACK : undefined,
            frame,
        }),
    );
    const counts = label?.counts?.();
    return {
        frames: [
            ...blobFrames,
            ...graph.frames.map((frame) => ({ region: undefined, frame })),
        ],
        lines: counts?.lines ?? 0n,
        records: counts?.records ?? 0n,
        blankNodes: counts?.blankNodes ?? 0n,
        predicates: graph.predicates,
        labelled,
    };
}
