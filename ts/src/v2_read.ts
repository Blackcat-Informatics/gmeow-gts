// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P7 whole reads and final forward points of a linked segment. The budget
//! admits the raw key lists, opening, the two whole-read folds and signature
//! verification in that order. A typed stop replaces every partial outcome.

import { decodeFirst, encodeCanonical } from "./browser_wire.js";
import { contextHash } from "./v2_integrity.js";
import {
    FORMED_CONTENT_TYPES,
    foldContent,
    unionFolds,
    type ContentOutcome,
    type FormedLedger,
} from "./v2_content.js";
import { notImplemented, READER_REGISTRY_VERSION } from "./v2_scope.js";
import { forwardFields } from "./v2_stream.js";
import { openSealedSegment } from "./v2_sealed_segment.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import {
    BudgetExhausted,
    ReadCancelled,
    STAGE,
    type ReadStopped,
    type WorkBudget,
} from "./v2_budget.js";
import {
    scheduleKeyInput,
    type CallerKeyInput,
    type SealingRefusalReason,
} from "./v2_key_input.js";
import {
    LabellingInput,
    fromUint8,
    type LabellingLine,
} from "./v2_labelling.js";
import { LabellingMeter, labelBudgeted } from "./v2_labelling_budget.js";
import {
    readWireStructure,
    verifyWireSignatures,
    type WireFrame,
    type WireRead,
    type WireSegment,
} from "./v2_segment.js";
import type { CommitReport } from "./v2_prefix.js";
import type { Header } from "./v2_header.js";
import type { HeldKey } from "./v2_signature.js";
import type {
    AuthenticityState,
    Capacity,
    FileEnd,
    Finding,
    FrameResult,
    ReadResult,
    SegmentResult,
} from "./v2_read_result.js";

const SCOPE_HASH_ALGORITHM = 1n;
const KEYS = 17n;
const SEALED = 18n;

/** The frame types of the scope: `blob` (P4) and `commit` (P5), and the types it defers. */
const BLOB = 9n;
const COMMIT = 14n;
const INDEX = 15n;
const PARITY = 16n;

/** The `blob_declaration` record kind and the presence `present` (P3 6.2, P4 5). */
const RECORD_BLOB_DECLARATION = 3n;
const PRESENCE_PRESENT = 1n;

/** The `record` line kind of L1 (P3 6.1). */
const RECORD_LINE = 0x44 as const;

/** The input of a read with the access `whole` or `forward`. The credits of `budget` are those of `capacity`. */
export interface WholeRead {
    readers?: ReadResult["readers"];
    /** The bytes of the file. */
    data: Uint8Array;
    /** The capacity of the read, with the access `whole` or `forward`. */
    capacity: Capacity;
    /** The caller's key inputs (P6 3.3, P8 4.4), before any canonical form. */
    input: CallerKeyInput;
    /** The work budget of the read, holding the two credits of `capacity` and nothing else. */
    budget: WorkBudget;
}

/** The outcome of a whole read: a result, a stop, or the refusal of the sealing input (P7 3). */
export type WholeOutcome =
    | { tag: "read_result"; result: ReadResult }
    | { tag: "read_stopped"; stopped: ReadStopped }
    | {
          tag: "sealing_input_refused";
          reason: SealingRefusalReason;
          index: number;
      };

/** Whether a frame type is one whose content this producer forms (P7 3.3, `v2_content.ts`). */
function isFormedContent(frameType: bigint | undefined): boolean {
    return frameType !== undefined && FORMED_CONTENT_TYPES.includes(frameType);
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
    const n = Math.min(left.length, right.length);
    for (let index = 0; index < n; index++) {
        if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
}

function hexOf(bytes: Uint8Array): string {
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
        "",
    );
}

/**
 * Reads `read` under the access `whole` and returns its outcome.
 *
 * A budget refusal or an observed cancellation ends the read with `read_stopped`. The read
 * refuses a file or an access outside its scope with a RangeError (see the module note).
 *
 * @throws RangeError when the access is not `whole`, when the budget does not hold the credits of
 *   the capacity, or when the file needs a feature that this producer does not form.
 */
export function readWhole(read: WholeRead): WholeOutcome {
    if (read.capacity.access !== "whole") {
        throw notImplemented(
            `access ${read.capacity.access} (P7 sections 3.7 to 3.9)`,
        );
    }
    return readInput(read, false);
}

/**
 * Reads `read` under the access `forward` (P7 3.7, 3.8) and returns its outcome: the `read_result`
 * of the end-true stream point, whose fields are those of FIELDS BY ACCESS (3.7).
 *
 * The read runs the whole pipeline without the labelling steps R15 and R18, so it makes no debit
 * of the labelling credit (P7 2.2). A read that stops at a debit or a cancellation returns
 * `read_stopped`. The read refuses a file outside the scope of the pipeline with a RangeError whose
 * message begins with `P7 read_result not implemented:`; the stream read of 3.8 is not formed.
 *
 * @throws RangeError when the access is not `forward`, when the budget does not hold the credits of
 *   the capacity, or when the file needs a feature that this producer does not form.
 */
export function readForward(read: WholeRead): WholeOutcome {
    if (read.capacity.access !== "forward") {
        throw new RangeError(
            `readForward needs the access forward, not ${read.capacity.access}`,
        );
    }
    return readInput(read, true);
}

/** Dispatch a final read by access. Sparse reads have their own query and answer. */
export function readResult(read: WholeRead): WholeOutcome {
    switch (read.capacity.access) {
        case "whole":
            return readWhole(read);
        case "forward":
            return readForward(read);
        case "sparse":
            throw new RangeError(
                "the access sparse reads by range and needs a query (P7 3.9)",
            );
    }
}

/** The debit check and the run of one read under the access `whole` or `forward`. */
function readInput(read: WholeRead, forward: boolean): WholeOutcome {
    const { capacity, budget } = read;
    if (
        budget.remaining("labelling") !== capacity.labellingUnits ||
        budget.remaining("cryptographic") !== capacity.cryptographicUnits
    ) {
        throw new RangeError(
            "the work budget must hold the credits of the capacity",
        );
    }
    try {
        return readOne(read, forward);
    } catch (error) {
        if (
            error instanceof BudgetExhausted ||
            error instanceof ReadCancelled
        ) {
            return { tag: "read_stopped", stopped: error.stopped() };
        }
        throw error;
    }
}

/** The segments of a file in scope, in file order; any other shape is refused with its feature. */
function readableSegments(data: Uint8Array, wire: WireRead): WireSegment[] {
    if (wire.stop !== undefined) {
        throw notImplemented(
            `a read that stops at ${wire.stop.kind} (P7 3.1, P1 "Reading the items of a file")`,
        );
    }
    if (wire.prefixFailure !== undefined || wire.resyncRefusal !== undefined) {
        throw notImplemented(
            'a resync item after damage (P1 "Finding a resync item where framing is lost")',
        );
    }
    if (wire.segments.length === 0) {
        throw notImplemented("a file with no segment (P7 R1)");
    }
    for (const segment of wire.segments) {
        if (segment.opener.kind !== "header") {
            throw notImplemented('a resync opener (P1 "The resync item")');
        }
        if (
            segment.framingFailure !== undefined ||
            segment.resumptions.length > 0 ||
            segment.parityRefusal !== undefined ||
            segment.resyncRefusal !== undefined ||
            segment.parityFindings.length > 0 ||
            segment.anchor !== undefined
        ) {
            throw notImplemented("damaged regions and their recovery (P5 7)");
        }
    }
    if (wire.segments[wire.segments.length - 1].endOffset !== data.length) {
        throw notImplemented("bytes after the last item (P7 3.1)");
    }
    return wire.segments;
}

/**
 * The header of the one segment, judged by the scope of this producer. A declared profile, a
 * canonical claim and a lineage are judged by steps that run after the debits (R3, R21, R22), so
 * they are deferred rather than refused at once.
 */
function headerOf(
    segment: WireSegment,
    deferred: string[],
): { header: Header; identifier: Uint8Array } {
    if (segment.opener.kind !== "header") {
        throw notImplemented('a resync opener (P1 "The resync item")');
    }
    const { header, identifier } = segment.opener;
    if (
        header.registryVersion < 1n ||
        header.registryVersion > READER_REGISTRY_VERSION
    ) {
        throw notImplemented(
            `a header of registry version ${header.registryVersion}`,
        );
    }
    if (header.hashAlgorithm !== SCOPE_HASH_ALGORITHM) {
        throw notImplemented(
            `hash algorithm ${header.hashAlgorithm} (P1 "The header")`,
        );
    }
    if (identifier === undefined) {
        throw notImplemented(
            'a header whose identifier is unknown (P1 "The header")',
        );
    }
    if (header.profile !== undefined) {
        deferred.push("a declared profile (P7 R21)");
    }
    if (header.canonical !== undefined) {
        deferred.push("the canonical check of the header (P7 R22, tag 6)");
    }
    return { header, identifier };
}

/**
 * The content record of a `blob` frame, `[unit_digest, media_type: option(text)]` (P4 3): its
 * digest and its media type, which is absent or the text of `[2, text]`.
 */
function blobContent(frame: WireFrame): {
    digest: Uint8Array;
    mediaType: string | undefined;
    length: bigint;
} {
    const grammar = () =>
        notImplemented("a blob content record outside its grammar (P4 3)");
    if (!("frame" in frame.envelope)) {
        throw notImplemented(
            'a malformed blob frame (P1 "The frame envelope")',
        );
    }
    const { content, decodedLength: length } = frame.envelope.frame;
    const decoded = decodeFirst(content);
    if (!Array.isArray(decoded) || decoded.length !== 2) throw grammar();
    const [digest, media] = decoded as [unknown, unknown];
    if (!(digest instanceof Uint8Array) || !Array.isArray(media))
        throw grammar();
    const tag = Number(media[0]);
    if (tag === 1 && media.length === 1) {
        return { digest, mediaType: undefined, length };
    }
    if (tag === 2 && media.length === 2 && typeof media[1] === "string") {
        return { digest, mediaType: media[1], length };
    }
    throw grammar();
}

/** One blob declaration of the segment, the entry of the blob set (P4 5). */
export interface Declaration {
    digest: Uint8Array;
    length: bigint;
    mediaType: string | undefined;
}

/**
 * The `blob_declaration` record of one entry (P3 6.2, P4-32): the payload
 * `E([3, [presence, name, length, media_types]])` with `name` the qualified name
 * `[algorithm, digest]`, and an empty term list.
 */
export function recordLine(entry: Declaration): LabellingLine {
    const mediaTypes = entry.mediaType === undefined ? [] : [entry.mediaType];
    const payload = encodeCanonical([
        RECORD_BLOB_DECLARATION,
        [
            PRESENCE_PRESENT,
            [SCOPE_HASH_ALGORITHM, entry.digest],
            entry.length,
            mediaTypes,
        ],
    ]);
    return { kind: RECORD_LINE, terms: [], payload: fromUint8(payload) };
}

/** The length of the canonical head of an unsigned value or of the length of a text, bytes or array. */
function headLength(value: bigint | number): bigint {
    const n = BigInt(value);
    if (n < 24n) return 1n;
    if (n < 0x100n) return 2n;
    if (n < 0x10000n) return 3n;
    if (n < 0x100000000n) return 5n;
    return 9n;
}

/**
 * The weight of the record line of a blob declaration (P3 6.5): the length of its payload plus 17.
 * The payload is `E([3, [presence, [algorithm, digest], length, media_types]])` of `recordLine`;
 * its length is computed from the declaration so that no record line is built to weigh a fold
 * (P3-104).
 */
export function recordWeight(entry: Declaration): bigint {
    const mediaBytes =
        entry.mediaType === undefined
            ? 0n
            : BigInt(new TextEncoder().encode(entry.mediaType).length);
    const media =
        entry.mediaType === undefined
            ? 0n
            : headLength(mediaBytes) + mediaBytes;
    const digest =
        headLength(entry.digest.length) + BigInt(entry.digest.length);
    // The tag, the two arrays of the record, the presence, the name array and the algorithm are one
    // byte each, as is the array head of the media types.
    const payload =
        1n +
        1n +
        1n +
        1n +
        (1n + 1n + digest) +
        headLength(entry.length) +
        1n +
        media;
    return 17n + payload;
}

/** The blob declarations of the segment, in the order of P4-32, and the deferred checks. */
function declarationsOf(
    segment: WireSegment,
    deferred: string[],
): Declaration[] {
    const byName = new Map<string, Declaration>();
    for (const frame of segment.frames) {
        if (frame.frameType === BLOB) {
            const { digest, mediaType, length } = blobContent(frame);
            const payload = frame.payload.state;
            if (payload.kind !== "verified") {
                throw notImplemented(
                    'a blob whose payload is not verified (P1 "The payload check")',
                );
            }
            if (!sameBytes(contextHash("gts2 unit", payload.decoded), digest)) {
                deferred.push(
                    "a blob whose bytes disagree with its unit digest (P7 R14)",
                );
            }
            const name = hexOf(digest);
            if (byName.has(name)) {
                throw notImplemented(
                    "blob declarations that share a name (P4 5, P4-28 to P4-31)",
                );
            }
            byName.set(name, { digest, length, mediaType });
        } else if (frame.frameType === INDEX) {
            const check = segment.indexes.find(
                (index) => index.position === frame.position,
            );
            if (
                check?.outcome.kind !== "checked" ||
                Object.values(check.outcome.claims).includes(false)
            ) {
                deferred.push(
                    "an unreadable or inconsistent closing index (P5 4.3)",
                );
            }
        } else if (frame.frameType === PARITY) {
            deferred.push("a parity frame (P5, R8)");
        } else if (
            frame.frameType !== KEYS &&
            frame.frameType !== SEALED &&
            frame.frameType !== COMMIT &&
            !isFormedContent(frame.frameType)
        ) {
            throw notImplemented(
                `a frame of type ${frame.frameType} (P3 and P4 content, P8 sealed and keys frames)`,
            );
        }
    }
    return [...byName.values()].sort((a, b) =>
        compareBytes(
            encodeCanonical([SCOPE_HASH_ALGORITHM, a.digest]),
            encodeCanonical([SCOPE_HASH_ALGORITHM, b.digest]),
        ),
    );
}

/**
 * The checks of each frame's envelope, link, payload, stored check and transparency (P1, P7 R4 to
 * R7). A malformed frame, a broken link and a damaged payload change the fold of the file, so they
 * are refused here, before the labelled set is formed; the other outcomes are deferred.
 */
function checkFrames(segment: WireSegment, deferred: string[]): void {
    for (const frame of segment.frames) {
        if (!("frame" in frame.envelope)) {
            throw notImplemented('a malformed frame (P1 "The frame envelope")');
        }
        if (frame.link.state === "broken") {
            throw notImplemented(
                'a broken link (P1 "The link check"; its fold is chain_break)',
            );
        }
        if (frame.link.state !== "linked") {
            deferred.push(`a ${frame.link.state} link (P1 "Healing")`);
        }
        if (frame.detached) {
            deferred.push(
                'a detached frame (P1 "The predecessor and transparent frames")',
            );
        }
        if (frame.payload.state.kind !== "verified") {
            throw notImplemented(
                `a payload that is ${frame.payload.state.kind} (P1 "The payload check"; its fold is opaque)`,
            );
        }
        if (frame.payload.storedMatches === false) {
            deferred.push(
                'a stored check that mismatches (P1 "The stored check")',
            );
        }
        if (frame.transparent) {
            deferred.push(
                'a transparent frame (P1 "The predecessor and transparent frames")',
            );
        }
    }
    for (const item of segment.items.slice(1)) {
        if (item.kind !== "frame") {
            deferred.push(
                `an item of kind ${item.kind} (P1 "Classification of an item")`,
            );
        }
    }
}

/** The reason of a refused labelling (P2-97, P3 6.5). */
type LabellingRefusal = "refusal_size" | "refusal_weight";

/**
 * The labelling of each segment's own fold (R15, tag 3) and of the fold of the file (R18, tag 4). A
 * refused fold has no digest; its `labelling_refused` finding stands in the segment's list for an own
 * fold and in the file's list for the fold of the file (P7 3.3, 3.4).
 */
interface Labelling {
    readonly own: readonly FoldLabel[];
    readonly file: FoldLabel;
}

/** The digest of one fold, or the reason that its labelling is refused. */
interface FoldLabel {
    readonly digest: Uint8Array | undefined;
    readonly refusal: LabellingRefusal | undefined;
}

/** The content digest of one run of `L1` over the labelled set, debited under `stage` (P7 2.2). */
function labelOne(
    source: LabellingInput,
    stage: 3n | 4n,
    budget: WorkBudget,
): Uint8Array {
    return labelBudgeted(source, new LabellingMeter(budget, stage)).sequence
        .digest;
}

/**
 * Judges the labelling of the own fold of each segment in file order, then of the fold of the file
 * (P3-105), and labels the folds admitted. A fold that the size refuses is not weighed and adds
 * nothing. The weight of a fold is judged before any `L1` run; an admitted weight stays in the total,
 * which is the sum of the admitted weights. A fold refused by weight refuses every later fold whose
 * size is admitted. No `L1` run is made for a refused fold.
 *
 * `own` holds the content and the blob declarations of each segment; `file` holds those of the fold
 * of the file, whose size is the sum of the sizes of the own folds (P3 6.5).
 */
function labelFolds(
    own: readonly {
        content: ContentOutcome;
        declarations: readonly Declaration[];
    }[],
    file: { content: ContentOutcome; declarations: readonly Declaration[] },
    budget: WorkBudget,
    bound: bigint,
): Labelling {
    let kept = 0n;
    let weightRefused = false;
    const judge = (fold: {
        content: ContentOutcome;
        declarations: readonly Declaration[];
    }): {
        source: LabellingInput | undefined;
        refusal: LabellingRefusal | undefined;
    } => {
        if (fold.content.tag === "size_refused") {
            return { source: undefined, refusal: "refusal_size" };
        }
        const { terms, lines, weight: linesWeight } = fold.content.fold;
        // The weight is judged before any record line is built (P3-104): the record line of a blob
        // declaration weighs its payload and 17 more (P3 6.5), computed from the declaration alone.
        const weight = fold.declarations.reduce(
            (sum, entry) => sum + recordWeight(entry),
            linesWeight,
        );
        if (weightRefused || kept + weight > bound) {
            weightRefused = true;
            return { source: undefined, refusal: "refusal_weight" };
        }
        kept += weight;
        // Record lines are built only for a fold that the weight admits (P3-105).
        return {
            source: new LabellingInput(terms, [
                ...lines,
                ...fold.declarations.map(recordLine),
            ]),
            refusal: undefined,
        };
    };
    const ownJudged = own.map(judge);
    const fileJudged = judge(file);
    return {
        own: ownJudged.map((judged) => ({
            digest:
                judged.source === undefined
                    ? undefined
                    : labelOne(judged.source, STAGE.ownFoldLabelling, budget),
            refusal: judged.refusal,
        })),
        file: {
            digest:
                fileJudged.source === undefined
                    ? undefined
                    : labelOne(fileJudged.source, STAGE.foldLabelling, budget),
            refusal: fileJudged.refusal,
        },
    };
}

/** The finding `labelling_refused` with its reason, when a labelling is refused (P3-39). */
function labellingRefusedFindings(
    refusal: LabellingRefusal | undefined,
): Finding[] {
    if (refusal === undefined) return [];
    return [
        {
            code: "labelling_refused",
            reason: refusal,
            subject: undefined,
            position: undefined,
            offset: undefined,
            length: undefined,
            count: undefined,
        },
    ];
}

/** The commit report of the segment, judged: every commit must be valid (P5, "The checks of a commit"). */
function judgedCommits(segment: WireSegment, deferred: string[]): CommitReport {
    const report = segment.commits;
    if (report === undefined || !("checks" in report)) {
        throw notImplemented("a commit claim that cannot be read (P5)");
    }
    for (const check of report.checks) {
        if (!check.valid) deferred.push("a commit that is not valid (P5)");
    }
    const commitFrames = segment.frames.filter((f) => f.frameType === COMMIT);
    if (commitFrames.length !== report.checks.length) {
        deferred.push("a commit without a check (P5)");
    }
    return report;
}

/** The most recent authenticated carrier covers its linked run. Closing
 * indexes carry signatures but are outside the authenticity counts (P6 7).
 */
function authenticatedCount(segment: WireSegment): number {
    let first = segment.frames.length;
    let count = 0;
    for (let i = segment.frames.length - 1; i >= 0; i--) {
        const frame = segment.frames[i];
        for (const signature of frame.signatures) {
            if (signature.authenticated)
                first = Math.min(
                    first,
                    frame.frameType === COMMIT
                        ? 0
                        : Number(signature.coverageFirst),
                );
        }
        if (i >= first && frame.frameType !== INDEX) count++;
    }
    return count;
}

/** The `end` of the file (P7 1.2, the list of `end`), for a file whose items are all frames. */
function endOf(
    frames: readonly WireFrame[],
    lastValid: number | undefined,
    commitAuthenticates: boolean,
): FileEnd {
    if (lastValid === undefined) return "no_commit";
    if (
        frames.some(
            (frame) => frame.frameType !== INDEX && frame.position > lastValid,
        )
    )
        return "after_commit";
    return commitAuthenticates ? "at_authenticated_commit" : "at_valid_commit";
}

/**
 * The findings of the lineage of a segment (R3, P1 "The header", P2-42), judged against the segment
 * before it: `lineage_begins` for an absent lineage after the first segment, and `lineage_mismatch`
 * for each of `head` and `ordinal` that the previous segment contradicts, `head` first.
 */
function lineageFindings(
    header: Header,
    previous: { header: Header; head: Uint8Array | undefined } | undefined,
): Finding[] {
    const finding = (
        code: "lineage_begins" | "lineage_mismatch",
        reason: "head" | "ordinal" | undefined,
    ): Finding => ({
        code,
        reason,
        subject: undefined,
        position: undefined,
        offset: undefined,
        length: undefined,
        count: undefined,
    });
    const { lineage } = header;
    if (previous === undefined) {
        return lineage === undefined
            ? []
            : [finding("lineage_mismatch", "ordinal")];
    }
    if (lineage === undefined) return [finding("lineage_begins", undefined)];
    const findings: Finding[] = [];
    if (
        previous.head !== undefined &&
        !sameBytes(lineage.previousHead, previous.head)
    ) {
        findings.push(finding("lineage_mismatch", "head"));
    }
    const before = previous.header.lineage;
    if (before !== undefined && lineage.ordinal !== before.ordinal + 1n) {
        findings.push(finding("lineage_mismatch", "ordinal"));
    }
    return findings;
}

/** The result of one segment and the `end` of the file that its commits give if it is the last. */
function segmentResultOf(
    segment: WireSegment,
    ordinal: number,
    offset: number,
    header: { header: Header; identifier: Uint8Array },
    commits: CommitReport,
    own: FoldLabel | undefined,
    opening: Map<number, Finding[]>,
    lineage: readonly Finding[],
): { result: SegmentResult; end: FileEnd } {
    const signatures = segment.frames.map((frame) => frame.signatures);
    const counted = segment.frames.filter(
        (frame) => frame.frameType !== INDEX,
    ).length;
    const authenticated = authenticatedCount(segment);
    const authenticity: AuthenticityState =
        authenticated === 0
            ? "unauthenticated"
            : authenticated === counted
              ? "authenticated"
              : "partly_authenticated";

    const frames: FrameResult[] = segment.frames.map((frame, ordinal) => {
        const item = segment.items[frame.position];
        const tail = commits.uncommittedTail;
        const findings: Finding[] =
            tail !== undefined && tail.position === frame.position
                ? [
                      {
                          code: "uncommitted_tail",
                          reason: undefined,
                          subject: undefined,
                          position: BigInt(tail.position),
                          offset: undefined,
                          length: undefined,
                          count: tail.count,
                      },
                  ]
                : [];
        return {
            position: BigInt(frame.position),
            offset: BigInt(item.offset),
            length: BigInt(item.end - item.offset),
            frameType: frame.frameType,
            link: "linked",
            payload: { state: "verified" },
            stored:
                frame.payload.storedMatches === undefined
                    ? undefined
                    : "matches",
            signatures: signatures[ordinal],
            fold: {
                state:
                    frame.frameType === BLOB ||
                    frame.frameType === KEYS ||
                    frame.frameType === SEALED ||
                    isFormedContent(frame.frameType)
                        ? "folded"
                        : "not_content",
            },
            rebuilds: [],
            findings: [...findings, ...(opening.get(frame.position) ?? [])],
        };
    });

    const lastValid = commits.lastValidPosition;
    const lastValidOrdinal =
        lastValid === undefined
            ? -1
            : segment.frames.findIndex((frame) => frame.position === lastValid);
    const end = endOf(
        segment.frames,
        lastValid,
        lastValidOrdinal >= 0 &&
            signatures[lastValidOrdinal].some(
                (signature) => signature.authenticated,
            ),
    );

    const segmentResult: SegmentResult = {
        ordinal: BigInt(ordinal),
        offset: BigInt(offset),
        length: BigInt(segment.endOffset - offset),
        opener: { kind: "header" },
        headerIdentifier: header.identifier,
        registryVersion: header.header.registryVersion,
        hashAlgorithm: header.header.hashAlgorithm,
        profile: undefined,
        integrity: "intact",
        authenticity,
        anchoredFrames: BigInt(segment.frames.length),
        committedFrames: commits.committedFrames,
        authenticatedFrames: BigInt(authenticated),
        transparentFrames: [],
        canonical: {
            claimed: false,
            structure: { state: "unchecked", reason: "not_claimed" },
            labelling: { state: "unchecked", reason: "not_claimed" },
            storage: { state: "unchecked", reason: "not_claimed" },
            firstDifference: undefined,
        },
        contentDigest: own?.digest,
        frames,
        findings: [...lineage, ...labellingRefusedFindings(own?.refusal)],
    };
    return { result: segmentResult, end };
}

/** The `read_result` of the file from the results of its segments, once every debit is made. */
function resultOf(
    read: WholeRead,
    trustedKeys: readonly Uint8Array[],
    heldKeys: readonly HeldKey[],
    segments: readonly SegmentResult[],
    end: FileEnd,
    labelling: Labelling | undefined,
): ReadResult {
    return {
        readers: read.readers ?? "second_only",
        registryVersion: READER_REGISTRY_VERSION,
        profiles: [],
        capacity: { ...read.capacity },
        marks: undefined,
        inputs: {
            trustedKeys: [...trustedKeys],
            heldKeys: heldKeys.map((key) => ({ ...key })),
        },
        file: {
            tag: "second_generation",
            segments: [...segments],
            findings: labellingRefusedFindings(labelling?.file.refusal),
            contentDigest: labelling?.file.digest,
            visible: { state: "complete", unauthenticatedSuppress: 0n },
            end,
            leftOut: 0n,
        },
    };
}

/** Keys and sealed unit packs contribute no declaration or graph line.
 * The closed set of supported frame types cannot name any of their chunks.
 */
function openPacks(
    segment: WireSegment,
    sealing: Extract<ReturnType<typeof scheduleKeyInput>, { tag: "validated" }>,
    budget: WorkBudget,
    capacity: Capacity,
    forward: boolean,
): Map<number, Finding[]> {
    const findings = new Map<number, Finding[]>();
    if (
        !segment.frames.some(
            (frame) => frame.frameType === KEYS || frame.frameType === SEALED,
        )
    )
        return findings;
    if (forward)
        throw notImplemented(
            "forward sealing and pending verification (P7 3.7)",
        );
    const opened = openSealedSegment({
        segment,
        sealing,
        budget,
        read: { failedOpenings: new Map() },
        decodedLimit: capacity.decodedBytesPerFrame,
    });
    if (opened.keys.some((key) => !key.applied))
        throw notImplemented("an invalid key table (P8 4.3)");
    for (const frame of opened.frames) {
        const inner = frame.inner;
        if (
            frame.fold.state !== "folded" ||
            !inner ||
            !frame.packMembers?.every((member) => member.kind === 1n)
        ) {
            throw notImplemented(
                "a sealed frame outside the supported chunk packs (P8 6.7)",
            );
        }
        const { members, bodies } = decodePack(inner.content, inner.decoded);
        if (
            members.some(
                ({ record }, index) =>
                    record.kind !== 8 ||
                    record.digest !==
                        hexOf(contextHash("gts2 unit", bodies[index])),
            )
        ) {
            throw notImplemented("a sealed pack with a damaged chunk");
        }
        const position = BigInt(frame.position);
        findings.set(
            frame.position,
            frame.packMembers.map(() => ({
                code: "unreferenced_unit",
                position,
                reason: undefined,
                subject: undefined,
                offset: undefined,
                length: undefined,
                count: undefined,
            })),
        );
    }
    for (const finding of opened.findings) {
        const list = findings.get(finding.position);
        if (
            !list ||
            finding.code !== "index_claim_failed" ||
            finding.reason !== "sealed_members"
        )
            throw notImplemented("a sealed frame with an opening finding");
        list.push({
            code: finding.code,
            position: BigInt(finding.position),
            reason: finding.reason,
            subject: undefined,
            offset: undefined,
            length: undefined,
            count: undefined,
        });
    }
    return findings;
}

/**
 * The content of the fold of the file: the union of the own folds (P3 5.1). Its size is the sum of
 * the sizes of the own folds, so a file is refused by size when any own fold is, or when the sum
 * passes the capacity (P3 6.5).
 */
function fileContent(
    contents: readonly ContentOutcome[],
    limit: bigint,
): ContentOutcome {
    let size = 0n;
    const folds = [];
    for (const content of contents) {
        if (content.tag === "size_refused") {
            return { tag: "size_refused", size: content.size };
        }
        size += content.fold.size;
        folds.push(content.fold);
    }
    if (size > limit) return { tag: "size_refused", size };
    return { tag: "folded", fold: unionFolds(folds) };
}

/**
 * The blob declarations of the fold of the file: those of every segment, equal declarations of two
 * segments being one entry (P4 5).
 */
function unionDeclarations(
    declared: readonly (readonly Declaration[])[],
): Declaration[] {
    const byName = new Map<string, Declaration>();
    for (const entries of declared) {
        for (const entry of entries) {
            const name = hexOf(entry.digest);
            const known = byName.get(name);
            if (
                known !== undefined &&
                (known.length !== entry.length ||
                    known.mediaType !== entry.mediaType)
            ) {
                throw notImplemented(
                    "blob declarations of two segments that differ (P4 5, P4-28 to P4-31)",
                );
            }
            byName.set(name, entry);
        }
    }
    return [...byName.values()].sort((a, b) =>
        compareBytes(
            encodeCanonical([SCOPE_HASH_ALGORITHM, a.digest]),
            encodeCanonical([SCOPE_HASH_ALGORITHM, b.digest]),
        ),
    );
}

/**
 * One read after the checks of the access and the budget: the debits, then the result. The forward
 * read (`forward`) runs no labelling (R15, R18, P7 3.7), so it makes no labelling debit and forms no
 * digest; every other step is that of the whole read.
 */
function readOne(read: WholeRead, forward: boolean): WholeOutcome {
    const { data, capacity, input, budget } = read;
    // Tag 9 (P7 2.2): the key inputs are debited before the first byte of the file is read.
    const schedule = scheduleKeyInput(input, budget);
    if (schedule.tag === "sealing_input_refused") {
        return {
            tag: "sealing_input_refused",
            reason: schedule.reason,
            index: schedule.index,
        };
    }

    // The wire phase R1 to R10 of the one segment (no debit).
    budget.boundary();
    const wire = readWireStructure(
        data,
        capacity,
        READER_REGISTRY_VERSION,
        schedule.verifier,
    );
    budget.boundary();
    const segments = readableSegments(data, wire);
    const deferred: string[] = [];
    const headers = segments.map((segment) => headerOf(segment, deferred));
    for (const segment of segments) checkFrames(segment, deferred);
    // The blob declarations are refused here when they cannot be formed, before the first labelling debit.
    const openings = segments.map((segment) =>
        openPacks(segment, schedule, budget, capacity, forward),
    );
    budget.boundary();
    const declared = segments.map((segment) =>
        declarationsOf(segment, deferred),
    );

    // R11 (CONTENT): the quads of the terms and quads frames, with the formed total admitted (no debit).
    // The formed total is the one of the read: the segments charge it in file order.
    const formed: FormedLedger = {
        kept: 0n,
        limit: capacity.formedBytesPerRead,
    };
    // The blob declarations reserve their lines first; the rows of the frames are refused before they
    // are expanded, when they would take the labelled set above its size capacity (P3 6.5).
    const contents = segments.map((segment, ordinal) =>
        foldContent(segment, ordinal, formed, {
            reserved: BigInt(declared[ordinal].length),
            limit: capacity.labelledLines,
        }),
    );
    // R15 and R18: the labelled set is judged and labelled by the whole read only; the forward read
    // runs neither, so it makes no labelling debit and forms no digest.
    const fileFold = fileContent(contents, capacity.labelledLines);
    const fileDeclarations = unionDeclarations(declared);
    const labelling = forward
        ? undefined
        : labelFolds(
              contents.map((content, ordinal) => ({
                  content,
                  declarations: declared[ordinal],
              })),
              { content: fileFold, declarations: fileDeclarations },
              budget,
              capacity.labelledBytesPerRead,
          );

    // R20: the signature verifications in file order, debited under tag 5.
    verifyWireSignatures(
        wire,
        data,
        capacity,
        READER_REGISTRY_VERSION,
        schedule.verifier,
    );

    const results = segments.map((segment, ordinal) => {
        const commits = judgedCommits(segment, deferred);
        for (const frame of segment.frames) {
            for (const signature of frame.signatures) {
                if (signature.status !== "valid") {
                    deferred.push(
                        `a signature of status ${signature.status} (P6 6.2)`,
                    );
                }
            }
        }
        return segmentResultOf(
            segment,
            ordinal,
            ordinal === 0 ? 0 : segments[ordinal - 1].endOffset,
            headers[ordinal],
            commits,
            labelling?.own[ordinal],
            openings[ordinal],
            lineageFindings(
                headers[ordinal].header,
                ordinal === 0
                    ? undefined
                    : {
                          header: headers[ordinal - 1].header,
                          head: segments[ordinal - 1].head,
                      },
            ),
        );
    });
    if (deferred.length > 0) {
        throw notImplemented(deferred.join("; "));
    }
    const result = resultOf(
        read,
        schedule.trustedKeys,
        schedule.heldKeys.map((held) => held.key),
        results.map((one) => one.result),
        results[results.length - 1].end,
        labelling,
    );
    budget.boundary();
    return {
        tag: "read_result",
        result: forward ? forwardFields(result) : result,
    };
}
