// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The `read_result` of a read with the access `whole` or `forward` (P7 sections 1, 2.2, 3.1 to
//! 3.7): the reader procedure of section 3 applied to a file, with the debits of the work budget of
//! section 2.2. The access `forward` runs the same pipeline without the labelling steps, and its
//! fields are those of `v2_stream.ts` (P7 3.7, FIELDS BY ACCESS).
//!
//! SCOPE. This producer forms the result of a file that holds exactly one segment, whose header
//! is registry version `1` with hash algorithm `1`, and whose items after the header are ordinary
//! frames of type `terms` (1), `quads` (2), `blob` (9) and `commit` (14) only. The quads of the
//! `terms` and `quads` frames are formed by `v2_content.ts`. Every other file is refused with a
//! RangeError whose message begins with `P7 read_result not implemented:` and names the missing
//! feature. The access `sparse` is formed by `v2_sparse.ts` (P7 3.9) and returns an answer. The stream read of P7 3.8 is not formed. A feature that needs no debit and that the reader would check
//! after its debits (an index, a parity frame, a healed link, a finding of a signature) is refused
//! after the debits, so that a `read_stopped` that the debits reach is still returned.
//!
//! THE ORDER OF THE DEBITS (P7 2.2, THE EVENT SEQUENCE): tag 9 for the key inputs, then the wire
//! phase and the content phase (no debit), the `L1` run of the own fold (tag 3), the `L1` run of
//! the fold of the file (tag 4), and the signature verifications of `R20` (tag 5).

import { decodeFirst, encodeCanonical } from "./browser_wire.js";
import { contextHash } from "./v2_integrity.js";
import {
    FORMED_CONTENT_TYPES,
    foldContent,
    type ContentOutcome,
    type FormedLedger,
} from "./v2_content.js";
import { notImplemented } from "./v2_scope.js";
import { forwardFields } from "./v2_stream.js";
import {
    readAnswer,
    type SparseOutcome,
    type SparseRead,
} from "./v2_sparse.js";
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
    SignatureResult,
} from "./v2_read_result.js";

/**
 * The registry version that this producer declares as implemented in full (P7-2, P7-26):
 * a reader that does not implement registry 2 in full does not declare 2 (P7-27 forbids a
 * claim of a subset). Sealed frames of registry 2 are not complete in this producer, so it
 * declares 1 on every read.
 */
const READER_REGISTRY_VERSION = 1n;

/** The registry version and the hash algorithm of the files of this producer's scope. */
const SCOPE_REGISTRY_VERSION = 1n;
const SCOPE_HASH_ALGORITHM = 1n;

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
    /** The bytes of the file. */
    data: Uint8Array;
    /** The capacity of the read, with the access `whole` or `forward`. */
    capacity: Capacity;
    /** The caller's key inputs (P6 3.3, P8 4.4), before any canonical form. */
    input: CallerKeyInput;
    /** The work budget of the read, holding the two credits of `capacity` and nothing else. */
    budget: WorkBudget;
}

/**
 * The input of a read by range (P7 3.9): the access `sparse` with its query and its failed read. The
 * registry version of the reader is the one this module implements.
 */
export type ReadByRangeInput = Omit<SparseRead, "registryVersion">;

/** The outcome of a read by `readResult`: a whole or forward result, or an answer of a read by range. */
export type ResultOutcome = WholeOutcome | SparseOutcome;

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

/**
 * Reads `read` under the access its capacity names (P7 3.7, 3.9): `whole` by {@link readWhole},
 * `forward` by {@link readForward}, and `sparse` by {@link readAnswer}, which returns an answer
 * (P7 3.9, THE ANSWER) and not a `read_result`. A read by range is given with its query.
 *
 * @throws RangeError as {@link readWhole} and {@link readForward} do, when a read by range does not
 *   have the access `sparse`, and when the access `sparse` is given without a query.
 */
export function readResult(read: WholeRead | ReadByRangeInput): ResultOutcome {
    if ("query" in read) {
        if (read.capacity.access !== "sparse") {
            throw new RangeError(
                `a read by range needs the access sparse, not ${read.capacity.access}`,
            );
        }
        return readAnswer({
            ...read,
            registryVersion: READER_REGISTRY_VERSION,
        });
    }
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

/** The one segment of a file in scope; any other shape is refused with its feature. */
function singleSegment(data: Uint8Array, wire: WireRead): WireSegment {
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
    if (wire.segments.length !== 1) {
        throw notImplemented(
            `a file of ${wire.segments.length} segments (P7 3.4, the fold of the file)`,
        );
    }
    const [segment] = wire.segments;
    if (segment.opener.kind !== "header") {
        throw notImplemented('a resync opener (P1 "The resync item")');
    }
    if (segment.endOffset !== data.length) {
        throw notImplemented("bytes after the last item (P7 3.1)");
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
    return segment;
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
    if (header.registryVersion !== SCOPE_REGISTRY_VERSION) {
        throw notImplemented(
            `a header of registry version ${header.registryVersion} (P8 for version 2)`,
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
    if (header.lineage !== undefined) {
        deferred.push("a lineage of the header (P7 R3)");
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
            deferred.push("an index frame (P5 4.3, the claims of R19)");
        } else if (frame.frameType === PARITY) {
            deferred.push("a parity frame (P5, R8)");
        } else if (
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
 * The labelling of the segment's own fold (R15, tag 3) and of the fold of the file (R18, tag 4). A
 * refused fold has no digest; its `labelling_refused` finding stands in the segment's list for the
 * own fold and in the file's list for the fold of the file (P7 3.3, 3.4).
 */
interface Labelling {
    readonly ownDigest: Uint8Array | undefined;
    readonly fileDigest: Uint8Array | undefined;
    readonly ownRefusal: LabellingRefusal | undefined;
    readonly fileRefusal: LabellingRefusal | undefined;
}

/** The content digest of one run of `L1` over the labelled set, debited under `stage` (P7 2.2). */
function labelOne(
    source: LabellingInput,
    stage: bigint,
    budget: WorkBudget,
): Uint8Array {
    return labelBudgeted(source, new LabellingMeter(budget, stage)).sequence
        .digest;
}

/**
 * Judges the labelling of the own fold, then of the fold of the file (P3-105), and labels the folds
 * admitted. A fold that the size refuses is not weighed and adds nothing. The weight of a fold is
 * judged before any `L1` run; an admitted weight stays in the total, which is the sum of the admitted
 * weights. A fold refused by weight refuses every later fold. No `L1` run is made for a refused fold.
 *
 * The one segment's fold of the file holds the lines of its own fold, so the two folds have one
 * weight (P3 6.5, the worked example).
 */
function labelFolds(
    content: ContentOutcome,
    declarations: readonly Declaration[],
    budget: WorkBudget,
    bound: bigint,
): Labelling {
    if (content.tag === "size_refused") {
        return {
            ownDigest: undefined,
            fileDigest: undefined,
            ownRefusal: "refusal_size",
            fileRefusal: "refusal_size",
        };
    }
    const { terms, lines, weight: linesWeight } = content.fold;
    // The weight is judged before any record line is built (P3-104): the record line of a blob
    // declaration weighs its payload and 17 more (P3 6.5), computed from the declaration alone.
    const weight = declarations.reduce(
        (sum, entry) => sum + recordWeight(entry),
        linesWeight,
    );
    // The own fold is the first fold weighed, so the total before it is zero.
    const ownAdmitted = weight <= bound;
    // The fold of the file of a one-segment file has the lines, bindings and entries of the own
    // fold and no others (P3 5.1, 6.5 worked example), so it weighs the same; `singleSegment`
    // refuses every other file by name. The total after an admitted own fold is its weight.
    const fileWeight = weight;
    const fileAdmitted = ownAdmitted && weight + fileWeight <= bound;
    // Record lines are built only for a fold that the weight admits (P3-105).
    const source = ownAdmitted
        ? new LabellingInput(terms, [...lines, ...declarations.map(recordLine)])
        : undefined;
    return {
        ownDigest:
            source === undefined
                ? undefined
                : labelOne(source, STAGE.ownFoldLabelling, budget),
        fileDigest:
            source === undefined || !fileAdmitted
                ? undefined
                : labelOne(source, STAGE.foldLabelling, budget),
        ownRefusal: ownAdmitted ? undefined : "refusal_weight",
        fileRefusal: fileAdmitted ? undefined : "refusal_weight",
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

/**
 * The coverage and authentication of the signatures of the frames (P6 7.1, 7.2). Every frame of
 * the scope is linked and unbroken, so the unbroken run of a frame at ordinary position `o` starts
 * at the first position `s` where no link breaks and no frame after `s` is detached.
 */
function authenticationOf(
    segment: WireSegment,
    trusted: readonly Uint8Array[],
    validCommit: (position: number) => boolean,
): {
    signatures: SignatureResult[][];
    authenticatedFrames: boolean[];
} {
    const frames = segment.frames;
    const linked = frames.map((frame) => frame.link.state === "linked");
    const runStart = (ordinal: number): number => {
        let start = ordinal;
        while (start > 0 && linked[start - 1] && !frames[start].detached) {
            start--;
        }
        return start;
    };
    const isTrusted = (keyId: Uint8Array) =>
        trusted.some((key) => sameBytes(key, keyId));
    const authenticates = frames.map((frame, ordinal) =>
        frame.signatures.map(
            (signature) =>
                signature.status === "valid" &&
                isTrusted(signature.keyId) &&
                linked[ordinal] &&
                (frame.frameType !== COMMIT || validCommit(frame.position)),
        ),
    );
    const authenticatedFrames = frames.map(() => false);
    frames.forEach((frame, ordinal) => {
        frame.signatures.forEach((_, index) => {
            if (!authenticates[ordinal][index]) return;
            if (frame.frameType === COMMIT) {
                // A valid commit's root binds every earlier linked frame (P6 7.2, the second case).
                for (let position = 0; position <= ordinal; position++) {
                    if (linked[position]) authenticatedFrames[position] = true;
                }
            } else {
                for (
                    let position = runStart(ordinal);
                    position <= ordinal;
                    position++
                ) {
                    authenticatedFrames[position] = true;
                }
            }
        });
    });
    const signatures = frames.map((frame, ordinal) =>
        frame.signatures.map((signature, index): SignatureResult => {
            const covered = signature.status === "valid" && linked[ordinal];
            return {
                status: "valid",
                reason: undefined,
                algorithm: signature.algorithm,
                keyId: signature.keyId,
                coverageFirst: BigInt(covered ? runStart(ordinal) : ordinal),
                coverageEnd: BigInt(ordinal + 1),
                authenticated: authenticates[ordinal][index],
            };
        }),
    );
    return { signatures, authenticatedFrames };
}

/** The `end` of the file (P7 1.2, the list of `end`), for a file whose items are all frames. */
function endOf(
    frames: readonly WireFrame[],
    lastValid: number | undefined,
    commitAuthenticates: boolean,
): FileEnd {
    if (lastValid === undefined) return "no_commit";
    if (frames.some((frame) => frame.position > lastValid))
        return "after_commit";
    return commitAuthenticates ? "at_authenticated_commit" : "at_valid_commit";
}

/** The `read_result` of the one segment and of the file, once every debit is made. */
function resultOf(
    read: WholeRead,
    trustedKeys: readonly Uint8Array[],
    heldKeys: readonly HeldKey[],
    segment: WireSegment,
    header: { header: Header; identifier: Uint8Array },
    commits: CommitReport,
    labelling: Labelling | undefined,
): ReadResult {
    const validPositions = new Set(
        commits.checks
            .filter((check) => check.valid)
            .map((check) => check.position),
    );
    const { signatures, authenticatedFrames } = authenticationOf(
        segment,
        trustedKeys,
        (position) => validPositions.has(position),
    );
    const counted = segment.frames.length;
    const authenticatedCount = authenticatedFrames.filter(Boolean).length;
    const authenticity: AuthenticityState =
        authenticatedCount === 0
            ? "unauthenticated"
            : authenticatedCount === counted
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
                    frame.frameType === BLOB || isFormedContent(frame.frameType)
                        ? "folded"
                        : "not_content",
            },
            rebuilds: [],
            findings,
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
        ordinal: 0n,
        offset: 0n,
        length: BigInt(segment.endOffset),
        opener: { kind: "header" },
        headerIdentifier: header.identifier,
        registryVersion: header.header.registryVersion,
        hashAlgorithm: header.header.hashAlgorithm,
        profile: undefined,
        integrity: "intact",
        authenticity,
        anchoredFrames: BigInt(counted),
        committedFrames: commits.committedFrames,
        authenticatedFrames: BigInt(authenticatedCount),
        transparentFrames: [],
        canonical: {
            claimed: false,
            structure: { state: "unchecked", reason: "not_claimed" },
            labelling: { state: "unchecked", reason: "not_claimed" },
            storage: { state: "unchecked", reason: "not_claimed" },
            firstDifference: undefined,
        },
        contentDigest: labelling?.ownDigest,
        frames,
        findings: labellingRefusedFindings(labelling?.ownRefusal),
    };
    return {
        readers: "second_only",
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
            segments: [segmentResult],
            findings: labellingRefusedFindings(labelling?.fileRefusal),
            contentDigest: labelling?.fileDigest,
            visible: { state: "complete", unauthenticatedSuppress: 0n },
            end,
            leftOut: 0n,
        },
    };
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
    const keys = schedule.heldKeys.map((held) => held.key);

    // The wire phase R1 to R10 of the one segment (no debit).
    const wire = readWireStructure(data, capacity);
    const segment = singleSegment(data, wire);
    const deferred: string[] = [];
    const header = headerOf(segment, deferred);
    checkFrames(segment, deferred);
    // The blob declarations are refused here when they cannot be formed, before the first labelling debit.
    const declarations = declarationsOf(segment, deferred);

    // R11 (CONTENT): the quads of the terms and quads frames, with the formed total admitted (no debit).
    const formed: FormedLedger = {
        kept: 0n,
        limit: capacity.formedBytesPerRead,
    };
    // The blob declarations reserve their lines first; the rows of the frames are refused before they
    // are expanded, when they would take the labelled set above its size capacity (P3 6.5).
    const content = foldContent(segment, 0, formed, {
        reserved: BigInt(declarations.length),
        limit: capacity.labelledLines,
    });
    // R15 and R18: the labelled set is judged and labelled by the whole read only; the forward read
    // runs neither, so it makes no labelling debit and forms no digest.
    const labelling = forward
        ? undefined
        : labelFolds(
              content,
              declarations,
              budget,
              capacity.labelledBytesPerRead,
          );

    // R20: the signature verifications in file order, debited under tag 5.
    verifyWireSignatures(wire, data, capacity, keys, budget);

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
    if (deferred.length > 0) {
        throw notImplemented(deferred.join("; "));
    }
    const result = resultOf(
        read,
        schedule.trustedKeys,
        schedule.heldKeys.map((held) => held.key),
        segment,
        header,
        commits,
        labelling,
    );
    return {
        tag: "read_result",
        result: forward ? forwardFields(result) : result,
    };
}
