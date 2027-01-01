// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P7 whole reads and final forward points of a linked segment. The budget
//! admits the raw key lists, opening, the two whole-read folds and signature
//! verification in that order. A typed stop replaces every partial outcome.

import { admissionFailures, type AdmissionFailure } from "./v2_admission.js";
import { V2InvariantError } from "./v2_invariant.js";
import { Buffer } from "node:buffer";
import { encodeCanonical } from "./browser_wire.js";
import { mustEncode } from "./wire.js";
import {
    NESTED_TERM_PAYLOAD,
    foldContent,
    isSealedSegment,
    unionFolds,
    type ContentContext,
    type ContentFold,
    type ContentOutcome,
    type IndexClaim,
    type FormedLedger,
} from "./v2_content.js";
import {
    unknownType,
    notImplemented,
    READER_REGISTRY_VERSION,
} from "./v2_scope.js";
import { readFirstGeneration } from "./v2_first_generation.js";
import { FileRecords } from "./v2_record_file.js";
import { statePrefixes } from "./v2_state_names.js";
import { STREAM_PROFILE, streamViolations } from "./v2_profile_stream.js";
import { DIST_PROFILE, distViolations } from "./v2_profile_dist.js";
import {
    CANONICAL_CLAIM,
    CONTAINER_PROFILE,
    containerViolations,
    type ContainerContext,
    type StateFold,
} from "./v2_profile_container.js";
import {
    EVIDENCE_PROFILE,
    SUPPRESS_CHECK,
    evidenceViolations,
} from "./v2_profile_evidence.js";
import { FILES_PROFILE, filesViolations } from "./v2_profile_files.js";
import { ROLLSET_PROFILE, rollsetViolations } from "./v2_profile_rollset.js";
import {
    BUNDLE_PROFILE,
    bundleFailures,
    nestedCapacity,
    nestedTerms,
    type NestedResult,
    type Allowance,
    type NestedRead,
    type NestedTerm,
    type Usage,
} from "./v2_nested.js";
import { forwardFields } from "./v2_stream.js";
import {
    ITEMS_STEP,
    openSealedSegment,
    type InnerFrame,
} from "./v2_sealed_segment.js";
import type { SealFinding } from "./v2_keys.js";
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
    ACCESS_NOT_CHECKED,
    NOT_CLAIMED,
    canonicalCheck,
    type CanonicalLabel,
} from "./v2_canonical.js";
import { referenceEncoderProgram } from "./v2_reference_encoder.js";
import {
    readWireStructure,
    signaturesMalformed,
    verifyWireSignatures,
    type WireRead,
    type WireSegment,
} from "./v2_segment.js";
import type { CommitReport } from "./v2_prefix.js";
import {
    classifyOpaque,
    decodedOf,
    topReason,
    wireReasons,
} from "./v2_result_opaque.js";
import {
    found,
    sortFindings,
    stepOf,
    type StepFinding,
} from "./v2_result_findings.js";
import {
    BlobRead,
    blobSet,
    isBlobFrame,
    locationKey,
    refusedInState,
    judgeBlobFrame,
    type BlobContent,
    type BlobSegment,
    type BlobDeclaration,
    type BlobEntry,
} from "./v2_blobs.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import type { SourceDeclaration } from "./v2_source_index.js";
import { openerOutcome, PastCount } from "./v2_result_opener.js";
import { authentication, segmentResult } from "./v2_result_build.js";
import { endOf, framingFindings, leftOut } from "./v2_result_file.js";
import type { Header } from "./v2_header.js";
import type { HeldKey } from "./v2_signature.js";
import type {
    Capacity,
    FileEnd,
    Finding,
    FindingCode,
    OpaqueReason,
    PayloadState,
    Reason,
    ProfileChecks,
    ReadResult,
    RebuildResult,
    RebuildState,
    SegmentResult,
    Visibility,
} from "./v2_read_result.js";

const SCOPE_HASH_ALGORITHM = 1n;
const SUPPRESS = 7n;
const KEYS = 17n;
const SEALED = 18n;
/** The array head of a frame item and its generation (P1 3.1). */
const FRAME_HEAD = 0x8b;
const GENERATION = 0x02;
/** The first registry version whose reader opens keys and sealed frames (P8 3.1). */
const FIRST_SEALED_REGISTRY = 2n;

/** The frame types of the scope: `blob` (P4) and `commit` (P5), and the types it defers. */
const COMMIT = 14n;
const INDEX = 15n;
const PARITY = 16n;

/** The `blob_declaration` record kind and the presence `present` (P3 6.2, P4 5). */
const RECORD_BLOB_DECLARATION = 3n;
const PRESENCE_PRESENT = 1n;
const PRESENCE_EXTERNAL = 2n;

/** The `record` line kind of L1 (P3 6.1). */
const RECORD_LINE = 0x44 as const;

/** The input of a read with the access `whole` or `forward`. The credits of `budget` are those of `capacity`. */
export interface WholeRead {
    readers?: ReadResult["readers"];
    /** The registry version of the reader, 1 to 3; the registry of this producer when absent (P7 3.6). */
    registryVersion?: bigint;
    /** The profile checks that the read declares (P7 1.1), in any order. */
    profiles?: readonly ProfileChecks[];
    /** The bytes of the file. */
    data: Uint8Array;
    /** The capacity of the read, with the access `whole` or `forward`. */
    capacity: Capacity;
    /** The caller's key inputs (P6 3.3, P8 4.4), before any canonical form. */
    input: CallerKeyInput;
    /** The work budget of the read, holding the two credits of `capacity` and nothing else. */
    budget: WorkBudget;
    /**
     * Whether the reader holds the reference encoder of the storage level (P7 4.4). It holds it
     * only when `GTS_ZSTD_REFERENCE` names the pinned encoder; a read that claims it without
     * the encoder is refused.
     */
    holdsReferenceEncoder?: boolean;
    /**
     * Set for a nested read (PF-bundle section 4): the read makes no nested reads of its own and
     * reports what the checks of the files above it need.
     */
    probe?: ReadProbe;
}

/** What a nested read reports of itself to the read that made it. */
export interface ReadProbe {
    /** The nested-file terms of the fold of the file, when a readable header declares the profile. */
    terms?: readonly NestedTerm[];
    /** What the read consumed of the allowance that it shares. */
    usage?: Usage;
    /**
     * Completes the result of the read once the tree of nested reads is done, with the findings
     * that the checks of the profile give for the nested-file terms of the file (PF-bundle-12).
     */
    finish?: (failures: ReadonlyMap<number, bigint>) => ReadResult;
}

/** The stop of a nested read: the whole traversal ends with it (PF-bundle section 4). */
class NestedStop extends Error {
    constructor(
        readonly stopped: ReadStopped,
        readonly nested: {
            name: readonly [bigint, Uint8Array];
            depth: number;
            stage: bigint | undefined;
        },
    ) {
        super("a nested read stopped");
        this.name = "NestedStop";
    }
}

/** The state of one claim of the index frame at `position` of the segment at `segment` (P5-23c). */
export type SegmentClaim = IndexClaim & { readonly segment: number };

/** The outcome of a whole read: a result, a stop, or the refusal of the sealing input (P7 3). */
export type WholeOutcome =
    | {
          tag: "read_result";
          result: ReadResult;
          /** The `nested_results` of PF-bundle-12: one for each nested file read, empty when none is. */
          nested?: readonly NestedResult[];
          /** The state of each claim of an index frame after its comparison, by segment (P5-23c). */
          claims?: readonly SegmentClaim[];
      }
    | {
          tag: "read_stopped";
          stopped: ReadStopped;
          /** The nested file whose read stopped, outside the `read_stopped` value (PF-bundle section 4). */
          nested?: {
              name: readonly [bigint, Uint8Array];
              depth: number;
              stage: bigint | undefined;
          };
      }
    | {
          tag: "sealing_input_refused";
          reason: SealingRefusalReason;
          index: number;
      };

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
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
    if (
        read.holdsReferenceEncoder === true &&
        referenceEncoderProgram() === undefined
    ) {
        throw new RangeError(
            "holdsReferenceEncoder requires the reference encoder of P7 4.4: libzstd 1.5.7 on x86-64, named by GTS_ZSTD_REFERENCE",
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
        if (error instanceof NestedStop) {
            return {
                tag: "read_stopped",
                stopped: error.stopped,
                nested: error.nested,
            };
        }
        throw error;
    }
}

/** The finding codes that make a nested read fail the condition of check 4 (PF-bundle section 6). */
const NOT_A_FILE = ["torn_tail", "undelimitable_input", "read_failed"];

/**
 * One nested read of PF-bundle section 4: the bytes of the blob read under what remains of the shared
 * allowance with the inputs of the outer read, which are charged again (P7 2.2).
 *
 * @throws NestedStop when a debit of the nested read fails or the caller's signal is observed.
 */
function readNestedFile(
    outer: WholeRead,
    bytes: Uint8Array,
    left: Allowance,
    name: readonly [bigint, Uint8Array],
    depth: number,
): NestedRead {
    const capacity = nestedCapacity(outer.capacity, left);
    const probe: ReadProbe = {};
    const outcome = readOne(
        {
            ...outer,
            data: bytes,
            capacity,
            budget: outer.budget.child(
                capacity.labellingUnits,
                capacity.cryptographicUnits,
            ),
            probe,
        },
        false,
    );
    outer.budget.boundary();
    if (outcome.tag === "read_stopped") {
        throw new NestedStop(outcome.stopped, {
            name,
            depth,
            stage:
                outcome.stopped.tag === "budget"
                    ? outcome.stopped.stage
                    : undefined,
        });
    }
    if (outcome.tag !== "read_result") {
        throw new RangeError("a nested read refused the sealing input");
    }
    const file = outcome.result.file;
    let notAFile = file.tag !== "second_generation";
    let limited = false;
    if (file.tag === "second_generation") {
        const codes = file.findings.map((finding) => finding.code);
        notAFile ||=
            file.segments.length === 0 ||
            file.segments.some(
                (segment) => segment.headerIdentifier === undefined,
            );
        for (const segment of file.segments) {
            codes.push(...segment.findings.map((finding) => finding.code));
            for (const frame of segment.frames) {
                codes.push(...frame.findings.map((finding) => finding.code));
            }
        }
        notAFile ||= codes.some((code) => NOT_A_FILE.includes(code));
        limited = codes.includes("exceeds_capacity");
    }
    return {
        notAFile,
        limited,
        terms: probe.terms ?? [],
        // A read that ends before the checks of the profile has its result as it stands.
        finish: probe.finish ?? ((): ReadResult => outcome.result),
        usage: probe.usage ?? {
            items: 0n,
            decodedBytes: 0n,
            rebuiltBytes: 0n,
            formedBytes: 0n,
            labelledBytes: 0n,
            labellingUnits: 0n,
            cryptographicUnits: 0n,
        },
    };
}

/**
 * Whether the read stopped before the fold of the file could be formed: at the item limit or at a
 * depth refusal of the wire framing (P7 3.1). Such a read forms no fold and no content digest.
 */
function stoppedUnfolded(wire: WireRead): boolean {
    return (
        wire.stop?.kind === "item_limit" || wire.stop?.kind === "nesting_depth"
    );
}

/** The profiles whose checks run over the fold of the whole file, with the function that runs them. */
const WHOLE_FILE_PROFILES: ReadonlyMap<
    bigint,
    (
        fold: ContentFold,
        hidden: ReadonlySet<LabellingLine>,
        checks: number,
        context: ContainerContext,
    ) => readonly { check: number; count: bigint }[]
> = new Map([
    [ROLLSET_PROFILE, rollsetViolations],
    [FILES_PROFILE, filesViolations],
    [CONTAINER_PROFILE, containerViolations],
]);

/**
 * The header of the one segment, judged by the scope of this producer. A declared profile, a
 * canonical claim and a lineage are judged by steps that run after the debits (R3, R21, R22), so
 * they are deferred rather than refused at once.
 */
function headerOf(
    segment: WireSegment,
    deferred: string[],
    registry: bigint,
    profiles: readonly ProfileChecks[],
    forward: boolean,
): { header: Header; identifier: Uint8Array | undefined } | undefined {
    const opener = segment.opener;
    if (opener.kind === "unreadable") return undefined;
    const header: Header =
        opener.kind === "header"
            ? opener.header
            : { ...opener.value.header, canonical: undefined };
    const identifier =
        opener.kind === "header" ? opener.identifier : opener.value.identifier;
    if (
        identifier !== undefined &&
        header.hashAlgorithm !== SCOPE_HASH_ALGORITHM
    ) {
        throw notImplemented(
            `hash algorithm ${header.hashAlgorithm} (P1 "The header")`,
        );
    }
    if (
        header.profile !== undefined &&
        header.profile !== STREAM_PROFILE &&
        header.profile !== DIST_PROFILE &&
        !forward &&
        !WHOLE_FILE_PROFILES.has(header.profile) &&
        header.profile !== EVIDENCE_PROFILE &&
        header.profile !== BUNDLE_PROFILE &&
        profiles.some(
            (entry) => entry.profile === header.profile && entry.checks > 0n,
        )
    ) {
        deferred.push("a declared profile (P7 R21)");
    }
    return { header, identifier };
}

/**
 * The `blob_declaration` record of one entry of the blob set (P3 6.2, P4-32): the payload
 * `E([3, [presence, [algorithm, digest], length, media_types]])`, and an empty term list.
 */
function recordPayload(entry: BlobEntry): Uint8Array {
    return encodeCanonical([
        RECORD_BLOB_DECLARATION,
        [
            entry.state === "external" ? PRESENCE_EXTERNAL : PRESENCE_PRESENT,
            [entry.algorithm, entry.digest],
            entry.length,
            [...entry.mediaTypes],
        ],
    ]);
}

export function recordLine(entry: BlobEntry): LabellingLine {
    return {
        kind: RECORD_LINE,
        terms: [],
        payload: fromUint8(recordPayload(entry)),
    };
}

/** The weight of the record line of a blob declaration (P3 6.5): the length of its payload plus 17. */
export function recordWeight(entry: BlobEntry): bigint {
    return 17n + BigInt(recordPayload(entry).length);
}

/** The blob frames of a segment, judged (P4 3), and the reasons of those that are malformed. */
function blobFramesOf(
    segment: WireSegment,
    registry: bigint,
    newer: boolean,
): {
    contents: (readonly [number, BlobContent])[];
    errors: Map<number, RdfProjectionError>;
} {
    const contents: (readonly [number, BlobContent])[] = [];
    const errors = new Map<number, RdfProjectionError>();
    let stopped = false;
    for (const frame of segment.frames) {
        const type = frame.frameType;
        // A frame after one that stops the fold folds nothing (P3 7.2).
        if (stopped && type !== PARITY) continue;
        // A critical unknown type of a later version stops the fold, whether or not its envelope
        // holds (P1 3.3). At the reader's version or below it is a fault of the frame (P2-57).
        if (
            newer &&
            type !== undefined &&
            isUnknownType(type, registry) &&
            frame.critical === true
        ) {
            stopped = true;
        }
        if (type === undefined || !isBlobFrame(type)) continue;
        const decoded = decodedOf(frame);
        if (decoded === undefined || !("frame" in frame.envelope)) continue;
        try {
            contents.push([
                frame.position,
                judgeBlobFrame(type, frame.envelope.frame.content, decoded),
            ]);
        } catch (error) {
            if (!(error instanceof RdfProjectionError)) throw error;
            errors.set(frame.position, error);
            // A value of a later version: a frame of unknown type (P1 section 3.3).
            if (error.unknown && newer && frame.envelope.frame.critical) {
                stopped = true;
            }
        }
    }
    return { contents, errors };
}

/** The rebuild records of the frames of a segment, by position (P7 1.2, `frame_result.rebuilds`). */
function rebuildsOf(
    blobSegment: BlobSegment,
): ReadonlyMap<number, RebuildResult[]> {
    const out = new Map<number, RebuildResult[]>();
    for (const [location, outcome] of blobSegment.rebuilds) {
        const state: RebuildState =
            outcome.kind === "verified"
                ? { state: "verified" }
                : outcome.kind === "incomplete"
                  ? { state: "incomplete", reason: outcome.reason }
                  : outcome.kind === "refused"
                    ? { state: "refused" }
                    : { state: "not_run" };
        const list = out.get(location.position) ?? [];
        list.push({
            member:
                location.member === undefined
                    ? undefined
                    : BigInt(location.member),
            state,
        });
        out.set(location.position, list);
    }
    return out;
}

/** The first violation of the admitted frames of a segment whose header is readable (P7 R11). */
function admittedOf(
    segment: WireSegment,
    header: Header | undefined,
    registry: bigint,
): ReadonlyMap<number, AdmissionFailure> {
    return header === undefined
        ? new Map()
        : admissionFailures(segment, header.registryVersion, registry);
}

/** The number of declarations of a blob that the frames reserve in the labelled set (P3 6.5). */
function declarationCount(
    contents: readonly (readonly [number, BlobContent])[],
): bigint {
    let count = 0n;
    for (const [, content] of contents) {
        if (content.tag === "external") count += 1n;
        else
            count += BigInt(
                content.members.filter(
                    (member) => member.kind === 9 || member.kind === 10,
                ).length,
            );
    }
    return count;
}

/** Whether `type` is one that this reader does not hold. */
function isUnknownType(type: bigint | undefined, registry: bigint): boolean {
    return type !== undefined && unknownType(type, registry);
}

/** The checks of a segment that this reader defers, and the frames it does not read. */
function checkSegment(
    segment: WireSegment,
    deferred: string[],
    registry: bigint,
): void {
    // An index of such a segment is refused whatever its payload holds, so no check of it is owed.
    if (isSealedSegment(segment, registry)) return;
    for (const frame of segment.frames) {
        if (frame.frameType === PARITY) continue;
        // A frame without its content is opaque and declares nothing (P7 1.3).
        if (decodedOf(frame) === undefined) continue;
        if (
            frame.frameType === INDEX ||
            (frame.frameType === 21n && !isUnknownType(21n, registry))
        ) {
            const check = segment.indexes.find(
                (index) => index.position === frame.position,
            );
            if (check === undefined) {
                deferred.push(
                    "an unreadable or inconsistent closing index (P5 4.3)",
                );
            }
        }
    }
}

/**
 * Compares the statistics and the content digest that an index claims with the own fold of its
 * segment (P5 4.3). They are compared only when the index is the last ordinary frame and every
 * ordinary frame before it is folded or not content, and when the fold is labelled and read whole.
 */
function ownClaims(
    segment: WireSegment,
    position: number,
    claim: { statistics: Uint8Array; contentDigest: Uint8Array | undefined },
    opaque: ReadonlyMap<number, OpaqueReason>,
    label: FoldLabel | undefined,
    content: ContentOutcome,
): { statistics: boolean; digest: boolean } | undefined {
    if (
        label?.counts === undefined ||
        label.refusal !== undefined ||
        content.tag !== "folded"
    ) {
        return undefined;
    }
    for (const frame of segment.frames) {
        if (frame.transparent || frame.link.effectiveIdentifier === undefined) {
            continue;
        }
        if (frame.position > position) return undefined;
        if (frame.position < position && opaque.has(frame.position)) {
            return undefined;
        }
    }
    const counts = label.counts();
    const predicates = [...content.fold.predicateRows]
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([id, rows]) => [id, rows]);
    const expected = mustEncode([
        counts.lines,
        counts.records,
        counts.blankNodes,
        predicates,
    ]);
    const digest = label.digest;
    return {
        statistics: Buffer.from(claim.statistics).equals(expected),
        digest:
            digest === undefined
                ? claim.contentDigest === undefined
                : claim.contentDigest !== undefined &&
                  Buffer.from(claim.contentDigest).equals(digest),
    };
}

/**
 * The checks of the declared profiles that read the fold of the whole file (P7 R21): each runs once,
 * after the closing phase of every segment, and reports in the last segment whose readable header
 * declares the profile, with the count of the nodes that it judged.
 */
function wholeFileProfiles(
    segments: readonly WireSegment[],
    headers: readonly ({ header: Header } | undefined)[],
    claims: readonly ProfileChecks[],
    fileFold: ContentOutcome,
    unrefused: () => ContentFold,
    hidden: () => ReadonlySet<LabellingLine>,
    context: ContainerContext,
    skipped: boolean,
): Map<number, StepFinding[]> {
    const out = new Map<number, StepFinding[]>();
    if (skipped) return out;
    for (const [profile, run] of WHOLE_FILE_PROFILES) {
        const checks = claims.find(
            (entry) => entry.profile === profile,
        )?.checks;
        let reporting: number | undefined;
        headers.forEach((header, ordinal) => {
            if (
                header !== undefined &&
                header.header.profile === profile &&
                openerOutcome(segments[ordinal]) === "readable"
            ) {
                reporting = ordinal;
            }
        });
        if (checks === undefined || checks === 0n || reporting === undefined) {
            continue;
        }
        // A fold that the size refuses for labelling is still the fold that the check judges.
        const fold = fileFold.tag === "folded" ? fileFold.fold : unrefused();
        out.set(
            reporting,
            run(fold, hidden(), Number(checks), context).map((violation) =>
                found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: profile,
                        check: BigInt(violation.check),
                    },
                    count: violation.count,
                }),
            ),
        );
    }
    return out;
}

/** The segments that hold each frame, by effective identifier (P3 6.3). */
function holdersOf(
    segments: readonly WireSegment[],
    readable: readonly boolean[],
): Map<string, number[]> {
    const holders = new Map<string, number[]>();
    segments.forEach((segment, ordinal) => {
        if (!readable[ordinal]) return;
        for (const frame of segment.frames) {
            const identifier = frame.link.effectiveIdentifier;
            if (
                frame.transparent ||
                identifier === undefined ||
                frame.link.state === "broken"
            ) {
                continue;
            }
            const key = Buffer.from(identifier).toString("hex");
            const list = holders.get(key) ?? [];
            if (!list.includes(ordinal)) list.push(ordinal);
            holders.set(key, list);
        }
    });
    return holders;
}

/** The effective identifiers of the ordinary frames of the file (P3 7.1). */
function framesOf(segments: readonly WireSegment[]): Set<string> {
    const frames = new Set<string>();
    for (const segment of segments) {
        for (const frame of segment.frames) {
            if (!frame.transparent && frame.link.effectiveIdentifier) {
                frames.add(
                    Buffer.from(frame.link.effectiveIdentifier).toString("hex"),
                );
            }
        }
    }
    return frames;
}

/** The reason of a refused labelling (P2-97, P3 6.5). */
type LabellingRefusal = "refusal_size" | "refusal_weight" | "refusal_width";

/**
 * The labelling of each segment's own fold (R15, tag 3) and of the fold of the file (R18, tag 4). A
 * refused fold has no digest; its `labelling_refused` finding stands in the segment's list for an own
 * fold and in the file's list for the fold of the file (P7 3.3, 3.4).
 */
interface Labelling {
    readonly own: readonly FoldLabel[];
    readonly file: FoldLabel;
    /** The weight of the folds that the labelling admitted (P3 6.5). */
    readonly weight: bigint;
}

/** The digest of one fold, or the reason that its labelling is refused. */
interface FoldLabel extends Partial<Pick<CanonicalLabel, "labels" | "debits">> {
    readonly digest: Uint8Array | undefined;
    readonly refusal: LabellingRefusal | undefined;
    /** The counts of the labelled set that an index states, when the fold is labelled (P5 4.1). */
    readonly counts: (() => LabelledCounts) | undefined;
}

/** The lines, the records and the blank nodes of a labelled set (P5 4.1, `statistics`). */
interface LabelledCounts {
    readonly lines: bigint;
    readonly records: bigint;
    readonly blankNodes: bigint;
}

/** Counts a labelled set: a nested term is no record and its node no blank node of the fold. */
function countsOf(
    source: LabellingInput,
    lines: readonly LabellingLine[],
): LabelledCounts {
    let rdf = 0n;
    let records = 0n;
    const nodes = new Set<number>();
    for (const line of lines) {
        if (line.kind !== RECORD_LINE) {
            rdf++;
        } else if (line.payload === NESTED_TERM_PAYLOAD) {
            nodes.add(line.terms[0]);
        } else {
            records++;
        }
    }
    let blankNodes = 0n;
    for (const ref of source.blankSources().values()) {
        if (!nodes.has(ref)) blankNodes++;
    }
    return { lines: rdf, records, blankNodes };
}

/** A meter that keeps the debits that it passes on, so that a later check can debit them again. */
class RecordingMeter extends LabellingMeter {
    readonly entries: [string, bigint][] = [];

    override debit(item: string, units: number | bigint): void {
        super.debit(item, units);
        this.entries.push([item, BigInt(units)]);
    }
}

/** The labelling of one run of `L1` over the labelled set, debited under `stage` (P7 2.2). */
function labelOne(
    source: LabellingInput,
    stage: 3n | 4n,
    budget: WorkBudget,
): Pick<CanonicalLabel, "labels" | "debits"> & { digest: Uint8Array } {
    const meter = new RecordingMeter(budget, stage);
    const result = labelBudgeted(source, meter);
    return {
        digest: result.sequence.digest,
        labels: result.labels,
        debits: meter.entries,
    };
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
        declarations: readonly BlobEntry[];
        skip?: boolean;
    }[],
    file: { content: ContentOutcome; declarations: readonly BlobEntry[] },
    budget: WorkBudget,
    bound: bigint,
): Labelling {
    let kept = 0n;
    let weightRefused = false;
    const judge = (fold: {
        content: ContentOutcome;
        declarations: readonly BlobEntry[];
        skip?: boolean;
    }): {
        source: LabellingInput | undefined;
        refusal: LabellingRefusal | undefined;
        counts?: () => LabelledCounts;
    } => {
        if (fold.skip === true) {
            return { source: undefined, refusal: undefined };
        }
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
        // A count above 2^64 - 1 is refused after the weight, which stays in the total (P3 6.5).
        if (fold.content.fold.widthRefused) {
            return { source: undefined, refusal: "refusal_width" };
        }
        // Record lines are built only for a fold that the weight admits (P3-105).
        const all = [...lines, ...fold.declarations.map(recordLine)];
        const source = new LabellingInput(terms, all);
        return {
            source,
            refusal: undefined,
            counts: () => countsOf(source, all),
        };
    };
    const ownJudged = own.map(judge);
    const fileJudged = judge(file);
    const held = (fold: { content: ContentOutcome }): boolean =>
        fold.content.tag === "folded" && fold.content.fold.ownHeld;
    return {
        own: ownJudged.map((judged, index) => {
            const run =
                judged.source === undefined || held(own[index])
                    ? undefined
                    : labelOne(judged.source, STAGE.ownFoldLabelling, budget);
            return {
                digest: run?.digest,
                labels: run?.labels,
                debits: run?.debits,
                refusal: judged.refusal,
                counts: judged.counts,
            };
        }),
        file: {
            digest:
                fileJudged.source === undefined || held(file)
                    ? undefined
                    : labelOne(fileJudged.source, STAGE.foldLabelling, budget)
                          .digest,
            refusal: fileJudged.refusal,
            counts: fileJudged.counts,
        },
        weight: kept,
    };
}

/** The finding `labelling_refused` with its reason, when a labelling is refused (P3-39). */
function labellingRefusedFindings(
    refusal: LabellingRefusal | undefined,
    step: 15 | 18,
): StepFinding[] {
    if (refusal === undefined) return [];
    return [found("labelling_refused", { reason: refusal, step })];
}

/** The commit report of the segment, judged: every commit must be valid (P5, "The checks of a commit"). */
function judgedCommits(segment: WireSegment): CommitReport {
    const report = segment.commits;
    if (report === undefined || !("checks" in report)) {
        throw notImplemented("a commit claim that cannot be read (P5)");
    }
    return report;
}

/**
 * The findings of the lineage of a segment (R3, P1 "The header", P2-42), judged against the segment
 * before it: `lineage_begins` for an absent lineage after the first segment, and `lineage_mismatch`
 * for each of `head` and `ordinal` that the previous segment contradicts, `head` first.
 */
function lineageFindings(
    segment: WireSegment,
    previous: WireSegment | undefined,
): StepFinding[] {
    const finding = (
        code: "lineage_begins" | "lineage_mismatch",
        reason: "head" | "ordinal" | undefined,
    ): StepFinding => found(code, { reason, step: 3 });
    const opener = segment.opener;
    if (opener.kind === "unreadable") return [];
    const header =
        opener.kind === "header" ? opener.header : opener.value.header;
    const identifier =
        opener.kind === "header" ? opener.identifier : opener.value.identifier;
    const { lineage } = header;
    if (lineage === undefined) {
        return previous === undefined
            ? []
            : [finding("lineage_begins", undefined)];
    }
    if (identifier === undefined) return [];
    if (previous === undefined) return [finding("lineage_mismatch", "ordinal")];
    const prior = previous.opener;
    if (prior.kind === "unreadable" || previous.head === undefined) return [];
    const findings: StepFinding[] = [];
    if (!sameBytes(lineage.previousHead, previous.head)) {
        findings.push(finding("lineage_mismatch", "head"));
    }
    const before = (prior.kind === "header" ? prior.header : prior.value.header)
        .lineage;
    if (before !== undefined && lineage.ordinal !== before.ordinal + 1n) {
        findings.push(finding("lineage_mismatch", "ordinal"));
    }
    return findings;
}

/** The declared profiles in ascending order of profile, the first of two entries for one profile standing (P7-2). */
function canonicalProfiles(
    profiles: readonly ProfileChecks[],
): ProfileChecks[] {
    const sorted = profiles
        .map((entry, index) => ({ entry, index }))
        .sort((a, b) =>
            a.entry.profile === b.entry.profile
                ? a.index - b.index
                : a.entry.profile < b.entry.profile
                  ? -1
                  : 1,
        )
        .map(({ entry }) => entry);
    return sorted.filter(
        (entry, index) =>
            index === 0 || sorted[index - 1].profile !== entry.profile,
    );
}

/**
 * The segment as its fold sees it: each sealed frame that opened stands as the inner frame, a frame
 * of the type that the inner type names, at the same position (P8 6.7).
 */
function foldingView(
    segment: WireSegment,
    inner: ReadonlyMap<number, InnerFrame>,
): WireSegment {
    if (inner.size === 0) return segment;
    return {
        ...segment,
        frames: segment.frames.map((frame) => {
            const opened = inner.get(frame.position);
            if (opened === undefined || !("frame" in frame.envelope)) {
                return frame;
            }
            return {
                ...frame,
                frameType: opened.frameType,
                content: opened.content,
                envelope: {
                    frame: {
                        ...frame.envelope.frame,
                        frameType: opened.frameType,
                        content: opened.content,
                        decodedLength: opened.decodedLength,
                        payloadDigest: opened.payloadDigest,
                    },
                },
                payload: {
                    storedMatches: undefined,
                    state: { kind: "verified", decoded: opened.decoded },
                },
                typedFailure: opened.typedFailure,
            };
        }),
    };
}

/** The blob declarations of a segment by the position of the frame that gives them (P5 4.7). */
function declarationsOf(
    declarations: readonly BlobDeclaration[],
): ReadonlyMap<number, readonly SourceDeclaration[]> {
    const byPosition = new Map<number, SourceDeclaration[]>();
    for (const one of declarations) {
        const list = byPosition.get(one.location.position) ?? [];
        list.push({
            position: one.location.position,
            member: one.location.member,
            algorithm: one.algorithm,
            digest: one.digest,
        });
        byPosition.set(one.location.position, list);
    }
    return byPosition;
}

/** The position of the first item that is opaque or a damaged region (P3 2.8). */
function firstDoubt(segment: WireSegment): number {
    const at = segment.items.findIndex(
        (item) =>
            item.kind === "malformed" ||
            item.kind === "unknown" ||
            item.kind === "damaged_region",
    );
    return at < 0 ? segment.items.length : at;
}

/** The position of the last valid commit of a segment. */
function lastValidOf(segment: WireSegment): number | undefined {
    const commits = segment.commits;
    return commits !== undefined && "checks" in commits
        ? commits.lastValidPosition
        : undefined;
}

/** The `suppress` and `sealed` items of the segments whose opener is not readable. */
interface Delimited {
    readonly suppress: bigint;
    readonly sealed: bigint;
}

/** The frame items of type `type` among `items`, by the head of their first three bytes. */
function itemsOfType(
    data: Uint8Array,
    items: WireSegment["items"],
    type: bigint,
): bigint {
    return BigInt(
        items.filter(
            (item) =>
                // A segment lists complete items and damaged regions only; a torn or
                // undelimitable item is never listed.
                item.kind !== "damaged_region" &&
                data[item.offset] === FRAME_HEAD &&
                data[item.offset + 1] === GENERATION &&
                data[item.offset + 2] === Number(type),
        ).length,
    );
}

/**
 * The visibility of the file (P7 1.3, P3 "The visible dataset and visibility"): every `suppress` frame
 * that this reader reaches is unfolded, since a folded one is refused by name, so each is counted,
 * and so is each `suppress` item that follows an opener that is not readable (`delimited`). A
 * reader of registry version 2 counts each `sealed` item that is not folded, under every opener.
 */
function visibilityOf(
    segments: readonly SegmentResult[],
    authenticated: readonly ReadonlySet<number>[],
    registry: bigint,
    delimited: Delimited,
    innerSuppress: readonly ReadonlySet<number>[],
): Visibility {
    let unfolded = delimited.suppress;
    let unopened = registry >= FIRST_SEALED_REGISTRY ? delimited.sealed : 0n;
    let unauthenticated = 0n;
    segments.forEach((segment, ordinal) => {
        for (const frame of segment.frames) {
            if (
                registry >= FIRST_SEALED_REGISTRY &&
                frame.frameType === SEALED &&
                frame.fold.state !== "folded"
            ) {
                unopened++;
            }
            // A `suppress` frame opened from a sealed frame counts as its carrier does (P3 9.4).
            const inner =
                innerSuppress[ordinal]?.has(Number(frame.position)) ?? false;
            if (frame.frameType !== SUPPRESS && !inner) continue;
            if (frame.fold.state !== "folded") unfolded += inner ? 0n : 1n;
            else if (!authenticated[ordinal]?.has(Number(frame.position))) {
                unauthenticated++;
            }
        }
    });
    return unfolded === 0n && unopened === 0n
        ? { state: "complete", unauthenticatedSuppress: unauthenticated }
        : {
              state: "incomplete",
              unfoldedSuppress: unfolded,
              unopenedSealed: unopened,
              unauthenticatedSuppress: unauthenticated,
          };
}

/** The `read_result` of the file from the results of its segments, once every debit is made. */
function resultOf(
    read: WholeRead,
    registry: bigint,
    trustedKeys: readonly Uint8Array[],
    heldKeys: readonly HeldKey[],
    segments: readonly SegmentResult[],
    findings: readonly Finding[],
    end: FileEnd,
    left: bigint,
    labelling: Labelling | undefined,
    authenticated: readonly ReadonlySet<number>[] = [],
    delimited: Delimited = { suppress: 0n, sealed: 0n },
    innerSuppress: readonly ReadonlySet<number>[] = [],
): ReadResult {
    return {
        readers: read.readers ?? "second_only",
        registryVersion: registry,
        profiles: canonicalProfiles(read.profiles ?? []),
        capacity: { ...read.capacity },
        marks: undefined,
        inputs: {
            trustedKeys: [...trustedKeys],
            heldKeys: heldKeys.map((key) => ({ ...key })),
        },
        file: {
            tag: "second_generation",
            segments: [...segments],
            findings,
            contentDigest: labelling?.file.digest,
            visible: visibilityOf(
                segments,
                authenticated,
                registry,
                delimited,
                innerSuppress,
            ),
            end,
            leftOut: left,
        },
    };
}

/** What the opening of the keys and sealed frames of a segment gives to the read (P8 7.2). */
interface Openings {
    /** The findings of the opening, by the position of the frame that carries them. */
    readonly findings: Map<number, StepFinding[]>;
    /** The sealed frames that the opening leaves opaque, with the reason of each. */
    readonly opaque: Map<number, OpaqueReason>;
    /** The number of sealed frames not folded (P7 1.4, VISIBILITY). */
    readonly unopened: bigint;
    /** The payload state that the opening leaves a sealed frame with, by position (P8 7.2). */
    readonly payloads: Map<number, PayloadState>;
    /** The inner frame of each sealed frame that opened and folds as a frame of its type (P8 6.7). */
    readonly inner: Map<number, InnerFrame>;
    /** The content of each sealed `terms` frame refused for depth, by position (P3 2.1). */
    readonly reserves: Map<number, Uint8Array>;
}

/** The codes of an opening that carry the offset and the length of their item (P2 5.2, P8 3.4). */
const LOCATED_OPENING_CODES: ReadonlySet<FindingCode> = new Set([
    "malformed_value",
    "damaged_frame",
    "exceeds_capacity",
    "seal_failed",
]);

/** The finding of an opening, as the result carries it. */
function openingFinding(finding: SealFinding): StepFinding {
    const located = LOCATED_OPENING_CODES.has(finding.code);
    const reason = finding.reason as Finding["reason"];
    return {
        code: finding.code,
        position: BigInt(finding.position),
        reason,
        subject: finding.subject,
        offset:
            located && finding.offset !== undefined
                ? BigInt(finding.offset)
                : undefined,
        length:
            located && finding.length !== undefined
                ? BigInt(finding.length)
                : undefined,
        count: finding.count,
        // A value of an opened frame is judged with the content (P7 3, R11).
        step:
            finding.step ??
            (finding.code === "unknown_enumeration_value"
                ? 11
                : stepOf(finding.code, reason)),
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
    registry: bigint,
    innerDecoded: { total: bigint },
    forward: boolean,
): Openings {
    const findings = new Map<number, StepFinding[]>();
    const opaque = new Map<number, OpaqueReason>();
    const inner = new Map<number, InnerFrame>();
    const reserves = new Map<number, Uint8Array>();
    const payloads = new Map<number, PayloadState>();
    if (
        !segment.frames.some(
            (frame) => frame.frameType === KEYS || frame.frameType === SEALED,
        )
    )
        return {
            findings,
            opaque,
            unopened: 0n,
            inner: new Map(),
            reserves,
            payloads: new Map(),
        };
    const opened = openSealedSegment({
        segment,
        sealing,
        budget,
        read: { failedOpenings: new Map() },
        decodedLimit: capacity.decodedBytesPerFrame,
        readerRegistry: registry,
        decodedTotalLimit: capacity.decodedBytesPerRead,
        innerDecoded,
        forward,
    });
    const frameAt = new Map(
        segment.frames.map((frame) => [frame.position, frame]),
    );
    // A `keys` frame that the table does not apply is opaque with the reason its wire checks
    // give, and as malformed when they give none (P8 4.3, P8-64).
    for (const key of opened.keys) {
        if (key.applied) continue;
        const frame = frameAt.get(key.position);
        const reasons = new Set(frame && wireReasons(frame));
        if (key.reason !== undefined || reasons.size === 0) {
            reasons.add("malformed");
        }
        opaque.set(key.position, topReason(reasons));
    }
    for (const frame of opened.frames) {
        if (frame.payload !== undefined) {
            payloads.set(
                frame.position,
                frame.payload === "unchecked"
                    ? {
                          state: "unchecked",
                          reason:
                              frame.fold.state === "opaque" &&
                              frame.fold.reason === "unknown_codec"
                                  ? "unknown_codec"
                                  : "exceeds_capacity",
                      }
                    : { state: frame.payload },
            );
        }
        if (frame.reserves !== undefined) {
            reserves.set(frame.position, frame.reserves);
        }
        if (frame.fold.state === "opaque") {
            opaque.set(frame.position, frame.fold.reason);
            continue;
        }
        if (frame.inner !== undefined && frame.inner.members === undefined) {
            inner.set(frame.position, frame.inner);
        }
    }
    for (const finding of opened.findings) {
        // The payload check of the wire reports a frame whose own bytes fail it (P1 5.4).
        const own = frameAt.get(finding.position);
        if (
            finding.code === "damaged_frame" &&
            own?.payload.state.kind === "damaged"
        ) {
            continue;
        }
        const list = findings.get(finding.position) ?? [];
        list.push(openingFinding(finding));
        findings.set(finding.position, list);
    }
    return {
        findings,
        opaque,
        unopened: BigInt(opened.unopened),
        inner,
        reserves,
        payloads,
    };
}

/**
 * The content of the fold of the file: the union of the own folds (P3 5.1). Its size is the sum of
 * the sizes of the own folds, so a file is refused by size when any own fold is, or when the sum
 * passes the capacity (P3 6.5).
 */
function fileContent(
    contents: readonly ContentOutcome[],
    limit: bigint,
    records: FileRecords,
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
    return {
        tag: "folded",
        fold: unionFolds(folds, (values, add) => records.extend(values, add)),
    };
}

/**
 * The result of an input that no segment opens (P7 1.2 and 3.1): an empty input, an input whose first
 * item is not of this format or of a generation this reader does not read, or whose first item is torn
 * or cannot be delimited. The findings stand in the list of the file.
 */
function noSegmentOutcome(
    read: WholeRead,
    registry: bigint,
    schedule: Extract<
        ReturnType<typeof scheduleKeyInput>,
        { tag: "validated" }
    >,
    wire: WireRead,
    forward: boolean,
): WholeOutcome {
    const { data, budget } = read;
    const stop = wire.stop;
    const opening = wire.opening;
    if (opening?.decision === "first_generation") {
        if (read.readers === "first_and_second") {
            budget.boundary();
            const result = resultOf(
                read,
                registry,
                schedule.trustedKeys,
                schedule.heldKeys.map((held) => held.key),
                [],
                [],
                "no_commit",
                0n,
                undefined,
            );
            const first: ReadResult = {
                ...result,
                file: {
                    tag: "first_generation",
                    firstGenerationResult: readFirstGeneration(data),
                },
            };
            return {
                tag: "read_result",
                result: forward ? forwardFields(first) : first,
            };
        }
    }
    const findings: StepFinding[] = [];
    if (data.length === 0) {
        findings.push(found("empty_input"));
    }
    if (opening !== undefined) {
        findings.push(
            found(
                opening.decision === "first_generation"
                    ? "unsupported_generation"
                    : opening.decision,
                {
                    offset: BigInt(opening.offset),
                    length: BigInt(opening.end - opening.offset),
                },
            ),
        );
    }
    if (wire.resyncRefusal !== undefined) {
        // The charge of a scan candidate that the capacity refuses (P2-82).
        findings.push(
            found("exceeds_capacity", {
                reason: "total_decoded",
                position: BigInt(wire.resyncRefusal.position),
                offset: BigInt(wire.resyncRefusal.offset),
                length: BigInt(wire.resyncRefusal.length),
                count: wire.resyncRefusal.count,
            }),
        );
    }
    findings.push(
        ...framingFindings(wire, data.length, read.capacity.itemsPerRead),
    );
    const torn = stop?.kind === "framing" ? stop.reason : undefined;
    const result = resultOf(
        read,
        registry,
        schedule.trustedKeys,
        schedule.heldKeys.map((held) => held.key),
        [],
        sortFindings(findings),
        stoppedUnfolded(wire)
            ? "not_read"
            : torn === "torn_tail"
              ? "torn"
              : torn === undefined
                ? "no_commit"
                : "undelimitable",
        torn === "torn_tail" ? 1n : 0n,
        undefined,
    );
    budget.boundary();
    return {
        tag: "read_result",
        result: forward ? forwardFields(result) : result,
    };
}

/**
 * One read after the checks of the access and the budget: the debits, then the result. The forward
 * read (`forward`) runs no labelling (R15, R18, P7 3.7), so it makes no labelling debit and forms no
 * digest; every other step is that of the whole read.
 */
function readOne(read: WholeRead, forward: boolean): WholeOutcome {
    const { data, capacity, input, budget } = read;
    const registry = read.registryVersion ?? READER_REGISTRY_VERSION;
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
        registry,
        schedule.verifier,
        !forward,
    );
    budget.boundary();
    if (wire.segments.length === 0) {
        return noSegmentOutcome(read, registry, schedule, wire, forward);
    }
    const segments = wire.segments;
    const deferred: string[] = [];
    const headers = segments.map((segment) =>
        headerOf(segment, deferred, registry, read.profiles ?? [], forward),
    );
    // A segment whose links cannot be checked folds nothing (P2-56).
    const readable = headers.map(
        (header, ordinal) =>
            header !== undefined &&
            openerOutcome(segments[ordinal]) === "readable",
    );
    const innerDecoded = { total: 0n };
    // The blob declarations are refused here when they cannot be formed, before the first labelling debit.
    const openings = segments.map((segment, ordinal): Openings =>
        readable[ordinal] && registry >= FIRST_SEALED_REGISTRY
            ? openPacks(
                  segment,
                  schedule,
                  budget,
                  capacity,
                  registry,
                  innerDecoded,
                  forward,
              )
            : {
                  findings: new Map(),
                  opaque: new Map(),
                  unopened: 0n,
                  inner: new Map(),
                  payloads: new Map(),
                  reserves: new Map(),
              },
    );
    budget.boundary();
    segments.forEach((segment, ordinal) => {
        if (readable[ordinal]) checkSegment(segment, deferred, registry);
    });
    // The blob frames of each segment are judged, then folded in file order under one rebuild budget (P4 6.3).
    const blobRead = new BlobRead(
        capacity.rebuiltBytesPerRead,
        capacity.access === "whole",
    );
    const folding = segments.map((segment, ordinal) =>
        foldingView(segment, openings[ordinal].inner),
    );
    const blobFrames = folding.map((segment, ordinal) =>
        readable[ordinal]
            ? blobFramesOf(
                  segment,
                  registry,
                  (headers[ordinal]?.header.registryVersion ?? 0n) > registry,
              )
            : {
                  contents: [],
                  errors: new Map<number, RdfProjectionError>(),
              },
    );
    const blobSegments = segments.map((_, ordinal) =>
        blobRead.foldSegment(
            ordinal,
            blobFrames[ordinal].contents,
            headers[ordinal]?.header.hashAlgorithm ?? 1n,
        ),
    );
    const declared = blobSegments.map(
        (blobSegment, ordinal) =>
            blobSet(
                blobSegment.declarations.map((one) => ({
                    ...one,
                    segment: ordinal,
                })),
            ).entries,
    );
    const fileBlobs = blobSet(
        blobSegments.flatMap((blobSegment, ordinal) =>
            blobSegment.declarations.map((one) => ({
                ...one,
                segment: ordinal,
            })),
        ),
    );

    const fileDeclarations = fileBlobs.entries;

    // R11 (CONTENT): the quads of the terms and quads frames, with the formed total admitted (no debit).
    // The formed total is the one of the read: the segments charge it in file order.
    const formed: FormedLedger = {
        kept: 0n,
        limit: capacity.formedBytesPerRead,
    };
    // The blob declarations reserve their lines first; the rows of the frames are refused before they
    // are expanded, when they would take the labelled set above its size capacity (P3 6.5).
    const reported = new Set<string>();
    const contextOf = (
        segment: WireSegment,
        ordinal: number,
        seen: Set<string>,
    ): ContentContext => ({
        doubtAt: firstDoubt(segment),
        blobErrors: blobFrames[ordinal].errors,
        admitted: admittedOf(segment, headers[ordinal]?.header, registry),
        stringIndexFindings: segment.stringIndexes.findings,
        // The types of the frames tell it, which an opened frame of `segment` may replace.
        sealedSegment:
            readable[ordinal] && isSealedSegment(segments[ordinal], registry),
        canonicalClaimed: headers[ordinal]?.header.canonical !== undefined,
        opened: new Set(openings[ordinal].inner.keys()),
        stops: new Set(
            [...openings[ordinal].opaque]
                .filter(([, reason]) => reason === "unsupported_critical")
                .map(([position]) => position),
        ),
        reserves: openings[ordinal].reserves,
        declarations: declarationsOf(blobSegments[ordinal].declarations),
        lastCommit: lastValidOf(segment) ?? 0,
        forward,
        valueAt: (position) => (digest, length) =>
            blobRead.valueBefore(digest, length, ordinal, position),
        reported: seen,
        registry,
        segmentRegistry: headers[ordinal]?.header.registryVersion,
    });
    const contents = folding.map((segment, ordinal) =>
        foldContent(
            readable[ordinal] ? segment : { ...segment, frames: [] },
            ordinal,
            formed,
            {
                reserved: declarationCount(blobFrames[ordinal].contents),
                limit: capacity.labelledLines,
            },
            contextOf(segments[ordinal], ordinal, reported),
        ),
    );
    // The content phase does not judge a `keys` or `sealed` frame after the end of the fold, so what
    // the key table or its opening decided gives no finding (P7 R11). The flags of the frame are
    // judged at the step ITEMS (P8-6), so their finding and the state `malformed` stand.
    segments.forEach((segment, ordinal) => {
        const content = contents[ordinal];
        if (content.tag !== "folded") return;
        for (const { position, frameType } of segment.frames) {
            if (
                (frameType === KEYS || frameType === SEALED) &&
                content.fold.applies.get(position)?.has("stopped")
            ) {
                const flags = (
                    openings[ordinal].findings.get(position) ?? []
                ).filter(({ step }) => step === ITEMS_STEP);
                if (flags.length > 0) {
                    openings[ordinal].findings.set(position, flags);
                    continue;
                }
                openings[ordinal].findings.delete(position);
                openings[ordinal].opaque.delete(position);
                openings[ordinal].payloads.delete(position);
            }
        }
    });
    // The canonical check forms the own fold of a segment that the size refuses (P7 4.6).
    const unlimited = 1n << 128n;
    const refolded = (ordinal: number): ContentFold => {
        const outcome = foldContent(
            folding[ordinal],
            ordinal,
            { kept: 0n, limit: unlimited },
            {
                reserved: declarationCount(blobFrames[ordinal].contents),
                limit: unlimited,
            },
            contextOf(segments[ordinal], ordinal, new Set()),
        );
        if (outcome.tag !== "folded") {
            throw new V2InvariantError(
                "a fold formed under no size limit is refused by size",
            );
        }
        return outcome.fold;
    };
    // R15 and R18: the labelled set is judged and labelled by the whole read only; the forward read
    // runs neither, so it makes no labelling debit and forms no digest.
    const opaqueAll = segments.map((segment, ordinal) => {
        const content = contents[ordinal];
        const applies =
            content.tag === "folded" ? content.fold.applies : new Map();
        if (headers[ordinal] === undefined) {
            return new Map<number, OpaqueReason>();
        }
        const classified = classifyOpaque(
            segment,
            applies,
            new Set(applies.keys()),
        );
        for (const [position, reason] of openings[ordinal].opaque) {
            const earlier = classified.get(position);
            classified.set(
                position,
                topReason(new Set([reason, ...(earlier ? [earlier] : [])])),
            );
        }
        return classified;
    });
    // Whether the lineage of a segment is checked (P1, CHECKED LINEAGE).
    const lineageChecked = (ordinal: number): boolean => {
        const segment = segments[ordinal];
        const opener = segment.opener;
        return (
            openerOutcome(segment) === "readable" &&
            ordinal > 0 &&
            openerOutcome(segments[ordinal - 1]) === "readable" &&
            opener.kind === "header" &&
            opener.header.lineage !== undefined &&
            lineageFindings(segment, segments[ordinal - 1]).length === 0
        );
    };
    const named = statePrefixes(
        segments.map((segment, ordinal) => {
            const opener = segment.opener;
            const outcome = openerOutcome(segment) === "readable";
            const content = contents[ordinal];
            return {
                segment,
                readable: outcome,
                lineage:
                    opener.kind === "header" &&
                    opener.header.lineage !== undefined,
                resync: opener.kind === "resync",
                checked: lineageChecked(ordinal),
                valid: new Set(
                    outcome
                        ? judgedCommits(segment)
                              .checks.filter((check) => check.valid)
                              .map((check) => check.position)
                        : [],
                ),
                opaque: opaqueAll[ordinal],
                refusedValues:
                    content.tag === "folded"
                        ? content.fold.refusedValues
                        : new Set<number>(),
            };
        }),
    );
    const states = named.states;
    const ownFolds = contents.map((content) =>
        content.tag === "folded" ? content.fold : undefined,
    );
    const holders = holdersOf(segments, readable);
    const frames = framesOf(segments);
    const blobNames = new Set(
        fileDeclarations.map(
            (entry) =>
                `${entry.algorithm}:${Buffer.from(entry.digest).toString("hex")}`,
        ),
    );
    const records = new FileRecords({
        states,
        folds: ownFolds,
        holders,
        frames,
        blobs: blobNames,
    });
    // The fold of the graph state that a commit names: the frames of its run up to the commit, with the
    // blob declarations of the run projected onto that prefix (P3 7.2, PF-container 6).
    const stateFolds = new Map<string, StateFold | undefined>();
    const stateOf = (identifier: string): StateFold | undefined => {
        if (stateFolds.has(identifier)) return stateFolds.get(identifier);
        const prefix = named.prefixes.get(identifier);
        let result: StateFold | undefined;
        if (prefix !== undefined) {
            const scope = {
                first: prefix.run[0],
                commit: { segment: prefix.segment, position: prefix.position },
            };
            const within = (ordinal: number, position: number): boolean =>
                ordinal !== prefix.segment || position <= prefix.position;
            const own: (ContentFold | undefined)[] = segments.map(
                () => undefined,
            );
            for (const ordinal of prefix.run) {
                const segment = {
                    ...folding[ordinal],
                    frames: folding[ordinal].frames.filter((frame) =>
                        within(ordinal, frame.position),
                    ),
                };
                const outcome = foldContent(
                    segment,
                    ordinal,
                    { kept: 0n, limit: unlimited },
                    {
                        reserved: declarationCount(
                            blobFrames[ordinal].contents.filter(([position]) =>
                                within(ordinal, position),
                            ),
                        ),
                        limit: unlimited,
                    },
                    {
                        ...contextOf(segment, ordinal, new Set()),
                        valueAt: (position) => (digest, length) =>
                            blobRead.valueBefore(
                                digest,
                                length,
                                ordinal,
                                position,
                                scope,
                            ),
                    },
                );
                if (outcome.tag !== "folded") {
                    throw new V2InvariantError(
                        "a fold formed under no size limit is refused by size",
                    );
                }
                own[ordinal] = outcome.fold;
            }
            const stateRecords = new FileRecords({
                states,
                folds: own,
                holders,
                frames,
                blobs: blobNames,
            });
            const fold = unionFolds(
                prefix.run.map((ordinal) => own[ordinal] as ContentFold),
                (values, add) => stateRecords.extend(values, add),
            );
            const declarations = prefix.run.flatMap((ordinal) =>
                blobSegments[ordinal].declarations
                    .filter((one) => within(ordinal, one.location.position))
                    .map((one) => ({
                        ...one,
                        segment: ordinal,
                        state:
                            blobSegments[ordinal].refusedUnits.has(
                                locationKey(one.location),
                            ) &&
                            !refusedInState(
                                {
                                    segment: ordinal,
                                    unitEnd: blobSegments[
                                        ordinal
                                    ].refusedUnits.get(
                                        locationKey(one.location),
                                    ),
                                },
                                scope,
                            )
                                ? ("incomplete" as const)
                                : one.state,
                    })),
            );
            result = { fold, entries: blobSet(declarations).entries };
        }
        stateFolds.set(identifier, result);
        return result;
    };
    const suppressFrames = segments.reduce(
        (total, segment, ordinal) =>
            readable[ordinal]
                ? total +
                  segment.frames.filter((frame) => frame.frameType === SUPPRESS)
                      .length
                : total,
        0,
    );
    const fileFold = fileContent(contents, capacity.labelledLines, records);
    // The fold of the file that the size refuses for labelling is still the fold that the profiles judge.
    let unrefusedFold: ContentFold | undefined;
    const unrefused = (): ContentFold => {
        if (unrefusedFold === undefined) {
            contents.forEach((content, ordinal) => {
                if (content.tag !== "folded") {
                    ownFolds[ordinal] = refolded(ordinal);
                }
            });
            unrefusedFold = unionFolds(
                ownFolds as ContentFold[],
                (values, add) => records.extend(values, add),
            );
        }
        return unrefusedFold;
    };
    // A fold that the size refuses withholds the labelled set only: its records are judged (P3 6.5).
    const resolved = records.findings(
        fileFold.tag === "folded" ? fileFold.fold : unrefused(),
    );
    const recordFindings = forward ? [] : resolved;
    const profileFindings = wholeFileProfiles(
        segments,
        headers,
        read.profiles ?? [],
        fileFold,
        unrefused,
        () => records.hidden,
        { suppressFrames, blobEntries: fileDeclarations, state: stateOf },
        forward || stoppedUnfolded(wire),
    );
    // A read that stops at the item limit forms no fold: the content digests are absent (P7 3.1).
    const labelling =
        forward || stoppedUnfolded(wire)
            ? undefined
            : labelFolds(
                  contents.map((content, ordinal) => ({
                      content,
                      refold: () => refolded(ordinal),
                      declarations: declared[ordinal],
                      skip: !readable[ordinal],
                  })),
                  { content: fileFold, declarations: fileDeclarations },
                  budget,
                  capacity.labelledBytesPerRead,
              );

    // R20: the signature verifications in file order, debited under tag 5.
    verifyWireSignatures(wire, data, capacity, registry, schedule.verifier);

    // Check 7 of the evidence profile judges the folded `suppress` frames of the whole file that no
    // authenticated frame covers, once, in the last segment that declares the profile (PF-evidence 5).
    const evidenceSuppress: StepFinding[] = [];
    let evidenceReporting: number | undefined;
    const evidenceFile = (read.profiles ?? []).find(
        (entry) => entry.profile === EVIDENCE_PROFILE,
    );
    if (
        !forward &&
        evidenceFile !== undefined &&
        evidenceFile.checks >= BigInt(SUPPRESS_CHECK)
    ) {
        let unauthenticated = 0n;
        segments.forEach((segment, ordinal) => {
            if (
                headers[ordinal]?.header.profile === EVIDENCE_PROFILE &&
                readable[ordinal]
            ) {
                evidenceReporting = ordinal;
            }
            const content = contents[ordinal];
            if (!readable[ordinal] || content.tag !== "folded") return;
            const folded = new Set(
                content.fold.records
                    .filter((frame) => frame.suppress)
                    .map((frame) => frame.position),
            );
            const covered = authentication(
                segment,
                new Set(
                    judgedCommits(segment)
                        .checks.filter((check) => check.valid)
                        .map((check) => check.position),
                ),
            ).positions;
            for (const frame of segment.frames) {
                if (
                    (frame.frameType === SUPPRESS ||
                        openings[ordinal].inner.get(frame.position)
                            ?.frameType === SUPPRESS) &&
                    folded.has(frame.position) &&
                    !covered.has(frame.position)
                ) {
                    unauthenticated++;
                }
            }
        });
        if (unauthenticated > 0n && evidenceReporting !== undefined) {
            evidenceSuppress.push(
                found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: EVIDENCE_PROFILE,
                        check: BigInt(SUPPRESS_CHECK),
                    },
                    count: unauthenticated,
                }),
            );
        }
    }

    const count = new PastCount(
        capacity.decodedBytesPerRead,
        capacity.access === "forward",
    );
    const opaqueSets: Map<number, OpaqueReason>[] = [];
    const authenticatedSets: ReadonlySet<number>[] = [];
    const placedAll: Map<number, StepFinding[]>[] = [];
    const builders = segments.map((segment, ordinal) => {
        const header = headers[ordinal];
        const commits =
            header === undefined || openerOutcome(segment) !== "readable"
                ? undefined
                : judgedCommits(segment);
        for (const frame of header === undefined ? [] : segment.frames) {
            for (const signature of frame.signatures) {
                if (
                    signature.status !== "valid" &&
                    signature.reason === undefined
                ) {
                    deferred.push(
                        `a signature of status ${signature.status} without a reason (P6 6.2)`,
                    );
                }
            }
        }
        const content = contents[ordinal];
        const opaque = opaqueAll[ordinal];
        opaqueSets.push(opaque);
        authenticatedSets.push(
            header === undefined
                ? new Set()
                : authentication(
                      segment,
                      new Set(
                          commits?.checks
                              .filter((check) => check.valid)
                              .map((check) => check.position) ?? [],
                      ),
                  ).positions,
        );
        const placed = new Map<number, StepFinding[]>();
        placedAll.push(placed);
        // A whole read that stops before the fold reports no finding of R16 (P7 3.1, 3.7).
        const unformed = !forward && stoppedUnfolded(wire);
        for (const finding of content.tag === "folded"
            ? content.fold.findings
            : []) {
            if (unformed && stepOf(finding.code, finding.reason) === 16) {
                continue;
            }
            const item = segment.items[finding.position];
            const list = placed.get(finding.position) ?? [];
            list.push(
                found(finding.code, {
                    // A value that the content phase does not hold is judged there (P7 R11).
                    step:
                        finding.code === "unknown_enumeration_value"
                            ? 11
                            : undefined,
                    reason: finding.reason,
                    subject: finding.subject,
                    count: finding.count,
                    position: BigInt(finding.position),
                    ...(finding.code === "malformed_value" ||
                    finding.code === "exceeds_capacity"
                        ? {
                              offset: BigInt(item.offset),
                              length: BigInt(item.end - item.offset),
                          }
                        : {}),
                }),
            );
            placed.set(finding.position, list);
        }
        const blobFindings = [
            // `unreferenced_unit` is of a folded `chunk` that no folded frame names (P4-41).
            ...blobSegments[ordinal].findings
                .filter(
                    (note) =>
                        note.code !== "unreferenced_unit" ||
                        (!opaque.has(note.position) &&
                            (note.namers ?? []).every((namer) =>
                                opaque.has(namer),
                            )),
                )
                .map((note) => {
                    const item = segment.items[note.position];
                    return {
                        position: note.position,
                        finding: found(note.code, {
                            reason: note.reason,
                            position: BigInt(note.position),
                            count: note.count,
                            // A unit whose bytes disagree with its digest is judged at R14.
                            step:
                                note.code === "damaged_frame" ? 14 : undefined,
                            ...(note.code === "damaged_frame" ||
                            note.code === "exceeds_capacity"
                                ? {
                                      offset: BigInt(item.offset),
                                      length: BigInt(item.end - item.offset),
                                  }
                                : {}),
                        }),
                    };
                }),
            ...fileBlobs.conflicts
                .filter((conflict) => conflict.segment === ordinal)
                .map((conflict) => ({
                    position: conflict.position,
                    finding: found("conflicting_declaration", {
                        position: BigInt(conflict.position),
                    }),
                })),
        ];
        const streamClaim =
            header?.header.profile === STREAM_PROFILE
                ? (read.profiles ?? []).find(
                      (entry) => entry.profile === STREAM_PROFILE,
                  )
                : undefined;
        if (streamClaim !== undefined && commits !== undefined) {
            const valid = new Set(
                commits.checks
                    .filter((check) => check.valid)
                    .map((check) => check.position),
            );
            for (const violation of streamViolations(
                segment,
                valid,
                streamClaim.checks,
            )) {
                blobFindings.push({
                    position: violation.position,
                    finding: found("profile_violation", {
                        subject: {
                            kind: "profile",
                            code: STREAM_PROFILE,
                            check: violation.check,
                        },
                        position: BigInt(violation.position),
                        count: violation.count,
                    }),
                });
            }
        }
        const segmentProfile: StepFinding[] = [];
        const evidenceClaim =
            header?.header.profile === EVIDENCE_PROFILE && !forward
                ? (read.profiles ?? []).find(
                      (entry) => entry.profile === EVIDENCE_PROFILE,
                  )
                : undefined;
        if (
            evidenceClaim !== undefined &&
            evidenceClaim.checks > 0n &&
            commits !== undefined
        ) {
            const newer = (header?.header.registryVersion ?? 0n) > registry;
            for (const violation of evidenceViolations(
                segment,
                new Set(
                    commits.checks
                        .filter((check) => check.valid)
                        .map((check) => check.position),
                ),
                evidenceClaim.checks,
                {
                    lineageUnchecked: ordinal > 0 && !lineageChecked(ordinal),
                    tail:
                        commits.uncommittedTail === undefined
                            ? undefined
                            : {
                                  position: commits.uncommittedTail.position,
                                  count: commits.uncommittedTail.count,
                              },
                    malformed: new Set(
                        segment.frames
                            .filter(
                                (frame) =>
                                    frame.frameType === COMMIT &&
                                    signaturesMalformed(
                                        data,
                                        segment.items[frame.position],
                                        frame,
                                        newer,
                                    ),
                            )
                            .map((frame) => frame.position),
                    ),
                },
            )) {
                const finding = found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: EVIDENCE_PROFILE,
                        check: BigInt(violation.check),
                    },
                    position:
                        violation.position === undefined
                            ? undefined
                            : BigInt(violation.position),
                    count: violation.count,
                });
                if (violation.position === undefined) {
                    segmentProfile.push(finding);
                } else {
                    blobFindings.push({
                        position: violation.position,
                        finding,
                    });
                }
            }
        }
        for (const check of segment.indexes) {
            const outcome = check.outcome;
            // A malformed index claims nothing; one in a sealed segment is malformed (P8-28).
            if (opaque.get(check.position) === "malformed") continue;
            const frame = segment.frames.find(
                (one) => one.position === check.position,
            );
            if (
                outcome.kind !== "checked" ||
                (frame?.frameType !== 21n && frame?.frameType !== INDEX) ||
                isUnknownType(frame.frameType, registry)
            ) {
                continue;
            }
            const claims = outcome.claims;
            const reasons: Reason[] = [];
            if (!claims.headMatches) reasons.push("index_head");
            if (!claims.rootMatches) reasons.push("index_root");
            // A forward read compares the count, the head and the root alone (P7 3.7, R19).
            const own =
                forward || claims.own === undefined
                    ? undefined
                    : ownClaims(
                          segment,
                          check.position,
                          claims.own,
                          opaque,
                          labelling?.own[ordinal],
                          content,
                      );
            if (
                !forward &&
                (!claims.typeRunsMatch ||
                    claims.directoryMatches === false ||
                    own?.statistics === false)
            ) {
                reasons.push("index_directory");
            }
            if (own?.digest === false) reasons.push("index_digest");
            if (!forward && claims.membersMatch === false) {
                reasons.push("index_members");
            }
            for (const reason of reasons) {
                blobFindings.push({
                    position: check.position,
                    finding: found("index_claim_failed", {
                        reason,
                        position: BigInt(check.position),
                    }),
                });
            }
        }
        for (const note of recordFindings) {
            if (note.segment !== ordinal) continue;
            blobFindings.push({
                position: note.position,
                finding: found(note.code, {
                    reason: note.reason,
                    position: BigInt(note.position),
                }),
            });
        }
        const program =
            read.holdsReferenceEncoder === true
                ? referenceEncoderProgram()
                : undefined;
        let canonical = NOT_CLAIMED;
        if (
            header !== undefined &&
            segment.opener.kind === "header" &&
            header.identifier !== undefined &&
            header.header.canonical === 1n &&
            openerOutcome(segment) === "readable"
        ) {
            canonical = forward
                ? ACCESS_NOT_CHECKED
                : canonicalCheck({
                      data,
                      segment,
                      ordinal,
                      header: header.header,
                      forward,
                      stopped: stoppedUnfolded(wire),
                      content,
                      refold: () => refolded(ordinal),
                      declarations: declared[ordinal],
                      blobs: blobSegments[ordinal],
                      opaque,
                      findings: [
                          ...[...placed].flatMap(([position, list]) =>
                              list.map((item) => ({
                                  position,
                                  code: item.code,
                                  reason: item.reason,
                              })),
                          ),
                          ...blobFindings.map(({ position, finding }) => ({
                              position,
                              code: finding.code,
                              reason: finding.reason,
                          })),
                      ],
                      label: labelling?.own[ordinal],
                      program,
                      budget,
                  });
            const difference = canonical.firstDifference;
            if (difference !== undefined) {
                blobFindings.push({
                    position: Number(difference.itemPosition),
                    finding: found("canonical_violated", {
                        reason: difference.check,
                        position: difference.itemPosition,
                    }),
                });
            }
        }
        const distClaim =
            header?.header.profile === DIST_PROFILE && !forward
                ? (read.profiles ?? []).find(
                      (entry) => entry.profile === DIST_PROFILE,
                  )
                : undefined;
        if (distClaim !== undefined && commits !== undefined) {
            for (const violation of distViolations(
                segment,
                distClaim.checks,
                segments.length,
                canonical,
            )) {
                const finding = found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: DIST_PROFILE,
                        check: violation.check,
                    },
                    position:
                        violation.position === undefined
                            ? undefined
                            : BigInt(violation.position),
                    count: violation.count,
                });
                if (violation.position === undefined) {
                    segmentProfile.push(finding);
                } else {
                    blobFindings.push({
                        position: violation.position,
                        finding,
                    });
                }
            }
        }
        // Check 14 of the container judges the header of each segment that declares the profile.
        const containerClaim =
            header?.header.profile === CONTAINER_PROFILE && !forward
                ? (read.profiles ?? []).find(
                      (entry) => entry.profile === CONTAINER_PROFILE,
                  )
                : undefined;
        if (
            containerClaim !== undefined &&
            containerClaim.checks >= BigInt(CANONICAL_CLAIM) &&
            header?.header.canonical !== undefined
        ) {
            segmentProfile.push(
                found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: CONTAINER_PROFILE,
                        check: BigInt(CANONICAL_CLAIM),
                    },
                }),
            );
        }
        for (const { position, finding } of blobFindings) {
            placed.set(position, [...(placed.get(position) ?? []), finding]);
        }
        for (const [position, list] of openings[ordinal].findings) {
            placed.set(position, [...(placed.get(position) ?? []), ...list]);
        }
        placed.set(-1, [
            ...labellingRefusedFindings(labelling?.own[ordinal]?.refusal, 15),
            ...segmentProfile,
            ...(profileFindings.get(ordinal) ?? []),
            ...(ordinal === evidenceReporting ? evidenceSuppress : []),
        ]);
        return () =>
            segmentResult({
                data,
                segment,
                payloads: openings[ordinal].payloads,
                ordinal,
                readerRegistry: registry,
                count,
                commits,
                contentDigest:
                    header === undefined
                        ? undefined
                        : labelling?.own[ordinal]?.digest,
                placed,
                rebuilds: rebuildsOf(blobSegments[ordinal]),
                lineage: lineageFindings(
                    segment,
                    ordinal === 0 ? undefined : segments[ordinal - 1],
                ),
                // A forward read runs the checks of `stream` only (P7-31).
                profileChecked: (read.profiles ?? []).some(
                    (entry) =>
                        entry.checks > 0n &&
                        (!forward || entry.profile === STREAM_PROFILE) &&
                        entry.profile === header?.header.profile,
                ),
                opaque,
                canonical,
            });
    });
    if (deferred.length > 0) {
        throw notImplemented(deferred.join("; "));
    }
    const usage: Usage = {
        items: wire.usage().items,
        decodedBytes: wire.usage().decoded,
        rebuiltBytes: blobRead.rebuilt,
        formedBytes: formed.kept,
        labelledBytes: labelling?.weight ?? 0n,
        labellingUnits: capacity.labellingUnits - budget.remaining("labelling"),
        cryptographicUnits:
            capacity.cryptographicUnits - budget.remaining("cryptographic"),
    };
    // The terms of the fold of the file that declares the profile, for the read that made this one.
    let bundleReporting: number | undefined;
    segments.forEach((_, ordinal) => {
        if (
            readable[ordinal] &&
            headers[ordinal]?.header.profile === BUNDLE_PROFILE
        ) {
            bundleReporting = ordinal;
        }
    });
    const fileTerms = (): NestedTerm[] =>
        nestedTerms(
            // The fold whose lines `records.hidden` holds: the lines of another union are other objects.
            fileFold.tag === "folded" ? fileFold.fold : unrefused(),
            records.hidden,
            fileDeclarations,
            blobSegments.flatMap((one) => one.declarations),
        );
    if (read.probe !== undefined) {
        read.probe.usage = usage;
        if (bundleReporting !== undefined) read.probe.terms = fileTerms();
    }
    // The findings of the checks of the profile `bundle`, placed at the last segment that declares it.
    const reportViolations = (failures: ReadonlyMap<number, bigint>): void => {
        if (bundleReporting === undefined) return;
        const reporting = placedAll[bundleReporting];
        reporting.set(-1, [
            ...(reporting.get(-1) ?? []),
            ...[...failures].map(([check, total]) =>
                found("profile_violation", {
                    subject: {
                        kind: "profile",
                        code: BUNDLE_PROFILE,
                        check: BigInt(check),
                    },
                    count: total,
                }),
            ),
        ]);
    };
    let nestedResults: readonly NestedResult[] = [];
    const bundleClaim = (read.profiles ?? []).find(
        (entry) => entry.profile === BUNDLE_PROFILE,
    );
    if (
        read.probe === undefined &&
        !forward &&
        bundleReporting !== undefined &&
        bundleClaim !== undefined &&
        bundleClaim.checks > 0n
    ) {
        const tree = bundleFailures(
            fileTerms(),
            usage,
            capacity,
            Number(bundleClaim.checks),
            (bytes, left, name, depth) =>
                readNestedFile(read, bytes, left, name, depth),
        );
        reportViolations(tree.failures);
        nestedResults = tree.nested;
    }
    const finishResult = (): ReadResult => {
        const results = builders.map((build) => build());
        const lastSegment = segments[segments.length - 1];
        const lastCommits = lastSegment.commits;
        const lastValid =
            lastCommits !== undefined && "checks" in lastCommits
                ? lastCommits.lastValidPosition
                : undefined;
        const lastFrame = lastSegment.frames.find(
            (frame) => frame.position === lastValid,
        );
        const end = endOf(
            wire,
            lastSegment,
            registry,
            lastValid,
            lastFrame?.signatures.some(
                (signature) => signature.authenticated,
            ) ?? false,
        );
        const fileFindings = sortFindings([
            ...framingFindings(wire, data.length, capacity.itemsPerRead),
            ...labellingRefusedFindings(labelling?.file.refusal, 18),
        ]);
        const result = resultOf(
            read,
            registry,
            schedule.trustedKeys,
            schedule.heldKeys.map((held) => held.key),
            results,
            fileFindings,
            end,
            leftOut(
                wire,
                opaqueSets.map((set) => set.size),
            ),
            labelling,
            authenticatedSets,
            // The items after an opener that is not readable are delimited and never folded (P7 1.3).
            segments.reduce<Delimited>(
                (total, segment, ordinal) =>
                    readable[ordinal]
                        ? total
                        : {
                              suppress:
                                  total.suppress +
                                  itemsOfType(data, segment.items, SUPPRESS),
                              sealed:
                                  total.sealed +
                                  itemsOfType(data, segment.items, SEALED),
                          },
                { suppress: 0n, sealed: 0n },
            ),
            openings.map(
                (opening) =>
                    new Set(
                        [...opening.inner]
                            .filter(([, one]) => one.frameType === SUPPRESS)
                            .map(([position]) => position),
                    ),
            ),
        );
        return result;
    };
    const result = finishResult();
    if (read.probe !== undefined) {
        read.probe.finish = (failures) => {
            reportViolations(failures);
            return finishResult();
        };
    }
    budget.boundary();
    return {
        tag: "read_result",
        result: forward ? forwardFields(result) : result,
        nested: nestedResults,
        claims: contents.flatMap((content, segment) =>
            content.tag === "folded"
                ? content.fold.claims.map((claim) => ({ ...claim, segment }))
                : [],
        ),
    };
}
