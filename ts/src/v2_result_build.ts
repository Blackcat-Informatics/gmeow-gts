// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The results of the segments of a read (P7 sections 1.2 to 1.4): the opener, the integrity, the
//! authentication, the frame results with their link, payload and fold states, and the findings of
//! the wire checks of each segment, frame and file, each list in the order of section 1.4.

import { unknownType } from "./v2_scope.js";
import {
    openerOutcome,
    openerResult,
    PastCount,
    type OpenerOutcome,
} from "./v2_result_opener.js";
import { found, sortFindings, type StepFinding } from "./v2_result_findings.js";
import type { CommitReport } from "./v2_prefix.js";
import type { WireFrame, WireItem, WireSegment } from "./v2_segment.js";
import type {
    RebuildResult,
    AuthenticityState,
    CanonicalResult,
    Finding,
    FrameResult,
    IntegrityState,
    OpaqueReason,
    PayloadState,
    Reason,
    SegmentResult,
} from "./v2_read_result.js";

const COMMIT = 14n;
const INDEX = 15n;
const PARITY = 16n;

/** The frame types that carry no content (P7 section 1.3, FOLD): commit, indexes, parity, summaries and states. */
const NOT_CONTENT = new Set([
    14n,
    15n,
    16n,
    19n,
    20n,
    21n,
    22n,
    23n,
    24n,
    25n,
    26n,
]);

/** The damage reasons of a payload that a `damaged_frame` finding states (P1 section 5). */
const PAYLOAD_DAMAGE = new Set([
    "decode_failed",
    "decoded_length",
    "payload_digest",
    "reference_target",
]);

/** The payload refusals that are the `exceeds_capacity` finding. */
const PAYLOAD_SIZE = new Set([
    "stored_size",
    "decoded_size",
    "total_decoded",
    "nesting_depth",
]);

const INDEX_CLAIM_REASONS = new Set([
    "index_offsets",
    "index_locator",
    "snapshot_locator",
]);

/** The inputs that the results of one segment are built from. */
export interface SegmentInput {
    data: Uint8Array;
    segment: WireSegment;
    ordinal: number;
    readerRegistry: bigint;
    count: PastCount;
    commits: CommitReport | undefined;
    /** The labelling digest of the own fold, absent when it is refused or not formed. */
    contentDigest: Uint8Array | undefined;
    /** The findings of the labelling and of the opening of sealed frames, by position (-1: the segment). */
    placed: ReadonlyMap<number, readonly StepFinding[]>;
    /** The rebuild records of the frames, by position. */
    rebuilds: ReadonlyMap<number, readonly RebuildResult[]>;
    /** The findings of the lineage of the segment. */
    lineage: readonly StepFinding[];
    /** Whether the reader checks the profile that the header declares. */
    profileChecked: boolean;
    /** The frame positions that the fold left opaque, with the reason of each. */
    opaque: ReadonlyMap<number, OpaqueReason>;
    /** The payload state that the opening of a sealed frame leaves it with, by position (P8 7.2). */
    payloads: ReadonlyMap<number, PayloadState>;
    /** The `canonical` of the segment. */
    canonical: CanonicalResult;
}

function located(
    code: StepFinding["code"],
    reason: Reason | undefined,
    position: number,
    item: WireItem,
    step?: number,
): StepFinding {
    return found(code, {
        reason,
        position: BigInt(position),
        offset: BigInt(item.offset),
        length: BigInt(item.end - item.offset),
        step,
    });
}

/** The `payload_state` of a frame (P7 section 1.3). */
export function payloadStateOf(frame: WireFrame): PayloadState {
    const state = frame.payload.state;
    if (state.kind === "verified") return { state: "verified" };
    if (state.kind === "damaged") return { state: "damaged" };
    return state.refusal.kind === "unknown_codec"
        ? { state: "unchecked", reason: "unknown_codec" }
        : { state: "unchecked", reason: "exceeds_capacity" };
}

/** The `fold_state` of a frame (P7 section 1.3, FOLD). */
function foldStateOf(
    frame: WireFrame,
    opaque: ReadonlyMap<number, OpaqueReason>,
): FrameResult["fold"] {
    const reason = opaque.get(frame.position);
    if (reason !== undefined) return { state: "opaque", reason };
    return frame.frameType !== undefined && NOT_CONTENT.has(frame.frameType)
        ? { state: "not_content" }
        : { state: "folded" };
}

/** The findings of the signatures of a frame that did not verify (P6). */
function signatureFindings(frame: WireFrame): StepFinding[] {
    const out: StepFinding[] = [];
    for (const signature of frame.signatures) {
        if (signature.status === "valid") continue;
        out.push(
            found(
                signature.status === "invalid"
                    ? "signature_invalid"
                    : "signature_unverified",
                {
                    reason: signature.reason,
                    subject: {
                        kind: "signature_algorithm",
                        code: signature.algorithm,
                    },
                    position: BigInt(frame.position),
                    step: 20,
                },
            ),
        );
    }
    return out;
}

/** The findings that the wire checks give one frame: envelope, link, payload, stored check, signatures. */
function frameWireFindings(
    segment: WireSegment,
    frame: WireFrame,
    segmentRegistry: bigint,
    readerRegistry: bigint,
): StepFinding[] {
    const item = segment.items[frame.position];
    const out: StepFinding[] = [];
    // A parity frame has its own findings; its signatures are judged as every frame's are.
    if (frame.frameType === PARITY) return signatureFindings(frame);
    const state = frame.payload.state;
    let malformed: Reason | undefined;
    let codecConstraint = false;
    if (!("frame" in frame.envelope)) {
        malformed = frame.envelope.error.reason;
    } else if (
        state.kind === "damaged" &&
        state.damage === "codec_constraint"
    ) {
        malformed = "codec_constraint";
        codecConstraint = true;
    }
    if (malformed !== undefined) {
        out.push(
            located(
                "malformed_value",
                malformed,
                frame.position,
                item,
                codecConstraint ? 7 : 4,
            ),
        );
    }
    if (
        frame.frameType !== undefined &&
        segmentRegistry > readerRegistry &&
        unknownType(frame.frameType, readerRegistry) &&
        frame.critical !== undefined
    ) {
        // A frame of a type that this reader does not hold (P1 6.7, P2-30).
        const subject = { kind: "frame_type" as const, code: frame.frameType };
        out.push(
            frame.critical
                ? found("unsupported_critical", {
                      // The items step judges an envelope's frame type (P7 R4).
                      step: 4,
                      subject,
                      position: BigInt(frame.position),
                  })
                : found("unknown_enumeration_value", {
                      reason: "unknown_frame_type",
                      subject,
                      position: BigInt(frame.position),
                  }),
        );
    }
    if (malformed === undefined && frame.link.state === "broken") {
        out.push(located("chain_break", undefined, frame.position, item));
    } else if (frame.link.state === "healed") {
        out.push(located("healed_link", undefined, frame.position, item));
    }
    if (state.kind === "damaged" && PAYLOAD_DAMAGE.has(state.damage)) {
        out.push(
            located(
                "damaged_frame",
                state.damage as Reason,
                frame.position,
                item,
            ),
        );
    }
    // A refusal that a reference repeats has its finding at the target only (P1-40c).
    const own = state.kind === "unchecked" && !state.ofTarget;
    if (
        state.kind === "unchecked" &&
        own &&
        PAYLOAD_SIZE.has(state.refusal.kind)
    ) {
        const refusal = state.refusal as { kind: Reason; count: bigint };
        out.push(
            found("exceeds_capacity", {
                reason: refusal.kind,
                position: BigInt(frame.position),
                offset: BigInt(item.offset),
                length: BigInt(item.end - item.offset),
                count: refusal.count,
            }),
        );
    }
    if (
        state.kind === "unchecked" &&
        own &&
        state.refusal.kind === "unknown_codec"
    ) {
        out.push(
            found("unknown_enumeration_value", {
                reason: "unknown_codec",
                subject: {
                    kind: "codec",
                    code: state.refusal.code,
                },
                position: BigInt(frame.position),
                step: 7,
            }),
        );
    }
    if (frame.payload.storedMatches === false) {
        out.push(
            located("stored_check_mismatch", undefined, frame.position, item),
        );
    }
    out.push(...signatureFindings(frame));
    return out;
}

/** The findings of the commit checks of a segment, by position (P5, "The checks of a commit"). */
function commitFindings(
    commits: CommitReport | undefined,
): Map<number, StepFinding[]> {
    const out = new Map<number, StepFinding[]>();
    if (commits === undefined) return out;
    for (const check of commits.checks) {
        const list: StepFinding[] = [];
        if (!check.countMatches) {
            list.push(
                found("commit_count_mismatch", {
                    position: BigInt(check.position),
                    count: check.ordinaryPosition,
                }),
            );
        }
        if (!check.rootMatches) {
            list.push(
                found("commit_root_mismatch", {
                    position: BigInt(check.position),
                }),
            );
        }
        if (list.length > 0) out.set(check.position, list);
    }
    const tail = commits.uncommittedTail;
    if (tail !== undefined) {
        const list = out.get(tail.position) ?? [];
        list.push(
            found("uncommitted_tail", {
                position: BigInt(tail.position),
                count: tail.count,
            }),
        );
        out.set(tail.position, list);
    }
    return out;
}

/** The findings of the parity layer of a segment, by position. */
function parityFindings(segment: WireSegment): Map<number, StepFinding[]> {
    const out = new Map<number, StepFinding[]>();
    for (const finding of segment.parityFindings) {
        const position = finding.position ?? -1;
        const list = out.get(position) ?? [];
        list.push(
            found(finding.code, {
                reason: finding.reason,
                position:
                    finding.position === undefined
                        ? undefined
                        : BigInt(finding.position),
                offset:
                    finding.offset === undefined
                        ? undefined
                        : BigInt(finding.offset),
                length:
                    finding.length === undefined
                        ? undefined
                        : BigInt(finding.length),
                count: finding.count,
            }),
        );
        out.set(position, list);
    }
    return out;
}

/** The findings that stand in the list of a segment (P7 1.4, item 2) besides those of its frames. */
function segmentFindings(
    input: SegmentInput,
    outcome: OpenerOutcome,
    parity: ReadonlyMap<number, readonly StepFinding[]>,
): StepFinding[] {
    const { segment, readerRegistry } = input;
    const opener = segment.opener;
    const out: StepFinding[] = [];
    if (opener.kind === "unreadable") {
        const item = segment.items[0];
        out.push(located("malformed_value", opener.error.reason, 0, item, 3));
    } else {
        const registry =
            opener.kind === "header"
                ? opener.header.registryVersion
                : opener.value.header.registryVersion;
        if (registry > readerRegistry)
            out.push(found("unsupported_registry_version", { step: 3 }));
        out.push(...input.lineage);
    }
    const judged = outcome === "readable";
    if (judged && input.segment.opener.kind !== "unreadable") {
        const profile =
            opener.kind === "header"
                ? opener.header.profile
                : opener.kind === "resync"
                  ? opener.value.header.profile
                  : undefined;
        if (profile !== undefined && !input.profileChecked) {
            out.push(
                found("profile_not_checked", {
                    subject: {
                        kind: "profile",
                        code: profile,
                        check: undefined,
                    },
                }),
            );
        }
    }
    if (judged) {
        segment.items.forEach((item, position) => {
            if (item.kind === "unknown") {
                out.push(
                    found("unknown_enumeration_value", {
                        reason: "unknown_item_kind",
                        subject: {
                            kind: "item_kind",
                            code: item.code as bigint,
                        },
                        position: BigInt(position),
                    }),
                );
            } else if (item.kind === "malformed") {
                out.push(
                    located("malformed_value", item.reason, position, item, 4),
                );
            }
        });
        for (const note of segment.closing) {
            const item = segment.items[note.position];
            if (note.kind === "malformed") {
                out.push(
                    located(
                        "malformed_value",
                        note.error.reason,
                        note.position,
                        item,
                        4,
                    ),
                );
            } else {
                out.push(
                    found("index_claim_failed", {
                        // P7 R4 judges the closing index claims, R13 the publication claim.
                        step: note.kind === "snapshot_locator" ? 13 : 4,
                        reason: note.kind,
                        position: BigInt(note.position),
                    }),
                );
            }
        }
    }
    for (const refusal of [segment.resyncRefusal, segment.parityRefusal]) {
        if (refusal === undefined) continue;
        out.push(
            found("exceeds_capacity", {
                reason: "total_decoded",
                position: BigInt(refusal.position),
                offset: BigInt(refusal.offset),
                length: BigInt(refusal.length),
                count: refusal.count,
            }),
        );
    }
    const framePositions = new Set(
        segment.frames.map((frame) => frame.position),
    );
    for (const [position, list] of parity) {
        if (!framePositions.has(position)) out.push(...list);
    }
    for (const [position, list] of input.placed) {
        if (!framePositions.has(position)) out.push(...list);
    }
    return out;
}

/** The authentication of a segment (P6 section 7): the authenticated frames and the authenticity. */
export function authentication(
    segment: WireSegment,
    valid: ReadonlySet<number>,
): {
    authenticity: AuthenticityState;
    frames: bigint;
    positions: ReadonlySet<number>;
} {
    interface Entry {
        position: number;
        frame: WireFrame;
        first: number;
    }
    const entries: Entry[] = [];
    const runEnds = new Map<number, number>();
    let runFirst = 0;
    let lastCommit = -1;
    for (const frame of segment.frames) {
        if (frame.transparent) continue;
        const place = entries.length;
        if (frame.link.effectiveIdentifier === undefined) {
            runFirst = place;
            continue;
        }
        entries.push({ position: frame.position, frame, first: runFirst });
        const authenticates = frame.signatures.some(
            (signature) => signature.authenticated,
        );
        if (authenticates) {
            if (frame.frameType === COMMIT) {
                if (valid.has(frame.position)) lastCommit = place;
            } else {
                runEnds.set(runFirst, place + 1);
            }
        }
        if (frame.link.state === "broken") runFirst = place + 1;
    }
    let counted = 0n;
    let authenticated = 0n;
    const positions = new Set<number>();
    entries.forEach((entry, place) => {
        const holds =
            entry.frame.link.state !== "broken" &&
            (place <= lastCommit || place < (runEnds.get(entry.first) ?? 0));
        if (entry.frame.frameType !== INDEX) {
            counted++;
            if (holds) authenticated++;
        }
        if (holds) positions.add(entry.position);
    });
    const authenticity: AuthenticityState =
        authenticated === 0n
            ? "unauthenticated"
            : authenticated === counted
              ? "authenticated"
              : "partly_authenticated";
    return { authenticity, frames: authenticated, positions };
}

/** The ordinary frames before the first detached or unlinked one (P7 section 1.2, `anchored_frames`). */
function anchoredFrames(segment: WireSegment): bigint {
    let count = 0n;
    for (const frame of segment.frames) {
        if (frame.transparent || frame.link.effectiveIdentifier === undefined)
            continue;
        if (frame.detached || frame.link.state === "broken") break;
        count++;
    }
    return count;
}

/** The `integrity` of a segment from its items, frames and findings (P7 section 1.3, INTEGRITY). */
function integrityOf(
    outcome: OpenerOutcome,
    segment: WireSegment,
    frames: readonly FrameResult[],
    findings: readonly Finding[],
    transparent: ReadonlySet<bigint>,
): IntegrityState {
    if (outcome === "links_unavailable") return "not_checked";
    if (outcome === "unreadable") return "damaged";
    for (const item of segment.items) {
        if (item.kind === "damaged_region" || item.kind === "malformed") {
            return "damaged";
        }
    }
    for (const note of segment.closing) {
        if (!INDEX_CLAIM_REASONS.has(note.kind)) return "damaged";
    }
    let unchecked = false;
    for (const frame of frames) {
        if (transparent.has(frame.position)) continue;
        if (frame.link === "broken" || frame.payload.state === "damaged")
            return "damaged";
        if (frame.payload.state === "unchecked") unchecked = true;
        // A declared rebuild that was refused or not run leaves the segment unchecked (P7 1.3).
        if (
            frame.rebuilds.some(
                ({ state }) =>
                    state.state === "not_run" || state.state === "refused",
            )
        )
            unchecked = true;
    }
    const judge = (list: readonly Finding[]): boolean => {
        for (const finding of list) {
            if (
                finding.position !== undefined &&
                transparent.has(finding.position)
            )
                continue;
            if (
                finding.code === "malformed_value" ||
                finding.code === "damaged_frame" ||
                finding.code === "seal_failed"
            ) {
                return true;
            }
            if (
                finding.code === "exceeds_capacity" &&
                (finding.reason === "total_rebuilt" ||
                    finding.reason === "total_formed" ||
                    finding.reason === "decoded_size")
            ) {
                unchecked = true;
            }
        }
        return false;
    };
    let damaged = judge(findings);
    for (const frame of frames) damaged = judge(frame.findings) || damaged;
    if (damaged) return "damaged";
    return unchecked ? "intact_unchecked" : "intact";
}

/** The header fields that stand beside the opener of a segment result. */
function headerFields(segment: WireSegment): {
    identifier: Uint8Array | undefined;
    registryVersion: bigint | undefined;
    hashAlgorithm: bigint | undefined;
    profile: bigint | undefined;
} {
    const opener = segment.opener;
    if (opener.kind === "unreadable") {
        return {
            identifier: undefined,
            registryVersion: undefined,
            hashAlgorithm: undefined,
            profile: undefined,
        };
    }
    const header =
        opener.kind === "header" ? opener.header : opener.value.header;
    return {
        identifier:
            opener.kind === "header"
                ? opener.identifier
                : opener.value.identifier,
        registryVersion: header.registryVersion,
        hashAlgorithm: header.hashAlgorithm,
        profile: header.profile,
    };
}

/** The result of one segment, with the findings of its frames (P7 sections 1.2 and 1.4). */
export function segmentResult(input: SegmentInput): SegmentResult {
    const { data, segment, ordinal } = input;
    const outcome = openerOutcome(segment);
    const readable = outcome === "readable";
    const header = headerFields(segment);
    const first = segment.items[0];
    const opener = openerResult(
        data,
        segment,
        outcome,
        input.count,
        input.readerRegistry,
    );
    const parity = parityFindings(segment);
    const commits = commitFindings(input.commits);
    const frames: FrameResult[] = [];
    const transparent: bigint[] = [];
    if (readable) {
        for (const frame of segment.frames) {
            const item = segment.items[frame.position];
            const wire = [
                ...frameWireFindings(
                    segment,
                    frame,
                    header.registryVersion ?? 0n,
                    input.readerRegistry,
                ),
                ...(commits.get(frame.position) ?? []),
                ...(parity.get(frame.position) ?? []),
                ...(input.placed.get(frame.position) ?? []),
            ];
            if (frame.transparent) transparent.push(BigInt(frame.position));
            frames.push({
                position: BigInt(frame.position),
                offset: BigInt(item.offset),
                length: BigInt(item.end - item.offset),
                frameType: frame.frameType,
                link: frame.link.state,
                payload:
                    input.payloads.get(frame.position) ?? payloadStateOf(frame),
                stored:
                    frame.payload.storedMatches === undefined
                        ? undefined
                        : frame.payload.storedMatches
                          ? "matches"
                          : "mismatch",
                signatures: frame.signatures,
                fold: foldStateOf(frame, input.opaque),
                rebuilds: input.rebuilds.get(frame.position) ?? [],
                findings: sortFindings(wire),
            });
        }
    }
    const findings = sortFindings(segmentFindings(input, outcome, parity));
    const transparentSet = new Set(transparent);
    const validCommits = new Set(
        input.commits?.checks
            .filter((check) => check.valid)
            .map((check) => check.position) ?? [],
    );
    const auth = readable
        ? authentication(segment, validCommits)
        : {
              authenticity: "unauthenticated" as const,
              frames: 0n,
              positions: new Set<number>(),
          };
    const lastValid = input.commits?.lastValidPosition;
    return {
        ordinal: BigInt(ordinal),
        offset: BigInt(first.offset),
        length: BigInt(segment.endOffset - first.offset),
        opener,
        headerIdentifier: header.identifier,
        registryVersion: header.registryVersion,
        hashAlgorithm: header.hashAlgorithm,
        profile: header.profile,
        integrity: integrityOf(
            outcome,
            segment,
            frames,
            findings,
            transparentSet,
        ),
        authenticity: auth.authenticity,
        anchoredFrames: readable ? anchoredFrames(segment) : 0n,
        committedFrames: readable
            ? BigInt(
                  segment.frames.filter(
                      (frame) =>
                          lastValid !== undefined &&
                          frame.position <= lastValid &&
                          !frame.transparent &&
                          frame.link.effectiveIdentifier !== undefined,
                  ).length,
              )
            : 0n,
        authenticatedFrames: auth.frames,
        transparentFrames: transparent,
        canonical: input.canonical,
        contentDigest: input.contentDigest,
        frames,
        findings,
    };
}
