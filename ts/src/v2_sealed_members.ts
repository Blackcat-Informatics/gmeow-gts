// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealed member index of one segment (P8 8.3): the layout of each `sealed_members` frame
//! (P8-62), the claims of each admitted frame against the packs that the reader opened (P8-44), and
//! the runs that every key index's packs must be covered by (P8-45).
//!
//! The pass runs after every sealed frame of the segment is opened, because the neighbour rule and
//! the runs read the frames in file order and the claims read the packs that were opened under the
//! key index. It changes no fold other than the frames it breaks, which it reports as opaque.

import type { WireFrame } from "./v2_segment.js";
import type { SealFinding } from "./v2_keys.js";
import {
    INNER_SEALED_MEMBERS,
    type MemberEntry,
    type PackMember,
} from "./v2_sealed.js";

/** The frame type of a `sealed` frame (P8 3.1). */
const SEALED_FRAME = 18n;
/** The inner type of a pack (P8 3.2). */
const PACK_INNER = 9n;
/** The count constant of the entry frames of P7 (`Nr`), which bounds the members of a run (P8-45). */
const RUN_MEMBERS = 1048576n;

/** What the opening of one sealed frame gives to the member pass (P8 6.7, 8.3). */
export interface MemberPassOutcome {
    /** Whether the frame opened to an inner frame (P8 6.7): its inner record passed steps 8 and 9. */
    resolved: boolean;
    innerType?: bigint;
    /** The members of a pack that passed step 10, which are counted (P8 8.3). */
    packMembers?: PackMember[];
    /** The `first` and entries of a `sealed_members` frame that passed P8-43. */
    memberIndex?: { first: bigint; entries: MemberEntry[] };
}

export interface MemberPassInput {
    /** The frames of the segment in file order. */
    frames: readonly WireFrame[];
    /** The opening outcome of every sealed frame, keyed by position. */
    outcomes: ReadonlyMap<number, MemberPassOutcome>;
    /** The key index of a sealed frame from its envelope, or `undefined` when it is unattributed. */
    keyIndexOf: (frame: WireFrame) => bigint | undefined;
    /** The offset and length of the item at a position (P2 5.1). */
    spanOf: (position: number) => { offset: number; length: number };
    /** A forward read makes no claim of P8-44 or P8-45 (P7 R19); the layout stays judged. */
    forward?: boolean;
}

export interface MemberPassResult {
    findings: SealFinding[];
    /** The positions of the `sealed_members` frames that break the layout (P8-62). */
    broken: number[];
}

/** The state of one key index as the pass walks the segment (P8-62). */
interface KeyState {
    /** `A`: the ordinal of the last admitted member index, `0` when there is none. */
    admitted: bigint;
    /** `U`: the ordinal of the last unresolved sealed frame under the key after `A`. */
    unresolved: bigint | undefined;
    /** `S`: a pack under the key after `A` has members that are not counted. */
    suspect: boolean;
    /** Every pack under the key, in file order. */
    packs: PackRecord[];
}

interface PackRecord {
    position: number;
    ordinal: bigint;
    /** The members of the pack, when its inner frame passed step 10 (counted). */
    members: PackMember[] | undefined;
}

/** The neighbour of a frame: the nearest ordinary frame before it (P8-62). */
interface Neighbour {
    ordinal: bigint | undefined;
    /**
     * What admits a member index of a key index (P8-62): that key index for a resolved pack or an
     * unresolved sealed frame under it, `unattributed` for every key index, `undefined` for none.
     */
    admits: bigint | "unattributed" | undefined;
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/** The number of chunk and blob members of a pack, which P8-45 and P8-62 count. */
function countedMembers(members: readonly PackMember[]): bigint {
    let total = 0n;
    for (const member of members) {
        if (member.kind === 1n || member.kind === 2n) total++;
    }
    return total;
}

/**
 * Judges the sealed member index of a segment (P8-62, P8-44, P8-45).
 *
 * A key index is COMPLETE when every sealed frame under it is resolved, so that the reader has opened
 * every one of them. Its claims and runs are judged only when it is complete: an unresolved frame can
 * neither be counted as a pack nor be borne out by an entry.
 */
export function judgeMemberLayout(input: MemberPassInput): MemberPassResult {
    const { frames, outcomes, keyIndexOf, spanOf } = input;
    const findings: SealFinding[] = [];
    const broken: number[] = [];

    const incomplete = new Set<bigint>();
    for (const frame of frames) {
        if (frame.frameType !== SEALED_FRAME) continue;
        // A frame with no identifier is no unresolved sealed frame and hides no pack (P8-62).
        if (frame.link.effectiveIdentifier === undefined) continue;
        const key = keyIndexOf(frame);
        if (key === undefined) continue;
        if (outcomes.get(frame.position)?.resolved !== true)
            incomplete.add(key);
    }

    const states = new Map<bigint, KeyState>();
    const stateOf = (key: bigint): KeyState => {
        let state = states.get(key);
        if (state === undefined) {
            state = {
                admitted: 0n,
                unresolved: undefined,
                suspect: false,
                packs: [],
            };
            states.set(key, state);
        }
        return state;
    };
    /** The ordinal of each admitted member index and the key index it is under. */
    const admittedUnder = new Map<bigint, bigint>();
    let unattributed: bigint | undefined;
    let neighbour: Neighbour = { ordinal: undefined, admits: undefined };
    let ordinal = 0n;

    const claimFailed = (position: number): void => {
        findings.push({
            code: "index_claim_failed",
            reason: "sealed_members",
            position,
            ...spanOf(position),
        });
    };

    for (const frame of frames) {
        const thisOrdinal = ordinal;
        const own =
            frame.link.effectiveIdentifier === undefined
                ? undefined
                : thisOrdinal;
        if (
            !frame.transparent &&
            frame.link.effectiveIdentifier !== undefined
        ) {
            ordinal++;
        }
        if (frame.transparent) continue;
        const current = neighbour;
        neighbour = { ordinal: own, admits: undefined };
        // A frame with no identifier has no ordinal: it changes no value of this pass, and as
        // a neighbour it breaks the layout (P8-62).
        if (own === undefined) continue;
        if (frame.frameType !== SEALED_FRAME) continue;

        const outcome = outcomes.get(frame.position);
        const key = keyIndexOf(frame);
        if (outcome === undefined) continue;
        if (key === undefined) {
            unattributed = thisOrdinal;
            neighbour.admits = "unattributed";
            continue;
        }
        const state = stateOf(key);
        if (!outcome.resolved) {
            state.unresolved = thisOrdinal;
            neighbour.admits = key;
            continue;
        }
        if (outcome.innerType === PACK_INNER) {
            state.packs.push({
                position: frame.position,
                ordinal: thisOrdinal,
                members: outcome.packMembers,
            });
            if (outcome.packMembers === undefined) state.suspect = true;
            neighbour.admits = key;
            continue;
        }
        if (
            outcome.innerType !== INNER_SEALED_MEMBERS ||
            outcome.memberIndex === undefined
        ) {
            continue;
        }

        // P8-62: the layout of an admitted member index.
        const { first: p, entries } = outcome.memberIndex;
        const span = spanOf(frame.position);
        const a = state.admitted;
        let c: bigint | undefined = state.unresolved;
        if (
            unattributed !== undefined &&
            unattributed > a &&
            (c === undefined || unattributed > c)
        ) {
            c = unattributed;
        }
        const base = c ?? a;
        let packCount = 0n;
        let packSize = 0n;
        for (const pack of state.packs) {
            if (pack.members === undefined || pack.ordinal <= base) continue;
            packCount++;
            packSize += countedMembers(pack.members);
        }
        const n = packCount < 2n ? packCount : 2n;
        const s = packSize < RUN_MEMBERS + 1n ? packSize : RUN_MEMBERS + 1n;
        const breaks =
            (p > 0n &&
                current.ordinal !== undefined &&
                p === current.ordinal) ||
            (c === undefined ? p !== a : p < a || p > c) ||
            (current.admits !== key && current.admits !== "unattributed") ||
            (n >= 2n && s >= RUN_MEMBERS + 1n) ||
            (c === undefined && !state.suspect && n === 0n);
        if (breaks) {
            findings.push({
                code: "malformed_value",
                reason: "unordered_or_repeated",
                position: frame.position,
                ...span,
            });
            broken.push(frame.position);
            continue;
        }

        // P8-62 admits the frame: the counters start again from its ordinal.
        state.admitted = thisOrdinal;
        state.unresolved = undefined;
        state.suspect = false;
        admittedUnder.set(thisOrdinal, key);

        // P8-44: the claims of the admitted frame, when its key index is complete.
        if (input.forward || incomplete.has(key)) continue;
        const byOrdinal = new Map<bigint, PackRecord>();
        for (const pack of state.packs) byOrdinal.set(pack.ordinal, pack);
        const inCoverage = (o: bigint): boolean => o >= p && o < thisOrdinal;
        const listed = new Set<string>();
        for (const entry of entries) {
            listed.add(`${entry.ordinal}:${entry.memberIndex}`);
            const pack = byOrdinal.get(entry.ordinal);
            const members = pack?.members;
            const member =
                members !== undefined &&
                inCoverage(entry.ordinal) &&
                entry.memberIndex < BigInt(members.length)
                    ? members[Number(entry.memberIndex)]
                    : undefined;
            const borne =
                member !== undefined &&
                (member.kind === 1n || member.kind === 2n) &&
                sameBytes(member.digest, entry.unitDigest);
            if (!borne) claimFailed(frame.position);
        }
        for (const pack of state.packs) {
            if (pack.members === undefined || !inCoverage(pack.ordinal))
                continue;
            pack.members.forEach((member, index) => {
                if (member.kind !== 1n && member.kind !== 2n) return;
                if (!listed.has(`${pack.ordinal}:${index}`))
                    claimFailed(frame.position);
            });
        }
        if (p > 0n && admittedUnder.get(p) !== key) claimFailed(frame.position);
    }

    // P8-45: every run of the packs under a complete key index is followed by its member index.
    const indexOf = new Map(frames.map((f, i) => [f.position, i]));
    const followedByIndex = (position: number, key: bigint): boolean => {
        for (
            let next = (indexOf.get(position) ?? -1) + 1;
            next < frames.length;
            next++
        ) {
            const frame = frames[next];
            if (frame.transparent) continue;
            if (frame.frameType !== SEALED_FRAME || keyIndexOf(frame) !== key) {
                return false;
            }
            const outcome = outcomes.get(frame.position);
            return (
                outcome?.resolved === true &&
                outcome.innerType === INNER_SEALED_MEMBERS
            );
        }
        return false;
    };
    for (const [key, state] of states) {
        if (input.forward || incomplete.has(key)) continue;
        const counted = state.packs.filter(
            (pack) => pack.members !== undefined,
        );
        let start = 0;
        while (start < counted.length) {
            let total = 0n;
            let end = start;
            while (end < counted.length) {
                const weight = countedMembers(counted[end].members ?? []);
                if (end > start && total + weight > RUN_MEMBERS) break;
                total += weight;
                end++;
            }
            const last = counted[end - 1];
            if (!followedByIndex(last.position, key))
                claimFailed(last.position);
            start = end;
        }
    }

    return { findings, broken };
}
