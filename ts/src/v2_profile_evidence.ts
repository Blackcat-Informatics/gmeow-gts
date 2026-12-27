// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `evidence` (PF-evidence section 5): the commit cadence, the uncommitted
//! tail, the signatures of the commits and the lineage of one readable segment.

import type { WireSegment } from "./v2_segment.js";

/** The value `evidence` of the profile table (P2 4.1). */
export const EVIDENCE_PROFILE = 2n;
/** The check that judges the suppress frames of the whole file (PF-evidence section 5, check 7). */
export const SUPPRESS_CHECK = 7;

/** The commit cadence `Ne` and the pinned algorithm `mldsa65_ed25519` (section 2). */
const CADENCE = 1024;
const PINNED = 2n;
const COMMIT = 14n;

/** A failed check, at a frame or at the segment as a whole. */
export interface EvidenceViolation {
    readonly check: number;
    readonly position: number | undefined;
    readonly count: bigint | undefined;
}

/** What the checks read of a segment beside its frames. */
export interface EvidenceInput {
    /** The segment is not the first of the file and its lineage is not checked. */
    readonly lineageUnchecked: boolean;
    /** The position and count of the `uncommitted_tail` finding of the segment. */
    readonly tail: { position: number; count: bigint } | undefined;
    /** The positions of the frames whose `signatures` field is malformed. */
    readonly malformed: ReadonlySet<number>;
}

/** The failed checks `1` to `6` and `8` up to `checks` of one segment, in the order of the checks. */
export function evidenceViolations(
    segment: WireSegment,
    valid: ReadonlySet<number>,
    checks: bigint,
    input: EvidenceInput,
): EvidenceViolation[] {
    const found: EvidenceViolation[] = [];
    const add = (
        check: number,
        position?: number,
        count?: number | bigint,
    ): void => {
        found.push({
            check,
            position,
            count: count === undefined ? undefined : BigInt(count),
        });
    };
    if (checks >= 1n && input.lineageUnchecked) add(1);
    if (checks >= 2n) {
        let count = 0;
        let firstOver = 0;
        for (const frame of segment.frames) {
            if (
                frame.transparent ||
                frame.link.effectiveIdentifier === undefined
            ) {
                continue;
            }
            if (valid.has(frame.position)) {
                if (count > CADENCE) add(2, firstOver, count);
                count = 0;
            } else {
                count++;
                if (count === CADENCE + 1) firstOver = frame.position;
            }
        }
        if (count > CADENCE) add(2, firstOver, count);
    }
    if (checks >= 3n && input.tail !== undefined) {
        add(3, input.tail.position, input.tail.count);
    }
    if (checks >= 4n) {
        for (const frame of segment.frames) {
            if (
                frame.transparent ||
                frame.link.effectiveIdentifier === undefined
            ) {
                continue;
            }
            const results = frame.signatures;
            if (
                frame.frameType === COMMIT &&
                !input.malformed.has(frame.position)
            ) {
                const pinned = results.filter(
                    (result) => result.algorithm === PINNED,
                );
                if (pinned.length === 0) add(4, frame.position);
                else if (
                    checks >= 5n &&
                    !pinned.some((result) => result.authenticated)
                ) {
                    add(5, frame.position);
                }
            }
            if (checks >= 6n) {
                const other = results.filter(
                    (result) => result.algorithm !== PINNED,
                ).length;
                if (other > 0) add(6, frame.position, other);
            }
        }
    }
    if (checks >= 8n && valid.size === 0) add(8);
    return found;
}
