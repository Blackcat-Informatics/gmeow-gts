// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `stream` (PF-stream section 5): a commit interval of more than the
//! cadence `Ns` frames, and a due span with no parity frame at its place.

import { readParityRecord, SPAN } from "./v2_parity.js";
import type { WireSegment } from "./v2_segment.js";

/** The value `stream` of the profile table (P2 4.1). */
export const STREAM_PROFILE = 3n;

/** The commit cadence of the profile (PF-stream section 2). */
const CADENCE = 200;

const COMMIT = 14n;
const PARITY = 16n;

/** A failed check of the profile at the item at `position`. */
export interface StreamViolation {
    readonly check: 1n | 2n;
    readonly position: number;
    readonly count: bigint;
}

/**
 * The failed checks `1` to `checks` of a segment (PF-stream-7). `valid` holds the positions of the
 * commits that hold (P5 4.2); `start` is the offset of the opener of the segment in the input.
 */
export function streamViolations(
    segment: WireSegment,
    valid: ReadonlySet<number>,
    checks: bigint,
): StreamViolation[] {
    const found: StreamViolation[] = [];
    if (checks >= 1n) {
        let count = 0;
        let nth: number | undefined;
        const close = (): void => {
            if (count > CADENCE && nth !== undefined) {
                found.push({ check: 1n, position: nth, count: BigInt(count) });
            }
            count = 0;
            nth = undefined;
        };
        for (const frame of segment.frames) {
            if (
                frame.transparent ||
                frame.link.effectiveIdentifier === undefined
            ) {
                continue;
            }
            if (frame.frameType === COMMIT && valid.has(frame.position)) {
                close();
                continue;
            }
            count++;
            if (count === CADENCE + 1) nth = frame.position;
        }
        close();
    }
    if (checks >= 2n) found.push(...missingParity(segment));
    return found;
}

/** Check `2`: the spans that an item reaches and whose parity frame is not at its place (PF-stream-8, PF-stream-9). */
function missingParity(segment: WireSegment): StreamViolation[] {
    const transparent = new Map(
        segment.frames.map((frame) => [frame.position, frame]),
    );
    const damaged = new Set(
        segment.parityFindings
            .filter((finding) => finding.code === "parity_damaged")
            .map((finding) => finding.position),
    );
    const lastOrdinary = segment.frames
        .filter((frame) => !frame.transparent)
        .at(-1)?.position;
    const origin = segment.items[0]?.offset ?? 0;
    const span = Number(SPAN);
    const out: StreamViolation[] = [];
    let excluded = 0;
    let before = 0;
    segment.items.forEach((item, position) => {
        const frame = transparent.get(position);
        const length = item.end - item.offset;
        if (
            frame?.transparent ||
            item.kind === "offsets" ||
            item.kind === "locator"
        ) {
            excluded += length;
            return;
        }
        const end = item.end - origin - excluded;
        let reached = 0;
        let missing = 0;
        for (
            let edge = (Math.floor(before / span) + 1) * span;
            edge <= end;
            edge += span
        ) {
            const due = lastOrdinary !== undefined && position < lastOrdinary;
            const expected = transparent.get(position + 1 + reached);
            reached++;
            if (!due) continue;
            const record =
                expected?.frameType === PARITY &&
                expected.transparent &&
                "frame" in expected.envelope
                    ? readParityRecord(expected.envelope.frame.content)
                    : undefined;
            const holds =
                record !== undefined &&
                record.end === BigInt(edge) &&
                record.first === BigInt(edge - span) &&
                !damaged.has(position + reached);
            if (!holds) missing++;
        }
        before = end;
        if (missing > 0) {
            out.push({ check: 2n, position, count: BigInt(missing) });
        }
    });
    return out;
}
