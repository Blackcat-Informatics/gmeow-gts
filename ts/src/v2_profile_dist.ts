// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `dist` (PF-dist section 5): a segment that stands alone, claims the
//! canonical form and holds no frame above the per-frame minimum capacity or of a sealing type.

import type { CanonicalResult } from "./v2_read_result.js";
import type { WireSegment } from "./v2_segment.js";

/** The value `dist` of the profile table (P2 4.1). */
export const DIST_PROFILE = 1n;

/** The number of checks of the profile (PF-dist section 1). */
export const DIST_CHECKS = 5n;

/** The decoded ceiling and the stored ceiling, the minimum values of the per-frame capacities (PF-dist section 2). */
const CEILING = 1n << 26n;

const KEYS = 17n;
const SEALED = 18n;

/** A failed check of a segment: at the frame at `position`, or at the segment when it is absent. */
export interface DistViolation {
    readonly check: bigint;
    readonly position: number | undefined;
    readonly count: bigint | undefined;
}

/**
 * The failed checks `1` to `checks` of a segment, in the order of the checks (PF-dist-8). `canonical`
 * is the canonical result of the segment.
 */
export function distViolations(
    segment: WireSegment,
    checks: bigint,
    segments: number,
    canonical: CanonicalResult,
): DistViolation[] {
    const found: DistViolation[] = [];
    if (
        checks >= 1n &&
        (!canonical.claimed ||
            canonical.structure.state === "failed" ||
            canonical.labelling.state === "failed")
    ) {
        found.push({ check: 1n, position: undefined, count: undefined });
    }
    if (checks >= 2n && segments !== 1) {
        found.push({ check: 2n, position: undefined, count: BigInt(segments) });
    }
    for (const frame of segment.frames) {
        if (frame.frameType === undefined || !("frame" in frame.envelope)) {
            continue;
        }
        const envelope = frame.envelope.frame;
        const position = frame.position;
        if (checks >= 3n && envelope.decodedLength > CEILING) {
            found.push({
                check: 3n,
                position,
                count: envelope.decodedLength,
            });
        }
        if (checks >= 4n) {
            const size = [
                envelope.storedPayload.length,
                envelope.content.length,
                envelope.encodedSignaturesSize,
            ].find((length) => BigInt(length) > CEILING);
            if (size !== undefined) {
                found.push({ check: 4n, position, count: BigInt(size) });
            }
        }
        if (
            checks >= 5n &&
            (frame.frameType === KEYS || frame.frameType === SEALED)
        ) {
            found.push({ check: 5n, position, count: undefined });
        }
    }
    return found;
}
