// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The frames that a segment's fold leaves opaque and the reason of each (P7 section 1.3, FOLD;
//! P2-30): the reasons that apply to a frame are ranked by the precedence of P2 and the first stands.

import { V2InvariantError } from "./v2_invariant.js";
import type { OpaqueReason } from "./v2_read_result.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";

const PARITY = 16n;

/** The precedence of the opaque reasons (P2-30), highest first. */
const PRECEDENCE: readonly OpaqueReason[] = [
    "malformed",
    "chain_break",
    "stopped",
    "damaged",
    "unsupported_critical",
    "unknown_codec",
    "exceeds_capacity",
    "missing_key",
    "unknown_frame_type",
];

/** Whether the frame's content is available to the fold: its envelope holds, its link is not broken and its payload is verified. */
export function decodedOf(frame: WireFrame): Uint8Array | undefined {
    return "frame" in frame.envelope &&
        frame.link.state !== "broken" &&
        frame.payload.state.kind === "verified"
        ? frame.payload.state.decoded
        : undefined;
}

/** The decoded payload that is refused for depth in a frame whose part judges its content record (P1 section 6.3a). */
export function refusedOf(frame: WireFrame): Uint8Array | undefined {
    return "frame" in frame.envelope &&
        frame.link.state !== "broken" &&
        frame.payload.state.kind === "unchecked"
        ? frame.payload.state.decoded
        : undefined;
}

/** The reasons that the wire checks of a frame give for leaving it opaque. */
export function wireReasons(frame: WireFrame): Set<OpaqueReason> {
    const found = new Set<OpaqueReason>();
    if (!("frame" in frame.envelope)) found.add("malformed");
    if (frame.link.state === "broken" && !frame.transparent)
        found.add("chain_break");
    const state = frame.payload.state;
    if (state.kind === "damaged") {
        found.add("damaged");
        if (state.damage === "codec_constraint" && frame.frameType !== PARITY) {
            found.add("malformed");
        }
    } else if (state.kind === "unchecked") {
        found.add(
            state.refusal.kind === "unknown_codec"
                ? "unknown_codec"
                : "exceeds_capacity",
        );
    }
    return found;
}

/** The highest-ranked reason of a set. */
export function topReason(found: ReadonlySet<OpaqueReason>): OpaqueReason {
    const reason = PRECEDENCE.find((candidate) => found.has(candidate));
    if (reason === undefined)
        throw new V2InvariantError("an opaque frame gives a P2 reason");
    return reason;
}

/**
 * The opaque frames of a segment and their reasons, for the frames whose availability the wire
 * decides: a frame without its content is opaque. A frame whose own content check can fail is
 * judged by the content phase, which adds its reasons through `applies`.
 */
export function classifyOpaque(
    segment: WireSegment,
    applies: ReadonlyMap<number, ReadonlySet<OpaqueReason>> = new Map(),
    opaqueByContent: ReadonlySet<number> = new Set(),
): Map<number, OpaqueReason> {
    const out = new Map<number, OpaqueReason>();
    for (const frame of segment.frames) {
        const type = frame.frameType;
        if (type === PARITY && !frame.futureGeometry) continue;
        const wire = wireReasons(frame);
        const opaque =
            type === undefined ||
            type === 0n ||
            ((!("frame" in frame.envelope) || (type !== 17n && type !== 18n)) &&
                decodedOf(frame) === undefined) ||
            opaqueByContent.has(frame.position);
        if (!opaque) continue;
        const found = new Set([
            ...wire,
            ...(applies.get(frame.position) ?? []),
        ]);
        if (type === undefined || type === 0n) found.add("malformed");
        out.set(frame.position, topReason(found));
    }
    return out;
}
