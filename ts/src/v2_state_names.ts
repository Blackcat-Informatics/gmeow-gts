// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The graph states that the commits of a file name to a reader (P3 7.2): the run of each segment and
//! the four conditions under which a commit names a state.

import { Buffer } from "node:buffer";
import type { OpaqueReason } from "./v2_read_result.js";
import type { WireSegment } from "./v2_segment.js";

const COMMIT = 14n;

/** What the reading of one segment tells of its commits. */
export interface SegmentStates {
    readonly segment: WireSegment;
    /** Whether the opener outcome is `readable` (P1 2.4). */
    readonly readable: boolean;
    /** Whether the segment is opened by a header with a lineage (P1, THE HEADER). */
    readonly lineage: boolean;
    /** Whether the opener is a resync item, which gives the segment a run of itself alone (P3 7.2). */
    readonly resync: boolean;
    /** Whether the lineage is checked (P1, CHECKED LINEAGE). */
    readonly checked: boolean;
    /** The positions of the commits that hold (P5, "The checks of a commit"). */
    readonly valid: ReadonlySet<number>;
    /** The positions of the frames that are opaque. */
    readonly opaque: ReadonlyMap<number, OpaqueReason>;
    /** The positions of the `terms` frames that hold a term left unreadable by the capacity of the reader. */
    readonly refusedValues: ReadonlySet<number>;
}

/** The run of segments and the commit that give a graph state its content (P3 7.2). */
export interface StatePrefix {
    /** The segments of the run, in file order; the last holds the commit. */
    readonly run: readonly number[];
    /** The ordinal of the segment of the commit. */
    readonly segment: number;
    /** The position of the commit in its segment. */
    readonly position: number;
}

/** What the commits of a file name to a reader. */
export interface NamedStates {
    /** For each effective identifier that a commit has, whether some commit with it names a state. */
    readonly states: Map<string, boolean>;
    /** For each identifier that names a state, the first commit that names it, in file order. */
    readonly prefixes: Map<string, StatePrefix>;
}

/**
 * For each effective identifier that a commit of the file has, whether some commit with it names a
 * state to the reader (P3 7.2, P3-62, P3-65).
 */
export function namedStates(
    segments: readonly SegmentStates[],
): Map<string, boolean> {
    return statePrefixes(segments).states;
}

/** The commits that name a state, with the run of segments and the position that give its content. */
export function statePrefixes(segments: readonly SegmentStates[]): NamedStates {
    const runs: (readonly number[] | undefined)[] = [];
    segments.forEach((one, ordinal) => {
        if (!one.readable) {
            runs.push(undefined);
        } else if (one.resync || !one.lineage) {
            runs.push([ordinal]);
        } else if (one.checked) {
            const before = runs[ordinal - 1];
            runs.push(before === undefined ? undefined : [...before, ordinal]);
        } else {
            runs.push(undefined);
        }
    });
    const states = new Map<string, boolean>();
    const prefixes = new Map<string, StatePrefix>();
    segments.forEach((one, ordinal) => {
        if (!one.readable) return;
        for (const frame of one.segment.frames) {
            const identifier = frame.link.effectiveIdentifier;
            if (frame.frameType !== COMMIT || identifier === undefined)
                continue;
            const key = Buffer.from(identifier).toString("hex");
            const run = runs[ordinal];
            let names =
                run !== undefined &&
                one.valid.has(frame.position) &&
                !one.opaque.has(frame.position);
            for (const member of names ? (run ?? []) : []) {
                const here = segments[member];
                for (const earlier of here.segment.frames) {
                    if (
                        member === ordinal &&
                        earlier.position >= frame.position
                    ) {
                        break;
                    }
                    if (
                        (!earlier.transparent &&
                            (earlier.link.state === "broken" ||
                                here.opaque.has(earlier.position))) ||
                        here.refusedValues.has(earlier.position)
                    ) {
                        names = false;
                    }
                }
            }
            states.set(key, (states.get(key) ?? false) || names);
            if (names && !prefixes.has(key)) {
                prefixes.set(key, {
                    run: run ?? [],
                    segment: ordinal,
                    position: frame.position,
                });
            }
        }
    });
    return { states, prefixes };
}
