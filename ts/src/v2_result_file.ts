// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The fields of a `file_result` that the wire observations decide (P7 sections 1.2 and 1.4): the
//! framing findings that no segment holds, the `end` of the file and the number of items left out.

import { closingIndex } from "./v2_frame.js";
import { found, type StepFinding } from "./v2_result_findings.js";
import { openerOutcome } from "./v2_result_opener.js";
import type { FileEnd } from "./v2_read_result.js";
import type { WireRead, WireSegment } from "./v2_segment.js";

/** The framing findings of the file that no segment holds (P7 1.4, item 3). */
export function framingFindings(
    wire: WireRead,
    length: number,
    itemsPerRead = 0n,
): StepFinding[] {
    const spans = new Map<string, StepFinding>();
    const add = (reason: string, offset: number, end: number): void => {
        const code =
            reason === "torn_tail" ? "torn_tail" : "undelimitable_input";
        spans.set(
            `${code}:${offset}:${end}`,
            found(code, {
                offset: BigInt(offset),
                length: BigInt(end - offset),
            }),
        );
    };
    const prefix = wire.prefixFailure;
    if (prefix !== undefined && prefix.reason !== "nesting_depth") {
        add(prefix.reason, prefix.offset, prefix.offset + prefix.length);
    }
    for (const segment of wire.segments) {
        const failure = segment.framingFailure;
        if (failure !== undefined && failure.reason !== "nesting_depth") {
            add(
                failure.reason,
                failure.offset,
                failure.offset + failure.length,
            );
        }
        // A region that a parity resumption passed over is undelimitable too.
        for (const item of segment.items) {
            if (item.kind === "damaged_region") {
                add("undelimitable_input", item.offset, item.end);
            }
        }
    }
    const stop = wire.stop;
    if (stop?.kind === "framing") add(stop.reason, stop.offset, length);
    const found_ = [...spans.values()];
    if (stop?.kind === "nesting_depth") {
        // The one terminal finding of a depth refusal in the wire framing (P1 6.3a, form 1).
        found_.push(
            found("exceeds_capacity", {
                reason: "nesting_depth",
                offset: BigInt(stop.offset),
                length: 1n,
                count: 1025n,
            }),
        );
    }
    if (stop?.kind === "item_limit") {
        found_.push(
            found("exceeds_capacity", {
                reason: "item_count",
                offset: BigInt(stop.offset),
                length: BigInt(length - stop.offset),
                count: itemsPerRead + 1n,
            }),
        );
    }
    return found_;
}

/** The number of items that the read leaves out of the fold (P7 1.2, `left_out`). */
export function leftOut(
    wire: WireRead,
    opaqueFrames: readonly number[],
): bigint {
    let count = 0n;
    // The bytes before the first accepted resync item count once, as a torn tail or as a
    // damaged region that no segment holds (P1-102, P7-79).
    if (wire.prefixFailure !== undefined && wire.segments.length > 0) count++;
    wire.segments.forEach((segment, ordinal) => {
        if (openerOutcome(segment) !== "readable") {
            count += BigInt(segment.items.length - 1);
        } else {
            count += BigInt(opaqueFrames[ordinal]);
            count += BigInt(
                segment.items.filter(
                    (item) =>
                        item.kind === "malformed" ||
                        item.kind === "unknown" ||
                        item.kind === "damaged_region",
                ).length,
            );
        }
        if (segment.framingFailure?.reason === "torn_tail") count++;
    });
    if (wire.stop?.kind === "framing" && wire.stop.reason === "torn_tail") {
        count++;
    }
    return count;
}

/** The `end` of the file (P7 1.2, the list of `end`), from the last segment and the stop of the read. */
export function endOf(
    wire: WireRead,
    last: WireSegment,
    registry: bigint,
    lastValid: number | undefined,
    authenticatesCommit: boolean,
): FileEnd {
    if (
        wire.stop?.kind === "item_limit" ||
        wire.stop?.kind === "nesting_depth"
    ) {
        return "not_read";
    }
    if (wire.stop?.kind === "framing") {
        return wire.stop.reason === "torn_tail" ? "torn" : "undelimitable";
    }
    if (openerOutcome(last) !== "readable") return "no_commit";
    if (lastValid === undefined || lastValid === 0) return "no_commit";
    const header =
        last.opener.kind === "header"
            ? last.opener.header.registryVersion
            : last.opener.kind === "resync"
              ? last.opener.value.header.registryVersion
              : 1n;
    const version = header < registry ? header : registry;
    const after =
        last.frames.some(
            (frame) =>
                frame.position > lastValid &&
                !frame.transparent &&
                !(
                    frame.frameType !== undefined &&
                    closingIndex(frame.frameType, version)
                ),
        ) ||
        last.items
            .slice(lastValid + 1)
            .some(
                (item) =>
                    item.kind === "malformed" ||
                    item.kind === "unknown" ||
                    item.kind === "damaged_region",
            );
    if (after) return "after_commit";
    return authenticatesCommit ? "at_authenticated_commit" : "at_valid_commit";
}
