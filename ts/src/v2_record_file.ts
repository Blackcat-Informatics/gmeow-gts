// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The bindings and suppression entries of the fold of a file (P3 sections 6.3, 7.1 and 9): a pair
//! names the node of the first segment that holds its frame, the record line of each kept item is
//! built with the pairs resolved, the referents are resolved against the whole file, and each entry
//! is matched against the lines, bindings and declarations that it hides.

import { Buffer } from "node:buffer";
import {
    LINE_ANNOTATION,
    LINE_BINDING,
    LINE_EMPTY_GRAPH,
    LINE_QUAD,
    LINE_RECORD,
    NESTED_TERM_PAYLOAD,
    type ContentFold,
    type ValueTerms,
} from "./v2_content.js";
import { fromUint8, type LabellingLine } from "./v2_labelling.js";
import { recordOf, slotOf, unnamed, type Slot } from "./v2_record_lines.js";
import {
    referentKey,
    SUPPRESSION_KINDS,
    type WireEntry,
} from "./v2_record_wire.js";
import type { Reason } from "./v2_read_result.js";

/** What the fold of a file knows of the frames and blobs that a binding or an entry names. */
export interface FileScope {
    /** The own folds of the segments, `undefined` for a segment that does not fold (P3 5.1). */
    readonly folds: readonly (ContentFold | undefined)[];
    /** The segments that hold each frame, by effective identifier in hexadecimal, in file order (P3 6.3). */
    readonly holders: ReadonlyMap<string, readonly number[]>;
    /** The effective identifiers of the ordinary frames of the file, in hexadecimal (P3 7.1). */
    readonly frames: ReadonlySet<string>;
    /** Whether a commit with each effective identifier names a state, by identifier in hexadecimal (P3 7.2). */
    readonly states: ReadonlyMap<string, boolean>;
    /** The names of the blob set, as `algorithm:digest` in hexadecimal (P4 6). */
    readonly blobs: ReadonlySet<string>;
}

/** A finding about a binding or an entry, at the frame that holds it. */
export interface RecordFinding {
    readonly segment: number;
    readonly position: number;
    readonly code:
        "missing_dependency" | "binding_unanchored" | "suppression_unmatched";
    readonly reason: Reason | undefined;
}

interface Resolved {
    readonly segment: number;
    readonly position: number;
    readonly entry: WireEntry;
    readonly slots: readonly (Slot | null)[];
    /** The label of each slot that names a node or a term, `undefined` for an unnamed slot, `null` for an absent graph. */
    readonly labels: readonly (number | null | undefined)[];
}

/** The bindings and entries of one read, resolved for the fold of the file. */
export class FileRecords {
    private resolved: Resolved[] = [];
    /** The RDF lines that an entry hides, known once `findings` has run (P3 9.2). */
    readonly hidden = new Set<LabellingLine>();

    constructor(private readonly scope: FileScope) {}

    /** Adds the record line of each kept binding and entry, with its pairs resolved (P3 6.2, 6.3). */
    extend(values: ValueTerms, add: (line: LabellingLine) => void): void {
        this.resolved = [];
        this.scope.folds.forEach((fold, segment) => {
            if (fold === undefined) return;
            for (const frame of fold.records) {
                for (const item of frame.items) {
                    if (item.status !== "kept") continue;
                    const slots = item.entry.leaves.map((leaf) =>
                        leaf === null
                            ? null
                            : slotOf(leaf, {
                                  id: (id) =>
                                      fold.dictionary.valueOf(id, segment),
                                  pair: (held, label) =>
                                      this.pair(segment, held, label),
                              }),
                    );
                    const body = recordOf(item.entry, slots);
                    const labels = body.terms.map((term) => values.term(term));
                    const line: LabellingLine = {
                        kind: LINE_RECORD,
                        terms: labels,
                        payload: fromUint8(body.payload),
                    };
                    add(line);
                    this.resolved.push({
                        segment,
                        position: frame.position,
                        entry: item.entry,
                        slots,
                        labels: slots.map((slot) =>
                            slot === null
                                ? null
                                : slot.tag === 1
                                  ? values.term(slot.value)
                                  : undefined,
                        ),
                    });
                }
            }
        });
    }

    /** The node that a pair names for an entry of `segment`: that of the first other segment that holds the frame (P3 6.3). */
    private pair(
        segment: number,
        frame: Uint8Array,
        label: Uint8Array,
    ): { kind: "blank"; ordinal: number; label: Uint8Array } | undefined {
        const holder = (
            this.scope.holders.get(Buffer.from(frame).toString("hex")) ?? []
        ).find((ordinal) => ordinal !== segment);
        if (holder === undefined) return undefined;
        const dictionary = this.scope.folds[holder]?.dictionary;
        return dictionary?.hasBlank(label)
            ? { kind: "blank", ordinal: holder, label }
            : undefined;
    }

    /**
     * The findings of the bindings and entries against the fold of the file `union` (P3 7.1, 9.2):
     * a binding with an unnamed leaf, a referent that does not resolve, and an entry that hides
     * nothing. `union` is the fold that `extend` completed.
     */
    findings(union: ContentFold): RecordFinding[] {
        const found: RecordFinding[] = [];
        const lines = union.lines;
        const terms = union.terms.terms;
        const parts = new Map<number, readonly number[]>();
        for (const line of lines) {
            if (
                line.kind === LINE_RECORD &&
                line.payload === NESTED_TERM_PAYLOAD
            ) {
                parts.set(line.terms[0], line.terms.slice(1));
            }
        }
        const memo = new Map<string, boolean>();
        const occurs = (term: number, label: number): boolean => {
            if (term === label) return true;
            const key = `${term}/${label}`;
            const known = memo.get(key);
            if (known !== undefined) return known;
            const definition = terms[label];
            let result = false;
            if (definition?.kind === "triple") {
                result = [
                    definition.subject,
                    definition.predicate,
                    definition.object,
                ].some((part) => occurs(term, part));
            } else {
                result = (parts.get(label) ?? []).some((part) =>
                    occurs(term, part),
                );
            }
            memo.set(key, result);
            return result;
        };
        const inLine = (term: number, line: LabellingLine): boolean =>
            line.terms.some((label) => occurs(term, label)) ||
            (line.graph != null && occurs(term, line.graph));
        const rdfLines = lines.filter(
            (line) =>
                line.kind !== LINE_RECORD && line.kind <= LINE_EMPTY_GRAPH,
        );
        const bindings = this.resolved.filter((item) => item.entry.kind === 0);
        const reported = new Set<string>();
        const missing = new Set<string>();
        let last = "";
        let frameKey = "";
        for (const item of this.resolved) {
            const here = `${item.segment}/${item.position}`;
            if (here !== last) {
                last = here;
                frameKey = here;
            }
            const entry = item.entry;
            if (entry.kind === 0) {
                if (unnamed(item.slots[0] as Slot)) {
                    this.once(
                        found,
                        reported,
                        `${frameKey}/unanchored`,
                        item,
                        "binding_unanchored",
                        undefined,
                    );
                }
                this.resolveReferent(found, missing, item);
                continue;
            }
            if (this.hides(item, rdfLines, bindings, occurs, inLine)) continue;
            this.once(
                found,
                reported,
                `${frameKey}/unmatched/${entry.kind}`,
                item,
                "suppression_unmatched",
                SUPPRESSION_KINDS[entry.kind - 1],
            );
        }
        return found;
    }

    private once(
        found: RecordFinding[],
        reported: Set<string>,
        key: string,
        item: Resolved,
        code: RecordFinding["code"],
        reason: Reason | undefined,
    ): void {
        if (reported.has(key)) return;
        reported.add(key);
        found.push({
            segment: item.segment,
            position: item.position,
            code,
            reason,
        });
    }

    /** A referent that no declaration, frame or state of the file provides is `missing_dependency`, once for each referent (P3 7.1). */
    private resolveReferent(
        found: RecordFinding[],
        missing: Set<string>,
        item: Resolved,
    ): void {
        const referent = item.entry.referent!;
        const key = referentKey(referent);
        if (missing.has(key)) return;
        const digest = Buffer.from(referent.digest).toString("hex");
        let reason: Reason;
        if (referent.tag === 1) {
            if (this.scope.blobs.has(`1:${digest}`)) return;
            reason = "blob";
        } else if (referent.tag === 2) {
            if (this.scope.frames.has(digest)) return;
            reason = "frame";
        } else {
            const named = this.scope.states.get(digest);
            if (named === true) return;
            reason = named === undefined ? "state" : "state_unavailable";
        }
        missing.add(key);
        found.push({
            segment: item.segment,
            position: item.position,
            code: "missing_dependency",
            reason,
        });
    }

    /** Whether the entry hides something in the fold (P3 9.2). */
    private hides(
        item: Resolved,
        rdfLines: readonly LabellingLine[],
        bindings: readonly Resolved[],
        occurs: (term: number, label: number) => boolean,
        inLine: (term: number, line: LabellingLine) => boolean,
    ): boolean {
        const entry = item.entry;
        if (entry.kind === 5) {
            return this.scope.blobs.has(
                `1:${Buffer.from(entry.referent!.digest).toString("hex")}`,
            );
        }
        // An entry with an unnamed leaf matches nothing (P3 9.2).
        if (item.labels.some((label) => label === undefined)) return false;
        const hide = (test: (line: LabellingLine) => boolean): boolean => {
            const hit = rdfLines.filter(test);
            hit.forEach((line) => this.hidden.add(line));
            return hit.length > 0;
        };
        const at = (index: number): number => item.labels[index] as number;
        const graph = (index: number): number | null =>
            item.labels[index] as number | null;
        const same = (
            line: LabellingLine,
            wanted: readonly number[],
        ): boolean =>
            wanted.length === line.terms.length &&
            wanted.every((label, index) => line.terms[index] === label);
        switch (entry.kind) {
            case 1: {
                const hit = rdfLines.filter((line) => inLine(at(0), line));
                hit.forEach((line) => this.hidden.add(line));
                return (
                    hit.length > 0 ||
                    bindings.some(
                        (binding) =>
                            binding.labels[0] !== undefined &&
                            occurs(at(0), binding.labels[0] as number),
                    )
                );
            }
            case 2:
                return hide(
                    (line) =>
                        line.kind === LINE_QUAD &&
                        same(line, [at(0), at(1), at(2)]) &&
                        (line.graph ?? null) === graph(3),
                );
            case 3:
                return hide(
                    (line) =>
                        (line.kind === LINE_BINDING ||
                            line.kind === LINE_ANNOTATION) &&
                        line.terms[0] === at(0),
                );
            case 4:
                return hide((line) =>
                    line.kind === LINE_EMPTY_GRAPH
                        ? line.terms[0] === at(0)
                        : line.graph === at(0),
                );
            case 6:
                return hide(
                    (line) =>
                        line.kind === LINE_BINDING &&
                        same(line, [at(0), at(1)]) &&
                        (line.graph ?? null) === graph(2),
                );
            case 7:
                return hide(
                    (line) =>
                        line.kind === LINE_ANNOTATION &&
                        same(line, [at(0), at(1), at(2)]) &&
                        (line.graph ?? null) === graph(3),
                );
            default:
                return bindings.some(
                    (binding) =>
                        binding.labels[0] === at(0) &&
                        referentKey(binding.entry.referent!) ===
                            referentKey(entry.referent!),
                );
        }
    }
}
