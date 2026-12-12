// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The suppression step of a read by range (P7 3.9, step SUPPRESSION): the entries of the covered
//! `suppress` frames (P3 9.1), their status by P3-47, and the visibility of the rows of the answer
//! by the hiding rule (P3 9.2). A blank node of another segment, which needs the holder of a frame,
//! and the entries of kinds `blob` and `binding` are not formed by this reader; they throw
//! `notImplemented`.

import { notImplemented } from "./v2_scope.js";
import {
    Cursor,
    Dictionary,
    Malformed,
    type SparseRow,
} from "./v2_sparse_content.js";

/** The status of an entry by P3-47: dropped (an undefined id), held (an unreadable term), or kept. */
export type EntryStatus = "kept" | "dropped" | "held";

/**
 * One suppression entry (P3 9.1). `slots` are its term ids in the order of its kind: `term` one id,
 * `quad` subject, predicate, object and graph (`null` when absent), `reifier` one id, `graph` one
 * id, `reifier_binding` reifier, triple and graph, `annotation` reifier, predicate, object and graph.
 */
export interface SuppressionEntry {
    readonly kind: number;
    readonly slots: ReadonlyArray<bigint | null>;
    readonly status: EntryStatus;
}

/** A row of the answer with its frame type, for the hiding rule. */
export interface VisibilityLine {
    readonly type: number;
    readonly row: SparseRow;
}

/** A leaf of tag `1` (P3 6.3): a term id of the entry's own segment. Other leaves are refused. */
function leafId(cursor: Cursor): bigint {
    cursor.record(2);
    const tag = cursor.uint();
    if (tag === 1n) return cursor.uint();
    if (tag === 2n) {
        throw notImplemented(
            "a suppression entry that names a blank node of another segment (P3 6.3, the holder of a frame)",
        );
    }
    if (tag !== 3n) throw new Malformed("unregistered_value");
    // A triple leaf holds a leaf of tag 2 at some depth in a valid file (P3-46); one without it is
    // malformed, and one with it needs the holder of its blank node.
    cursor.record(3);
    for (let index = 0; index < 3; index++) leafId(cursor);
    throw new Malformed("forbidden_combination");
}

/** An option of P3 9.1 (`[1]` absent, `[2, x]` present), read with `read` when present. */
function optionOf<T>(cursor: Cursor, read: () => T): T | null {
    const arity = cursor.head(4);
    const tag = cursor.uint();
    if (arity === 1n && tag === 1n) return null;
    if (arity === 2n && tag === 2n) return read();
    throw new Malformed("wrong_length");
}

/** The slots of one entry of the wire record (P3 9.1), by its kind. */
function entrySlots(cursor: Cursor): {
    kind: number;
    slots: Array<bigint | null>;
} {
    cursor.record(2);
    const kind = cursor.uint();
    switch (kind) {
        case 1n:
            return { kind: 1, slots: [leafId(cursor)] };
        case 2n: {
            cursor.record(4);
            const subject = leafId(cursor);
            const predicate = leafId(cursor);
            const object = leafId(cursor);
            const graph = optionOf(cursor, () => leafId(cursor));
            return { kind: 2, slots: [subject, predicate, object, graph] };
        }
        case 3n:
            return { kind: 3, slots: [leafId(cursor)] };
        case 4n:
            return { kind: 4, slots: [leafId(cursor)] };
        case 6n: {
            cursor.record(3);
            const reifier = leafId(cursor);
            const triple = leafId(cursor);
            const graph = optionOf(cursor, () => leafId(cursor));
            return { kind: 6, slots: [reifier, triple, graph] };
        }
        case 7n: {
            cursor.record(4);
            const reifier = leafId(cursor);
            const predicate = leafId(cursor);
            const object = leafId(cursor);
            const graph = optionOf(cursor, () => leafId(cursor));
            return { kind: 7, slots: [reifier, predicate, object, graph] };
        }
        case 5n:
            throw notImplemented(
                "a suppression entry of kind blob (P3 9.2, the hiding of blob declarations)",
            );
        case 8n:
            throw notImplemented(
                "a suppression entry of kind binding (P3 9.2, the hiding of bindings)",
            );
        default:
            throw new Malformed("unregistered_value");
    }
}

/**
 * Decodes the entries of one `suppress` frame (P3 9.1, P3-46) over `dictionary`. The ids defined at
 * the frame are those below `defined` (P3-47); each entry gets its status by P3-47.
 *
 * @throws Malformed when the frame is opaque (P3-46).
 * @throws RangeError with the feature name for an entry that this reader does not form.
 */
export function decodeSuppressFrame(
    content: Uint8Array,
    payload: Uint8Array,
    dictionary: Dictionary,
    defined: bigint,
): SuppressionEntry[] {
    const head = new Cursor(content);
    head.record(1);
    const entryCount = head.uint();
    head.end();
    const body = new Cursor(payload);
    const parsed = body.list(() => entrySlots(body));
    body.end();
    if (BigInt(parsed.length) !== entryCount) {
        throw new Malformed("inconsistent_counts");
    }
    return parsed.map(({ kind, slots }) => {
        const named = slots.filter((id): id is bigint => id !== null);
        let status: EntryStatus = "kept";
        if (named.some((id) => id >= defined)) {
            status = "dropped";
        } else if (named.some((id) => dictionary.get(id)?.readable !== true)) {
            status = "held";
        }
        return { kind, slots, status };
    });
}

/** The slots of a row, in the order that the entry kinds name them (P3 9.2). */
function rowSlots(line: VisibilityLine): Array<bigint | null> {
    const { type, row } = line;
    const ids = row.ids;
    if (type === 3) return [ids[0], ids[1], row.graph];
    if (type === 5) return [row.graph];
    return [...ids, row.graph];
}

/** Whether a term of the value `key` occurs in `id`, at any depth of a triple (P3 9.2). */
function occurs(dictionary: Dictionary, id: bigint, key: string): boolean {
    const term = dictionary.get(id);
    if (term === undefined) return false;
    if (term.value === key) return true;
    return term.components.some((component) =>
        occurs(dictionary, component, key),
    );
}

/** Whether two slots hold equal values; two absent graphs are equal (P3 9.2, typed values). */
function sameSlot(
    dictionary: Dictionary,
    left: bigint | null,
    right: bigint | null,
): boolean {
    if (left === null || right === null) return left === right;
    const key = dictionary.get(left)?.value;
    return key !== undefined && key === dictionary.get(right)?.value;
}

function sameSlots(
    dictionary: Dictionary,
    left: ReadonlyArray<bigint | null>,
    right: ReadonlyArray<bigint | null>,
): boolean {
    return (
        left.length === right.length &&
        left.every((slot, index) => sameSlot(dictionary, slot, right[index]))
    );
}

/** Whether one kept entry hides a row (P3 9.2, "The hiding rule"). */
function hides(
    dictionary: Dictionary,
    entry: SuppressionEntry,
    line: VisibilityLine,
): boolean {
    const slots = rowSlots(line);
    const [first] = entry.slots;
    switch (entry.kind) {
        case 1: {
            // A term hides every line in which it occurs, the graph slot included.
            const key =
                first === null ? undefined : dictionary.get(first)?.value;
            if (key === undefined) return false;
            return slots.some(
                (slot) => slot !== null && occurs(dictionary, slot, key),
            );
        }
        case 2:
            return line.type === 2 && sameSlots(dictionary, entry.slots, slots);
        case 3:
            // A reifier hides every reifier binding and annotation line whose reifier it is.
            return (
                (line.type === 3 || line.type === 4) &&
                first !== null &&
                sameSlot(dictionary, first, line.row.ids[0])
            );
        case 4:
            // A graph hides every line whose graph slot holds it, and nothing that merely mentions it.
            return (
                first !== null &&
                line.row.graph !== null &&
                sameSlot(dictionary, first, line.row.graph)
            );
        case 6:
            return line.type === 3 && sameSlots(dictionary, entry.slots, slots);
        case 7:
            return line.type === 4 && sameSlots(dictionary, entry.slots, slots);
        default:
            return false;
    }
}

/**
 * The visibility of the rows of an answer under the suppression entries of its covered frames
 * (P7 3.9, step SUPPRESSION). It returns `visible` for every row when no entry is kept, the string
 * `value` when a kept entry or a row names a term by reference (the hiding rule cannot be applied
 * without a rebuild), and otherwise each row's visibility by the hiding rule.
 */
export function judgeVisibility(
    lines: readonly VisibilityLine[],
    entries: readonly SuppressionEntry[],
    dictionary: Dictionary,
): Array<"visible" | "hidden"> | "value" {
    const kept = entries.filter((entry) => entry.status === "kept");
    if (kept.length === 0) return lines.map(() => "visible");
    const byReference = (id: bigint | null): boolean =>
        id !== null && dictionary.get(id)?.byReference === true;
    if (
        lines.some((line) => rowSlots(line).some(byReference)) ||
        kept.some((entry) => entry.slots.some(byReference))
    ) {
        return "value";
    }
    return lines.map((line) =>
        kept.some((entry) => hides(dictionary, entry, line))
            ? "hidden"
            : "visible",
    );
}
