// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The canonical dictionary, row frames, and `bindings` and `suppress` frames of the own fold of a
//! segment (P3 11, P7 4.3), formed with each blank node named by its stored label.

import { Buffer } from "node:buffer";
import {
    fromUint8,
    toUint8,
    type Bytes,
    type LabellingLine,
    type LabellingTerms,
} from "./v2_labelling.js";
import { NESTED_TERM_PAYLOAD } from "./v2_content.js";
import { decodeFirst, mustEncode } from "./wire.js";

const TERMS_FRAME_BYTES = 2 ** 22;
const ROWS_PER_FRAME = 2 ** 20;
const RESTART_GROUP = 64;

/** A frame of a construction: its type, content record and decoded payload. */
export interface EncodedFrame {
    readonly type: number;
    readonly content: readonly unknown[];
    readonly payload: Uint8Array;
}

/** A term of the fold in the value that the dictionary names, with the key that identifies it. */
type Node =
    | { readonly kind: "iri"; readonly key: string; readonly text: Bytes }
    | {
          readonly kind: "literal";
          readonly key: string;
          readonly lexical: Bytes;
          readonly datatype: Bytes | null;
          readonly language: Bytes | null;
          readonly direction: "ltr" | "rtl" | null;
      }
    | { readonly kind: "blank"; readonly key: string; readonly label: Bytes }
    | {
          readonly kind: "triple";
          readonly key: string;
          readonly parts: readonly [Node, Node, Node];
      };

/** A term of the canonical dictionary as the `terms` frame writes it. */
type Wire =
    | { readonly kind: 1; readonly text: Bytes }
    | {
          readonly kind: 2;
          readonly text: Bytes;
          readonly datatype?: number;
          readonly language?: Bytes;
          readonly direction: "ltr" | "rtl" | null;
      }
    | { readonly kind: 3; readonly text: Bytes }
    | { readonly kind: 4; readonly parts: readonly [number, number, number] };

type Key = readonly (number | Bytes)[];

/** The stored label of a blank term of the fold, or `undefined` for the node of a nested term. */
export function storedLabel(source: Bytes): Uint8Array | undefined {
    const decoded = decodeFirst(toUint8(source));
    if (Array.isArray(decoded) && decoded.length === 2) {
        return Uint8Array.from(decoded[1] as Uint8Array);
    }
    return undefined;
}

function compareKeys(left: Key, right: Key): number {
    for (let index = 0; index < Math.min(left.length, right.length); index++) {
        const a = left[index];
        const b = right[index];
        if (a < b) return -1;
        if (a > b) return 1;
    }
    return left.length - right.length;
}

function literalForm(node: Extract<Node, { kind: "literal" }>): number {
    if (node.language === null) return 1;
    return node.direction === null ? 2 : node.direction === "ltr" ? 3 : 4;
}

/** The own fold read as dictionary terms: the nested terms of the labelled set are triple terms again. */
export class FoldTerms {
    private readonly nodes = new Map<number, Node>();
    private readonly nested = new Map<number, readonly number[]>();

    constructor(
        private readonly terms: LabellingTerms,
        lines: readonly LabellingLine[],
    ) {
        for (const line of lines) {
            if (line.kind === 0x44 && line.payload === NESTED_TERM_PAYLOAD) {
                this.nested.set(line.terms[0], line.terms.slice(1));
            }
        }
    }

    /** Resolves the term at `ref`, which a triple term names by its components. */
    node(ref: number): Node {
        const known = this.nodes.get(ref);
        if (known !== undefined) return known;
        const term = this.terms.term(ref);
        let node: Node;
        switch (term.kind) {
            case "iri":
                node = {
                    kind: "iri",
                    key: `i|${term.value}`,
                    text: term.value,
                };
                break;
            case "literal":
                node = {
                    kind: "literal",
                    key: JSON.stringify([
                        "l",
                        term.lexical,
                        term.language === null ? term.datatype : null,
                        term.language,
                        term.direction,
                    ]),
                    lexical: term.lexical,
                    datatype: term.language === null ? term.datatype : null,
                    language: term.language,
                    direction: term.direction,
                };
                break;
            case "blank": {
                const label = storedLabel(term.source);
                if (label === undefined) {
                    const parts = this.nested.get(ref);
                    if (parts === undefined || parts.length !== 3) {
                        throw new RangeError("a nested term has no components");
                    }
                    node = this.triple(parts);
                } else {
                    node = {
                        kind: "blank",
                        key: `b|${Buffer.from(label).toString("hex")}`,
                        label: fromUint8(label),
                    };
                }
                break;
            }
            case "triple":
                node = this.triple([term.subject, term.predicate, term.object]);
                break;
        }
        this.nodes.set(ref, node);
        return node;
    }

    private triple(components: readonly number[]): Node {
        const parts = components.map((part) => this.node(part)) as [
            Node,
            Node,
            Node,
        ];
        return {
            kind: "triple",
            key: `t|${parts.map((part) => part.key).join("|")}`,
            parts,
        };
    }
}

/** A row of the fold with its terms as nodes: the row frame type and its slots. */
interface FoldRow {
    readonly type: number;
    readonly graph: Node | null;
    readonly terms: readonly Node[];
    readonly count: bigint;
}

/** The entries of the `bindings` and `suppress` frames before the terms take their ids. */
interface FoldRecord {
    readonly suppress: boolean;
    readonly body: readonly unknown[];
    readonly terms: readonly Node[];
}

/** The canonical frames of the own fold and the facts of them that an index states. */
export interface CanonicalGraph {
    readonly frames: EncodedFrame[];
    /** The number of quad rows by canonical predicate id. */
    readonly predicates: ReadonlyMap<number, number>;
}

function idOf(ids: ReadonlyMap<string, number>, node: Node): number {
    const id = ids.get(node.key);
    if (id === undefined) throw new RangeError("a term has no canonical id");
    return id;
}

function reach(node: Node, into: Map<string, Node>): void {
    if (into.has(node.key)) return;
    into.set(node.key, node);
    if (node.kind === "triple") node.parts.forEach((part) => reach(part, into));
}

function text(bytes: Bytes): Buffer {
    return Buffer.from(bytes, "latin1");
}

function front(texts: readonly Bytes[]): [number[], number[], Uint8Array] {
    const prefixes: number[] = [];
    const lengths: number[] = [];
    const suffixes: Uint8Array[] = [];
    let previous: Uint8Array = Buffer.alloc(0);
    texts.forEach((value, index) => {
        const bytes = text(value);
        let prefix = 0;
        if (index % RESTART_GROUP !== 0) {
            const limit = Math.min(bytes.length, previous.length);
            while (prefix < limit && previous[prefix] === bytes[prefix]) {
                prefix++;
            }
        }
        prefixes.push(prefix);
        lengths.push(bytes.length - prefix);
        suffixes.push(bytes.subarray(prefix));
        previous = bytes;
    });
    return [prefixes, lengths, Buffer.concat(suffixes)];
}

function runsOf<T>(values: readonly T[]): [T, number][] {
    const runs: [T, number][] = [];
    for (const value of values) {
        const last = runs.at(-1);
        if (last !== undefined && last[0] === value) last[1]++;
        else runs.push([value, 1]);
    }
    return runs;
}

function termsFrame(terms: readonly Wire[], base: number): EncodedFrame {
    const languages = new Map<string, number>();
    const kinds = runsOf(terms.map((term) => term.kind));
    const blocks: unknown[] = [];
    let at = 0;
    for (const [kind, count] of kinds) {
        const run = terms.slice(at, at + count);
        at += count;
        if (kind === 3) {
            blocks.push([
                3,
                run.map((term) => text((term as { text: Bytes }).text)),
            ]);
        } else if (kind === 4) {
            const triples = run.map(
                (term) => (term as Extract<Wire, { kind: 4 }>).parts,
            );
            blocks.push([
                4,
                triples.map((part) => part[0]),
                triples.map((part) => part[1]),
                triples.map((part) => part[2]),
            ]);
        } else if (kind === 1) {
            blocks.push([
                1,
                ...front(run.map((term) => (term as { text: Bytes }).text)),
            ]);
        } else {
            const literals = run as Extract<Wire, { kind: 2 }>[];
            const forms: number[] = [];
            const datatypes: number[] = [];
            const indexes: number[] = [];
            for (const literal of literals) {
                if (literal.datatype !== undefined) {
                    forms.push(1);
                    datatypes.push(literal.datatype);
                    continue;
                }
                forms.push(
                    literal.direction === "ltr"
                        ? 3
                        : literal.direction === "rtl"
                          ? 4
                          : 2,
                );
                const language = text(literal.language as Bytes).toString(
                    "utf8",
                );
                let index = languages.get(language);
                if (index === undefined) {
                    index = languages.size;
                    languages.set(language, index);
                }
                indexes.push(index);
            }
            blocks.push([
                2,
                ...front(literals.map((term) => term.text)),
                forms,
                datatypes,
                indexes,
            ]);
        }
    }
    return {
        type: 1,
        content: [base, kinds, 1, RESTART_GROUP],
        payload: mustEncode([blocks, [...languages.keys()]]),
    };
}

function deltas(values: readonly number[]): number[] {
    let previous = 0;
    return values.map((value, index) => {
        const difference = index === 0 ? value : value - previous;
        previous = value;
        return difference;
    });
}

function rowFrame(
    type: number,
    rows: readonly (readonly number[])[],
): EncodedFrame {
    // A row is its graph, or -1, then its columns in the order of its key (P3 11.2).
    if (type === 5) {
        return {
            type,
            content: [rows.length],
            payload: mustEncode([deltas(rows.map((row) => row[1]))]),
        };
    }
    const graphs = runsOf(rows.map((row) => row[0])).map(([graph, count]) => [
        graph < 0 ? [1] : [2, graph],
        count,
    ]);
    const width = rows[0].length;
    const columns = Array.from({ length: width - 1 }, (_, column) =>
        rows.map((row) => row[column + 1]),
    );
    const encoded: unknown[] = [graphs];
    if (type === 2) encoded.push(runsOf(columns.shift() as number[]));
    for (const column of columns) encoded.push(deltas(column));
    return { type, content: [1, rows.length], payload: mustEncode(encoded) };
}

function arrayHead(count: number): Uint8Array {
    const head = mustEncode(count);
    head[0] |= 0x80;
    return head;
}

/** The wire form of a leaf of a record, with the next ids of `ids` for its terms. */
function leafOf(slot: unknown, ids: number[]): unknown {
    const parts = slot as unknown[];
    if (Number(parts[0]) === 1) return [1, ids.shift()];
    if (Number(parts[0]) === 2) return [2, [parts[1], parts[2]]];
    return [3, parts.slice(1).map((part) => leafOf(part, ids))];
}

function optionOf(option: unknown, ids: number[]): unknown {
    const parts = option as unknown[];
    return Number(parts[0]) === 1 ? [1] : [2, leafOf(parts[1], ids)];
}

/** The entry of a `bindings` or `suppress` frame that a record line states, with the ids of its terms. */
function entryOf(
    body: readonly unknown[],
    suppress: boolean,
    ids: number[],
): Uint8Array {
    const take = (index: number): unknown => leafOf(body[index], ids);
    if (!suppress) return mustEncode([take(0), body[1]]);
    const kind = Number(body[0]);
    switch (kind) {
        case 1:
        case 3:
        case 4:
            return mustEncode([kind, take(1)]);
        case 2:
        case 7: {
            const leaves = [take(1), take(2), take(3)];
            return mustEncode([kind, [...leaves, optionOf(body[4], ids)]]);
        }
        case 5:
            return mustEncode([5, body[1]]);
        case 6: {
            const leaves = [take(1), take(2)];
            return mustEncode([6, [...leaves, optionOf(body[3], ids)]]);
        }
        default:
            return mustEncode([8, [take(1), body[2]]]);
    }
}

/**
 * Forms the canonical dictionary and frames of the own fold: IRIs, then scalar terms by the order
 * of their keys, then triple terms by depth and components (P3 11.1); the rows by frame type and
 * key (P3 11.2); and the `bindings` and `suppress` frames (P3 11.3, 11.4).
 *
 * @throws Error when the fold holds a typed value, which this construction does not form.
 */
export function canonicalGraph(
    folded: FoldTerms,
    lines: readonly LabellingLine[],
    recordLines: ReadonlySet<LabellingLine>,
): CanonicalGraph {
    const rows: FoldRow[] = [];
    const records: FoldRecord[] = [];
    for (const line of lines) {
        const graph =
            line.graph === undefined || line.graph === null
                ? null
                : folded.node(line.graph);
        if (line.kind === 0x44) {
            if (line.payload === NESTED_TERM_PAYLOAD) continue;
            if (!recordLines.has(line)) continue;
            const [kind, body] = decodeFirst(
                toUint8(line.payload as Bytes),
            ) as [unknown, unknown[]];
            records.push({
                suppress: Number(kind) === 2,
                body,
                terms: line.terms.map((ref) => folded.node(ref)),
            });
            continue;
        }
        rows.push({
            type:
                line.kind === 0x40
                    ? 2
                    : line.kind === 0x41
                      ? 3
                      : line.kind === 0x42
                        ? 4
                        : 5,
            graph,
            terms: line.terms.map((ref) => folded.node(ref)),
            count: line.count ?? 0n,
        });
    }
    const reachable = new Map<string, Node>();
    for (const row of rows) {
        row.terms.forEach((node) => reach(node, reachable));
        if (row.graph !== null) reach(row.graph, reachable);
    }
    for (const record of records)
        record.terms.forEach((node) => reach(node, reachable));

    const names = new Set<Bytes>();
    for (const node of reachable.values()) {
        if (node.kind === "iri") names.add(node.text);
        if (node.kind === "literal" && node.datatype !== null)
            names.add(node.datatype);
    }
    const iris = [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const ids = new Map<string, number>();
    const irisById = new Map<Bytes, number>();
    const ordered: Wire[] = [];
    iris.forEach((name, id) => {
        irisById.set(name, id);
        ids.set(`i|${name}`, id);
        ordered.push({ kind: 1, text: name });
    });
    const scalars: { key: Key; node: Node; wire: Wire }[] = [];
    for (const node of reachable.values()) {
        if (node.kind === "blank") {
            scalars.push({
                key: [5, node.label],
                node,
                wire: { kind: 3, text: node.label },
            });
        } else if (node.kind === "literal") {
            const form = literalForm(node);
            const named: Bytes = node.datatype ?? node.language ?? "";
            scalars.push({
                key: [1, node.lexical, form, named],
                node,
                wire:
                    node.datatype !== null
                        ? {
                              kind: 2,
                              text: node.lexical,
                              datatype: irisById.get(node.datatype),
                              direction: null,
                          }
                        : {
                              kind: 2,
                              text: node.lexical,
                              language: node.language as Bytes,
                              direction: node.direction,
                          },
            });
        }
    }
    scalars.sort((a, b) => compareKeys(a.key, b.key));
    for (const { node, wire } of scalars) {
        ids.set(node.key, ordered.length);
        ordered.push(wire);
    }
    const depths = new Map<string, number>();
    const depthOf = (node: Node): number => {
        if (node.kind !== "triple") return 0;
        let depth = depths.get(node.key);
        if (depth === undefined) {
            depth = 1 + Math.max(...node.parts.map(depthOf));
            depths.set(node.key, depth);
        }
        return depth;
    };
    const layers = new Map<number, Extract<Node, { kind: "triple" }>[]>();
    for (const node of reachable.values()) {
        if (node.kind !== "triple") continue;
        const layer = layers.get(depthOf(node)) ?? [];
        layer.push(node);
        layers.set(depthOf(node), layer);
    }
    for (const depth of [...layers.keys()].sort((a, b) => a - b)) {
        const members = (layers.get(depth) ?? [])
            .map((node) => ({
                node,
                parts: node.parts.map((part) => idOf(ids, part)) as [
                    number,
                    number,
                    number,
                ],
            }))
            .sort((a, b) => compareKeys(a.parts, b.parts));
        for (const { node, parts } of members) {
            ids.set(node.key, ordered.length);
            ordered.push({ kind: 4, parts });
        }
    }

    const frames: EncodedFrame[] = [];
    let first = 0;
    let used = 0;
    const weight = (term: Wire): number =>
        8 + (term.kind === 4 ? 0 : text(term.text).length);
    ordered.forEach((term, index) => {
        const next = weight(term);
        if (index > first && used + next > TERMS_FRAME_BYTES) {
            frames.push(termsFrame(ordered.slice(first, index), first));
            first = index;
            used = 0;
        }
        used += next;
    });
    if (first < ordered.length)
        frames.push(termsFrame(ordered.slice(first), first));

    const predicates = new Map<number, number>();
    const keyed = rows.map((row) => {
        const slots = row.terms.map((node) => idOf(ids, node));
        const graph = row.graph === null ? -1 : idOf(ids, row.graph);
        // The key of a row: its graph then the columns of its frame type (P3 11.2).
        switch (row.type) {
            case 2:
                predicates.set(slots[1], (predicates.get(slots[1]) ?? 0) + 1);
                return { type: 2, key: [graph, slots[1], slots[2], slots[0]] };
            case 3:
                return { type: 3, key: [graph, slots[0], slots[1]] };
            case 4:
                return {
                    type: 4,
                    key: [
                        graph,
                        slots[0],
                        slots[1],
                        slots[2],
                        Number(row.count),
                    ],
                };
            default:
                return { type: 5, key: [-1, slots[0]] };
        }
    });
    keyed.sort((a, b) => a.type - b.type || compareKeys(a.key, b.key));
    for (const type of [2, 3, 4, 5]) {
        const group = keyed
            .filter((row) => row.type === type)
            .map((row) => row.key);
        for (let start = 0; start < group.length; start += ROWS_PER_FRAME) {
            frames.push(
                rowFrame(type, group.slice(start, start + ROWS_PER_FRAME)),
            );
        }
    }

    for (const suppress of [false, true]) {
        const entries = new Map<string, Uint8Array>();
        for (const record of records.filter(
            (item) => item.suppress === suppress,
        )) {
            const slots = record.terms.map((node) => idOf(ids, node));
            const entry = entryOf(record.body, suppress, slots);
            entries.set(Buffer.from(entry).toString("hex"), entry);
        }
        const sorted = [...entries.values()].sort(Buffer.compare);
        for (let start = 0; start < sorted.length; start += ROWS_PER_FRAME) {
            const batch = sorted.slice(start, start + ROWS_PER_FRAME);
            frames.push({
                type: suppress ? 7 : 6,
                content: [batch.length],
                payload: Buffer.concat([arrayHead(batch.length), ...batch]),
            });
        }
    }
    return { frames, predicates };
}
