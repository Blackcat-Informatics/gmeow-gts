// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * L1 incidence components and ordered colour refinement (L1 sections 4 and 5), with
 * the REFINE and SPLIT debits of the work budget (L1 8.6, items 3 and 4).
 *
 * Every function that takes a `Meter` makes each debit before the work it measures.
 * The order of the refinement queue is that of the reference: the least pair of
 * (side, colour) is popped first, so the sequence of debits is a function of the input.
 */

import {
    type Bytes,
    type Lookup,
    LabellingInput,
    blocks,
    compareBytes,
    type CompareSources,
    LabellingInvariantError,
    need,
    rounds,
} from "./v2_labelling.js";

/** The debits of one labelling pass: each is made before the work it measures. */
export interface Meter {
    debit(item: string, units: number | bigint): void;
}

/** The label of an incidence: the occurrence numbers of a vertex in one line or node. */
export type Label = readonly number[];

/** The key of a vertex in a split: its sorted labels to the splitter (L1 5.3). */
export type Key = readonly Label[];

/** The stable cells of one top component, with the units of its fresh start. */
export interface RefinedComponent {
    readonly nodeCells: ReadonlyArray<ReadonlySet<Bytes>>;
    readonly lineCells: ReadonlyArray<ReadonlySet<number>>;
    readonly incidences: Incidences;
    readonly startUnits: bigint;
    readonly refinementUnits: bigint;
}

/** A node's incidence to each line, or a line's incidence to each node. */
export type ByNode = Map<Bytes, Map<number, Label>>;
export type ByLine = Map<number, Map<Bytes, Label>>;

interface Incidences {
    byNode: ByNode;
    byLine: ByLine;
    nodeUnits: Map<Bytes, bigint>;
    lineUnits: Map<number, bigint>;
}

/** Lexicographic order of two labels (a shorter prefix is smaller). */
export function compareLabels(left: Label, right: Label): number {
    const n = Math.min(left.length, right.length);
    for (let i = 0; i < n; i++) {
        const a = need(left[i], "label element");
        const b = need(right[i], "label element");
        if (a !== b) {
            return a < b ? -1 : 1;
        }
    }
    return Math.sign(left.length - right.length);
}

/** Lexicographic order of two keys of labels. */
export function compareKeys(left: Key, right: Key): number {
    const n = Math.min(left.length, right.length);
    for (let i = 0; i < n; i++) {
        const order = compareLabels(
            need(left[i], "key label"),
            need(right[i], "key label"),
        );
        if (order !== 0) {
            return order;
        }
    }
    return Math.sign(left.length - right.length);
}

/** The debit of one SPLIT of a cell by its keys (L1 8.6, item 4 (a) to (c)). */
function splitDebits<V>(
    keys: Map<V, Key>,
    cellSize: number,
    meter: Meter,
): void {
    let labelSort = 0n;
    let allocation = 0n;
    let keySizes = 0n;
    for (const key of keys.values()) {
        let labelBlocks = 0n;
        let elements = 0n;
        for (const label of key) {
            labelBlocks += BigInt(2 + label.length);
            elements += BigInt(label.length);
        }
        labelSort += BigInt(rounds(key.length)) * labelBlocks;
        const size = BigInt(2 + key.length) + elements;
        allocation += size;
        keySizes += size;
    }
    const bucket = keys.size < cellSize ? 1 : 0;
    allocation += BigInt(2 * bucket);
    keySizes += BigInt(2 * bucket);
    meter.debit("label_sort", labelSort);
    meter.debit("allocation_keys", allocation);
    meter.debit("key_sort", BigInt(rounds(keys.size + bucket)) * keySizes);
}

/** The cells of one partition with their colours (L1 5.1). */
class Partition<V> {
    readonly cells = new Map<number, Set<V>>();
    readonly colours = new Map<V, number>();

    constructor(groups: Iterable<ReadonlySet<V>>) {
        let colour = 0;
        for (const group of groups) {
            const cell = new Set(group);
            this.cells.set(colour, cell);
            for (const vertex of cell) {
                this.colours.set(vertex, colour);
            }
            colour += cell.size;
        }
    }

    colourOf(vertex: V): number {
        return need(this.colours.get(vertex), "vertex colour");
    }

    cell(colour: number): Set<V> {
        return need(this.cells.get(colour), `cell ${colour}`);
    }

    /**
     * Splits the cell `colour` by the keys of some of its vertices. The untouched
     * vertices form one bucket with the empty key. Returns the fragments as
     * `[colour, size]` in the order of their keys, or none when the cell is not split.
     */
    split(colour: number, keys: Map<V, Key>): Array<[number, number]> {
        const source = this.cell(colour);
        const groups = new Map<string, { key: Key; members: Set<V> }>();
        for (const [vertex, key] of keys) {
            const id = JSON.stringify(key);
            let group = groups.get(id);
            if (group === undefined) {
                group = { key, members: new Set<V>() };
                groups.set(id, group);
            }
            group.members.add(vertex);
        }
        if (groups.size === 1 && keys.size === source.size) {
            return [];
        }
        if (keys.size < source.size) {
            for (const vertex of keys.keys()) {
                source.delete(vertex);
            }
            groups.set(JSON.stringify([]), { key: [], members: source });
        }
        const ordered = [...groups.values()].sort((a, b) =>
            compareKeys(a.key, b.key),
        );
        const fragments: Array<[number, number]> = [];
        const original = colour;
        for (const { members } of ordered) {
            this.cells.set(colour, members);
            if (colour !== original) {
                for (const vertex of members) {
                    this.colours.set(vertex, colour);
                }
            }
            fragments.push([colour, members.size]);
            colour += members.size;
        }
        return fragments;
    }

    ordered(): Array<ReadonlySet<V>> {
        return [...this.cells.keys()]
            .sort((a, b) => a - b)
            .map((colour) => new Set(this.cell(colour)));
    }
}

/** A minimal binary min-heap of numbers. Its items are distinct, so pops are ordered. */
export class MinHeap {
    readonly #items: number[] = [];

    get size(): number {
        return this.#items.length;
    }

    minimum(): number {
        return need(this.#items[0], "heap top");
    }

    push(value: number): void {
        const items = this.#items;
        items.push(value);
        let index = items.length - 1;
        while (index > 0) {
            const parent = Math.floor((index - 1) / 2);
            if (need(items[parent], "heap") <= need(items[index], "heap")) {
                break;
            }
            [items[parent], items[index]] = [
                need(items[index], "heap"),
                need(items[parent], "heap"),
            ];
            index = parent;
        }
    }

    pop(): number {
        const items = this.#items;
        const top = need(items[0], "heap top");
        const last = need(items.pop(), "heap tail");
        if (items.length > 0) {
            items[0] = last;
            let index = 0;
            for (;;) {
                const left = 2 * index + 1;
                const right = left + 1;
                let smallest = index;
                if (
                    left < items.length &&
                    need(items[left], "heap") < need(items[smallest], "heap")
                ) {
                    smallest = left;
                }
                if (
                    right < items.length &&
                    need(items[right], "heap") < need(items[smallest], "heap")
                ) {
                    smallest = right;
                }
                if (smallest === index) {
                    break;
                }
                [items[index], items[smallest]] = [
                    need(items[smallest], "heap"),
                    need(items[index], "heap"),
                ];
                index = smallest;
            }
        }
        return top;
    }
}

/** The queue key of a (side, colour) pair: side 0 is a node cell, side 1 a line cell. */
const PAIR = 2 ** 32;

function pairKey(side: number, colour: number): number {
    return side * PAIR + colour;
}

/**
 * Refines the cells of the other side by one popped cell (L1 5.4 and 5.5). Returns the
 * REFINE units of the pop: one for each element of each label of the popped cell.
 */
function refineFrom<S, T>(
    vertices: ReadonlySet<S>,
    target: Partition<T>,
    incidences: ReadonlyMap<S, ReadonlyMap<T, Label>>,
    targetSide: number,
    queue: MinHeap,
    queued: Set<number>,
    meter: Meter | undefined,
): void {
    const labels = new Map<number, Map<T, Label[]>>();
    for (const vertex of vertices) {
        for (const [neighbour, label] of need(
            incidences.get(vertex),
            "incidence",
        )) {
            const colour = target.colourOf(neighbour);
            if (target.cell(colour).size > 1) {
                const byNeighbour = labels.get(colour) ?? new Map<T, Label[]>();
                const list = byNeighbour.get(neighbour) ?? [];
                list.push(label);
                byNeighbour.set(neighbour, list);
                labels.set(colour, byNeighbour);
            }
        }
    }
    for (const colour of [...labels.keys()].sort((a, b) => a - b)) {
        const touched = need(labels.get(colour), "touched vertices");
        if (meter !== undefined)
            splitDebits(touched, target.cell(colour).size, meter);
        const keys = new Map<T, Key>();
        for (const [vertex, list] of touched)
            keys.set(vertex, list.sort(compareLabels));
        const fragments = target.split(colour, keys);
        if (fragments.length === 0) {
            continue;
        }
        let omit: number | null = null;
        if (!queued.has(pairKey(targetSide, colour))) {
            // A tie leaves out the fragment of smallest colour.
            let best = need(fragments[0], "fragment");
            for (const fragment of fragments) {
                if (
                    fragment[1] > best[1] ||
                    (fragment[1] === best[1] && fragment[0] < best[0])
                ) {
                    best = fragment;
                }
            }
            omit = best[0];
        }
        for (const [newColour] of fragments) {
            const pair = pairKey(targetSide, newColour);
            if (newColour !== omit && !queued.has(pair)) {
                queued.add(pair);
                queue.push(pair);
            }
        }
    }
}

function refine(
    nodes: Partition<Bytes>,
    lines: Partition<number>,
    incidences: Incidences,
    queued0: number[],
    startUnits: bigint,
    meter: Meter | undefined,
): RefinedComponent {
    const queue = new MinHeap();
    const queued = new Set<number>();
    for (const pair of queued0) {
        if (!queued.has(pair)) {
            queued.add(pair);
            queue.push(pair);
        }
    }
    let refinementUnits = 0n;
    while (queue.size > 0) {
        const pair = queue.minimum();
        const side = Math.floor(pair / PAIR);
        const colour = pair - side * PAIR;
        let units = 0n;
        if (side === 0) {
            for (const node of nodes.cell(colour))
                units += need(incidences.nodeUnits.get(node), "node units");
        } else {
            for (const line of lines.cell(colour))
                units += need(incidences.lineUnits.get(line), "line units");
        }
        meter?.debit("refine", units);
        refinementUnits += units;
        queue.pop();
        queued.delete(pair);
        if (side === 0) {
            refineFrom(
                nodes.cell(colour),
                lines,
                incidences.byNode,
                1,
                queue,
                queued,
                meter,
            );
        } else {
            refineFrom(
                lines.cell(colour),
                nodes,
                incidences.byLine,
                0,
                queue,
                queued,
                meter,
            );
        }
    }
    return {
        incidences,
        nodeCells: nodes.ordered(),
        lineCells: lines.ordered(),
        startUnits,
        refinementUnits,
    };
}

/** The incidences of the given lines under the fixed nodes, by node and by line. */
export function incidencesOf(
    source: LabellingInput,
    lines: Iterable<number>,
    fixed: Lookup,
): Incidences {
    const nodeUnits = new Map<Bytes, bigint>();
    const lineUnits = new Map<number, bigint>();
    const byNode: ByNode = new Map();
    const byLine: ByLine = new Map();
    for (const index of lines) {
        const labels = source.incidences(index, fixed);
        byLine.set(index, labels);
        let units = 0n;
        for (const [node, label] of labels) {
            units += BigInt(label.length);
            nodeUnits.set(
                node,
                (nodeUnits.get(node) ?? 0n) + BigInt(label.length),
            );
            const perLine = byNode.get(node) ?? new Map<number, Label>();
            perLine.set(index, label);
            byNode.set(node, perLine);
        }
        lineUnits.set(index, units);
    }
    return { byNode, byLine, nodeUnits, lineUnits };
}

/**
 * The incidence components of the lines, each as its nodes and lines, in ascending
 * order of their least node.
 */
export function components(
    byNode: ByNode,
    byLine: ByLine,
    compareSources: CompareSources,
): Array<[Set<Bytes>, Set<number>]> {
    const found: Array<[Set<Bytes>, Set<number>]> = [];
    const unseen = new Set(byNode.keys());
    for (const first of [...byNode.keys()].sort(compareSources)) {
        if (!unseen.has(first)) {
            continue;
        }
        const pending = [first];
        unseen.delete(first);
        const nodes = new Set<Bytes>([first]);
        const lines = new Set<number>();
        while (pending.length > 0) {
            const node = need(pending.pop(), "pending node");
            for (const line of need(
                byNode.get(node),
                "node incidences",
            ).keys()) {
                if (lines.has(line)) {
                    continue;
                }
                lines.add(line);
                for (const neighbour of need(
                    byLine.get(line),
                    "line incidences",
                ).keys()) {
                    if (unseen.has(neighbour)) {
                        unseen.delete(neighbour);
                        pending.push(neighbour);
                        nodes.add(neighbour);
                    }
                }
            }
        }
        found.push([nodes, lines]);
    }
    return found;
}

/**
 * The fresh start of one top component (L1 5.6): its initial line partition, refined to
 * stability. REFINE and SPLIT debits go to `meter` when one is given.
 */
export function refineComponent(
    source: LabellingInput,
    componentNodes: Set<Bytes>,
    componentLines: Set<number>,
    incidences: Incidences,
    meter: Meter | undefined,
): RefinedComponent {
    const initial = new Map<Bytes, Set<number>>();
    let startUnits = 0n;
    for (const vertex of componentLines) {
        const encoded = source.mask(vertex, {
            has: () => false,
            get: () => undefined,
        });
        const group = initial.get(encoded) ?? new Set<number>();
        group.add(vertex);
        initial.set(encoded, group);
        startUnits += BigInt(1 + blocks(encoded.length));
    }
    const nodes = new Partition<Bytes>([componentNodes]);
    const lines = new Partition<number>(
        [...initial.keys()]
            .sort(compareBytes)
            .map((key) => need(initial.get(key), "group")),
    );
    const queue = [
        pairKey(0, 0),
        ...[...lines.cells.keys()].map((colour) => pairKey(1, colour)),
    ];
    return refine(nodes, lines, incidences, queue, startUnits, meter);
}

function lineVertices(component: RefinedComponent): number[] {
    const lines: number[] = [];
    for (const cell of component.lineCells) {
        for (const line of cell) lines.push(line);
    }
    return lines;
}

/**
 * Splits one node out of its stable cell and refines the result (L1 6.2, rule 3). The
 * refinement debits are made to `meter` when one is given.
 *
 * @throws Error when the vertex is not in a cell of two or more nodes.
 */
export function individualize(
    component: RefinedComponent,
    vertex: Bytes,
    meter: Meter | undefined,
): RefinedComponent {
    const nodes = new Partition<Bytes>(component.nodeCells);
    const colour = nodes.colourOf(vertex);
    const cell = nodes.cell(colour);
    if (cell.size < 2) {
        throw new LabellingInvariantError(
            "individualization requires a non-singleton node cell",
        );
    }
    const queuedColour = cell.size === 2 ? colour + 1 : colour;
    cell.delete(vertex);
    nodes.cells.set(colour, new Set([vertex]));
    nodes.cells.set(colour + 1, cell);
    for (const other of cell) {
        nodes.colours.set(other, colour + 1);
    }
    const lines = new Partition<number>(component.lineCells);
    return refine(
        nodes,
        lines,
        component.incidences,
        [pairKey(0, queuedColour)],
        0n,
        meter,
    );
}

function restrict<V>(
    vertices: Iterable<V>,
    order: Map<V, number>,
): Array<ReadonlySet<V>> {
    const groups = new Map<number, Set<V>>();
    for (const vertex of vertices) {
        const index = need(order.get(vertex), "parent cell");
        const group = groups.get(index) ?? new Set<V>();
        group.add(vertex);
        groups.set(index, group);
    }
    return [...groups.keys()]
        .sort((a, b) => a - b)
        .map((index) => need(groups.get(index), "group"));
}

/**
 * The free components that remain below a fixed call, restricted to the stable cells
 * of the parent (L1 6.4). They are the nested components of the call, in the order of
 * their least node. No debit is made.
 */
export function inheritComponents(
    source: LabellingInput,
    parent: RefinedComponent,
    fixed: Lookup,
    compareSources: CompareSources,
): RefinedComponent[] {
    if (
        parent.nodeCells.every((cell) => {
            for (const node of cell) if (!fixed.has(node)) return false;
            return true;
        })
    )
        return [];
    const incidences = incidencesOf(source, lineVertices(parent), fixed);
    const { byNode, byLine } = incidences;
    const nodeOrder = new Map<Bytes, number>();
    parent.nodeCells.forEach((cell, index) => {
        for (const node of cell) {
            nodeOrder.set(node, index);
        }
    });
    const lineOrder = new Map<number, number>();
    parent.lineCells.forEach((cell, index) => {
        for (const line of cell) {
            lineOrder.set(line, index);
        }
    });
    return components(byNode, byLine, compareSources).map(([nodes, lines]) => ({
        nodeCells: restrict(nodes, nodeOrder),
        lineCells: restrict(lines, lineOrder),
        incidences,
        startUnits: 0n,
        refinementUnits: 0n,
    }));
}
