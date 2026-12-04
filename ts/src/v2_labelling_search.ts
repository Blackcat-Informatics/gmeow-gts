// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * L1 certificates, the search state of a top component, and the canonical positions
 * (L1 6.2 to 6.5, 7.3 and 7.9). The search, its structure and the order of its calls
 * follow the reference `gts.v2._certificates` and `gts.v2._labelling_structure`.
 */

import { blake3 } from "@noble/hashes/blake3.js";
import { UINT_MAX } from "./v2_budget.js";
import {
    type Bytes,
    ByteWriter,
    LabellingInput,
    bitLength,
    blockUnits,
    compareBytes,
    type CompareSources,
    fromUint8,
    LabellingInvariantError,
    need,
    toUint8,
    utf8Bytes,
} from "./v2_labelling.js";
import {
    type RefinedComponent,
    inheritComponents,
} from "./v2_labelling_refine.js";
import { TwinClasses, TwinIndex } from "./v2_labelling_twins.js";

/** The derive-key context of a component identity (L1 7.9). */
export const COMPONENT_CONTEXT = "nested-refinement-labelling 1 component";

/** The fixed logical size of a certificate and of an entry (L1 8.6). */
export const CERTIFICATE_FIXED_SIZE = 24;
export const ENTRY_FIXED_SIZE = 8;

/** An entry `(m, line)`: the largest position of the line and its masked encoding. */
export type Entry = readonly [number, Bytes];

/** The fields of a call. */
export interface CallFields {
    readonly fixed: readonly Bytes[];
    readonly entries: readonly Entry[];
    readonly nested: readonly Call[];
    readonly smallestSource: Bytes;
    readonly refinementUnits: bigint;
    readonly fixUnits: bigint;
    readonly targetSize?: number;
    readonly attaining?: number;
    readonly weight?: bigint;
}

/** The fixed nodes, entries and nested certificates of one call of the search (L1 6.3). */
export class Call {
    readonly fixed: readonly Bytes[];
    readonly entries: readonly Entry[];
    readonly nested: readonly Call[];
    readonly smallestSource: Bytes;
    readonly refinementUnits: bigint;
    readonly fixUnits: bigint;
    readonly targetSize: number;
    readonly attaining: number;
    readonly weight: bigint;

    constructor(fields: CallFields) {
        this.fixed = fields.fixed;
        this.entries = fields.entries;
        this.nested = fields.nested;
        this.smallestSource = fields.smallestSource;
        this.refinementUnits = fields.refinementUnits;
        this.fixUnits = fields.fixUnits;
        this.targetSize = fields.targetSize ?? 0;
        this.attaining = fields.attaining ?? 0;
        this.weight = fields.weight ?? 0n;
    }

    /** The first two parts of the certificate, compared before the nested calls. */
    prefix(): [number, readonly Entry[]] {
        return [this.fixed.length, this.entries];
    }

    /** This call with the count of its rule 3 target and of its attaining children. */
    withCounts(targetSize: number, attaining: number): Call {
        return new Call({ ...this.fields(), targetSize, attaining });
    }

    /** The calls of the certificate in preorder. */
    preorder(): Call[] {
        const out: Call[] = [];
        const stack: Call[] = [this];
        while (stack.length > 0) {
            const call = need(stack.pop(), "call");
            out.push(call);
            for (let i = call.nested.length - 1; i >= 0; i--) {
                stack.push(need(call.nested[i], "nested call"));
            }
        }
        return out;
    }

    /** The nodes of the certificate in final position order. */
    orderedNodes(): Bytes[] {
        const nodes: Bytes[] = [];
        for (const call of this.preorder()) {
            for (const node of call.fixed) nodes.push(node);
        }
        return nodes;
    }

    /** The bytes of the certificate in preorder, which the identity hashes (L1 7.9). */
    certificateBytes(): Bytes {
        const writer = new ByteWriter();
        for (const call of this.preorder()) {
            writer.uint(call.fixed.length);
            writer.uint(call.entries.length);
            for (const [maximum, encoded] of call.entries) {
                writer.uint(maximum);
                writer.text(encoded);
            }
            writer.uint(call.nested.length);
        }
        return writer.toBytes();
    }

    private fields(): CallFields {
        return {
            fixed: this.fixed,
            entries: this.entries,
            nested: this.nested,
            smallestSource: this.smallestSource,
            refinementUnits: this.refinementUnits,
            fixUnits: this.fixUnits,
            targetSize: this.targetSize,
            attaining: this.attaining,
            weight: this.weight,
        };
    }
}

/** The order of two prefixes: the count of fixed nodes, then the entries (L1 6.3). */
export function comparePrefix(left: Call, right: Call): number {
    return comparePrefixParts(left.fixed.length, left.entries, right);
}

/**
 * Compares a prefix given by its fixed count and entries with the prefix of `other`,
 * as the walk does before it forms a child's call (L1 8.3 step 3 (b) (v)).
 */
export function comparePrefixParts(
    fixedCount: number,
    entries: readonly Entry[],
    other: Call,
): number {
    if (fixedCount !== other.fixed.length) {
        return fixedCount < other.fixed.length ? -1 : 1;
    }
    return compareEntries(entries, other.entries);
}

function compareEntries(
    left: readonly Entry[],
    right: readonly Entry[],
): number {
    const n = Math.min(left.length, right.length);
    for (let i = 0; i < n; i++) {
        const [lm, lb] = need(left[i], "entry");
        const [rm, rb] = need(right[i], "entry");
        if (lm !== rm) {
            return lm < rm ? -1 : 1;
        }
        const order = compareBytes(lb, rb);
        if (order !== 0) {
            return order;
        }
    }
    return Math.sign(left.length - right.length);
}

/**
 * Compares two certificates in the structural order of L1 6.3. The comparison stops at
 * the first difference, in preorder; an absent nested call is smaller than any call.
 */
export function compareCertificates(left: Call, right: Call): number {
    const prefix = comparePrefix(left, right);
    if (prefix !== 0) return prefix;
    const stack = [{ left, right, index: 0 }];
    while (stack.length) {
        const frame = stack[stack.length - 1];
        const lhs = frame.left.nested[frame.index];
        const rhs = frame.right.nested[frame.index];
        if (!lhs || !rhs) {
            if (lhs !== rhs) return lhs ? 1 : -1;
            stack.pop();
            continue;
        }
        frame.index++;
        if (lhs === rhs) continue;
        const order = comparePrefix(lhs, rhs);
        if (order !== 0) return order;
        stack.push({ left: lhs, right: rhs, index: 0 });
    }
    return 0;
}

/** The order of two nested calls: their certificates, then their least source identifiers. */
export function compareNested(
    left: Call,
    right: Call,
    compareSources: CompareSources,
): number {
    const order = compareCertificates(left, right);
    if (order !== 0) {
        return order;
    }
    return compareSources(left.smallestSource, right.smallestSource);
}

/** The least source identifier of a component. */
export function smallestSource(
    component: RefinedComponent,
    compareSources: CompareSources,
): Bytes {
    let least: Bytes | null = null;
    for (const cell of component.nodeCells) {
        for (const node of cell) {
            if (least === null || compareSources(node, least) < 0) {
                least = node;
            }
        }
    }
    if (least === null) {
        throw new LabellingInvariantError(
            "labelling invariant: a component has no node",
        );
    }
    return least;
}

/** The nodes of the singleton node cells of a component, in cell order. */
export function singletons(component: RefinedComponent): Bytes[] {
    const fixed: Bytes[] = [];
    for (const cell of component.nodeCells) {
        if (cell.size === 1) {
            fixed.push(need(cell.values().next().value, "singleton"));
        }
    }
    return fixed;
}

/** A generator of one call: it yields its nested components and receives their results. */
export type CallFrame<R> = Generator<RefinedComponent, R | null, R | null>;

/**
 * Evaluates the nested call frames of the search without recursing on the call stack. A call
 * yields each nested component and receives its result, or `null` when it did not
 * complete. A refusal or an exception closes the suspended frames (L1 6.6).
 */
export function driveCalls<R>(
    root: RefinedComponent,
    visit: (component: RefinedComponent) => CallFrame<R>,
): R | null {
    const stack: Array<CallFrame<R>> = [visit(root)];
    let nested: R | null = null;
    try {
        while (stack.length > 0) {
            const frame = need(stack[stack.length - 1], "call frame");
            const step = frame.next(nested);
            if (step.done) {
                stack.pop();
                nested = step.value;
            } else {
                stack.push(visit(step.value));
                nested = null;
            }
        }
    } finally {
        for (let i = stack.length - 1; i >= 0; i--) {
            need(stack[i], "call frame").return(null);
        }
    }
    return nested;
}

/** The first failure of the search-free run (L1 7.10): where the tests of a rule 3 call fail. */
export interface Failure {
    readonly pathPosition: number;
    readonly tiedCell: number;
    readonly componentNodes: number;
    readonly componentLines: number;
}

/** A diagnostic of the search-free run: the failure and the sources that name its call. */
export interface Diagnostic {
    readonly failure: Failure;
    readonly componentSource: Bytes;
    readonly cellSource: Bytes;
}

/** The order of two failures, field by field. */
export function compareFailures(left: Failure, right: Failure): number {
    const fields: Array<keyof Failure> = [
        "pathPosition",
        "tiedCell",
        "componentNodes",
        "componentLines",
    ];
    for (const field of fields) {
        const a = left[field];
        const b = right[field];
        if (a !== b) {
            return a < b ? -1 : 1;
        }
    }
    return 0;
}

/** The order of two diagnostics: their failures, then their sources. */
export function compareDiagnostics(
    left: Diagnostic,
    right: Diagnostic,
    compareSources: CompareSources,
): number {
    return (
        compareFailures(left.failure, right.failure) ||
        compareSources(left.componentSource, right.componentSource) ||
        compareSources(left.cellSource, right.cellSource)
    );
}

/** The sizes of a top component that the schedule and the allowance use (L1 8.1, 8.6). */
export interface ComponentDimensions {
    readonly blankNodes: number;
    readonly lines: number;
    readonly vertices: number;
    readonly labelElements: bigint;
    readonly incidences: bigint;
    readonly lineBytes: bigint;
    readonly singledOut: number;
    readonly largestCell: number | null;
    readonly allowance: bigint;
}

/** Measures a top component and computes its allowance before the search (L1 7.10). */
export function measureComponent(
    source: LabellingInput,
    partition: RefinedComponent,
    lineNodes: ReadonlyArray<ReadonlySet<Bytes>>,
): ComponentDimensions {
    const nodes = partition.nodeCells.reduce((sum, cell) => sum + cell.size, 0);
    const lines = partition.lineCells.reduce((sum, cell) => sum + cell.size, 0);
    let occurrences = 0n;
    let incidences = 0n;
    let lineBytes = 0n;
    let weightedCharge = 0n;
    for (const cell of partition.lineCells) {
        for (const index of cell) {
            const [size, count] = source.freeShape(index);
            const degree = need(lineNodes[index], "line nodes").size;
            occurrences += count;
            incidences += BigInt(degree);
            lineBytes += size;
            weightedCharge += BigInt(degree) * (1n + blockUnits(size));
        }
    }
    const vertices = nodes + lines;
    const bits = BigInt(bitLength(vertices));
    const allowance =
        2n * partition.startUnits +
        BigInt(occurrences) +
        2n * BigInt(occurrences) * bits +
        BigInt(incidences) +
        BigInt(vertices) * bits +
        4n * BigInt(weightedCharge);
    return {
        blankNodes: nodes,
        lines,
        vertices,
        labelElements: occurrences,
        incidences,
        lineBytes,
        singledOut: partition.nodeCells.filter((cell) => cell.size === 1)
            .length,
        largestCell: partition.nodeCells.reduce<number | null>(
            (largest, cell) =>
                cell.size <= 1 ? largest : Math.max(largest ?? 0, cell.size),
            null,
        ),
        allowance: allowance < UINT_MAX ? allowance : UINT_MAX,
    };
}

/** The structural SPLIT charge and saturating allowance of the whole walk. */
export function finishPrepared(components: readonly ComponentDimensions[]): {
    splitUnits: number;
    allowance: bigint;
} {
    let largest = 0,
        vertices = 0,
        allowance = 0n;
    for (const component of components) {
        largest = Math.max(largest, component.vertices);
        vertices += component.vertices;
        allowance += component.allowance;
    }
    const splitUnits = vertices - largest;
    allowance += BigInt(splitUnits);
    return {
        splitUnits,
        allowance: allowance < UINT_MAX ? allowance : UINT_MAX,
    };
}

/** The search state of one top component: its positions, twin classes and index (L1 7.10). */
export class Search {
    readonly source: LabellingInput;
    readonly lineNodes: ReadonlyArray<ReadonlySet<Bytes>>;
    readonly top: RefinedComponent;
    readonly positions = new Map<Bytes, number>();
    readonly twinClasses: TwinClasses;
    #twinIndex: TwinIndex | null = null;

    constructor(
        source: LabellingInput,
        lineNodes: ReadonlyArray<ReadonlySet<Bytes>>,
        top: RefinedComponent,
        readonly compareSources: CompareSources,
    ) {
        this.source = source;
        this.lineNodes = lineNodes;
        this.top = top;
        this.twinClasses = new TwinClasses(compareSources);
    }

    /** Gives the fixed nodes the positions that follow those already given (L1 6.2). */
    enter(fixed: readonly Bytes[]): void {
        const start = this.positions.size;
        fixed.forEach((node, index) => {
            this.positions.set(node, start + index);
        });
    }

    /** Removes the positions of the fixed nodes that `enter` gave. */
    leave(fixed: readonly Bytes[]): void {
        for (const node of fixed) {
            this.positions.delete(node);
        }
    }

    /** The twin index of the top component, built on first use. */
    permutationIndex(): TwinIndex {
        if (this.#twinIndex === null) {
            const lines: number[] = [];
            for (const cell of this.top.lineCells) {
                for (const index of cell) lines.push(index);
            }
            this.#twinIndex = new TwinIndex(this.source, lines, this.lineNodes);
        }
        return this.#twinIndex;
    }

    /** The nested components of a fixed component and the split of its remainder (L1 8.1 (c)). */
    nest(component: RefinedComponent): [RefinedComponent[], number] {
        const remaining = inheritComponents(
            this.source,
            component,
            this.positions,
            this.compareSources,
        );
        const sizes = remaining.map(
            (child) =>
                child.nodeCells.reduce((sum, cell) => sum + cell.size, 0) +
                child.lineCells.reduce((sum, cell) => sum + cell.size, 0),
        );
        const largest = sizes.reduce((max, size) => Math.max(max, size), 0);
        return [
            remaining,
            sizes.reduce((sum, size) => sum + size, 0) - largest,
        ];
    }

    /**
     * The sizes of a fixing, from the partition alone, before its entries are formed:
     * the FIX-SUM units without the split, the lengths of the entries and the free
     * remainder (L1 8.6, items 5 and 6). The call must stand inside `enter(fixed)`.
     */
    plan(
        component: RefinedComponent,
        fixed: readonly Bytes[],
    ): {
        readonly fixUnits: bigint;
        readonly entryLengths: bigint[];
        readonly remainder: number;
    } {
        const removed = new Set(fixed);
        let units = BigInt(fixed.length);
        const lengths: bigint[] = [];
        for (const cell of component.lineCells) {
            for (const index of cell) {
                const nodes = need(this.lineNodes[index], "line nodes");
                for (const node of nodes) {
                    if (removed.has(node)) {
                        units++;
                    }
                }
                if (this.#known(nodes)) {
                    const [length, occurrences] = this.source.freeShape(index);
                    lengths.push(length + 8n * occurrences);
                    units++;
                }
            }
        }
        const free =
            component.nodeCells.reduce((sum, cell) => sum + cell.size, 0) -
            fixed.length;
        const lines =
            component.lineCells.reduce((sum, cell) => sum + cell.size, 0) -
            lengths.length;
        return {
            fixUnits: units,
            entryLengths: lengths,
            remainder: free !== 0 ? free + lines : 0,
        };
    }

    /**
     * The entries of a fixing and its FIX units (L1 6.3 item 2, 8.1 (c) and (d)). The
     * call must stand inside `enter(fixed)`.
     */
    entries(
        component: RefinedComponent,
        fixed: readonly Bytes[],
    ): { readonly entries: Entry[]; readonly units: bigint } {
        const removed = new Set(fixed);
        const entries: Entry[] = [];
        let units = BigInt(fixed.length);
        for (const cell of component.lineCells) {
            for (const index of cell) {
                const nodes = need(this.lineNodes[index], "line nodes");
                for (const node of nodes) {
                    if (removed.has(node)) {
                        units++;
                    }
                }
                if (this.#known(nodes)) {
                    let maximum = -1;
                    for (const node of nodes) {
                        maximum = Math.max(
                            maximum,
                            need(this.positions.get(node), "position"),
                        );
                    }
                    entries.push([
                        maximum,
                        this.source.mask(index, this.positions),
                    ]);
                    units++;
                }
            }
        }
        entries.sort(compareEntry);
        return { entries, units };
    }

    #known(nodes: ReadonlySet<Bytes>): boolean {
        for (const node of nodes) {
            if (!this.positions.has(node)) {
                return false;
            }
        }
        return true;
    }
}

function compareEntry(left: Entry, right: Entry): number {
    if (left[0] !== right[0]) {
        return left[0] < right[0] ? -1 : 1;
    }
    return compareBytes(left[1], right[1]);
}

/** A component identity with the call that certifies it (L1 7.9). */
export interface ComponentCertificate {
    readonly identity: Bytes;
    readonly call: Call;
    readonly diagnostic: readonly Diagnostic[];
}

/** The identity of a component from its certificate: a 32-byte derive-key digest. */
export function certifiedComponent(
    call: Call,
    diagnostic: readonly Diagnostic[],
): ComponentCertificate {
    const digest = blake3(toUint8(call.certificateBytes()), {
        context: toUint8(utf8Bytes(COMPONENT_CONTEXT)),
    });
    return { identity: fromUint8(digest), call, diagnostic };
}

/** The top components in the order of their identities, then of their least sources (L1 7.9). */
export function orderComponents<T extends ComponentCertificate>(
    certificates: readonly T[],
    compareSources: CompareSources,
): T[] {
    return [...certificates].sort(
        (left, right) =>
            compareBytes(left.identity, right.identity) ||
            compareSources(left.call.smallestSource, right.call.smallestSource),
    );
}

/** The canonical position of a node and its copy within the component identity (L1 7.9). */
export interface CanonicalNode {
    readonly position: number;
    readonly component: Bytes;
    readonly localPosition: number;
    readonly copyIndex: number;
}

/** The canonical map: positions in preorder of the ordered components, copies ranked within an identity. */
export function canonicalMap(
    components: readonly ComponentCertificate[],
): Map<Bytes, CanonicalNode> {
    const nodes = new Map<Bytes, CanonicalNode>();
    let start = 0;
    while (start < components.length) {
        const identity = need(components[start], "component").identity;
        let end = start;
        while (
            end < components.length &&
            need(components[end], "component").identity === identity
        ) {
            end++;
        }
        for (let copy = start; copy < end; copy++) {
            const component = need(components[copy], "component");
            component.call.orderedNodes().forEach((node, local) => {
                nodes.set(node, {
                    position: nodes.size,
                    component: identity,
                    localPosition: local,
                    copyIndex: copy - start,
                });
            });
        }
        start = end;
    }
    return nodes;
}
