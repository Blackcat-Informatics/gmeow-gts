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
    NO_POSITIONS,
    bitLength,
    blocks,
    compareBytes,
    fromUint8,
    need,
    toUint8,
    utf8Bytes,
} from "./v2_labelling.js";
import {
    type RefinedComponent,
    inheritComponents,
    individualize,
    refineTopComponents,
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
    readonly refinementUnits: number;
    readonly fixUnits: number;
    readonly targetSize?: number;
    readonly attaining?: number;
    readonly weight?: number;
}

/** The fixed nodes, entries and nested certificates of one call of the search (L1 6.3). */
export class Call {
    readonly fixed: readonly Bytes[];
    readonly entries: readonly Entry[];
    readonly nested: readonly Call[];
    readonly smallestSource: Bytes;
    readonly refinementUnits: number;
    readonly fixUnits: number;
    readonly targetSize: number;
    readonly attaining: number;
    readonly weight: number;

    constructor(fields: CallFields) {
        this.fixed = fields.fixed;
        this.entries = fields.entries;
        this.nested = fields.nested;
        this.smallestSource = fields.smallestSource;
        this.refinementUnits = fields.refinementUnits;
        this.fixUnits = fields.fixUnits;
        this.targetSize = fields.targetSize ?? 0;
        this.attaining = fields.attaining ?? 0;
        this.weight = fields.weight ?? 0;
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
            nodes.push(...call.fixed);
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
    type Pair = readonly [Call | null, Call | null];
    const stack: Array<{ pairs: Pair[]; index: number }> = [
        { pairs: [[left, right]], index: 0 },
    ];
    while (stack.length > 0) {
        const top = need(stack[stack.length - 1], "comparison frame");
        if (top.index >= top.pairs.length) {
            stack.pop();
            continue;
        }
        const [lhs, rhs] = need(top.pairs[top.index], "comparison pair");
        top.index++;
        if (lhs === rhs) {
            continue;
        }
        if (lhs === null) {
            return -1;
        }
        if (rhs === null) {
            return 1;
        }
        const order = comparePrefix(lhs, rhs);
        if (order !== 0) {
            return order;
        }
        if (lhs.nested.length > 0 || rhs.nested.length > 0) {
            const longest = Math.max(lhs.nested.length, rhs.nested.length);
            const pairs: Pair[] = [];
            for (let i = 0; i < longest; i++) {
                pairs.push([lhs.nested[i] ?? null, rhs.nested[i] ?? null]);
            }
            stack.push({ pairs, index: 0 });
        }
    }
    return 0;
}

/** The order of two nested calls: their certificates, then their least source identifiers. */
export function compareNested(left: Call, right: Call): number {
    const order = compareCertificates(left, right);
    if (order !== 0) {
        return order;
    }
    return compareBytes(left.smallestSource, right.smallestSource);
}

/** The least source identifier of a component. */
export function smallestSource(component: RefinedComponent): Bytes {
    let least: Bytes | null = null;
    for (const cell of component.nodeCells) {
        for (const node of cell) {
            if (least === null || node < least) {
                least = node;
            }
        }
    }
    if (least === null) {
        throw new Error("labelling invariant: a component has no node");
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
): number {
    return (
        compareFailures(left.failure, right.failure) ||
        compareBytes(left.componentSource, right.componentSource) ||
        compareBytes(left.cellSource, right.cellSource)
    );
}

/** The sizes of a top component that the schedule and the allowance use (L1 8.1, 8.6). */
export interface ComponentDimensions {
    readonly blankNodes: number;
    readonly lines: number;
    readonly vertices: number;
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
    let occurrences = 0;
    let incidences = 0;
    let weightedCharge = 0;
    for (const cell of partition.lineCells) {
        for (const index of cell) {
            const [size, count] = source.freeShape(index);
            const degree = need(lineNodes[index], "line nodes").size;
            occurrences += count;
            incidences += degree;
            weightedCharge += degree * (1 + blocks(size));
        }
    }
    const vertices = nodes + lines;
    const bits = BigInt(bitLength(vertices));
    const allowance =
        BigInt(2 * partition.startUnits) +
        BigInt(occurrences) +
        2n * BigInt(occurrences) * bits +
        BigInt(incidences) +
        BigInt(vertices) * bits +
        4n * BigInt(weightedCharge);
    return {
        blankNodes: nodes,
        lines,
        vertices,
        allowance: allowance < UINT_MAX ? allowance : UINT_MAX,
    };
}

/** The top components of an input with their dimensions and the input allowance (L1 7.10). */
export interface PreparedInput {
    readonly source: LabellingInput;
    readonly lineNodes: ReadonlyArray<ReadonlySet<Bytes>>;
    readonly components: ReadonlyArray<{
        readonly partition: RefinedComponent;
        readonly dimensions: ComponentDimensions;
    }>;
    readonly splitUnits: number;
    readonly allowance: bigint;
}

/** The blank nodes of each line of the input (the line nodes of L1 8.1 (c)). */
export function lineNodesOf(source: LabellingInput): Array<ReadonlySet<Bytes>> {
    return Array.from(
        { length: source.length },
        (_, index) => new Set(source.incidences(index, NO_POSITIONS).keys()),
    );
}

/**
 * Completes the input from its measured top components: the split of the input into
 * components and the allowance `A` (L1 7.10, 8.1 (c)).
 */
export function finishPrepared(
    source: LabellingInput,
    lineNodes: ReadonlyArray<ReadonlySet<Bytes>>,
    components: PreparedInput["components"],
): PreparedInput {
    const sizes = components.map((item) => item.dimensions.vertices);
    const largest = Math.max(0, ...sizes);
    const splitUnits = sizes.reduce((sum, size) => sum + size, 0) - largest;
    const total = components.reduce(
        (sum, item) => sum + item.dimensions.allowance,
        BigInt(splitUnits),
    );
    return {
        source,
        lineNodes,
        components,
        splitUnits,
        allowance: total < UINT_MAX ? total : UINT_MAX,
    };
}

/** Discovers the top components of the input and measures each one (L1 7.10). */
export function prepareInput(source: LabellingInput): PreparedInput {
    const lineNodes = lineNodesOf(source);
    const components = refineTopComponents(source).map((partition) => ({
        partition,
        dimensions: measureComponent(source, partition, lineNodes),
    }));
    return finishPrepared(source, lineNodes, components);
}

/** The search state of one top component: its positions, twin classes and index (L1 7.10). */
export class Search {
    readonly source: LabellingInput;
    readonly lineNodes: ReadonlyArray<ReadonlySet<Bytes>>;
    readonly top: RefinedComponent;
    readonly positions = new Map<Bytes, number>();
    readonly twinClasses = new TwinClasses();
    #twinIndex: TwinIndex | null = null;

    constructor(
        source: LabellingInput,
        lineNodes: ReadonlyArray<ReadonlySet<Bytes>>,
        top: RefinedComponent,
    ) {
        this.source = source;
        this.lineNodes = lineNodes;
        this.top = top;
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
                lines.push(...cell);
            }
            this.#twinIndex = new TwinIndex(this.source, lines, this.lineNodes);
        }
        return this.#twinIndex;
    }

    /**
     * The search-free run's failures (L1 7.10): each rule 3 call whose twin test fails
     * is recorded and its descent stopped. Its nested components are walked depth first.
     */
    firstFailures(dimensions: ComponentDimensions): Diagnostic[] {
        const failures: Diagnostic[] = [];
        const smallest = smallestSource(this.top);
        const stack: Array<Generator<RefinedComponent, void, undefined>> = [
            this.#searchFreeNested(this.top, dimensions, smallest, failures),
        ];
        while (stack.length > 0) {
            const step = need(stack[stack.length - 1], "search frame").next();
            if (step.done) {
                stack.pop();
            } else {
                stack.push(
                    this.#searchFreeNested(
                        step.value,
                        dimensions,
                        smallest,
                        failures,
                    ),
                );
            }
        }
        return failures;
    }

    *#searchFreeNested(
        component: RefinedComponent,
        dimensions: ComponentDimensions,
        smallest: Bytes,
        failures: Diagnostic[],
    ): Generator<RefinedComponent, void, undefined> {
        let current = component;
        let fixed = singletons(current);
        if (fixed.length === 0) {
            const target = [...need(current.nodeCells[0], "target cell")].sort(
                compareBytes,
            );
            if (!this.testTwins(target, true)) {
                failures.push({
                    failure: {
                        pathPosition: this.positions.size,
                        tiedCell: target.length,
                        componentNodes: dimensions.blankNodes,
                        componentLines: dimensions.lines,
                    },
                    componentSource: smallest,
                    cellSource: need(target[0], "target"),
                });
                return;
            }
            current = individualize(
                this.source,
                current,
                this.positions,
                need(target[0], "target"),
                undefined,
            );
            fixed = singletons(current);
        }
        this.enter(fixed);
        try {
            yield* inheritComponents(this.source, current, this.positions);
        } finally {
            this.leave(fixed);
        }
    }

    /**
     * Tests the pairs of a target cell against its least member. With `stopOnFailure`
     * the first failing test ends the tests; the twin classes of the passing ones join.
     */
    testTwins(target: readonly Bytes[], stopOnFailure: boolean): boolean {
        const index = this.permutationIndex();
        const first = need(target[0], "target");
        let allTwins = true;
        for (const vertex of target.slice(1)) {
            if (
                this.twinClasses.representative(first) !==
                this.twinClasses.representative(vertex)
            ) {
                const [passes] = index.test(first, vertex);
                if (passes) {
                    this.twinClasses.join(first, vertex);
                } else if (stopOnFailure) {
                    return false;
                } else {
                    allTwins = false;
                }
            }
        }
        return allTwins;
    }

    /** The nested components of a fixed component and the split of its remainder (L1 8.1 (c)). */
    nest(component: RefinedComponent): [RefinedComponent[], number] {
        const remaining = inheritComponents(
            this.source,
            component,
            this.positions,
        );
        const sizes = remaining.map(
            (child) =>
                child.nodeCells.reduce((sum, cell) => sum + cell.size, 0) +
                child.lineCells.reduce((sum, cell) => sum + cell.size, 0),
        );
        const largest = Math.max(0, ...sizes);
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
        readonly fixUnits: number;
        readonly entryLengths: number[];
        readonly remainder: number;
    } {
        const removed = new Set(fixed);
        let units = fixed.length;
        const lengths: number[] = [];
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
                    lengths.push(length + 8 * occurrences);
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
    ): { readonly entries: Entry[]; readonly units: number } {
        const removed = new Set(fixed);
        const entries: Entry[] = [];
        let units = fixed.length;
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
export function orderComponents(
    certificates: readonly ComponentCertificate[],
): ComponentCertificate[] {
    return [...certificates].sort(
        (left, right) =>
            compareBytes(left.identity, right.identity) ||
            compareBytes(left.call.smallestSource, right.call.smallestSource),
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
