// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * The sequential L1 walk and its refusal `limit` (L1 8.3), and the labelling debits that
 * the walk and the search-free pass share (L1 8.6, items 5, 8, 9, 11 and 12).
 *
 * The walk adds its charges to a running total `R` and ends with `limit` when `R`
 * exceeds `max(L, A)`. The schedule of the metered run passes a meter to the walk, which
 * then debits each event of the walk before it is made.
 */

import { UINT_MAX, sortRounds } from "./v2_budget.js";
import {
    type Bytes,
    LabellingRefused,
    blocks,
    compareBytes,
    need,
} from "./v2_labelling.js";
import {
    CERTIFICATE_FIXED_SIZE,
    Call,
    type ComponentCertificate,
    type Diagnostic,
    ENTRY_FIXED_SIZE,
    type Failure,
    type PreparedInput,
    Search,
    certifiedComponent,
    compareCertificates,
    compareFailures,
    compareNested,
    comparePrefixParts,
    driveCalls,
    orderComponents,
    singletons,
    smallestSource,
    type CallFrame,
    type Entry,
} from "./v2_labelling_search.js";
import {
    type Meter,
    type RefinedComponent,
    individualize,
} from "./v2_labelling_refine.js";
import { TwinClasses } from "./v2_labelling_twins.js";

type Permutation = ReadonlyMap<Bytes, Bytes>;

/** The units of one start, or of one REFINE of a call: one for each line (L1 8.1 (c)). */
export function lineUnits(search: Search, component: RefinedComponent): number {
    let units = 0;
    for (const cell of component.lineCells) {
        for (const index of cell) {
            units += 1 + blocks(search.source.freeShape(index)[0]);
        }
    }
    return units;
}

/**
 * The merge sort charge of items of the given logical sizes, `R(k) · Σ (1 + ceil(k_i / 8))`
 * (L1 8.6, THE SORT BOUND).
 */
export function sortCharge(sizes: readonly number[]): number {
    return (
        sortRounds(sizes.length) *
        sizes.reduce((sum, size) => sum + 1 + blocks(size), 0)
    );
}

/**
 * Debits the FIX-SUM and the entry sort of a fixing (L1 8.6, item 5) and returns the size
 * of the free remainder for item 6. The call must stand inside `enter(fixed)`.
 */
export function debitFixing(
    search: Search,
    meter: Meter,
    component: RefinedComponent,
    fixed: readonly Bytes[],
): number {
    const plan = search.plan(component, fixed);
    const entryUnits = plan.entryLengths.reduce(
        (sum, length) => sum + 1 + blocks(length),
        0,
    );
    meter.debit("fix_sum", plan.fixUnits + entryUnits);
    meter.debit(
        "sort_entries",
        sortCharge(
            plan.entryLengths.map((length) => ENTRY_FIXED_SIZE + length),
        ),
    );
    return plan.remainder;
}

/**
 * Debits the completion of a call or of a child (L1 8.6, items 8, 9 and 11) and returns
 * its certificate size: the sort of the nested certificates, the check of each exchange
 * map of consecutive equal nested certificates, and the certificate itself.
 */
export function debitCompletion(
    search: Search,
    meter: Meter,
    component: RefinedComponent,
    entries: readonly Entry[],
    nested: readonly Call[],
): number {
    if (nested.length >= 2) {
        meter.debit(
            "sort_children",
            sortCharge(nested.map((call) => ENTRY_FIXED_SIZE + call.weight)),
        );
        const ordered = [...nested].sort(compareNested);
        let equal = 0;
        for (let i = 0; i + 1 < ordered.length; i++) {
            if (
                compareCertificates(
                    need(ordered[i], "nested"),
                    need(ordered[i + 1], "nested"),
                ) === 0
            ) {
                equal++;
            }
        }
        if (equal > 0) {
            meter.debit("map_check", equal * lineUnits(search, component));
        }
    }
    const weight =
        CERTIFICATE_FIXED_SIZE +
        entries.reduce(
            (sum, [, encoded]) => sum + ENTRY_FIXED_SIZE + encoded.length,
            0,
        ) +
        nested.reduce((sum, call) => sum + call.weight, 0);
    meter.debit("certificate", 1 + blocks(weight));
    return weight;
}

/** The search-free pass of one top component, debited event by event (L1 7.10, 8.6 item 12). */
export class SearchFreePass {
    readonly #search: Search;
    readonly #dimensions: {
        readonly blankNodes: number;
        readonly lines: number;
    };
    readonly #meter: Meter;
    readonly #failures: Diagnostic[] = [];

    constructor(
        search: Search,
        dimensions: { readonly blankNodes: number; readonly lines: number },
        meter: Meter,
    ) {
        this.#search = search;
        this.#dimensions = dimensions;
        this.#meter = meter;
    }

    /** Runs the pass and returns its diagnostics. */
    run(): Diagnostic[] {
        driveCalls(this.#search.top, (component) => this.#call(component));
        return this.#failures;
    }

    *#call(component: RefinedComponent): CallFrame<Call> {
        const search = this.#search;
        const smallest = smallestSource(component);
        let current = component;
        let refinementUnits = 0;
        let fixed = singletons(current);
        if (fixed.length === 0) {
            const target = [...need(current.nodeCells[0], "target cell")].sort(
                compareBytes,
            );
            if (!this.#tests(target)) {
                this.#failures.push({
                    failure: {
                        pathPosition: search.positions.size,
                        tiedCell: target.length,
                        componentNodes: this.#dimensions.blankNodes,
                        componentLines: this.#dimensions.lines,
                    },
                    componentSource: smallestSource(search.top),
                    cellSource: need(target[0], "target"),
                });
                return null;
            }
            current = individualize(
                search.source,
                current,
                search.positions,
                need(target[0], "target"),
                this.#meter,
            );
            refinementUnits = current.refinementUnits;
            fixed = singletons(current);
        }
        search.enter(fixed);
        try {
            const remainder = debitFixing(search, this.#meter, current, fixed);
            const { entries, units: fixUnits } = search.entries(current, fixed);
            if (remainder !== 0) {
                this.#meter.debit("split_remainder", remainder);
            }
            const [remaining] = search.nest(current);
            const nested: Call[] = [];
            let complete = true;
            for (const child of remaining) {
                const result = yield child;
                if (result === null) {
                    complete = false;
                } else {
                    nested.push(result);
                }
            }
            if (!complete) {
                return null;
            }
            const weight = debitCompletion(
                search,
                this.#meter,
                current,
                entries,
                nested,
            );
            nested.sort(compareNested);
            return new Call({
                fixed,
                entries,
                nested,
                smallestSource: smallest,
                refinementUnits,
                fixUnits,
                weight,
            });
        } finally {
            search.leave(fixed);
        }
    }

    /** Tests each member against the least one, debiting each test before it is made. */
    #tests(target: readonly Bytes[]): boolean {
        const search = this.#search;
        const index = search.permutationIndex();
        const first = need(target[0], "target");
        for (const vertex of target.slice(1)) {
            if (
                search.twinClasses.representative(first) ===
                search.twinClasses.representative(vertex)
            ) {
                continue;
            }
            this.#meter.debit("twin_test", index.charge(first, vertex));
            const [passes] = index.test(first, vertex);
            if (!passes) {
                return false;
            }
            search.twinClasses.join(first, vertex);
        }
        return true;
    }
}

/**
 * The limit of the walk (L1 8.3): `R` saturates at `2^64 - 1` and a charge that takes it
 * past `max(L, A)` ends the walk with `limit`. The fields are the outcome's fields.
 */
export class LabellingLimitRefused extends LabellingRefused {
    readonly brokenBy: readonly Failure[];
    readonly source: Bytes;
    readonly nodes: number;
    readonly units: bigint;

    constructor(
        brokenBy: readonly Failure[],
        source: Bytes,
        nodes: number,
        units: bigint,
    ) {
        super("limit", "units");
        this.brokenBy = brokenBy;
        this.source = source;
        this.nodes = nodes;
        this.units = units;
    }
}

/** The running total `R` of the walk, its ceiling and the outcome's fields (L1 8.3). */
export class WalkBudget {
    units = 0n;
    source: Bytes = "";
    nodes = 0;
    readonly ceiling: bigint;
    readonly brokenBy: readonly Failure[];

    constructor(ceiling: bigint, brokenBy: readonly Failure[]) {
        this.ceiling = ceiling;
        this.brokenBy = brokenBy;
    }

    /**
     * Adds a charge to `R`.
     *
     * @throws LabellingLimitRefused when `R` exceeds the ceiling after the charge.
     */
    charge(units: number): void {
        if (units === 0) {
            return;
        }
        const total = this.units + BigInt(units);
        this.units = total < UINT_MAX ? total : UINT_MAX;
        if (this.units > this.ceiling) {
            if (this.nodes <= 0 || this.brokenBy.length === 0) {
                throw new Error(
                    "labelling invariant: a limit refusal has no witness",
                );
            }
            throw new LabellingLimitRefused(
                this.brokenBy,
                this.source,
                this.nodes,
                this.units,
            );
        }
    }
}

/** The frame of a call of the walk: it yields its nested components and returns its result. */
type WalkFrame = Generator<RefinedComponent, Walked, Walked | null>;

/** The frame of a fixing of the walk: `null` when the child is stopped. */
type FixFrame = Generator<RefinedComponent, Walked | null, Walked | null>;

/** A completed call with the known maps it carries (L1 8.3, step 5). */
export interface Walked {
    readonly call: Call;
    readonly maps: readonly Permutation[];
}

/** The permutation that maps the nodes of one certificate to those of another at equal positions. */
function align(first: Call, second: Call): Map<Bytes, Bytes> {
    const left = first.orderedNodes();
    const right = second.orderedNodes();
    if (left.length !== right.length) {
        throw new Error(
            "labelling invariant: aligned certificates differ in size",
        );
    }
    const map = new Map<Bytes, Bytes>();
    left.forEach((node, index) => {
        const image = need(right[index], "aligned node");
        if (node !== image) {
            map.set(node, image);
        }
    });
    return map;
}

/** The maps carried by the nested calls: their own maps and the exchange of equal neighbours (L1 8.3 (K3)). */
function carried(nested: readonly Walked[]): Permutation[] {
    const maps: Permutation[] = [];
    for (const item of nested) {
        maps.push(...item.maps);
    }
    for (let i = 0; i + 1 < nested.length; i++) {
        const left = need(nested[i], "nested");
        const right = need(nested[i + 1], "nested");
        if (compareCertificates(left.call, right.call) === 0) {
            const exchange = align(left.call, right.call);
            const reverse = new Map<Bytes, Bytes>();
            for (const [node, image] of exchange) {
                reverse.set(image, node);
            }
            maps.push(new Map([...exchange, ...reverse]));
        }
    }
    return maps;
}

/**
 * The walk of one top component (L1 8.3). With a meter, every event is debited before it
 * is made, and the walk's own debits follow the schedule of L1 8.6.
 */
export class ComponentWalk {
    readonly #search: Search;
    readonly #budget: WalkBudget;
    readonly #meter: Meter | undefined;
    readonly #twins = new TwinClasses();

    constructor(search: Search, budget: WalkBudget, meter?: Meter) {
        this.#search = search;
        this.#budget = budget;
        this.#meter = meter;
    }

    /** Walks the top component and returns its top call. */
    run(): Walked {
        this.#budget.charge(this.#search.top.startUnits);
        this.#budget.charge(this.#search.top.refinementUnits);
        return need(
            driveCalls(this.#search.top, (component) => this.#call(component)),
            "walk result",
        );
    }

    *#call(component: RefinedComponent): WalkFrame {
        const fixed = singletons(component);
        const smallest = smallestSource(component);
        if (fixed.length > 0) {
            const result: Walked | null = yield* this.#fix(
                component,
                fixed,
                smallest,
                0,
                null,
                [],
            );
            return need(result, "fixed call");
        }
        const target = [...need(component.nodeCells[0], "target cell")].sort(
            compareBytes,
        );
        return yield* this.#branch(component, target, smallest);
    }

    *#branch(
        component: RefinedComponent,
        target: readonly Bytes[],
        smallest: Bytes,
    ): WalkFrame {
        const search = this.#search;
        const free = new Set<Bytes>();
        for (const cell of component.nodeCells) {
            for (const node of cell) {
                free.add(node);
            }
        }
        const targetNodes = new Set(target);
        const witnessLimit = Math.max(Math.floor((1 << 22) / free.size), 8);
        const witnesses: Call[] = [];
        const known: Permutation[] = [];
        const orbits = new TwinClasses();
        let best: Walked | null = null;
        // The explored children whose certificate equals the best so far.
        let tied: Bytes[] = [];
        for (const vertex of target) {
            // An orbit representative is always its least source identifier.
            if (orbits.representative(vertex) !== vertex) {
                continue;
            }
            const child = individualize(
                search.source,
                component,
                search.positions,
                vertex,
                this.#meter,
            );
            this.#budget.charge(child.refinementUnits);
            const result: Walked | null = yield* this.#fix(
                child,
                singletons(child),
                smallest,
                child.refinementUnits,
                best === null ? null : best.call,
                vertex === target[0] ? target : [],
            );
            if (result === null) {
                continue;
            }
            if (this.#meter !== undefined) {
                this.#meter.debit(
                    "search_witnesses",
                    witnesses.length * (1 + blocks(result.call.weight)),
                );
            }
            const previous = witnesses.find(
                (w) => compareCertificates(w, result.call) === 0,
            );
            if (previous !== undefined) {
                if (this.#meter !== undefined) {
                    this.#meter.debit(
                        "map_check",
                        lineUnits(search, component),
                    );
                }
                this.#addMaps(
                    [align(previous, result.call)],
                    free,
                    targetNodes,
                    orbits,
                    known,
                );
            } else if (witnesses.length < witnessLimit) {
                witnesses.push(result.call);
            }
            this.#addMaps(result.maps, free, targetNodes, orbits, known);
            this.#mergeTwins(target, orbits);
            const comparison =
                best === null
                    ? -1
                    : compareCertificates(result.call, best.call);
            if (comparison < 0) {
                best = result;
                tied = [vertex];
            } else if (comparison === 0) {
                tied.push(vertex);
            }
        }
        if (best === null) {
            throw new Error(
                "labelling invariant: a rule 3 call has no completed child",
            );
        }
        // The attaining set is the union of the orbits of the explored attaining children
        // (L1 10.1, Lemma M), so the count is exact at every size of the call.
        const roots = new Set(
            tied.map((vertex) => orbits.representative(vertex)),
        );
        const attaining = target.filter((vertex) =>
            roots.has(orbits.representative(vertex)),
        ).length;
        return {
            call: best.call.withCounts(target.length, attaining),
            maps: known,
        };
    }

    *#fix(
        component: RefinedComponent,
        fixed: readonly Bytes[],
        smallest: Bytes,
        refinementUnits: number,
        best: Call | null,
        firstTarget: readonly Bytes[],
    ): FixFrame {
        const search = this.#search;
        search.enter(fixed);
        try {
            let free = 0;
            if (this.#meter !== undefined) {
                free = debitFixing(search, this.#meter, component, fixed);
            }
            const { entries, units: fixUnits } = search.entries(
                component,
                fixed,
            );
            const entryUnits = entries.reduce(
                (sum, [, encoded]) => sum + 1 + blocks(encoded.length),
                0,
            );
            if (
                best !== null &&
                comparePrefixParts(fixed.length, entries, best) > 0
            ) {
                this.#budget.charge(fixUnits + entryUnits);
                return null;
            }
            if (this.#meter !== undefined && free !== 0) {
                this.#meter.debit("split_remainder", free);
            }
            const [remaining, splitUnits] = search.nest(component);
            this.#budget.charge(fixUnits + entryUnits + splitUnits);
            if (firstTarget.length > 0) {
                this.#testTwins(firstTarget);
            }
            const nested: Walked[] = [];
            for (const child of remaining) {
                const result = yield child;
                nested.push(need(result, "nested result"));
            }
            let weight = 0;
            if (this.#meter !== undefined) {
                weight = debitCompletion(
                    search,
                    this.#meter,
                    component,
                    entries,
                    nested.map((item) => item.call),
                );
            }
            nested.sort((a, b) => compareNested(a.call, b.call));
            const call = new Call({
                fixed,
                entries,
                nested: nested.map((item) => item.call),
                smallestSource: smallest,
                refinementUnits,
                fixUnits: fixUnits + splitUnits,
                weight,
            });
            return { call, maps: carried(nested) };
        } finally {
            search.leave(fixed);
        }
    }

    /** The twin tests of a rule 3 call with `u = v_1` (L1 8.3, step 4). */
    #testTwins(target: readonly Bytes[]): void {
        const search = this.#search;
        const index = search.permutationIndex();
        const first = need(target[0], "target");
        let units = 0;
        for (const vertex of target.slice(1)) {
            if (
                this.#twins.representative(first) ===
                this.#twins.representative(vertex)
            ) {
                continue;
            }
            this.#meter?.debit("twin_test", index.charge(first, vertex));
            const [passes, charge] = index.test(first, vertex);
            units += charge;
            if (passes) {
                this.#twins.join(first, vertex);
            }
        }
        this.#budget.charge(units);
    }

    #mergeTwins(target: readonly Bytes[], orbits: TwinClasses): void {
        const representatives = new Map<Bytes, Bytes>();
        for (const vertex of target) {
            const root = this.#twins.representative(vertex);
            const representative = representatives.get(root) ?? vertex;
            representatives.set(root, representative);
            orbits.join(representative, vertex);
        }
    }

    #addMaps(
        maps: readonly Permutation[],
        free: ReadonlySet<Bytes>,
        target: ReadonlySet<Bytes>,
        orbits: TwinClasses,
        known: Permutation[],
    ): void {
        const index = this.#search.permutationIndex();
        for (const moved of maps) {
            let inFree = true;
            for (const node of moved.keys()) {
                if (!free.has(node)) {
                    inFree = false;
                    break;
                }
            }
            if (!inFree || !index.preserves(moved)) {
                continue;
            }
            for (const [node, image] of moved) {
                if (target.has(node)) {
                    if (!target.has(image)) {
                        throw new Error(
                            "labelling invariant: a map leaves its target cell",
                        );
                    }
                    orbits.join(node, image);
                }
            }
            known.push(moved);
        }
    }
}

/** The outcome of a walk over all top components: certificates and the total `R`. */
export interface WalkOutcome {
    readonly certificates: readonly ComponentCertificate[];
    readonly units: bigint;
}

/**
 * Walks every top component in source order and returns the ordered certificates and the
 * total of the walk (L1 8.3).
 *
 * @throws LabellingLimitRefused when a charge takes `R` past `max(limit, A)`.
 */
export function walk(prepared: PreparedInput, limit: bigint): WalkOutcome {
    const searches = prepared.components.map(({ partition, dimensions }) => {
        const search = new Search(
            prepared.source,
            prepared.lineNodes,
            partition,
        );
        return {
            search,
            dimensions,
            diagnostic: search.firstFailures(dimensions),
        };
    });
    const brokenBy = searches
        .flatMap((item) => item.diagnostic.map((entry) => entry.failure))
        .sort(compareFailures);
    const ceiling = limit > prepared.allowance ? limit : prepared.allowance;
    const budget = new WalkBudget(ceiling, brokenBy);
    budget.charge(prepared.splitUnits);
    const certificates: ComponentCertificate[] = [];
    for (const { search, dimensions, diagnostic } of searches) {
        budget.source = smallestSource(search.top);
        budget.nodes = dimensions.blankNodes;
        const result = new ComponentWalk(search, budget).run();
        certificates.push(certifiedComponent(result.call, diagnostic));
    }
    return { certificates: orderComponents(certificates), units: budget.units };
}
