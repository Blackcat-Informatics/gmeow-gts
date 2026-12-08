// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * The metered L1 run and the unbudgeted limited run (L1 8.3, 8.6).
 *
 * `labelBudgeted` is the reference path of a read: it makes every debit of the schedule
 * of L1 8.6, in the order of the passes, before the operation that the debit measures. It
 * runs the search-free pass of each top component first and the walk second. A debit that
 * its credit cannot cover throws `BudgetExhausted` (from `WorkBudget.debit`) and no result
 * is returned.
 *
 * `label` computes the result under a limit `L` and throws `LabellingLimitRefused` when
 * the walk exceeds `max(L, A)`; it makes no debit.
 */

import { type WorkBudget, UINT_MAX } from "./v2_budget.js";
import {
    type Bytes,
    type LabellingInput,
    type PositionedSequence,
    NO_POSITIONS,
    blocks,
    rounds,
} from "./v2_labelling.js";
import {
    type CanonicalNode,
    type ComponentCertificate,
    type Diagnostic,
    Search,
    canonicalMap,
    certifiedComponent,
    compareDiagnostics,
    lineNodesOf,
    type ComponentDimensions,
    measureComponent,
    orderComponents,
    prepareInput,
} from "./v2_labelling_search.js";
import {
    type Meter,
    type RefinedComponent,
    components,
    incidencesOf,
    refineComponent,
} from "./v2_labelling_refine.js";
import {
    ComponentWalk,
    SearchFreePass,
    WalkBudget,
    walk,
} from "./v2_labelling_walk.js";

/**
 * The meter of one L1 run: each debit is charged to the labelling credit of a read at the
 * stage tag of the run (L1 8.6). The debits of the run are kept so that a pass can replay
 * them.
 */
export class LabellingMeter implements Meter {
    readonly budget: WorkBudget;
    readonly stage: bigint;
    readonly entries: Array<readonly [string, number]> = [];

    constructor(budget: WorkBudget, stage: bigint) {
        this.budget = budget;
        this.stage = stage;
    }

    /**
     * Debits `units` of the labelling credit before the operation that they measure.
     *
     * @throws BudgetExhausted when the credit cannot cover `units`.
     * @throws ReadCancelled when the caller's signal is observed first.
     */
    debit(item: string, units: number): void {
        this.budget.debit("labelling", this.stage, BigInt(units));
        if (units !== 0) {
            this.entries.push([item, units]);
        }
    }

    /** Debits the entries of an earlier run of the same input, in order. */
    replay(entries: ReadonlyArray<readonly [string, number]>): void {
        for (const [item, units] of entries) {
            this.debit(item, units);
        }
    }
}

/** Forwards each debit to a meter and keeps it, so that a pass can repeat it. */
class Tee implements Meter {
    readonly entries: Array<readonly [string, number]> = [];
    readonly #meter: Meter;

    constructor(meter: Meter) {
        this.#meter = meter;
    }

    debit(item: string, units: number): void {
        this.#meter.debit(item, units);
        if (units !== 0) {
            this.entries.push([item, units]);
        }
    }
}

/** The result of an L1 run: the canonical labels, the positioned sequence and the diagnostics. */
export interface LabellingResult {
    readonly labels: Map<Bytes, CanonicalNode>;
    readonly sequence: PositionedSequence;
    readonly diagnostic: readonly Diagnostic[];
}

/**
 * Labels `source` and debits every charge of the schedule of L1 8.6 to `meter`.
 *
 * The walk runs with the limit `2^64 - 1`, so the refusal `limit` is never produced.
 *
 * @throws BudgetExhausted at the first debit that its credit cannot cover.
 * @throws ReadCancelled when the caller's signal is observed.
 */
export function labelBudgeted(
    source: LabellingInput,
    meter: LabellingMeter,
): LabellingResult {
    const lineNodes = lineNodesOf(source);
    const nodes = new Set<Bytes>();
    for (const held of lineNodes) {
        for (const node of held) {
            nodes.add(node);
        }
    }
    let rankUnits = 0;
    for (const name of nodes) {
        rankUnits += 1 + blocks(name.length);
    }
    meter.debit("source_id_rank", rounds(nodes.size) * rankUnits);
    let heldLines = 0;
    for (const held of lineNodes) {
        if (held.size > 0) {
            heldLines++;
        }
    }
    meter.debit("split_input", nodes.size + heldLines);

    const lineIndices = Array.from(
        { length: source.length },
        (_, index) => index,
    );
    const { byNode, byLine } = incidencesOf(source, lineIndices, NO_POSITIONS);

    // Pass 1: the search-free pass. START is debited here, once for each component.
    const passes: Array<{
        search: Search;
        dimensions: ComponentDimensions;
        diagnostic: Diagnostic[];
        fresh: ReadonlyArray<readonly [string, number]>;
    }> = [];
    const measured: Array<{
        partition: RefinedComponent;
        dimensions: ComponentDimensions;
    }> = [];
    for (const [componentNodes, componentLines] of components(byNode, byLine)) {
        let start = 0;
        for (const line of componentLines) {
            start += 1 + blocks(source.freeShape(line)[0]);
        }
        meter.debit("start", start);
        const fresh = new Tee(meter);
        const partition = refineComponent(
            source,
            componentNodes,
            componentLines,
            byNode,
            byLine,
            fresh,
        );
        const dimensions = measureComponent(source, partition, lineNodes);
        const search = new Search(source, lineNodes, partition);
        const diagnostic = new SearchFreePass(search, dimensions, meter).run();
        passes.push({ search, dimensions, diagnostic, fresh: fresh.entries });
        measured.push({ partition, dimensions });
    }

    // Pass 2: the walk. The fresh refinement of a component is debited again.
    const limitless = new WalkBudget(UINT_MAX, []);
    const completed: ComponentCertificate[] = [];
    for (const pass of passes) {
        meter.replay(pass.fresh);
        const result = new ComponentWalk(pass.search, limitless, meter).run();
        completed.push(certifiedComponent(result.call, pass.diagnostic));
    }
    // The walk gives the exact attaining count of every call, so no search runs outside
    // the metered walk (L1 8.6).
    const count = completed.length;
    meter.debit("component_order", rounds(count) * 6 * count);
    const certificates = orderComponents(completed);

    const diagnostic = certificates
        .flatMap((item) => item.diagnostic)
        .sort(compareDiagnostics);
    const labels = canonicalMap(certificates);
    let sequenceUnits = 0;
    for (let index = 0; index < source.length; index++) {
        const [length, occurrences] = source.freeShape(index);
        sequenceUnits += 1 + blocks(length + 8 * occurrences);
    }
    meter.debit(
        "canonical_line_sequence",
        (1 + rounds(source.length)) * sequenceUnits,
    );
    const sequence = source.positionedSequence(
        new Map(
            [...labels].map(([node, label]): [Bytes, number] => [
                node,
                label.position,
            ]),
        ),
    );
    return { labels, sequence, diagnostic };
}

/**
 * Labels `source` under the work limit `L` of the walk (L1 8.3) and makes no debit.
 *
 * @throws RangeError when `workLimit` is not an unsigned 64-bit integer.
 * @throws LabellingLimitRefused when the walk's total exceeds `max(workLimit, A)`.
 */
export function label(
    source: LabellingInput,
    workLimit: bigint = UINT_MAX,
): LabellingResult {
    if (workLimit < 0n || workLimit > UINT_MAX) {
        throw new RangeError(
            "labelling work limit must be an unsigned 64-bit integer",
        );
    }
    const prepared = prepareInput(source);
    const { certificates } = walk(prepared, workLimit);
    const diagnostic = certificates
        .flatMap((item) => item.diagnostic)
        .sort(compareDiagnostics);
    const labels = canonicalMap(certificates);
    const sequence = source.positionedSequence(
        new Map(
            [...labels].map(([node, item]): [Bytes, number] => [
                node,
                item.position,
            ]),
        ),
    );
    return { labels, sequence, diagnostic };
}
