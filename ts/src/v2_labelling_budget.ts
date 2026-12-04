// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/** The search-free pass, limited walk and canonical result under the L1 work budget. */

import {
    resultStatistics,
    type MeasuredCertificate,
    type InputStatistics,
    type ComponentStatistics,
} from "./v2_labelling_statistics.js";
import { type WorkBudget, type LabellingStage, UINT_MAX } from "./v2_budget.js";
import {
    type Bytes,
    type LabellingInput,
    type PositionedSequence,
    NO_POSITIONS,
    blockUnits,
    compareBytes,
    need,
    type CompareSources,
    rounds,
} from "./v2_labelling.js";
import {
    type CanonicalNode,
    type Diagnostic,
    Search,
    canonicalMap,
    certifiedComponent,
    compareDiagnostics,
    smallestSource,
    finishPrepared,
    compareFailures,
    type ComponentDimensions,
    measureComponent,
    orderComponents,
} from "./v2_labelling_search.js";
import {
    type Meter,
    incidencesOf,
    refineComponent,
} from "./v2_labelling_refine.js";
import {
    ComponentWalk,
    SearchFreePass,
    WalkBudget,
} from "./v2_labelling_walk.js";

/**
 * The meter of one L1 run: each debit is charged to the labelling credit of a read at the
 * stage tag of the run (L1 8.6).
 */
export class LabellingMeter implements Meter {
    readonly budget: WorkBudget;
    readonly stage: LabellingStage;
    constructor(budget: WorkBudget, stage: LabellingMeter["stage"]) {
        if (![3n, 4n, 6n, 7n, 8n].includes(stage))
            throw new RangeError("unknown labelling stage");
        this.budget = budget;
        this.stage = stage;
    }

    /**
     * Debits `units` of the labelling credit before the operation that they measure.
     *
     * @throws BudgetExhausted when the credit cannot cover `units`.
     * @throws ReadCancelled when the caller's signal is observed first.
     */
    debit(_item: string, units: number | bigint): void {
        this.budget.debit(this.stage, BigInt(units));
    }

    /** Debits the entries of an earlier run of the same input, in order. */
    replay(entries: ReadonlyArray<readonly [string, bigint]>): void {
        for (const [item, units] of entries) {
            this.debit(item, units);
        }
    }
}

/** Forwards each debit to a meter and keeps it, so that a pass can repeat it. */
class Tee implements Meter {
    readonly entries: Array<readonly [string, bigint]> = [];
    readonly #meter: Meter;

    constructor(meter: Meter) {
        this.#meter = meter;
    }

    debit(item: string, units: number | bigint): void {
        this.#meter.debit(item, units);
        this.entries.push([item, BigInt(units)]);
    }
}

/** The result of an L1 run: the canonical labels, the positioned sequence and the diagnostics. */
export interface LabellingResult {
    readonly labels: Map<Bytes, CanonicalNode>;
    readonly sequence: PositionedSequence;
    readonly components: readonly ComponentStatistics[];
    readonly statistics: InputStatistics;
    readonly diagnostic: readonly Diagnostic[];
}

/**
 * Labels `source` and debits every charge of the schedule of L1 8.6 to `meter`.
 *
 * An honoured hostile mark supplies the separate structural walk limit.
 *
 * @throws BudgetExhausted at the first debit that its credit cannot cover.
 * @throws ReadCancelled when the caller's signal is observed.
 */
export function labelBudgeted(
    source: LabellingInput,
    meter: LabellingMeter,
    workLimit: bigint = UINT_MAX,
): LabellingResult {
    meter.budget.boundary();
    if (typeof workLimit !== "bigint" || workLimit < 0n || workLimit > UINT_MAX)
        throw new RangeError("walk limit must fit uint64");
    if (!source.length)
        return {
            labels: new Map(),
            sequence: source.positionedSequence(new Map()),
            diagnostic: [],
            ...resultStatistics([], [], 0, 0n),
        };
    const sources = source.blankSources();
    let rankUnits = 0n;
    for (const name of sources.keys())
        rankUnits += 1n + blockUnits(BigInt(name.length));
    meter.debit("source_id_rank", BigInt(rounds(sources.size)) * rankUnits);
    const orderedSources = [...sources.keys()].sort(compareBytes);
    const ranks = new Map(orderedSources.map((id, rank) => [id, rank]));
    const compareSources: CompareSources = (left, right) =>
        need(ranks.get(left), "source rank") -
        need(ranks.get(right), "source rank");
    let heldLines = 0;
    for (let index = 0; index < source.length; index++)
        if (source.freeShape(index)[1] > 0n) heldLines++;
    meter.debit("split_input", sources.size + heldLines);
    const lineNodes: Set<Bytes>[] = [];

    // Pass 1: the search-free pass. START is debited here, once for each component.
    const passes: Array<{
        search: Search;
        dimensions: ComponentDimensions;
        diagnostic: Diagnostic[];
        fresh: ReadonlyArray<readonly [string, bigint]>;
    }> = [];
    for (const [componentNodes, componentLines] of source.topComponents(
        orderedSources.map((id) => need(sources.get(id), "blank reference")),
    )) {
        let start = 0n;
        for (const line of componentLines) {
            start += 1n + blockUnits(source.freeShape(line)[0]);
        }
        meter.debit("start", start);
        const incidences = incidencesOf(source, componentLines, NO_POSITIONS);
        for (const [line, neighbours] of incidences.byLine)
            lineNodes[line] = new Set(neighbours.keys());
        const fresh = new Tee(meter);
        const partition = refineComponent(
            source,
            componentNodes,
            componentLines,
            incidences,
            fresh,
        );
        const dimensions = measureComponent(source, partition, lineNodes);
        const search = new Search(source, lineNodes, partition, compareSources);
        const diagnostic = new SearchFreePass(search, dimensions, meter).run();
        passes.push({ search, dimensions, diagnostic, fresh: fresh.entries });
    }

    // Pass 2: the walk. The fresh refinement of a component is debited again.
    const prepared = finishPrepared(passes.map((pass) => pass.dimensions));
    const failures = passes
        .flatMap((pass) => pass.diagnostic.map((d) => d.failure))
        .sort(compareFailures);
    const limit = new WalkBudget(
        workLimit > prepared.allowance ? workLimit : prepared.allowance,
        failures,
    );
    limit.charge(prepared.splitUnits);
    const completed: MeasuredCertificate[] = [];
    for (const pass of passes) {
        limit.source = smallestSource(pass.search.top, compareSources);
        limit.nodes = pass.dimensions.blankNodes;
        meter.replay(pass.fresh);
        const result = new ComponentWalk(pass.search, limit, meter).run();
        completed.push({
            ...certifiedComponent(result.call, pass.diagnostic),
            dimensions: pass.dimensions,
            startUnits: pass.search.top.startUnits,
            refinementUnits: pass.search.top.refinementUnits,
        });
    }
    // The walk gives the exact attaining count of every call, so no search runs outside
    // the metered walk (L1 8.6).
    const count = completed.length;
    meter.debit("component_order", rounds(count) * 6 * count);
    const certificates = orderComponents(completed, compareSources);

    const diagnostic = certificates
        .flatMap((item) => item.diagnostic)
        .sort((a, b) => compareDiagnostics(a, b, compareSources));
    const stats = resultStatistics(
        certificates,
        diagnostic,
        prepared.splitUnits,
        prepared.allowance,
    );
    const labels = canonicalMap(certificates);
    let sequenceUnits = 0n;
    for (let index = 0; index < source.length; index++) {
        const [length, occurrences] = source.freeShape(index);
        sequenceUnits += 1n + blockUnits(length + 8n * occurrences);
    }
    meter.debit(
        "canonical_line_sequence",
        BigInt(1 + rounds(source.length)) * sequenceUnits,
    );
    const sequence = source.positionedSequence(
        new Map(
            [...labels].map(([node, label]): [Bytes, number] => [
                node,
                label.position,
            ]),
        ),
    );
    return { labels, sequence, diagnostic, ...stats };
}
