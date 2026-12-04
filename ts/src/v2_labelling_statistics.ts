// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/** Structural statistics of the L1 result path (section 7.7). */

import { UINT_MAX } from "./v2_budget.js";
import { LabellingRefused, need } from "./v2_labelling.js";
import {
    compareCertificates,
    type Call,
    type ComponentCertificate,
    type ComponentDimensions,
    type Diagnostic,
    type Failure,
} from "./v2_labelling_search.js";

type Count = number | bigint;

/** A certificate and the sizes from the fresh refinement of its top component. */
export interface MeasuredCertificate extends ComponentCertificate {
    readonly dimensions: ComponentDimensions & {
        readonly labelElements: Count;
        readonly incidences: Count;
        readonly lineBytes: Count;
        readonly singledOut: Count;
        readonly largestCell: Count | null;
    };
    readonly startUnits: Count;
    readonly refinementUnits: Count;
}

type Work = [start: bigint, refine: bigint, fix: bigint, entries: bigint];
type Calls = [rule1: bigint, rule2: bigint, rule3: bigint];
type Chosen = [rule1: bigint, rule2: bigint];
type FactorKind = 0 | 1;
type Factor = [kind: FactorKind, value: bigint, exponent: bigint];
type Tally = [Map<bigint, bigint>, Map<bigint, bigint>];

export interface ComponentStatistics {
    readonly dimensions: {
        readonly blankNodes: bigint;
        readonly lines: bigint;
        readonly labelElements: bigint;
        readonly incidences: bigint;
        readonly lineBytes: bigint;
        readonly singledOut: bigint;
        readonly unsettled: bigint;
        readonly largestCell: bigint | null;
        readonly forest: boolean;
        readonly allowance: bigint;
    };
    readonly calls: Calls;
    readonly chosenChildren: Chosen;
    readonly targetSizes: bigint[];
    readonly attaining: bigint[];
    readonly nestings: bigint[][];
    readonly nestingDepth: bigint;
    readonly branchingDepth: bigint;
    readonly units: Work;
    readonly groupOrder: Factor[];
}

export interface InputStatistics {
    readonly topComponents: bigint;
    readonly sizeHistogram: [bigint, bigint][];
    readonly singleNodeComponents: bigint;
    readonly blankNodes: bigint;
    readonly labelElements: bigint;
    readonly incidences: bigint;
    readonly singledOut: bigint;
    readonly unsettled: bigint;
    readonly blankBearingLines: bigint;
    readonly blankBearingBytes: bigint;
    readonly calls: Calls;
    readonly chosenChildren: Chosen;
    readonly units: Work;
    readonly allowance: bigint;
    readonly topMultiplicities: bigint[];
    readonly groupOrder: Factor[];
    readonly brokenBy: Failure[];
    readonly guaranteed: boolean;
}

function exact(count: Count): bigint {
    if (typeof count === "number" && !Number.isSafeInteger(count))
        throw new RangeError(
            "labelling counts above the exact number range require bigint",
        );
    return BigInt(count);
}

function compareCounts(a: bigint, b: bigint): number {
    return a < b ? -1 : a > b ? 1 : 0;
}

function addFactor(
    tally: Tally,
    kind: FactorKind,
    value: bigint,
    exponent = 1n,
): void {
    if (value > 1n)
        tally[kind].set(value, (tally[kind].get(value) ?? 0n) + exponent);
}

function factors(tally: Tally): Factor[] {
    const result: Factor[] = [];
    for (const kind of [0, 1] as const) {
        for (const [value, exponent] of [...tally[kind]].sort(([a], [b]) =>
            compareCounts(a, b),
        )) {
            result.push([kind, value, exponent]);
        }
    }
    return result;
}

function componentStatistics(top: MeasuredCertificate): ComponentStatistics {
    const calls: Calls = [0n, 0n, 0n];
    const chosenChildren: Chosen = [0n, 0n];
    const targetSizes: bigint[] = [];
    const attaining: bigint[] = [];
    const nestings: bigint[][] = [];
    const tally: Tally = [new Map(), new Map()];
    const units: Work = [
        exact(top.startUnits),
        exact(top.refinementUnits),
        0n,
        0n,
    ];
    let nestingDepth = 0n;
    let branchingDepth = 0n;
    const stack: [Call, bigint, bigint][] = [[top.call, 0n, 0n]];
    while (stack.length > 0) {
        const [call, depth, parentBranches] = need(
            stack.pop(),
            "result-path call",
        );
        const rule = call.nested.length === 0 ? 0 : 1;
        let branches = parentBranches;
        if (call.targetSize > 0) {
            calls[2]++;
            chosenChildren[rule]++;
            targetSizes.push(exact(call.targetSize));
            const count = exact(call.attaining);
            attaining.push(count);
            addFactor(tally, 0, count);
            branches++;
        } else {
            calls[rule]++;
        }
        if (depth > nestingDepth) nestingDepth = depth;
        if (branches > branchingDepth) branchingDepth = branches;
        units[1] += exact(call.refinementUnits);
        units[2] += exact(call.fixUnits);
        for (const [, encoding] of call.entries)
            units[3] += 1n + (BigInt(encoding.length) + 7n) / 8n;

        if (call.nested.length === 0) continue;
        const sizes = [1n];
        for (let i = 1; i < call.nested.length; i++) {
            if (compareCertificates(call.nested[i - 1], call.nested[i]) === 0)
                sizes[sizes.length - 1]++;
            else sizes.push(1n);
        }
        nestings.push(sizes);
        for (const size of sizes) addFactor(tally, 1, size);
        for (let i = call.nested.length - 1; i >= 0; i--)
            stack.push([call.nested[i], depth + 1n, branches]);
    }

    const d = top.dimensions;
    const blankNodes = exact(d.blankNodes);
    const lines = exact(d.lines);
    const singledOut = exact(d.singledOut);
    const incidences = exact(d.incidences);
    return {
        dimensions: {
            blankNodes,
            lines,
            singledOut,
            incidences,
            labelElements: exact(d.labelElements),
            lineBytes: exact(d.lineBytes),
            unsettled: blankNodes - singledOut,
            largestCell: d.largestCell === null ? null : exact(d.largestCell),
            forest: incidences + 1n === blankNodes + lines,
            allowance: d.allowance,
        },
        calls,
        chosenChildren,
        targetSizes,
        attaining,
        nestings,
        nestingDepth,
        branchingDepth,
        units,
        groupOrder: factors(tally),
    };
}

/** Use the final certificate and diagnostic orders. The input split contributes FIX work. */
export function resultStatistics(
    ordered: readonly MeasuredCertificate[],
    diagnostic: readonly Diagnostic[],
    splitUnits: Count,
    allowance: bigint,
): { components: ComponentStatistics[]; statistics: InputStatistics } {
    const components = ordered.map(componentStatistics);
    const histogram = new Map<bigint, bigint>();
    const calls: Calls = [0n, 0n, 0n];
    const chosenChildren: Chosen = [0n, 0n];
    const units: Work = [0n, 0n, exact(splitUnits), 0n];
    let blankNodes = 0n;
    let labelElements = 0n;
    let incidences = 0n;
    let singledOut = 0n;
    let blankBearingLines = 0n;
    let blankBearingBytes = 0n;
    for (const component of components) {
        const d = component.dimensions;
        const bin = BigInt(d.blankNodes.toString(2).length - 1);
        histogram.set(bin, (histogram.get(bin) ?? 0n) + 1n);
        blankNodes += d.blankNodes;
        labelElements += d.labelElements;
        incidences += d.incidences;
        singledOut += d.singledOut;
        blankBearingLines += d.lines;
        blankBearingBytes += d.lineBytes;
        for (let i = 0; i < calls.length; i++) calls[i] += component.calls[i];
        for (let i = 0; i < chosenChildren.length; i++)
            chosenChildren[i] += component.chosenChildren[i];
        for (let i = 0; i < units.length; i++) units[i] += component.units[i];
    }
    // All summands are nonnegative. A component overflow is also a whole-input overflow.
    // L1 7.11 orders the width quantities when several would refuse the same input.
    for (const [count, reason] of [
        [blankNodes, "nodes"],
        [blankBearingLines, "lines"],
        [incidences, "incidences"],
        [labelElements, "occurrences"],
        [blankBearingBytes, "length"],
    ] as const) {
        if (count > UINT_MAX) throw new LabellingRefused("width", reason);
    }
    if (units.some((part) => part > UINT_MAX))
        throw new LabellingRefused("width", "units");

    const topMultiplicities: bigint[] = [];
    const tally: Tally = [new Map(), new Map()];
    for (let start = 0; start < ordered.length;) {
        let end = start + 1;
        while (
            end < ordered.length &&
            ordered[end].identity === ordered[start].identity
        )
            end++;
        const copies = BigInt(end - start);
        topMultiplicities.push(copies);
        addFactor(tally, 1, copies);
        for (const [kind, value, exponent] of components[start].groupOrder)
            addFactor(tally, kind, value, exponent * copies);
        start = end;
    }
    const brokenBy = diagnostic.map((item) => item.failure);
    return {
        components,
        statistics: {
            topComponents: BigInt(components.length),
            sizeHistogram: [...histogram].sort(([a], [b]) =>
                compareCounts(a, b),
            ),
            singleNodeComponents: histogram.get(0n) ?? 0n,
            blankNodes,
            labelElements,
            incidences,
            singledOut,
            unsettled: blankNodes - singledOut,
            blankBearingLines,
            blankBearingBytes,
            calls,
            chosenChildren,
            units,
            allowance,
            topMultiplicities,
            groupOrder: factors(tally),
            brokenBy,
            guaranteed: brokenBy.length === 0,
        },
    };
}
