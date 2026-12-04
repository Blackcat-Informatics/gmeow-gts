// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
    LabellingTerms,
    LabellingInput,
    LabellingMeter,
    labelBudgeted,
    WorkBudget,
    LabellingLimitRefused,
    LabellingRefused,
    ReadCancelled,
    BudgetExhausted,
} from "../src/index.js";
import type { Failure } from "../src/v2_labelling_search.js";

type Term =
    | { k: "iri" | "blank"; v: string }
    | { k: "triple"; s: number; p: number; o: number }
    | {
          k: "literal";
          lex: string;
          dt: string;
          lang?: string;
          dir?: "ltr" | "rtl";
      };
const kinds = {
    quad: 0x40,
    reifier: 0x41,
    annotation: 0x42,
    empty: 0x43,
    record: 0x44,
} as const;
interface Source {
    terms: Term[];
    lines: {
        k: keyof typeof kinds;
        t: number[];
        g?: number | null;
        n?: number;
        payload?: string;
    }[];
}
interface Reference {
    name: string;
    input: Source;
    debits: [string, number][];
    result: {
        labels: unknown[];
        digest: string;
        encodings: string[];
        diagnostic: unknown[];
        components: unknown[];
        statistics: Record<string, unknown>;
    };
}
interface Limit {
    name: string;
    limit: number;
    refused: boolean;
    units: number;
    source?: string;
    nodes?: number;
    broken_by?: number[][];
}
const corpus: { cases: Reference[]; limits: Limit[] } = JSON.parse(
    readFileSync(
        new URL(
            "../../../go/v2/labelling/testdata/reference.json",
            import.meta.url,
        ),
        "utf8",
    ),
);
const bytes = (s: string) => Buffer.from(s, "hex").toString("latin1");
const hex = (s: string) => Buffer.from(s, "latin1").toString("hex");
const max = (1n << 64n) - 1n;

function input(source: Source) {
    const terms = new LabellingTerms();
    const ids: number[] = [];
    for (const t of source.terms) {
        switch (t.k) {
            case "blank":
                ids.push(terms.add({ kind: t.k, source: bytes(t.v) }));
                break;
            case "iri":
                ids.push(terms.add({ kind: t.k, value: bytes(t.v) }));
                break;
            case "triple":
                ids.push(
                    terms.add({
                        kind: t.k,
                        subject: ids[t.s],
                        predicate: ids[t.p],
                        object: ids[t.o],
                    }),
                );
                break;
            case "literal":
                ids.push(
                    terms.add({
                        kind: t.k,
                        lexical: bytes(t.lex),
                        datatype: bytes(t.dt),
                        language: t.lang === undefined ? null : bytes(t.lang),
                        direction: t.dir ?? null,
                    }),
                );
                break;
        }
    }
    return new LabellingInput(
        terms,
        source.lines.map((l) => ({
            kind: kinds[l.k],
            terms: l.t.map((ref) => ids[ref]),
            graph: l.g == null ? null : ids[l.g],
            count: l.n === undefined ? null : BigInt(l.n),
            payload: l.payload === undefined ? null : bytes(l.payload),
        })),
    );
}

function failure(f: Failure) {
    return [f.pathPosition, f.tiedCell, f.componentNodes, f.componentLines];
}

// The reference uses snake_case and JSON integers for these small examples.
function asReference(value: unknown): unknown {
    if (typeof value === "bigint") return Number(value);
    if (Array.isArray(value)) return value.map(asReference);
    if (value && typeof value === "object")
        return Object.fromEntries(
            Object.entries(value).map(([k, v]) => [
                k.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase()),
                asReference(v),
            ]),
        );
    return value;
}

test("canonical labels, sorted encodings, statistics and each debit match the L1 reference", () => {
    for (const { name, input: source, debits, result } of corpus.cases) {
        const credit = debits.reduce((n, [, amount]) => n + BigInt(amount), 0n);
        const budget = new WorkBudget(credit, 0n);
        const seen: [string, bigint][] = [];
        class RecordingMeter extends LabellingMeter {
            override debit(item: string, amount: number | bigint) {
                super.debit(item, amount);
                seen.push([item, BigInt(amount)]);
            }
        }
        const actual = labelBudgeted(
            input(source),
            new RecordingMeter(budget, 3n),
        );
        assert.equal(budget.remaining("labelling"), 0n, name);
        assert.deepEqual(
            seen,
            debits.map(([item, amount]) => [item, BigInt(amount)]),
            name,
        );
        assert.deepEqual(
            [...actual.labels].map(([key, n]) => [
                hex(key),
                n.position,
                hex(n.component),
                n.localPosition,
                n.copyIndex,
            ]),
            result.labels,
            name,
        );
        assert.equal(
            Buffer.from(actual.sequence.digest).toString("hex"),
            result.digest,
            name,
        );
        assert.deepEqual(
            actual.sequence.encodings.map((line) => hex(line.join(""))),
            result.encodings,
            name,
        );
        assert.deepEqual(
            actual.diagnostic.map((d) => [
                failure(d.failure),
                hex(d.componentSource),
                hex(d.cellSource),
            ]),
            result.diagnostic,
            name,
        );
        assert.deepEqual(
            asReference(
                actual.components.map((c) => {
                    const { forest, unsettled, ...dimensions } = c.dimensions;
                    assert.equal(
                        forest,
                        dimensions.incidences ===
                            dimensions.blankNodes + dimensions.lines - 1n,
                    );
                    assert.equal(
                        unsettled,
                        dimensions.blankNodes - dimensions.singledOut,
                    );
                    return { ...c, dimensions };
                }),
            ),
            result.components,
            name,
        );
        const { guaranteed, brokenBy, ...statistics } = actual.statistics;
        assert.equal(guaranteed, actual.diagnostic.length === 0, name);
        assert.deepEqual(
            asReference({ ...statistics, brokenBy: brokenBy.map(failure) }),
            result.statistics,
            name,
        );
    }
});

test("the hostile mark limits the structural walk independently of the read credit", () => {
    for (const expected of corpus.limits) {
        const row = corpus.cases.find((c) => c.name === expected.name);
        assert.ok(row);
        const run = () =>
            labelBudgeted(
                input(row.input),
                new LabellingMeter(new WorkBudget(max, 0n), 4n),
                BigInt(expected.limit),
            );
        if (!expected.refused)
            assert.equal(
                Buffer.from(run().sequence.digest).toString("hex"),
                row.result.digest,
            );
        else
            assert.throws(run, (e: unknown) => {
                assert.ok(e instanceof LabellingLimitRefused);
                assert.equal(e.units, BigInt(expected.units));
                assert.equal(hex(e.source), expected.source);
                assert.equal(e.nodes, expected.nodes);
                assert.deepEqual(e.brokenBy.map(failure), expected.broken_by);
                return true;
            });
    }
});

test("a shared component pays START before its occurrences expand", () => {
    const pool = new LabellingTerms();
    let ref = pool.add({ kind: "blank", source: "a" });
    const pred = pool.add({ kind: "iri", value: "" });
    for (let i = 0; i < 57; i++)
        ref = pool.add({
            kind: "triple",
            subject: ref,
            predicate: pred,
            object: ref,
        });
    const source = new LabellingInput(pool, [
        { kind: 0x44, payload: "", terms: [ref] },
    ]);
    const start = 1n + (source.freeShape(0)[0] + 7n) / 8n;
    const budget = new WorkBudget(2n + start - 1n, 0n);
    assert.throws(
        () => labelBudgeted(source, new LabellingMeter(budget, 6n)),
        BudgetExhausted,
    );
    assert.equal(budget.remaining("labelling"), start - 1n);
    const cancelled = new WorkBudget(0n, 0n, { cancelled: () => true });
    assert.throws(
        () => labelBudgeted(source, new LabellingMeter(cancelled, 6n)),
        ReadCancelled,
    );
});

test("cancellation at stage entry and a repeated refinement debit precedes budget refusal", () => {
    const empty = input({ terms: [], lines: [] });
    assert.throws(
        () =>
            labelBudgeted(
                empty,
                new LabellingMeter(
                    new WorkBudget(0n, 0n, { cancelled: () => true }),
                    7n,
                ),
            ),
        ReadCancelled,
    );
    const example = corpus.cases.find((row) => row.name === "one-quad")!;
    const secondPass = example.debits.findIndex(
        ([item], index) =>
            item === "refine" &&
            example.debits[index - 1]?.[0] === "certificate",
    );
    assert.ok(secondPass > 0);
    const credit = example.debits
        .slice(0, secondPass)
        .reduce((total, [, cost]) => total + BigInt(cost), 0n);
    for (const signal of [false, true]) {
        let observations = 0;
        const budget = new WorkBudget(credit, 0n, {
            cancelled: () => ++observations === secondPass + 2 && signal,
        });
        assert.throws(
            () =>
                labelBudgeted(
                    input(example.input),
                    new LabellingMeter(budget, 7n),
                ),
            (err) => {
                if (signal) return err instanceof ReadCancelled;
                return (
                    err instanceof BudgetExhausted &&
                    err.resource === "labelling" &&
                    err.stage === 7n
                );
            },
        );
        assert.equal(observations, secondPass + 2);
        assert.equal(budget.remaining("labelling"), 0n);
    }
});

test("annotation multiplicity preserves all 64 bits and refuses the next count", () => {
    const terms = new LabellingTerms();
    const iri = terms.add({ kind: "iri", value: "p" });
    const annotation = (count: bigint) =>
        new LabellingInput(terms, [
            { kind: 0x42, terms: [iri, iri, iri], count },
        ]);
    const { sequence } = labelBudgeted(
        annotation(max),
        new LabellingMeter(new WorkBudget(max, 0n), 4n),
    );
    assert.equal(
        hex(sequence.encodings[0].join("").slice(0, 9)),
        "42ffffffffffffffff",
    );
    assert.throws(
        () => annotation(max + 1n),
        (err) =>
            err instanceof LabellingRefused &&
            err.kind === "width" &&
            err.reason === "count",
    );
});
