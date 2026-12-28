// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The default-graph statements and typed values of the fold of a file, read by term id, for the
//! checks of the profiles that judge RDF content (P3 "The visible dataset and visibility").

import { Buffer } from "node:buffer";
import { decodeFirst } from "./wire.js";
import { LINE_QUAD, LINE_RECORD, type ContentFold } from "./v2_content.js";
import {
    toUint8,
    type LabellingLine,
    type LabellingTerm,
} from "./v2_labelling.js";

/** The `rdf:type` predicate. */
export const RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/** The record kind of a pair of VALUES (P3 5.1). */
const RECORD_VALUE = 4n;
/** The record kind of a binding (P3 6.2). */
const RECORD_BINDING = 1n;

/** The value kinds of P3 1.5 that the checks read. */
export const VALUE_UINT = 2;
export const VALUE_OCTETS = 5;

/** A typed value: its `value_kind` and its value, an integer or octets. */
export interface TermValue {
    readonly kind: number;
    readonly value: bigint | Uint8Array;
}

/** The statements of the default graph of a fold, indexed by subject and predicate. */
export class Catalogue {
    readonly terms: readonly LabellingTerm[];
    readonly out = new Map<number, Map<number, number[]>>();
    private readonly kinds = new Map<number, number>();
    /** The number of default-graph statements that name each term as their object. */
    readonly into = new Map<number, number>();
    /** The bindings of each term, and those of them that bind a blob (P3 7.1). */
    readonly bindings = new Map<number, number>();
    readonly blobBindings = new Map<number, number>();
    /** The lines of the visible dataset that are not records: quads, reifier bindings, annotations, empty graphs. */
    readonly visible: LabellingLine[] = [];
    /** The referent of each binding of a term, as its wire form `[tag, ...]`, with its record line, in line order. */
    readonly referents = new Map<
        number,
        { referent: unknown[]; line: LabellingLine }[]
    >();
    private readonly iris = new Map<string, number>();

    constructor(
        fold: ContentFold,
        hidden: ReadonlySet<LabellingLine> = new Set(),
    ) {
        this.terms = fold.terms.terms;
        this.terms.forEach((term, ref) => {
            if (term.kind === "iri") this.iris.set(term.value, ref);
        });
        for (const line of fold.lines) {
            if (hidden.has(line)) continue;
            if (line.kind !== LINE_RECORD) this.visible.push(line);
            if (line.kind === LINE_QUAD && line.graph == null) {
                const [subject, predicate, object] = line.terms;
                let byPredicate = this.out.get(subject);
                if (byPredicate === undefined) {
                    byPredicate = new Map();
                    this.out.set(subject, byPredicate);
                }
                const list = byPredicate.get(predicate) ?? [];
                list.push(object);
                byPredicate.set(predicate, list);
                this.into.set(object, (this.into.get(object) ?? 0) + 1);
            } else if (
                line.kind === LINE_RECORD &&
                line.payload != null &&
                line.terms.length === 1
            ) {
                const record = decodeFirst(toUint8(line.payload));
                if (
                    Array.isArray(record) &&
                    BigInt(record[0]) === RECORD_VALUE &&
                    Array.isArray(record[1])
                ) {
                    this.kinds.set(line.terms[0], Number(record[1][0]));
                } else if (
                    Array.isArray(record) &&
                    BigInt(record[0]) === RECORD_BINDING &&
                    Array.isArray(record[1]) &&
                    Array.isArray(record[1][0]) &&
                    BigInt(record[1][0][0]) === 1n
                ) {
                    const term = line.terms[0];
                    this.bindings.set(term, (this.bindings.get(term) ?? 0) + 1);
                    const referent = record[1][1] as unknown[];
                    const held = this.referents.get(term) ?? [];
                    held.push({ referent, line });
                    this.referents.set(term, held);
                    if (BigInt(referent[0] as bigint) === 1n) {
                        this.blobBindings.set(
                            term,
                            (this.blobBindings.get(term) ?? 0) + 1,
                        );
                    }
                }
            }
        }
    }

    /** The term id of an IRI, when the fold holds it. */
    iri(text: string): number | undefined {
        return this.iris.get(text);
    }

    term(ref: number): LabellingTerm {
        return this.terms[ref];
    }

    /** The objects of the statements `(node, predicate, _)` of the default graph. */
    objects(node: number, predicate: number | undefined): number[] {
        return predicate === undefined
            ? []
            : (this.out.get(node)?.get(predicate) ?? []);
    }

    /** The IRI or blank nodes that are `rdf:type` of the class `cls`, in term id order. */
    nodesOf(cls: number | undefined): number[] {
        const type = this.iri(RDF_TYPE);
        if (cls === undefined || type === undefined) return [];
        return [...this.out.entries()]
            .filter(
                ([node, byPredicate]) =>
                    (byPredicate.get(type) ?? []).includes(cls) &&
                    ["iri", "blank"].includes(this.terms[node].kind),
            )
            .map(([node]) => node)
            .sort((a, b) => a - b);
    }

    /** The `value_kind` of a term that the fold holds as a typed value. */
    valueKind(ref: number): number | undefined {
        return this.kinds.get(ref);
    }

    /** The typed value of a term of `kind`, if the fold holds it as a VALUES term of that kind. */
    value(ref: number, kind: number): bigint | Uint8Array | undefined {
        if (this.kinds.get(ref) !== kind) return undefined;
        const term = this.terms[ref];
        if (term.kind !== "literal") return undefined;
        if (kind === VALUE_UINT) return BigInt(term.lexical);
        return Uint8Array.from(Buffer.from(term.lexical, "hex"));
    }
}
