// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The content phase of a segment and the lines of the fold (P7 sections 3.3 and 3.4; P3 sections 2,
//! 3, 4, 5.1 and 6.1): the `terms` frame (type 1), the `quads` (2), `annotations` (4) and
//! `empty_graphs` (5) row frames, and the `quad`, `annotation` and `empty-graph` lines of the labelled
//! set that they form.
//!
//! SCOPE. A `terms` frame is formed when its runs are of the kinds `iri`, `blank` and `literal`, its
//! order is `arrival` and its restart group is at least `1`. A row frame is formed when its order is
//! `unordered` (`empty_graphs` declares no order). Every other term kind, every declared `canonical`
//! order and every term that the producer does not form is refused by name (see `v2_scope.ts`). A
//! check of P3 that fails refuses the read, so that no result is given which a finding of P3 could
//! change.
//!
//! THE FOLD AS FORMED. The lines of the fold are the lines of the folded row frames (P3 5.1, item 1):
//! quads and empty graphs are united as sets, and the counts of equal annotations are added. An
//! empty graph whose name another line carries is not in the fold (P3 5.1). A term of the labelled
//! set is interned when a line first names it (P3 6.1).

import { isUtf8 } from "node:buffer";
import { encodeCanonical } from "./browser_wire.js";
import {
    LabellingTerms,
    fromUint8,
    type Bytes,
    type LabellingLine,
    type LabellingTerm,
} from "./v2_labelling.js";
import { RdfCursor, RdfProjectionError, requireRdf } from "./v2_rdf_cursor.js";
import { notImplemented } from "./v2_scope.js";
import { decodedOf } from "./v2_result_opaque.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";

/** The frame types of the content that this module forms (P2 4.2). */
const TERMS_FRAME = 1n;
const QUADS_FRAME = 2n;
const ANNOTATIONS_FRAME = 4n;
const EMPTY_GRAPHS_FRAME = 5n;

/** The frame types whose content this module forms; their fold state is `folded` (P7 1.3). */
export const FORMED_CONTENT_TYPES: readonly bigint[] = [
    TERMS_FRAME,
    QUADS_FRAME,
    ANNOTATIONS_FRAME,
    EMPTY_GRAPHS_FRAME,
];

/** The `term_order` value `arrival` (P2 4.3). */
const TERM_ORDER_ARRIVAL = 2n;
/** The `row_order` value `canonical` (P2 4.3); `unordered` is the other value of the registry. */
const ROW_ORDER_CANONICAL = 1n;

/** The `term_kind` values of the formed kinds (P2 4.3). */
const KIND_IRI = 1;
const KIND_LITERAL = 2;
const KIND_BLANK = 3;

/** The `literal_form` values (P2 4.3). */
const FORM_TYPED = 1;
const FORM_LANGUAGE = 2;
const FORM_LANGUAGE_LTR = 3;

/** The generated datatype texts of a language literal (P3 1.1). */
const RDF_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
const RDF_DIR_LANG_STRING =
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString";

/** The line kinds of L1 that this module forms (L1 3.7). */
const LINE_QUAD = 0x40 as const;
const LINE_ANNOTATION = 0x42 as const;
const LINE_EMPTY_GRAPH = 0x43 as const;

/** The largest count and total of L1 (L1 8.6): the width refusal. */
const MAX_COUNT = (1n << 64n) - 1n;

/** A readable term of the dictionary, in the value that P3 4.1 gives it. */
export type Definition =
    | { readonly kind: "iri"; readonly text: Bytes }
    | { readonly kind: "blank"; readonly label: Uint8Array }
    | {
          readonly kind: "literal";
          readonly lexical: Bytes;
          readonly datatype: Bytes;
          readonly language: Bytes | null;
          readonly direction: "ltr" | "rtl" | null;
      };

/**
 * The formed total of a read (P3 2.3, P3-102): the charges of the `terms` frames admitted so far,
 * held against the `formed_bytes_per_read` of the capacity.
 */
export interface FormedLedger {
    kept: bigint;
    readonly limit: bigint;
}

/**
 * The labelled-line ledger of a read (P3 6.5, refusal_size): the lines that the blob declarations
 * reserve, and the limit that the rows of the content frames may not exceed in total.
 */
export interface LineLedger {
    readonly reserved: bigint;
    readonly limit: bigint;
}

/** The content of one segment as the fold of the file takes it (P3 5.1, item 1). */
export interface ContentFold {
    /** The terms of the labelled set, interned by the lines that name them. */
    readonly terms: LabellingTerms;
    /** The lines of the fold, each once, after the removal of empty graphs that are carried. */
    readonly lines: LabellingLine[];
    /** The reserved declarations plus the `row_count` of the folded row frames (P3 6.5, the size). */
    readonly size: bigint;
    /** The weight of the lines of the fold, record lines not included (P3 6.5, the weight). */
    readonly weight: bigint;
    /** The weight of each term of `terms` that a line names (P3 6.5). */
    readonly termWeights: ReadonlyMap<number, bigint>;
}

/**
 * The content of a segment as the fold of the file takes it, or its refusal by size (P3 6.5,
 * refusal_size). A refused fold has no lines and no weight: none of them is formed.
 */
export type ContentOutcome =
    | { readonly tag: "folded"; readonly fold: ContentFold }
    | { readonly tag: "size_refused"; readonly size: bigint };

/** Raised when the rows of a fold would take it above its size capacity (P3 6.5, refusal_size). */
class SizeRefused extends Error {
    readonly size: bigint;

    constructor(size: bigint) {
        super("a labelled set above the size capacity (P3 6.5, refusal_size)");
        this.name = "SizeRefused";
        this.size = size;
    }
}

/** Runs `read`, and turns a decoding error of the strict cursor into a named refusal. */
function strict<T>(feature: string, read: () => T): T {
    try {
        return read();
    } catch (error) {
        if (error instanceof RdfProjectionError) {
            throw notImplemented(`${feature} (${error.message})`);
        }
        throw error;
    }
}

/** The content record and the decoded payload of a frame, which must be well formed and verified. */
function contentOf(frame: WireFrame): {
    content: Uint8Array;
    payload: Uint8Array;
} {
    if (!("frame" in frame.envelope)) {
        throw notImplemented('a malformed frame (P1 "The frame envelope")');
    }
    if (frame.payload.state.kind !== "verified") {
        throw notImplemented(
            `a payload that is ${frame.payload.state.kind} (P1 "The payload check")`,
        );
    }
    return {
        content: frame.envelope.frame.content,
        payload: frame.payload.state.decoded,
    };
}

/** The weight of a term of the labelled set, as P3 6.5 defines it (THE WEIGHT OF A TERM). */
function weightOf(definition: Definition): bigint {
    switch (definition.kind) {
        case "iri":
            return BigInt(9 + definition.text.length);
        case "blank":
            // A blank leaf is written as `fixed`, nine bytes whatever its position.
            return 9n;
        case "literal":
            if (definition.language === null) {
                return BigInt(
                    19 + definition.lexical.length + definition.datatype.length,
                );
            }
            return BigInt(
                27 +
                    definition.lexical.length +
                    definition.datatype.length +
                    definition.language.length +
                    (definition.direction === null ? 0 : 1),
            );
    }
}

/** The labelled term of a definition. A blank node has the source `E([ordinal, label])` (P3 6.1). */
function labelledTerm(definition: Definition, ordinal: number): LabellingTerm {
    switch (definition.kind) {
        case "iri":
            return { kind: "iri", value: definition.text };
        case "blank":
            return {
                kind: "blank",
                source: fromUint8(encodeCanonical([ordinal, definition.label])),
            };
        case "literal":
            return {
                kind: "literal",
                lexical: definition.lexical,
                datatype: definition.datatype,
                language: definition.language,
                direction: definition.direction,
            };
    }
}

/**
 * The front-coded texts of the terms of one block (P3 2.3). The text of term `i` is the first
 * `prefix[i]` bytes of the text of term `i - 1` followed by the suffix of term `i`; a restart, whose
 * index is a multiple of the restart group, has the prefix `0`.
 *
 * @throws RdfProjectionError with the reason of P3-12 when a count, a prefix or a restart breaks it.
 */
function frontCoded(
    prefixes: readonly bigint[],
    lengths: readonly bigint[],
    suffixes: Uint8Array,
    restart: bigint,
): Uint8Array[] {
    const total = lengths.reduce((sum, length) => sum + length, 0n);
    requireRdf(total === BigInt(suffixes.length), "inconsistent_counts");
    const texts: Uint8Array[] = [];
    let offset = 0;
    let previous = new Uint8Array();
    prefixes.forEach((prefix, index) => {
        const restarting = BigInt(index) % restart === 0n;
        if (restarting) {
            requireRdf(prefix === 0n, "forbidden_combination");
        } else {
            requireRdf(prefix <= BigInt(previous.length), "out_of_range");
        }
        const retained = Number(prefix);
        const suffix = suffixes.subarray(
            offset,
            offset + Number(lengths[index]),
        );
        offset += suffix.length;
        // P3-12: the prefix is the longest common prefix, which the byte after it decides.
        requireRdf(
            restarting ||
                retained === previous.length ||
                suffix.length === 0 ||
                previous[retained] !== suffix[0],
            "not_deterministic",
        );
        const text = new Uint8Array(retained + suffix.length);
        text.set(previous.subarray(0, retained));
        text.set(suffix, retained);
        texts.push(text);
        previous = text;
    });
    return texts;
}

/** The block of one run, read with its tag, which is the kind of the run (P3-8, P3-9). */
type Block =
    | {
          readonly kind: typeof KIND_IRI;
          readonly prefixes: bigint[];
          readonly lengths: bigint[];
          readonly suffixes: Uint8Array;
      }
    | {
          readonly kind: typeof KIND_LITERAL;
          readonly prefixes: bigint[];
          readonly lengths: bigint[];
          readonly suffixes: Uint8Array;
          readonly forms: number[];
          readonly datatypes: bigint[];
          readonly languageIndexes: bigint[];
      }
    | { readonly kind: typeof KIND_BLANK; readonly labels: Uint8Array[] };

/** Reads the block of a run of `kind` (P2 2.2). Only the formed kinds are read. */
function readBlock(cursor: RdfCursor, kind: number): Block {
    const arity = cursor.array();
    const tag = cursor.code(7n);
    requireRdf(tag === kind, "forbidden_combination");
    switch (kind) {
        case KIND_IRI: {
            requireRdf(arity === 4n, "wrong_length");
            const prefixes = cursor.list(() => cursor.uint());
            const lengths = cursor.list(() => cursor.uint());
            const suffixes = cursor.body(2);
            return { kind, prefixes, lengths, suffixes };
        }
        case KIND_LITERAL: {
            requireRdf(arity === 7n, "wrong_length");
            const prefixes = cursor.list(() => cursor.uint());
            const lengths = cursor.list(() => cursor.uint());
            const suffixes = cursor.body(2);
            const forms = cursor.list(() => cursor.code(4n));
            const datatypes = cursor.list(() => cursor.uint());
            const languageIndexes = cursor.list(() => cursor.uint());
            return {
                kind,
                prefixes,
                lengths,
                suffixes,
                forms,
                datatypes,
                languageIndexes,
            };
        }
        case KIND_BLANK: {
            requireRdf(arity === 2n, "wrong_length");
            return { kind, labels: cursor.list(() => cursor.body(2)) };
        }
        default:
            throw notImplemented(
                `a term of kind ${kind} (P3 2.4 to 2.6, the blocks of tags 4 to 7)`,
            );
    }
}

/** The readable terms of a segment, by id, in the order of its `terms` frames (P3 2.1, 4.1). */
export class Dictionary {
    readonly definitions: Definition[] = [];

    /** The id that the next `terms` frame expects as its base (P3 2.1). */
    get reserved(): bigint {
        return BigInt(this.definitions.length);
    }

    /** The definition of an id that an earlier `terms` frame reserves (P3 4.1). */
    defined(id: bigint): Definition {
        requireRdf(id < this.reserved, "forward_reference");
        return this.definitions[Number(id)];
    }
}

/**
 * The labelled set under construction: its terms, interned on first use with their weights, and its
 * lines keyed by their identity (P3 5.1, item 1; 6.1).
 */
class Fold {
    readonly terms = new LabellingTerms();
    private readonly lines = new Map<string, LabellingLine>();
    private readonly weights = new Map<number, bigint>();
    private readonly labels = new Map<number, number>();
    private rows: bigint;

    constructor(
        private readonly dictionary: Dictionary,
        private readonly ordinal: number,
        private readonly ledger: LineLedger,
    ) {
        this.rows = ledger.reserved;
    }

    /**
     * Reserves the rows a frame declares, before any of them is expanded (P3 6.5, refusal_size).
     * A frame whose rows would take the labelled set above its limit is refused here, so the
     * expansion of a declared count never runs past the limit.
     */
    reserveRows(count: bigint): bigint {
        if (this.rows + count > this.ledger.limit) {
            throw new SizeRefused(this.rows + count);
        }
        this.rows += count;
        return count;
    }

    /** The reserved declarations and the rows reserved so far (P3 6.5). */
    get size(): bigint {
        return this.rows;
    }

    /** The definition of a term id that an earlier `terms` frame reserves (P3 4.1). */
    definitionOf(id: bigint): Definition {
        return this.dictionary.defined(id);
    }

    /** The labelled term of an id, interned on its first use (P3 6.1). */
    term(id: bigint): number {
        const known = this.labels.get(Number(id));
        if (known !== undefined) return known;
        const definition = this.dictionary.defined(id);
        const label = this.terms.add(labelledTerm(definition, this.ordinal));
        this.labels.set(Number(id), label);
        this.weights.set(label, weightOf(definition));
        return label;
    }

    /** Adds a line whose identity is `key`; an equal line is one line (P3 5.1, item 1). */
    add(key: string, line: LabellingLine): void {
        if (!this.lines.has(key)) this.lines.set(key, line);
    }

    /**
     * Adds an annotation line, whose count adds up with the counts of equal lines (P3 5.1). A sum
     * above `2^64 - 1` is the width refusal (P3 6.5), which this producer does not form.
     */
    addCounted(key: string, line: LabellingLine): void {
        const existing = this.lines.get(key);
        if (existing === undefined) {
            this.lines.set(key, line);
            return;
        }
        const total = (existing.count ?? 0n) + (line.count ?? 0n);
        if (total > MAX_COUNT) {
            throw notImplemented(
                "an annotation count above 2^64 - 1 (P3 6.5, refusal width)",
            );
        }
        this.lines.set(key, { ...existing, count: total });
    }

    /**
     * The lines of the fold: an empty graph whose name another line carries is not in the fold
     * (P3 5.1), and every other line is kept in the order of its first arrival.
     */
    finalLines(): LabellingLine[] {
        const carried = new Set<number>();
        for (const line of this.lines.values()) {
            if (line.kind !== LINE_EMPTY_GRAPH && line.graph != null) {
                carried.add(line.graph);
            }
        }
        return [...this.lines.values()].filter(
            (line) =>
                !(line.kind === LINE_EMPTY_GRAPH && carried.has(line.terms[0])),
        );
    }

    /** The weight of every term interned so far. */
    get termWeights(): ReadonlyMap<number, bigint> {
        return this.weights;
    }
}

/**
 * Judges one `terms` frame, and adds its terms to the dictionary (P3 2.1 to 2.3, 2.5; P3-101,
 * P3-102). Every check that fails refuses the frame by name.
 */
function decodeTerms(
    frame: WireFrame,
    dictionary: Dictionary,
    formed: FormedLedger,
): void {
    const { content, payload } = contentOf(frame);
    decodeTermsRecord(content, payload, dictionary, formed);
}

/**
 * Judges the content record and the payload of one `terms` frame, as {@link decodeTerms} does for a
 * frame of the segment, and adds its terms to the dictionary. A sealed inner `terms` frame is
 * judged here by its opened content and payload.
 */
export function decodeTermsRecord(
    content: Uint8Array,
    payload: Uint8Array,
    dictionary: Dictionary,
    formed: FormedLedger,
): void {
    const record = strict("a terms content record (P3 2.1)", () => {
        const cursor = new RdfCursor(content);
        cursor.record(4);
        const base = cursor.uint();
        const runs = cursor.list(() => {
            cursor.record(2);
            const kind = cursor.code(7n);
            const count = cursor.positive();
            return { kind, count };
        });
        const order = cursor.code(2n);
        const restart = cursor.positive();
        cursor.end();
        return { base, runs, order: BigInt(order), restart };
    });
    if (record.order !== TERM_ORDER_ARRIVAL) {
        throw notImplemented(
            "a terms frame that declares canonical order (P3 2.9)",
        );
    }
    requireRdf(record.runs.length > 0, "out_of_range");
    record.runs.forEach((run, index) => {
        requireRdf(
            index === 0 || run.kind !== record.runs[index - 1].kind,
            "not_deterministic",
        );
        if (
            run.kind !== KIND_IRI &&
            run.kind !== KIND_LITERAL &&
            run.kind !== KIND_BLANK
        ) {
            throw notImplemented(
                `a term of kind ${run.kind} (P3 2.4 to 2.6, the blocks of tags 4 to 7)`,
            );
        }
    });
    requireRdf(record.base === dictionary.reserved, "inconsistent_counts");
    const reserving = record.runs.reduce((sum, run) => sum + run.count, 0n);
    requireRdf(record.base + reserving <= 1n << 64n, "out_of_range");

    const parsed = strict("a terms payload (P3 2.2)", () => {
        const cursor = new RdfCursor(payload);
        cursor.record(2);
        requireRdf(
            cursor.array() === BigInt(record.runs.length),
            "inconsistent_counts",
        );
        const blocks = record.runs.map((run) => ({
            run,
            block: readBlock(cursor, run.kind),
        }));
        const languages = cursor.list(() => {
            const bytes = cursor.body(3);
            requireRdf(isUtf8(bytes), "wrong_type");
            return fromUint8(bytes);
        });
        cursor.end();
        return { blocks, languages };
    });

    // The charge of the frame is admitted before any text of it is formed (P3-101, P3-102).
    let charge = 0n;
    for (const { block } of parsed.blocks) {
        if (block.kind !== KIND_BLANK) {
            charge += block.prefixes.reduce((sum, prefix) => sum + prefix, 0n);
        }
    }
    if (formed.kept + charge > formed.limit) {
        throw notImplemented(
            "a terms frame above the formed capacity (P3 2.3, exceeds_capacity with total_formed)",
        );
    }
    formed.kept += charge;

    // The language table is used in its order of first use over the terms (P3-14, P3 2.5).
    let used = 0;
    const seenLanguages = new Set<Bytes>();
    const languageOf = (index: bigint): Bytes => {
        requireRdf(index < BigInt(parsed.languages.length), "out_of_range");
        const current = Number(index);
        requireRdf(current <= used, "not_deterministic");
        if (current === used) {
            const text = parsed.languages[used];
            requireRdf(!seenLanguages.has(text), "not_deterministic");
            seenLanguages.add(text);
            used += 1;
        }
        return parsed.languages[current];
    };

    for (const { run, block } of parsed.blocks) {
        if (block.kind === KIND_BLANK) {
            requireRdf(
                BigInt(block.labels.length) === run.count,
                "inconsistent_counts",
            );
            for (const label of block.labels) {
                dictionary.definitions.push({ kind: "blank", label });
            }
            continue;
        }
        requireRdf(
            BigInt(block.prefixes.length) === run.count &&
                block.lengths.length === block.prefixes.length,
            "inconsistent_counts",
        );
        const texts = frontCoded(
            block.prefixes,
            block.lengths,
            block.suffixes,
            record.restart,
        );
        if (block.kind === KIND_IRI) {
            for (const text of texts) {
                requireRdf(isUtf8(text), "ill_formed_term");
                dictionary.definitions.push({
                    kind: "iri",
                    text: fromUint8(text),
                });
            }
            continue;
        }
        requireRdf(block.forms.length === texts.length, "inconsistent_counts");
        const typed = block.forms.filter((form) => form === FORM_TYPED).length;
        requireRdf(block.datatypes.length === typed, "inconsistent_counts");
        requireRdf(
            block.languageIndexes.length === block.forms.length - typed,
            "inconsistent_counts",
        );
        let datatypeAt = 0;
        let languageAt = 0;
        texts.forEach((text, index) => {
            requireRdf(isUtf8(text), "ill_formed_term");
            const own = dictionary.reserved;
            const lexical = fromUint8(text);
            if (block.forms[index] === FORM_TYPED) {
                const datatypeId = block.datatypes[datatypeAt++];
                requireRdf(datatypeId < own, "forward_reference");
                const datatype = dictionary.defined(datatypeId);
                if (datatype.kind !== "iri") {
                    throw notImplemented(
                        "a datatype that is not an iri (P3 2.5, position_constraint)",
                    );
                }
                dictionary.definitions.push({
                    kind: "literal",
                    lexical,
                    datatype: datatype.text,
                    language: null,
                    direction: null,
                });
                return;
            }
            const language = languageOf(block.languageIndexes[languageAt++]);
            const form = block.forms[index];
            const direction =
                form === FORM_LANGUAGE
                    ? null
                    : form === FORM_LANGUAGE_LTR
                      ? "ltr"
                      : "rtl";
            dictionary.definitions.push({
                kind: "literal",
                lexical,
                datatype:
                    direction === null ? RDF_LANG_STRING : RDF_DIR_LANG_STRING,
                language,
                direction,
            });
        });
    }
    requireRdf(used === parsed.languages.length, "not_deterministic");
}

/** The graph of a graph run, as the typed variant `graph_name` (P3 3.1): `null` for the default graph. */
function readGraphName(cursor: RdfCursor): bigint | null {
    const arity = cursor.array();
    requireRdf(arity > 0n, "wrong_length");
    const code = cursor.code(2n);
    requireRdf(arity === BigInt(code), "wrong_length");
    return code === 1 ? null : cursor.uint();
}

/**
 * The graph runs of a row frame's payload (P3 3.1): each run names its graph, the default graph
 * being `null`, and counts its rows, which are at least one.
 */
function graphRunsOf(
    cursor: RdfCursor,
): { graph: bigint | null; count: bigint }[] {
    return cursor.list(() => {
        cursor.record(2);
        const graph = readGraphName(cursor);
        const count = cursor.positive();
        return { graph, count };
    });
}

/** The row count of a row frame whose content is `[order, row_count]` (P3 3.1, 3.4). */
function rowCountOf(frame: WireFrame): bigint {
    const { content } = contentOf(frame);
    return strict("a row frame content record (P3 3.1)", () => {
        const cursor = new RdfCursor(content);
        cursor.record(2);
        const order = cursor.code(2n);
        const count = cursor.positive();
        cursor.end();
        if (BigInt(order) === ROW_ORDER_CANONICAL) {
            throw notImplemented(
                "a row frame that declares canonical order (P3 3.4)",
            );
        }
        return count;
    });
}

/** The payload of a row frame, decoded by `read` (P3 3.1). */
function payloadOf<T>(frame: WireFrame, read: (cursor: RdfCursor) => T): T {
    const { payload } = contentOf(frame);
    return strict("a row frame payload (P3 3.1)", () => {
        const cursor = new RdfCursor(payload);
        const value = read(cursor);
        cursor.end();
        return value;
    });
}

/** The graph of each row, expanded from the graph runs (P3 3.1). */
function graphOfEachRow(
    runs: readonly { graph: bigint | null; count: bigint }[],
    rowCount: bigint,
): (bigint | null)[] {
    requireRdf(
        runs.reduce((sum, run) => sum + run.count, 0n) === rowCount,
        "inconsistent_counts",
    );
    runs.forEach((run, index) => {
        requireRdf(
            index === 0 ||
                graphKey(run.graph) !== graphKey(runs[index - 1].graph),
            "not_deterministic",
        );
    });
    const graphs: (bigint | null)[] = [];
    for (const run of runs) {
        for (let index = 0n; index < run.count; index++) graphs.push(run.graph);
    }
    return graphs;
}

/** The value of each row, expanded from a run column (P3 3.1, P3-25). */
function valueOfEachRow(
    runs: readonly { value: bigint; count: bigint }[],
    rowCount: bigint,
): bigint[] {
    requireRdf(
        runs.reduce((sum, run) => sum + run.count, 0n) === rowCount,
        "inconsistent_counts",
    );
    runs.forEach((run, index) => {
        requireRdf(
            index === 0 || run.value !== runs[index - 1].value,
            "not_deterministic",
        );
    });
    const values: bigint[] = [];
    for (const run of runs) {
        for (let index = 0n; index < run.count; index++) values.push(run.value);
    }
    return values;
}

/** The key of a graph for the adjacency rule of P3-25 (the default graph has its own key). */
function graphKey(graph: bigint | null): string {
    return graph === null ? "default" : `named:${graph}`;
}

/** The labelled graph of a row, or `null` for the default graph, which the position rule checks. */
function graphLabelOf(fold: Fold, graph: bigint | null): number | null {
    if (graph === null) return null;
    const kind = fold.definitionOf(graph).kind;
    requireRdf(kind === "iri" || kind === "blank", "position_constraint");
    return fold.term(graph);
}

/**
 * Judges one `quads` frame, and adds its quad lines to the fold (P3 3, 4.2, 5.1). A row whose id is
 * not defined, or whose position fails P3 1.2, refuses the frame; equal rows are one line.
 *
 * @returns the row count of the frame, which the size of the fold counts (P3 6.5).
 */
function decodeQuads(frame: WireFrame, fold: Fold): void {
    const rowCount = fold.reserveRows(rowCountOf(frame));
    const columns = payloadOf(frame, (cursor) => {
        cursor.record(4);
        const graphs = graphRunsOf(cursor);
        const predicates = cursor.list(() => {
            cursor.record(2);
            const value = cursor.uint();
            const count = cursor.positive();
            return { value, count };
        });
        const objects = cursor.deltas(0n);
        const subjects = cursor.deltas(0n);
        return { graphs, predicates, objects, subjects };
    });
    requireRdf(
        BigInt(columns.objects.length) === rowCount &&
            BigInt(columns.subjects.length) === rowCount,
        "inconsistent_counts",
    );
    const graphs = graphOfEachRow(columns.graphs, rowCount);
    const predicates = valueOfEachRow(columns.predicates, rowCount);
    for (let index = 0; index < Number(rowCount); index++) {
        const subject = columns.subjects[index];
        const predicate = predicates[index];
        const object = columns.objects[index];
        const subjectKind = fold.definitionOf(subject).kind;
        requireRdf(
            subjectKind === "iri" || subjectKind === "blank",
            "position_constraint",
        );
        requireRdf(
            fold.definitionOf(predicate).kind === "iri",
            "position_constraint",
        );
        fold.definitionOf(object);
        const graphLabel = graphLabelOf(fold, graphs[index]);
        const terms = [
            fold.term(subject),
            fold.term(predicate),
            fold.term(object),
        ];
        fold.add(`q|${terms.join(",")}|${graphLabel ?? "-"}`, {
            kind: LINE_QUAD,
            terms,
            graph: graphLabel,
        });
    }
}

/**
 * Judges one `annotations` frame, and adds its counted annotation lines to the fold (P3 3.3, 5.1).
 * Two rows of one frame equal in every field but the count are malformed (P3-27); a row count of
 * `0` is out of range (P3-26); the counts of equal annotations add up.
 *
 * @returns the row count of the frame, which the size of the fold counts (P3 6.5).
 */
function decodeAnnotations(frame: WireFrame, fold: Fold): void {
    const rowCount = fold.reserveRows(rowCountOf(frame));
    const columns = payloadOf(frame, (cursor) => {
        cursor.record(5);
        const graphs = graphRunsOf(cursor);
        const reifiers = cursor.deltas(0n);
        const predicates = cursor.deltas(0n);
        const objects = cursor.deltas(0n);
        const counts = cursor.deltas(0n);
        return { graphs, reifiers, predicates, objects, counts };
    });
    for (const column of [
        columns.reifiers,
        columns.predicates,
        columns.objects,
        columns.counts,
    ]) {
        requireRdf(BigInt(column.length) === rowCount, "inconsistent_counts");
    }
    const graphs = graphOfEachRow(columns.graphs, rowCount);
    const seen = new Set<string>();
    for (let index = 0; index < Number(rowCount); index++) {
        const count = columns.counts[index];
        requireRdf(count > 0n, "out_of_range");
        const reifierKind = fold.definitionOf(columns.reifiers[index]).kind;
        requireRdf(
            reifierKind === "iri" || reifierKind === "blank",
            "position_constraint",
        );
        requireRdf(
            fold.definitionOf(columns.predicates[index]).kind === "iri",
            "position_constraint",
        );
        fold.definitionOf(columns.objects[index]);
        const graphLabel = graphLabelOf(fold, graphs[index]);
        const terms = [
            fold.term(columns.reifiers[index]),
            fold.term(columns.predicates[index]),
            fold.term(columns.objects[index]),
        ];
        const identity = `a|${terms.join(",")}|${graphLabel ?? "-"}`;
        requireRdf(!seen.has(identity), "unordered_or_repeated");
        seen.add(identity);
        fold.addCounted(identity, {
            kind: LINE_ANNOTATION,
            terms,
            graph: graphLabel,
            count,
        });
    }
}

/**
 * Judges one `empty_graphs` frame, and adds its empty-graph lines to the fold (P3 3, 5.1). Each
 * graph name is an `iri` or a `blank`; an exact repeat is one line.
 *
 * @returns the row count of the frame, which the size of the fold counts (P3 6.5).
 */
function decodeEmptyGraphs(frame: WireFrame, fold: Fold): void {
    const { content } = contentOf(frame);
    const rowCount = fold.reserveRows(
        strict("an empty_graphs content record (P3 3.1)", () => {
            const cursor = new RdfCursor(content);
            cursor.record(1);
            const count = cursor.positive();
            cursor.end();
            return count;
        }),
    );
    const graphs = payloadOf(frame, (cursor) => {
        cursor.record(1);
        return cursor.deltas(0n);
    });
    requireRdf(BigInt(graphs.length) === rowCount, "inconsistent_counts");
    for (const graph of graphs) {
        requireRdf(
            fold.definitionOf(graph).kind === "iri" ||
                fold.definitionOf(graph).kind === "blank",
            "position_constraint",
        );
        const label = fold.term(graph);
        fold.add(`e|${label}`, { kind: LINE_EMPTY_GRAPH, terms: [label] });
    }
}

/**
 * The content of a segment that the fold of the file takes (P3 5.1): the lines of its `terms`,
 * `quads`, `annotations` and `empty_graphs` frames, read in item order, with the charges of the
 * `terms` frames admitted against the formed total of the read (P3-102). Other frame types are
 * not read here.
 *
 * A segment whose size would take the labelled set above `ledger.limit` is `size_refused` (P3-60):
 * its frames are judged only up to the refusal, and no line of it is formed.
 *
 * @throws RangeError with the named feature when a frame of the segment is outside the formed scope.
 */
export function foldContent(
    segment: WireSegment,
    ordinal: number,
    formed: FormedLedger,
    ledger: LineLedger,
): ContentOutcome {
    const dictionary = new Dictionary();
    const fold = new Fold(dictionary, ordinal, ledger);
    try {
        judgeFrames(segment, fold, dictionary, formed);
    } catch (error) {
        if (error instanceof SizeRefused) {
            return { tag: "size_refused", size: error.size };
        }
        throw error;
    }
    if (fold.size > ledger.limit) {
        return { tag: "size_refused", size: fold.size };
    }
    const lines = fold.finalLines();
    return {
        tag: "folded",
        fold: {
            terms: fold.terms,
            lines,
            size: fold.size,
            weight: lines.reduce(
                (sum, line) => sum + lineWeightOf(line, fold.termWeights),
                0n,
            ),
            termWeights: fold.termWeights,
        },
    };
}

/** The identity of a line in the union of 5.1 item 1: its kind and slots, without an annotation's count. */
function lineKey(line: LabellingLine): string {
    return `${line.kind}|${line.terms.join(",")}|${line.graph ?? "-"}`;
}

/**
 * The fold of a file from the own folds of its segments in file order (P3 5.1 item 1): the union of
 * their lines, the counts of equal annotations added, and an empty graph that another line carries
 * removed. A blank node names its segment (P3 6.1), so equal labels of two segments stay two nodes.
 * The size is the sum of the sizes of the own folds, taken before the union (P3 6.5).
 *
 * @throws RangeError when an annotation count passes `2^64 - 1`, a refusal this producer does not form.
 */
export function unionFolds(folds: readonly ContentFold[]): ContentFold {
    const terms = new LabellingTerms();
    const weights = new Map<number, bigint>();
    const lines = new Map<string, LabellingLine>();
    let size = 0n;
    for (const own of folds) {
        size += own.size;
        const known = own.terms.terms;
        const map = known.map((term, index) => {
            const label = terms.add(term);
            weights.set(label, own.termWeights.get(index) ?? 0n);
            return label;
        });
        for (const line of own.lines) {
            const moved: LabellingLine = {
                ...line,
                terms: line.terms.map((label) => map[label]),
                graph: line.graph == null ? line.graph : map[line.graph],
            };
            const key = lineKey(moved);
            const existing = lines.get(key);
            if (existing === undefined) {
                lines.set(key, moved);
            } else if (line.kind === LINE_ANNOTATION) {
                const total = (existing.count ?? 0n) + (line.count ?? 0n);
                if (total > MAX_COUNT) {
                    throw notImplemented(
                        "an annotation count above 2^64 - 1 (P3 6.5, refusal width)",
                    );
                }
                lines.set(key, { ...existing, count: total });
            }
        }
    }
    const carried = new Set<number>();
    for (const line of lines.values()) {
        if (line.kind !== LINE_EMPTY_GRAPH && line.graph != null) {
            carried.add(line.graph);
        }
    }
    const kept = [...lines.values()].filter(
        (line) =>
            !(line.kind === LINE_EMPTY_GRAPH && carried.has(line.terms[0])),
    );
    return {
        terms,
        lines: kept,
        size,
        weight: kept.reduce(
            (sum, line) => sum + lineWeightOf(line, weights),
            0n,
        ),
        termWeights: weights,
    };
}

/** The weight of a line: its L1 encoding length with every blank leaf `fixed` (P3 6.5). */
function lineWeightOf(
    line: LabellingLine,
    weights: ReadonlyMap<number, bigint>,
): bigint {
    const terms = line.terms.reduce(
        (sum, label) => sum + (weights.get(label) ?? 0n),
        0n,
    );
    const graph = line.graph == null ? 0n : (weights.get(line.graph) ?? 0n);
    if (line.kind === LINE_QUAD) return 2n + terms + graph;
    if (line.kind === LINE_ANNOTATION) return 10n + terms + graph;
    return 1n + terms;
}

/** Judges the frames of a segment in item order, and adds their rows and terms to the fold (P3 2 to 5). */
function judgeFrames(
    segment: WireSegment,
    fold: Fold,
    dictionary: Dictionary,
    formed: FormedLedger,
): void {
    for (const frame of segment.frames) {
        const type = frame.frameType;
        // A frame without its content is opaque and adds nothing to the fold (P7 1.3).
        if (decodedOf(frame) === undefined) continue;
        if (type === TERMS_FRAME) {
            strict(`the terms frame at position ${frame.position} (P3 2)`, () =>
                decodeTerms(frame, dictionary, formed),
            );
            continue;
        }
        if (
            type !== QUADS_FRAME &&
            type !== ANNOTATIONS_FRAME &&
            type !== EMPTY_GRAPHS_FRAME
        ) {
            continue;
        }
        const decode =
            type === QUADS_FRAME
                ? decodeQuads
                : type === ANNOTATIONS_FRAME
                  ? decodeAnnotations
                  : decodeEmptyGraphs;
        strict(`the row frame at position ${frame.position} (P3 3 to 5)`, () =>
            decode(frame, fold),
        );
    }
}
