// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The content of a read by range (P7 3.9, THE DICTIONARY, FETCH and SUPPRESSION): the `terms`
//! frames of a segment decoded into its dictionary (P3 2), and the rows of the row frames read
//! over it (P3 3, P3 4.2). A frame that P3 makes opaque throws {@link Malformed}. A term that P3
//! 2.8 makes unreadable keeps its id with `readable` false. A term of storage kind `literal_ref`
//! or `literal_value_ref` is by reference: its value is not read (P7 3.9, THE DICTIONARY).

import { notImplemented } from "./v2_scope.js";

/** The storage kinds of a term (P3 2.1, `term_kind`), by their code. */
export const TERM_KIND = {
    iri: 1,
    literal: 2,
    blank: 3,
    triple: 4,
    literal_ref: 5,
    literal_value: 6,
    literal_value_ref: 7,
} as const;

/** The variant of a readable term, as the position rules of P3 1.2 read it. */
export type Variant = "iri" | "typed" | "lang" | "blank" | "triple";

/** One term of the dictionary: its id, its storage kind, and whether P3 2.8 leaves it readable. */
export interface TermEntry {
    readonly id: bigint;
    readonly kind: number;
    /** The variant, or `undefined` when the term is unreadable. */
    readonly variant: Variant | undefined;
    readonly readable: boolean;
    /** Whether the term is named by reference, directly or inside a triple at any depth. */
    readonly byReference: boolean;
    /** The text of a readable `iri` term. */
    readonly iri: string | undefined;
    /** The components of a `triple` term: its subject, predicate and object ids. */
    readonly components: readonly bigint[];
    /**
     * The canonical text of the term's value, equal for two terms exactly when their values are
     * equal (P3-18). `undefined` when the value is not formed (a term named by reference).
     */
    readonly value: string | undefined;
}

/**
 * A frame that P3 makes opaque (its payload or content is malformed, or its `id_base` is not the
 * expected base): the frame is not folded (P3 1.4) and the reader refuses it with `payload`.
 */
export class Malformed extends Error {}

/** The dictionary of a segment: its terms in id order, the ids that its frames reserve (P3 2.1). */
export class Dictionary {
    readonly terms: TermEntry[] = [];

    /** The number of ids that the frames read so far reserve. */
    get reserved(): bigint {
        return BigInt(this.terms.length);
    }

    /** The term of `id` when an earlier frame reserves it, else `undefined`. */
    get(id: bigint): TermEntry | undefined {
        return id < BigInt(this.terms.length)
            ? this.terms[Number(id)]
            : undefined;
    }
}

/** A reader of the deterministic CBOR of the payloads of this module; it refuses a non-shortest head. */
export class Cursor {
    #at = 0;

    constructor(private readonly bytes: Uint8Array) {}

    /** Whether every byte has been read. */
    get done(): boolean {
        return this.#at === this.bytes.length;
    }

    /** Refuses the bytes that remain after the item. */
    end(): void {
        if (!this.done) throw new Malformed("trailing bytes");
    }

    /** The argument of the head at the cursor, which must have major type `expected`. */
    head(expected: number): bigint {
        if (this.#at >= this.bytes.length) throw new Malformed("truncated");
        const first = this.bytes[this.#at++];
        const major = first >> 5;
        const info = first & 31;
        let arg: bigint;
        if (info < 24) {
            arg = BigInt(info);
        } else if (info <= 27) {
            const width = 1 << (info - 24);
            if (this.#at + width > this.bytes.length) {
                throw new Malformed("truncated");
            }
            arg = 0n;
            for (let index = 0; index < width; index++) {
                arg = (arg << 8n) | BigInt(this.bytes[this.#at++]);
            }
            const shortest = [24n, 256n, 65536n, 4294967296n][info - 24];
            if (arg < shortest) throw new Malformed("not_deterministic");
        } else {
            throw new Malformed("not_deterministic");
        }
        if (major !== expected) throw new Malformed("wrong_type");
        return arg;
    }

    /** The head of an array of exactly `count` elements. */
    record(count: number): void {
        if (this.head(4) !== BigInt(count)) throw new Malformed("wrong_length");
    }

    /** A `uint`. */
    uint(): bigint {
        return this.head(0);
    }

    /** An `int` of a delta column: a major type `0` or `1` head (P3 3.1). */
    int(): bigint {
        if (this.#at >= this.bytes.length) throw new Malformed("truncated");
        const major = this.bytes[this.#at] >> 5;
        if (major === 0) return this.head(0);
        if (major === 1) return -1n - this.head(1);
        throw new Malformed("wrong_type");
    }

    /** A byte string of `expected` bytes when given, read whole. */
    bytesOf(expected?: number): Uint8Array {
        const size = Number(this.head(2));
        if (expected !== undefined && size !== expected) {
            throw new Malformed("wrong_length");
        }
        return this.take(size);
    }

    /** A text string, returned as its bytes. */
    textOf(): Uint8Array {
        return this.take(Number(this.head(3)));
    }

    /** A list whose elements `read` decodes, in order. */
    list<T>(read: () => T): T[] {
        const count = this.head(4);
        const out: T[] = [];
        for (let index = 0n; index < count; index++) out.push(read());
        return out;
    }

    private take(size: number): Uint8Array {
        if (this.#at + size > this.bytes.length) {
            throw new Malformed("truncated");
        }
        const out = this.bytes.subarray(this.#at, this.#at + size);
        this.#at += size;
        return out;
    }
}

const TERM_ORDER_CANONICAL = 1n;
const TERM_ORDER_ARRIVAL = 2n;
const LITERAL_TYPED = 1;
const LITERAL_LANGUAGE = 2;
const LITERAL_LANGUAGE_LTR = 3;
const LITERAL_LANGUAGE_RTL = 4;
const DIGEST_LENGTH = 32;
const U64_LIMIT = 1n << 64n;

function isUtf8(bytes: Uint8Array): boolean {
    try {
        new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        return true;
    } catch {
        return false;
    }
}

function utf8(bytes: Uint8Array): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function hexOf(bytes: Uint8Array): string {
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
        "",
    );
}

/**
 * The texts of a block by front coding (P3 2.3): term `i` is the first `prefix[i]` bytes of
 * term `i - 1` followed by its suffix; a restart has prefix `0`.
 */
function frontCoded(
    prefixes: readonly bigint[],
    lengths: readonly bigint[],
    suffixes: Uint8Array,
    restart: bigint,
): Uint8Array[] {
    const total = lengths.reduce((sum, length) => sum + length, 0n);
    if (total !== BigInt(suffixes.length)) {
        throw new Malformed("inconsistent_counts");
    }
    const texts: Uint8Array[] = [];
    let offset = 0;
    let previous = new Uint8Array();
    prefixes.forEach((prefix, index) => {
        const restarting = BigInt(index) % restart === 0n;
        if (restarting) {
            if (prefix !== 0n) throw new Malformed("forbidden_combination");
        } else if (prefix > BigInt(previous.length)) {
            throw new Malformed("out_of_range");
        }
        const retained = Number(prefix);
        const length = Number(lengths[index]);
        const suffix = suffixes.subarray(offset, offset + length);
        offset += length;
        // The prefix is the longest common prefix: the byte after it differs (P3-12).
        if (
            !restarting &&
            retained < previous.length &&
            suffix.length > 0 &&
            previous[retained] === suffix[0]
        ) {
            throw new Malformed("not_deterministic");
        }
        const text = new Uint8Array(retained + suffix.length);
        text.set(previous.subarray(0, retained));
        text.set(suffix, retained);
        texts.push(text);
        previous = text;
    });
    return texts;
}

/** The result of decoding one `terms` frame: the ids it reserves and its terms in id order. */
export interface TermsFrame {
    readonly terms: TermEntry[];
}

/**
 * Decodes the `terms` frame of a content record and a payload over `dictionary` (P3 2.1 to 2.6,
 * 2.8). `charge` is called once with the formed-length charge of the frame, before any text of it
 * is formed (P3 2.3); it may throw to refuse the frame. A frame that P3 makes opaque throws
 * {@link Malformed}. The terms that are unreadable are returned with `readable` false.
 *
 * @throws Malformed when the frame is opaque (P3 2.1 to 2.3, 2.5).
 * @throws RangeError with the feature name for a block that this reader does not form (tag 6).
 */
export function decodeTermsFrame(
    content: Uint8Array,
    payload: Uint8Array,
    dictionary: Dictionary,
    charge: (units: bigint) => void,
): TermsFrame {
    const record = new Cursor(content);
    record.record(4);
    const idBase = record.uint();
    const runs = record.list(() => {
        record.record(2);
        const kind = record.uint();
        const count = record.uint();
        return { kind, count };
    });
    const order = record.uint();
    const restart = record.uint();
    record.end();
    if (order !== TERM_ORDER_CANONICAL && order !== TERM_ORDER_ARRIVAL) {
        throw new Malformed("unregistered_value");
    }
    if (restart === 0n) throw new Malformed("out_of_range");
    if (runs.length === 0) throw new Malformed("out_of_range");
    runs.forEach((run, index) => {
        if (run.kind < 1n || run.kind > 7n) {
            throw new Malformed("unregistered_value");
        }
        if (run.count === 0n) throw new Malformed("out_of_range");
        if (index > 0 && runs[index - 1].kind === run.kind) {
            throw new Malformed("not_deterministic");
        }
    });
    const reserving = runs.reduce((sum, run) => sum + run.count, 0n);
    if (dictionary.reserved + reserving > U64_LIMIT) {
        throw new Malformed("out_of_range");
    }
    if (idBase !== dictionary.reserved)
        throw new Malformed("inconsistent_counts");

    const body = new Cursor(payload);
    body.record(2);
    const blocksArity = body.head(4);
    if (blocksArity !== BigInt(runs.length)) {
        throw new Malformed("inconsistent_counts");
    }
    const blocks = runs.map((run) =>
        readBlock(body, Number(run.kind), run.count),
    );
    const languages = body.list(() => body.textOf());
    body.end();
    languages.forEach((text) => {
        if (!isUtf8(text)) throw new Malformed("wrong_type");
    });
    for (let index = 0; index < languages.length; index++) {
        for (let other = index + 1; other < languages.length; other++) {
            if (sameBytes(languages[index], languages[other])) {
                throw new Malformed("not_deterministic");
            }
        }
    }
    checkLanguageOrder(blocks, languages.length);

    let formed = 0n;
    for (const block of blocks) {
        if (block.kind === 1 || block.kind === 2) {
            for (const prefix of block.prefixes) formed += prefix;
        }
    }
    charge(formed);

    const terms: TermEntry[] = [];
    const lookup = (id: bigint): TermEntry | undefined => {
        if (id < dictionary.reserved) return dictionary.get(id);
        return terms[Number(id - dictionary.reserved)];
    };
    let next = dictionary.reserved;
    for (const block of blocks) {
        const texts =
            block.kind === 1 || block.kind === 2
                ? frontCoded(
                      block.prefixes,
                      block.lengths,
                      block.suffixes,
                      restart,
                  )
                : [];
        let datatypeIndex = 0;
        let languageIndex = 0;
        for (let index = 0; index < block.count; index++) {
            const id = next + BigInt(index);
            const own = (entry: Omit<TermEntry, "id">): TermEntry => ({
                id,
                ...entry,
            });
            if (block.kind === 1) {
                const text = texts[index];
                terms.push(
                    isUtf8(text)
                        ? own({
                              kind: 1,
                              variant: "iri",
                              readable: true,
                              byReference: false,
                              iri: utf8(text),
                              components: [],
                              value: JSON.stringify(["i", utf8(text)]),
                          })
                        : own({
                              kind: 1,
                              variant: undefined,
                              readable: false,
                              byReference: false,
                              iri: undefined,
                              components: [],
                              value: undefined,
                          }),
                );
            } else if (block.kind === 2 || block.kind === 5) {
                const form = block.forms[index];
                let datatype: bigint | undefined;
                let language: Uint8Array | undefined;
                if (form === LITERAL_TYPED) {
                    datatype = block.datatypes[datatypeIndex++];
                } else {
                    language =
                        languages[
                            Number(block.languageIndexes[languageIndex++])
                        ];
                }
                const referenced = typedTermState(lookup, id, datatype);
                const lexical = block.kind === 2 ? texts[index] : undefined;
                const lexicalOk = lexical === undefined || isUtf8(lexical);
                const readable = lexicalOk && referenced === "readable";
                // The typing of a literal: the value of its datatype, or its language text (P3 2.5).
                const typing =
                    datatype !== undefined
                        ? lookup(datatype)?.value
                        : language === undefined
                          ? undefined
                          : JSON.stringify(["lang", utf8(language)]);
                let value: string | undefined;
                if (readable && typing !== undefined) {
                    if (block.kind === 2 && lexical !== undefined) {
                        value = JSON.stringify([
                            "literal",
                            form,
                            typing,
                            hexOf(lexical),
                        ]);
                    } else if (block.kind === 5) {
                        // A literal named by reference is written alike by its digest and length (P3-27).
                        value = JSON.stringify([
                            "ref",
                            form,
                            typing,
                            hexOf(block.digests[index]),
                            String(block.lengths[index]),
                        ]);
                    }
                }
                terms.push(
                    own({
                        kind: block.kind,
                        variant: readable
                            ? form === LITERAL_TYPED
                                ? "typed"
                                : "lang"
                            : undefined,
                        readable,
                        byReference: block.kind === 5,
                        iri: undefined,
                        components: [],
                        value,
                    }),
                );
            } else if (block.kind === 3) {
                terms.push(
                    own({
                        kind: 3,
                        variant: "blank",
                        readable: true,
                        byReference: false,
                        iri: undefined,
                        components: [],
                        value: JSON.stringify([
                            "b",
                            hexOf(block.labels[index]),
                        ]),
                    }),
                );
            } else if (block.kind === 4) {
                const components = [
                    block.subjects[index],
                    block.predicates[index],
                    block.objects[index],
                ];
                const state = tripleState(lookup, id, components);
                const componentValues = components.map(
                    (component) => lookup(component)?.value,
                );
                const tripleValue = componentValues.every(
                    (component) => component !== undefined,
                )
                    ? JSON.stringify(["T", ...componentValues])
                    : undefined;
                terms.push(
                    own({
                        kind: 4,
                        variant: state ? "triple" : undefined,
                        readable: state,
                        byReference: components.some(
                            (component) =>
                                lookup(component)?.byReference === true,
                        ),
                        iri: undefined,
                        components,
                        value: state ? tripleValue : undefined,
                    }),
                );
            } else if (block.kind === 7) {
                terms.push(
                    own({
                        kind: 7,
                        variant: "typed",
                        readable: true,
                        byReference: true,
                        iri: undefined,
                        components: [],
                        value: JSON.stringify([
                            "valueRef",
                            hexOf(block.digests[index]),
                            String(block.lengths[index]),
                        ]),
                    }),
                );
            } else {
                throw notImplemented(
                    "a term of kind 6 (P3 2.6, the typed values of tag 6)",
                );
            }
        }
        next += BigInt(block.count);
    }
    return { terms };
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/**
 * Judges a literal's datatype (P3 2.8, items 2 to 4): the datatype id must be smaller than the
 * term's own id, must name a readable `iri`. Returns `readable` when the literal stays readable.
 */
function typedTermState(
    lookup: (id: bigint) => TermEntry | undefined,
    id: bigint,
    datatype: bigint | undefined,
): "readable" | "unreadable" {
    if (datatype === undefined) return "readable";
    if (datatype >= id) return "unreadable";
    const target = lookup(datatype);
    if (target === undefined || target.variant !== "iri") return "unreadable";
    return target.readable ? "readable" : "unreadable";
}

/**
 * Judges the components of a triple (P3 2.8, items 2 to 4): each component is smaller than the
 * triple's own id, its subject is an `iri` or a `blank`, its predicate an `iri`, and each is readable.
 */
function tripleState(
    lookup: (id: bigint) => TermEntry | undefined,
    id: bigint,
    components: readonly bigint[],
): boolean {
    if (components.some((component) => component >= id)) return false;
    const [subject, predicate] = components.map((component) =>
        lookup(component),
    );
    if (subject === undefined || predicate === undefined) return false;
    if (!subject.readable || !predicate.readable) return false;
    if (subject.variant !== "iri" && subject.variant !== "blank") return false;
    if (predicate.variant !== "iri") return false;
    const object = lookup(components[2]);
    return object !== undefined && object.readable;
}

interface Block {
    kind: number;
    count: number;
    prefixes: bigint[];
    lengths: bigint[];
    suffixes: Uint8Array;
    forms: number[];
    datatypes: bigint[];
    languageIndexes: bigint[];
    subjects: bigint[];
    predicates: bigint[];
    objects: bigint[];
    labels: Uint8Array[];
    digests: Uint8Array[];
}

const EMPTY_BLOCK: Omit<Block, "kind" | "count"> = {
    labels: [],
    digests: [],
    prefixes: [],
    lengths: [],
    suffixes: new Uint8Array(),
    forms: [],
    datatypes: [],
    languageIndexes: [],
    subjects: [],
    predicates: [],
    objects: [],
};

/** Reads the block of a run of `kind` with `count` terms (P3 2.2, P3-8 to P3-10). */
function readBlock(body: Cursor, kind: number, count: bigint): Block {
    const n = Number(count);
    const block = (overrides: Partial<Block>): Block => ({
        ...EMPTY_BLOCK,
        kind,
        count: n,
        ...overrides,
    });
    const tag = (arity: number): void => {
        body.record(arity);
        if (body.uint() !== BigInt(kind)) {
            throw new Malformed("forbidden_combination");
        }
    };
    const exactly = (list: readonly unknown[]): void => {
        if (list.length !== n) throw new Malformed("inconsistent_counts");
    };
    switch (kind) {
        case 1: {
            tag(4);
            const prefixes = body.list(() => body.uint());
            const lengths = body.list(() => body.uint());
            const suffixes = body.bytesOf();
            exactly(prefixes);
            exactly(lengths);
            return block({ prefixes, lengths, suffixes });
        }
        case 2: {
            tag(7);
            const prefixes = body.list(() => body.uint());
            const lengths = body.list(() => body.uint());
            const suffixes = body.bytesOf();
            const forms = body.list(() => Number(body.uint()));
            const datatypes = body.list(() => body.uint());
            const languageIndexes = body.list(() => body.uint());
            exactly(prefixes);
            exactly(lengths);
            exactly(forms);
            checkForms(forms);
            if (
                datatypes.length !==
                forms.filter((form) => form === LITERAL_TYPED).length
            ) {
                throw new Malformed("inconsistent_counts");
            }
            if (
                languageIndexes.length !==
                forms.filter((form) => form !== LITERAL_TYPED).length
            ) {
                throw new Malformed("inconsistent_counts");
            }
            return block({
                prefixes,
                lengths,
                suffixes,
                forms,
                datatypes,
                languageIndexes,
            });
        }
        case 3: {
            tag(2);
            const labels = body.list(() => body.bytesOf());
            exactly(labels);
            return block({ labels });
        }
        case 4: {
            tag(4);
            const subjects = body.list(() => body.uint());
            const predicates = body.list(() => body.uint());
            const objects = body.list(() => body.uint());
            exactly(subjects);
            exactly(predicates);
            exactly(objects);
            return block({ subjects, predicates, objects });
        }
        case 5: {
            tag(6);
            const digests = body.list(() => body.bytesOf(DIGEST_LENGTH));
            const lengths = body.list(() => body.uint());
            const forms = body.list(() => Number(body.uint()));
            const datatypes = body.list(() => body.uint());
            const languageIndexes = body.list(() => body.uint());
            exactly(digests);
            exactly(lengths);
            exactly(forms);
            checkForms(forms);
            if (
                datatypes.length !==
                forms.filter((form) => form === LITERAL_TYPED).length
            ) {
                throw new Malformed("inconsistent_counts");
            }
            if (
                languageIndexes.length !==
                forms.filter((form) => form !== LITERAL_TYPED).length
            ) {
                throw new Malformed("inconsistent_counts");
            }
            return block({
                forms,
                datatypes,
                languageIndexes,
                lengths,
                digests,
            });
        }
        case 7: {
            tag(3);
            const digests = body.list(() => body.bytesOf(DIGEST_LENGTH));
            const lengths = body.list(() => body.uint());
            exactly(digests);
            exactly(lengths);
            return block({ lengths, digests });
        }
        default:
            throw notImplemented(
                `a term of kind ${kind} (P3 2.6, the typed values of tag 6)`,
            );
    }
}

function checkForms(forms: readonly number[]): void {
    for (const form of forms) {
        if (
            form !== LITERAL_TYPED &&
            form !== LITERAL_LANGUAGE &&
            form !== LITERAL_LANGUAGE_LTR &&
            form !== LITERAL_LANGUAGE_RTL
        ) {
            throw new Malformed("unregistered_value");
        }
    }
}

/**
 * The language table is used in the order of first use over the blocks (P3-14): each index is
 * below the table length, and the indexes first used appear in ascending order.
 */
function checkLanguageOrder(blocks: readonly Block[], languages: number): void {
    const seen: bigint[] = [];
    for (const block of blocks) {
        for (const index of block.languageIndexes) {
            if (index >= BigInt(languages)) throw new Malformed("out_of_range");
            if (!seen.includes(index)) {
                if (index !== BigInt(seen.length)) {
                    throw new Malformed("not_deterministic");
                }
                seen.push(index);
            }
        }
    }
    if (seen.length !== languages) throw new Malformed("not_deterministic");
}

/** The row types whose rows the graph directory names (P5 4.1, `graph_directory`). */
export const ROW_FRAME_TYPES = [2, 3, 4, 5] as const;

/** A row of a row frame: its graph (`null` for the default graph), its term ids and its count. */
export interface SparseRow {
    /** The zero-based index of the row in its frame (P3 3.1). */
    readonly index: number;
    /** The graph id, or `null` for the default graph. */
    readonly graph: bigint | null;
    /** The term ids of the row, in the order of its columns. */
    readonly ids: readonly bigint[];
}

/** The rows of a row frame, decoded (P3 3.1 to 3.3). */
export interface RowFrame {
    readonly type: number;
    readonly rows: SparseRow[];
}

/** The graph runs of a row frame: each graph and its rows (P3 3.1). */
function graphRuns(cursor: Cursor, rowCount: bigint): (bigint | null)[] {
    const runs = cursor.list(() => {
        cursor.record(2);
        const arity = cursor.head(4);
        const tag = cursor.uint();
        let graph: bigint | null;
        if (tag === 1n && arity === 1n) {
            graph = null;
        } else if (tag === 2n && arity === 2n) {
            graph = cursor.uint();
        } else {
            throw new Malformed("wrong_type");
        }
        const rows = cursor.uint();
        if (rows === 0n) throw new Malformed("out_of_range");
        return { graph, rows };
    });
    let total = 0n;
    runs.forEach((run, index) => {
        if (index > 0 && runs[index - 1].graph === run.graph) {
            throw new Malformed("not_deterministic");
        }
        total += run.rows;
    });
    if (total !== rowCount) throw new Malformed("inconsistent_counts");
    const graphOfRow: (bigint | null)[] = [];
    for (const run of runs) {
        for (let index = 0n; index < run.rows; index++) {
            graphOfRow.push(run.graph);
        }
    }
    return graphOfRow;
}

/** A `run_column` expanded to one value per row (P3 3.1). */
function runColumn(cursor: Cursor, rowCount: bigint): bigint[] {
    const runs = cursor.list(() => {
        cursor.record(2);
        const value = cursor.uint();
        const count = cursor.uint();
        if (count === 0n) throw new Malformed("out_of_range");
        return { value, count };
    });
    const out: bigint[] = [];
    let total = 0n;
    runs.forEach((run, index) => {
        if (index > 0 && runs[index - 1].value === run.value) {
            throw new Malformed("not_deterministic");
        }
        total += run.count;
        for (let k = 0n; k < run.count; k++) out.push(run.value);
    });
    if (total !== rowCount) throw new Malformed("inconsistent_counts");
    return out;
}

/** A `delta_column` of `rowCount` values, each the running sum of its deltas (P3 3.1, P3-23). */
function deltaColumn(cursor: Cursor, rowCount: bigint): bigint[] {
    const deltas = cursor.list(() => cursor.int());
    if (BigInt(deltas.length) !== rowCount) {
        throw new Malformed("inconsistent_counts");
    }
    let value = 0n;
    return deltas.map((delta) => {
        value += delta;
        if (value < 0n || value >= U64_LIMIT)
            throw new Malformed("out_of_range");
        return value;
    });
}

/**
 * Decodes the row frame of `type` with the content record `content` and the payload `payload`
 * (P3 3.1 to 3.3). A frame that P3 makes opaque throws {@link Malformed}.
 */
export function decodeRowFrame(
    type: number,
    content: Uint8Array,
    payload: Uint8Array,
    dictionary: Dictionary,
    defined: bigint,
): RowFrame {
    // Two ids are equal when they are one id or name terms that are written alike (P3-27). An id
    // that the frame does not define is equal only to itself.
    const writtenAlike = (id: bigint): string => {
        if (id >= defined) return `undefined:${id}`;
        return dictionary.get(id)?.value ?? `id:${id}`;
    };
    const head = new Cursor(content);
    let rowCount: bigint;
    if (type === 5) {
        head.record(1);
        rowCount = head.uint();
    } else {
        head.record(2);
        const order = head.uint();
        if (order !== 1n && order !== 2n) {
            throw new Malformed("unregistered_value");
        }
        rowCount = head.uint();
    }
    head.end();
    if (rowCount === 0n) throw new Malformed("out_of_range");
    const cursor = new Cursor(payload);
    if (type === 5) {
        cursor.record(1);
        const graphs = deltaColumn(cursor, rowCount);
        cursor.end();
        return {
            type,
            rows: graphs.map((graph, index) => ({
                index,
                graph,
                ids: [],
            })),
        };
    }
    if (type === 2) {
        cursor.record(4);
        const graphOf = graphRuns(cursor, rowCount);
        const predicates = runColumn(cursor, rowCount);
        const objects = deltaColumn(cursor, rowCount);
        const subjects = deltaColumn(cursor, rowCount);
        cursor.end();
        return { type, rows: rowsOf(graphOf, subjects, predicates, objects) };
    }
    if (type === 3) {
        cursor.record(3);
        const graphOf = graphRuns(cursor, rowCount);
        const reifiers = deltaColumn(cursor, rowCount);
        const triples = deltaColumn(cursor, rowCount);
        cursor.end();
        return {
            type,
            rows: graphOf.map((graph, index) => ({
                index,
                graph,
                ids: [reifiers[index], triples[index]],
            })),
        };
    }
    if (type === 4) {
        cursor.record(5);
        const graphOf = graphRuns(cursor, rowCount);
        const reifiers = deltaColumn(cursor, rowCount);
        const predicates = deltaColumn(cursor, rowCount);
        const objects = deltaColumn(cursor, rowCount);
        const counts = deltaColumn(cursor, rowCount);
        cursor.end();
        const seen = new Set<string>();
        return {
            type,
            rows: graphOf.map((graph, index) => {
                if (counts[index] === 0n) throw new Malformed("out_of_range");
                const key = JSON.stringify([
                    graph === null ? null : writtenAlike(graph),
                    writtenAlike(reifiers[index]),
                    writtenAlike(predicates[index]),
                    writtenAlike(objects[index]),
                ]);
                if (seen.has(key)) throw new Malformed("unordered_or_repeated");
                seen.add(key);
                return {
                    index,
                    graph,
                    ids: [reifiers[index], predicates[index], objects[index]],
                };
            }),
        };
    }
    throw new Malformed("unregistered_value");
}

function rowsOf(
    graphOf: readonly (bigint | null)[],
    subjects: readonly bigint[],
    predicates: readonly bigint[],
    objects: readonly bigint[],
): SparseRow[] {
    return graphOf.map((graph, index) => ({
        index,
        graph,
        ids: [subjects[index], predicates[index], objects[index]],
    }));
}

/** The outcome of a row under P3 4.2: a line, dropped (not a line), or held (opaque_term). */
export type RowState = "line" | "dropped" | "held";

/**
 * The state of a row of a folded frame, by the four conditions of P3 4.2 in their order. `defined`
 * is the number of ids that the terms frames before the row's frame reserve.
 */
export function rowState(
    row: SparseRow,
    type: number,
    dictionary: Dictionary,
    defined: bigint,
): RowState {
    const named: bigint[] = row.graph === null ? [] : [row.graph];
    const all = [...named, ...row.ids];
    if (all.some((id) => id >= defined)) return "dropped";
    if (all.some((id) => dictionary.get(id)?.readable !== true)) return "held";
    const variantOf = (id: bigint): string | undefined =>
        dictionary.get(id)?.variant;
    const subjectOk = (id: bigint): boolean => {
        const v = variantOf(id);
        return v === "iri" || v === "blank";
    };
    const predicateOk = (id: bigint): boolean => variantOf(id) === "iri";
    if (row.graph !== null && !subjectOk(row.graph)) return "dropped";
    if (type === 2) {
        const [subject, predicate] = row.ids;
        if (!subjectOk(subject) || !predicateOk(predicate)) return "dropped";
    } else if (type === 3) {
        const [reifier, triple] = row.ids;
        if (!subjectOk(reifier) || variantOf(triple) !== "triple") {
            return "dropped";
        }
    } else if (type === 4) {
        const [reifier, predicate] = row.ids;
        if (!subjectOk(reifier) || !predicateOk(predicate)) return "dropped";
    } else if (type === 5) {
        if (row.graph === null || !subjectOk(row.graph)) return "dropped";
    }
    return "line";
}

/** Whether a row names a term by reference, directly or inside a triple at any depth (P7 3.9). */
export function namesByReference(
    row: SparseRow,
    dictionary: Dictionary,
): boolean {
    const named: bigint[] = row.graph === null ? [] : [row.graph];
    return [...named, ...row.ids].some(
        (id) => dictionary.get(id)?.byReference === true,
    );
}
