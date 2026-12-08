// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * The typed input of the L1 canonical labelling: its terms, its lines, the encoding of
 * a line under a partial labelling, and the digest of a positioned sequence (L1 3.7 and
 * 7.6).
 *
 * A byte string is a JavaScript string whose code units are the bytes, so the `<`
 * order of two byte strings is the bytewise order of L1.
 *
 * @throws LabellingRefused when a term or a line is not a valid L1 input, when two
 *   graph names conflict, or when a width of the input exceeds 64 bits.
 */

import { blake3 } from "@noble/hashes/blake3.js";
import { UINT_MAX, sortRounds } from "./v2_budget.js";

/** A byte string: each code unit is one byte (0 to 255). */
export type Bytes = string;

/** The derive-key context of the sequence digest (L1 7.6). */
export const LINE_CONTEXT = "nested-refinement-labelling 1 lines";

/** `ceil(length / 8)`. */
export function blocks(length: number): number {
    return Math.floor((length + 7) / 8);
}

/** `R(k)`: the rounds of a merge sort of `k` items (L1 8.6). */
export function rounds(items: number): number {
    return sortRounds(items);
}

/** The bit length of a non-negative integer, `0` for `0`. */
export function bitLength(value: number): number {
    return value === 0 ? 0 : value.toString(2).length;
}

/** Compares two byte strings bytewise: `-1`, `0` or `1`. */
export function compareBytes(left: Bytes, right: Bytes): number {
    return left < right ? -1 : left > right ? 1 : 0;
}

/** Converts a byte string to a `Uint8Array`. */
export function toUint8(bytes: Bytes): Uint8Array {
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
        out[i] = bytes.charCodeAt(i);
    }
    return out;
}

/**
 * Converts a `Uint8Array` to a byte string. The bytes are joined in chunks: a string built one
 * byte at a time holds a node per byte until it is flattened, which is several times the size of
 * the text itself.
 */
export function fromUint8(bytes: Uint8Array): Bytes {
    const chunks: string[] = [];
    for (let i = 0; i < bytes.length; i += 8192) {
        chunks.push(String.fromCharCode(...bytes.subarray(i, i + 8192)));
    }
    return chunks.join("");
}

/** The UTF-8 encoding of a text, as a byte string. */
export function utf8Bytes(text: string): Bytes {
    return fromUint8(new TextEncoder().encode(text));
}

/** Returns the value, or throws when it is absent or null. */
export function need<T>(value: T | null | undefined, what: string): T {
    if (value === undefined || value === null) {
        throw new Error(`labelling invariant: ${what} is absent`);
    }
    return value;
}

/** Appends bytes, integers and octet strings in the encoding of L1 3.7. */
export class ByteWriter {
    readonly #parts: number[] = [];

    byte(value: number): void {
        this.#parts.push(value);
    }

    /** An unsigned 64-bit integer, big-endian in eight bytes (`_uint` of the reference). */
    uint(value: number | bigint): void {
        const v = BigInt(value);
        for (let shift = 56n; shift >= 0n; shift -= 8n) {
            this.#parts.push(Number((v >> shift) & 0xffn));
        }
    }

    /** A byte string preceded by its length in eight bytes. */
    octets(value: Bytes): void {
        this.uint(value.length);
        this.text(value);
    }

    text(value: Bytes): void {
        for (let i = 0; i < value.length; i++) {
            this.#parts.push(value.charCodeAt(i));
        }
    }

    toBytes(): Bytes {
        let out = "";
        for (let i = 0; i < this.#parts.length; i += 8192) {
            out += String.fromCharCode(...this.#parts.slice(i, i + 8192));
        }
        return out;
    }
}

/** The writes of an encoding of L1 3.7, whichever sink holds it. */
interface EncodingSink {
    byte(value: number): void;
    uint(value: number | bigint): void;
    octets(value: Bytes): void;
    text(value: Bytes): void;
}

/**
 * Collects an encoding as byte-string pieces. A text that the encoding holds is kept by
 * reference, so the pieces of a long text are not copied (the sequence digest of L1 7.6
 * streams them).
 */
class PieceWriter implements EncodingSink {
    readonly #pieces: Bytes[] = [];
    #pending = "";

    byte(value: number): void {
        this.#pending += String.fromCharCode(value);
    }

    uint(value: number | bigint): void {
        const v = BigInt(value);
        for (let shift = 56n; shift >= 0n; shift -= 8n) {
            this.#pending += String.fromCharCode(Number((v >> shift) & 0xffn));
        }
    }

    octets(value: Bytes): void {
        this.uint(value.length);
        this.text(value);
    }

    text(value: Bytes): void {
        if (this.#pending !== "") {
            this.#pieces.push(this.#pending);
            this.#pending = "";
        }
        this.#pieces.push(value);
    }

    /** The pieces written so far, whose concatenation is the encoding. */
    toPieces(): readonly Bytes[] {
        if (this.#pending !== "") {
            this.#pieces.push(this.#pending);
            this.#pending = "";
        }
        return this.#pieces;
    }
}

/**
 * Compares the encodings that two piece sequences concatenate, bytewise, without joining
 * them: `-1`, `0` or `1`.
 */
function comparePieces(
    left: readonly Bytes[],
    right: readonly Bytes[],
): number {
    let i = 0;
    let j = 0;
    let offsetLeft = 0;
    let offsetRight = 0;
    while (i < left.length && j < right.length) {
        const a = need(left[i], "piece");
        const b = need(right[j], "piece");
        const n = Math.min(a.length - offsetLeft, b.length - offsetRight);
        const x =
            offsetLeft === 0 && n === a.length
                ? a
                : a.substring(offsetLeft, offsetLeft + n);
        const y =
            offsetRight === 0 && n === b.length
                ? b
                : b.substring(offsetRight, offsetRight + n);
        if (x !== y) {
            return x < y ? -1 : 1;
        }
        offsetLeft += n;
        offsetRight += n;
        if (offsetLeft === a.length) {
            i++;
            offsetLeft = 0;
        }
        if (offsetRight === b.length) {
            j++;
            offsetRight = 0;
        }
    }
    const leftRemains = hasRemainder(left, i, offsetLeft);
    const rightRemains = hasRemainder(right, j, offsetRight);
    if (leftRemains === rightRemains) {
        return 0;
    }
    return leftRemains ? 1 : -1;
}

/** Whether the pieces from `from` (with `offset` bytes of the first one read) hold a byte. */
function hasRemainder(
    pieces: readonly Bytes[],
    from: number,
    offset: number,
): boolean {
    for (let k = from; k < pieces.length; k++) {
        const left =
            need(pieces[k], "piece").length - (k === from ? offset : 0);
        if (left > 0) {
            return true;
        }
    }
    return false;
}

/** Positions of blank nodes: `has` and `get` of the fixed nodes of an encoding. */
export interface Lookup {
    has(node: Bytes): boolean;
    get(node: Bytes): number | undefined;
}

/** The lookup of an encoding with no fixed node. */
export const NO_POSITIONS: Lookup = {
    has: () => false,
    get: () => undefined,
};

/**
 * A refusal of the L1 input (L1 7.11): `kind` is `input`, `graph`, `width` or `limit`,
 * `reason` names the fault, and `blank` is the least blank source of a graph conflict.
 */
export class LabellingRefused extends Error {
    readonly kind: string;
    readonly reason: string;
    readonly blank: Bytes | null;

    constructor(kind: string, reason: string, blank: Bytes | null = null) {
        super(`labelling refused: ${kind} (${reason})`);
        this.name = "LabellingRefused";
        this.kind = kind;
        this.reason = reason;
        this.blank = blank;
    }
}

/** An IRI, a literal, a blank node or a triple term. A triple names interned term IDs. */
export type LabellingTerm =
    | { readonly kind: "iri"; readonly value: Bytes }
    | {
          readonly kind: "literal";
          readonly lexical: Bytes;
          readonly datatype: Bytes;
          readonly language: Bytes | null;
          readonly direction: "ltr" | "rtl" | null;
      }
    | { readonly kind: "blank"; readonly source: Bytes }
    | {
          readonly kind: "triple";
          readonly subject: number;
          readonly predicate: number;
          readonly object: number;
      };

/** The saturation of a logical size at `2^64` (L1 8.6, the term sizes). */
const SATURATION = 2 ** 64;

/**
 * Interns typed terms and records their logical sizes. A triple names terms interned
 * before it.
 */
export class LabellingTerms {
    readonly #terms: LabellingTerm[] = [];
    readonly #sizes: Array<[number, number]> = [];
    readonly #ids = new Map<string, number>();

    /**
     * Returns the shared ID of a valid term.
     *
     * @throws LabellingRefused with `input` when a triple names an unknown term.
     */
    add(term: LabellingTerm): number {
        const size = this.#size(term);
        const key = JSON.stringify(term);
        const found = this.#ids.get(key);
        if (found !== undefined) {
            return found;
        }
        const identity = this.#terms.length;
        this.#terms.push(term);
        this.#sizes.push(size);
        this.#ids.set(key, identity);
        return identity;
    }

    /** The interned terms in ID order. */
    get terms(): readonly LabellingTerm[] {
        return this.#terms;
    }

    /** Whether `ref` names an interned term. */
    has(ref: number): boolean {
        return (
            Number.isSafeInteger(ref) && ref >= 0 && ref < this.#terms.length
        );
    }

    /** The term with the given ID. */
    term(ref: number): LabellingTerm {
        return need(this.#terms[ref], `term ${ref}`);
    }

    /** The `[length, occurrences]` of the all-free encoding of a term. */
    size(ref: number): [number, number] {
        return need(this.#sizes[ref], `term size ${ref}`);
    }

    /** The number of interned terms. */
    get count(): number {
        return this.#terms.length;
    }

    #size(term: LabellingTerm): [number, number] {
        switch (term.kind) {
            case "iri":
                return [9 + term.value.length, 0];
            case "literal": {
                const language =
                    term.language === null ? 0 : 8 + term.language.length;
                return [
                    19 +
                        term.lexical.length +
                        term.datatype.length +
                        language +
                        (term.direction === null ? 0 : 1),
                    0,
                ];
            }
            case "blank":
                return [1, 1];
            case "triple": {
                if (
                    !this.has(term.subject) ||
                    !this.has(term.predicate) ||
                    !this.has(term.object)
                ) {
                    throw new LabellingRefused("input", "slot");
                }
                const parts = [term.subject, term.predicate, term.object].map(
                    (ref) => this.size(ref),
                );
                return [
                    Math.min(
                        SATURATION,
                        1 + parts.reduce((s, [n]) => s + n, 0),
                    ),
                    Math.min(
                        SATURATION,
                        parts.reduce((s, [, n]) => s + n, 0),
                    ),
                ];
            }
        }
    }
}

/** The kinds of L1 lines: quad, reifier binding, annotation, empty graph, record. */
export type LineKind = 0x40 | 0x41 | 0x42 | 0x43 | 0x44;

/**
 * One line of the input. The term references follow the order of the kind: a quad
 * `(s, p, o)`, a reifier binding `(r, triple)`, an annotation `(r, p, o)` with `count`,
 * an empty graph `(graph)` and a record `(terms)` with `payload`. `graph` is the
 * optional graph term of the kinds `0x40` to `0x42`.
 */
export interface LabellingLine {
    readonly kind: LineKind;
    readonly terms: readonly number[];
    readonly graph?: number | null;
    readonly count?: bigint | null;
    readonly payload?: Bytes | null;
}

/** The number of term references of each fixed-shape kind; a record takes any number. */
const ARITY: Record<LineKind, number | null> = {
    0x40: 3,
    0x41: 2,
    0x42: 3,
    0x43: 1,
    0x44: null,
};

interface Slots {
    readonly kind: LineKind;
    readonly terms: readonly number[];
    readonly graph: number | null;
    readonly count: bigint | null;
    readonly payload: Bytes | null;
}

function orderedTerms(shape: Slots): number[] {
    return shape.graph === null
        ? [...shape.terms]
        : [...shape.terms, shape.graph];
}

function headerLength(shape: Slots): number {
    if (shape.payload !== null) {
        return 17 + shape.payload.length;
    }
    return (
        1 +
        (shape.count !== null ? 8 : 0) +
        (shape.kind === 0x40 || shape.kind === 0x41 || shape.kind === 0x42
            ? 1
            : 0)
    );
}

/** The digest of a positioned sequence of lines (L1 7.6). */
export interface PositionedSequence {
    readonly digest: Uint8Array;
}

/**
 * A validated sequence of L1 lines over an interned term table (L1 3.3, 3.7).
 *
 * @throws LabellingRefused when a line is malformed (`input`), two graph names conflict
 *   (`graph`), or a count or total exceeds 64 bits (`width`).
 */
export class LabellingInput {
    readonly #terms: readonly LabellingTerm[];
    readonly #sizes: ReadonlyArray<readonly [number, number]>;
    readonly #lines: readonly Slots[];

    constructor(terms: LabellingTerms, lines: Iterable<LabellingLine>) {
        const slots: Slots[] = [];
        const seen = new Set<string>();
        const empty = new Set<number>();
        const named = new Set<number>();
        const faults = new Set<string>();
        const widths = new Set<string>();
        let totalLength = 0n;
        let totalOccurrences = 0n;
        for (const line of lines) {
            const shape = slotsOf(line);
            if (!validSlots(terms, shape)) {
                faults.add("slot");
                continue;
            }
            slots.push(shape);
            if (shape.count !== null) {
                if (shape.count < 1n) {
                    faults.add("count");
                }
                if (shape.count > UINT_MAX) {
                    widths.add("count");
                }
            }
            const identity = JSON.stringify([
                shape.kind,
                shape.terms,
                shape.graph,
                shape.payload,
            ]);
            if (seen.has(identity)) {
                faults.add("repeated");
            }
            seen.add(identity);
            if (shape.kind === 0x43) {
                empty.add(shape.terms[0] ?? -1);
            } else if (shape.graph !== null) {
                named.add(shape.graph);
            }
            const [length, occurrences] = freeShapeOf(shape, terms);
            if (BigInt(length) + 8n * BigInt(occurrences) > UINT_MAX) {
                widths.add("length");
            }
            if (occurrences > 0) {
                totalLength += BigInt(length);
            }
            totalOccurrences += BigInt(occurrences);
        }
        for (const fault of ["slot", "count", "repeated"]) {
            if (faults.has(fault)) {
                throw new LabellingRefused("input", fault);
            }
        }
        const conflicts = [...empty].filter((ref) => named.has(ref));
        if (conflicts.length > 0) {
            const variants = ["iri", "literal", "blank", "triple"] as const;
            for (const variant of variants) {
                const members = conflicts
                    .map((ref) => terms.term(ref))
                    .filter((term) => term.kind === variant);
                if (members.length > 0) {
                    const sources = members
                        .filter(
                            (term): term is { kind: "blank"; source: Bytes } =>
                                term.kind === "blank",
                        )
                        .map((term) => term.source)
                        .sort(compareBytes);
                    throw new LabellingRefused(
                        "graph",
                        variant,
                        sources[0] ?? null,
                    );
                }
            }
        }
        if (totalOccurrences > UINT_MAX) {
            widths.add("occurrences");
        }
        if (totalLength > UINT_MAX) {
            widths.add("length");
        }
        for (const width of ["occurrences", "length", "count"]) {
            if (widths.has(width)) {
                throw new LabellingRefused("width", width);
            }
        }
        this.#terms = [...terms.terms];
        this.#sizes = Array.from({ length: terms.count }, (_, ref) =>
            terms.size(ref),
        );
        this.#lines = slots;
    }

    /** The number of lines. */
    get length(): number {
        return this.#lines.length;
    }

    /** The all-free encoding length and the number of blank occurrences of a line (L1 8.1 (a)). */
    freeShape(index: number): [number, number] {
        return freeShapeOf(this.#line(index), this.#sizes);
    }

    /**
     * The free occurrences of the blank nodes of a line, in slot and term order. The
     * labels are the occurrence numbers (L1 3.7).
     */
    incidences(index: number, fixed: Lookup): Map<Bytes, number[]> {
        const labels = new Map<Bytes, number[]>();
        let number = 0;
        for (const term of this.#walk(orderedTerms(this.#line(index)), true)) {
            if (term.kind === "blank" && !fixed.has(term.source)) {
                const label = labels.get(term.source) ?? [];
                label.push(number);
                labels.set(term.source, label);
                number++;
            }
        }
        return labels;
    }

    /** The encoding of one line; a blank node is free unless `fixed` holds it (L1 3.7). */
    mask(index: number, fixed: Lookup): Bytes {
        const writer = new ByteWriter();
        this.#writeLine(writer, index, fixed);
        return writer.toBytes();
    }

    #writeLine(writer: EncodingSink, index: number, fixed: Lookup): void {
        const line = this.#line(index);
        writer.byte(line.kind);
        if (line.count !== null) {
            writer.uint(line.count);
        }
        if (line.payload !== null) {
            writer.octets(line.payload);
            writer.uint(line.terms.length);
        }
        this.#encodeTerms(writer, line.terms, fixed);
        if (line.kind === 0x40 || line.kind === 0x41 || line.kind === 0x42) {
            if (line.graph === null) {
                writer.byte(0x20);
            } else {
                writer.byte(0x21);
                this.#encodeTerms(writer, [line.graph], fixed);
            }
        }
    }

    /**
     * Encodes and hashes the sequence under an external bijection of the blank nodes
     * onto `0 .. n-1` (L1 7.6).
     *
     * @throws RangeError when the positions do not cover the blank nodes bijectively.
     */
    positionedSequence(
        positions: ReadonlyMap<Bytes, number>,
    ): PositionedSequence {
        const sources = new Set<Bytes>();
        for (let i = 0; i < this.length; i++) {
            for (const node of this.incidences(i, NO_POSITIONS).keys()) {
                sources.add(node);
            }
        }
        const values = [...positions.values()].sort((a, b) => a - b);
        const bijective =
            positions.size === sources.size &&
            [...positions.keys()].every((node) => sources.has(node)) &&
            values.every((value, index) => value === index);
        if (!bijective) {
            throw new RangeError(
                "positions must bijectively cover the input's blank nodes",
            );
        }
        // The encodings are held as pieces that share the term texts, so no encoding is joined:
        // the lines are ordered by comparing pieces, and the digest is fed one piece at a time.
        const lines: ReadonlyArray<readonly Bytes[]> = Array.from(
            { length: this.length },
            (_, index) => {
                const writer = new PieceWriter();
                this.#writeLine(writer, index, positions);
                return writer.toPieces();
            },
        );
        const order = lines
            .map((_, index) => index)
            .sort((a, b) => comparePieces(lines[a], lines[b]));
        const count = new ByteWriter();
        count.uint(lines.length);
        const hasher = blake3.create({ context: toUint8(LINE_CONTEXT) });
        hasher.update(toUint8(count.toBytes()));
        for (const index of order) {
            for (const piece of need(lines[index], "line encoding")) {
                hasher.update(toUint8(piece));
            }
        }
        return { digest: hasher.digest() };
    }

    #line(index: number): Slots {
        return need(this.#lines[index], `line ${index}`);
    }

    *#walk(
        refs: readonly number[],
        blanksOnly: boolean,
    ): Generator<LabellingTerm> {
        const pending = [...refs].reverse();
        while (pending.length > 0) {
            const ref = need(pending.pop(), "walk reference");
            if (blanksOnly && need(this.#sizes[ref], "term size")[1] === 0) {
                continue;
            }
            const term = need(this.#terms[ref], `term ${ref}`);
            yield term;
            if (term.kind === "triple") {
                pending.push(term.object, term.predicate, term.subject);
            }
        }
    }

    #encodeTerms(
        writer: EncodingSink,
        refs: readonly number[],
        fixed: Lookup,
    ): void {
        for (const term of this.#walk(refs, false)) {
            switch (term.kind) {
                case "iri":
                    writer.byte(1);
                    writer.octets(term.value);
                    break;
                case "literal":
                    writer.byte(2);
                    writer.octets(term.lexical);
                    writer.octets(term.datatype);
                    if (term.language === null) {
                        writer.byte(0x20);
                    } else {
                        writer.byte(0x21);
                        writer.octets(term.language);
                    }
                    if (term.direction === null) {
                        writer.byte(0x20);
                    } else {
                        writer.byte(0x21);
                        writer.byte(term.direction === "ltr" ? 0x30 : 0x31);
                    }
                    break;
                case "triple":
                    writer.byte(3);
                    break;
                case "blank": {
                    const position = fixed.get(term.source);
                    if (fixed.has(term.source)) {
                        writer.byte(5);
                        writer.uint(need(position, "fixed position"));
                    } else {
                        writer.byte(4);
                    }
                    break;
                }
            }
        }
    }
}

function slotsOf(line: LabellingLine): Slots {
    return {
        kind: line.kind,
        terms: line.terms,
        graph: line.graph ?? null,
        count: line.count ?? null,
        payload: line.payload ?? null,
    };
}

function validSlots(terms: LabellingTerms, shape: Slots): boolean {
    const arity = ARITY[shape.kind];
    if (
        arity === undefined ||
        (arity !== null && shape.terms.length !== arity)
    ) {
        return false;
    }
    if (!orderedTerms(shape).every((ref) => terms.has(ref))) {
        return false;
    }
    if (shape.kind === 0x41) {
        return terms.term(shape.terms[1] ?? -1).kind === "triple";
    }
    if (shape.kind === 0x44) {
        return shape.payload !== null;
    }
    if (shape.kind === 0x42 && shape.count === null) {
        return false;
    }
    return (
        shape.kind === 0x43 || terms.term(shape.terms[1] ?? -1).kind === "iri"
    );
}

function freeShapeOf(
    shape: Slots,
    sizes: ReadonlyArray<readonly [number, number]> | LabellingTerms,
): [number, number] {
    let length = headerLength(shape);
    let occurrences = 0;
    for (const ref of orderedTerms(shape)) {
        const [termLength, termOccurrences] =
            sizes instanceof LabellingTerms
                ? sizes.size(ref)
                : need(sizes[ref], `term size ${ref}`);
        length += termLength;
        occurrences += termOccurrences;
    }
    return [length, occurrences];
}
