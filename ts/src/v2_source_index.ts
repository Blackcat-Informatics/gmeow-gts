// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The comparison of the groups of a `source_index` against the groups that the clear source records
//! of its interval give (P5-23g, P5-23h): each family derives, for every occurrence, the keys of the
//! table of revision 1, and the claimed set of `(key, position, ordinal)` triples has to equal the
//! derived set.

import { Buffer } from "node:buffer";
import { sha256 } from "@noble/hashes/sha2.js";
import { encodeCanonical } from "./browser_wire.js";
import { Decoder } from "./v2_decoder.js";
import type { Dictionary, RecordFrame } from "./v2_content.js";
import {
    referentValue,
    nameValue,
    type Leaf,
    type Referent,
} from "./v2_record_wire.js";
import {
    type CapturedRow,
    type ClaimVerdict,
    type TermState,
    type TermDigests,
    type TypedKey,
} from "./v2_summary.js";
import { contentCode } from "./v2_typed_judge.js";
import { LAST_KNOWN_TYPE } from "./v2_scope.js";

/** The families of revision 1 (P5-23g). */
const BINDING = 1;
const STATEMENT = 2;
const SUPPRESSION = 3;
const ADJACENCY = 4;
const DICTIONARY = 5;
const TYPED_VALUE = 6;

const TERMS = 1n;
const QUADS = 2n;
const REIFIER_BINDINGS = 3n;
const ANNOTATIONS = 4n;
const EMPTY_GRAPHS = 5n;
const BINDINGS = 6n;
const SUPPRESS = 7n;
const FIRST_BLOB = 9n;
const LAST_BLOB = 13n;
const SEALED = 18n;

/** Whether a record of the frame type can give a key to the family (P5-23g). */
function contributes(family: number, type: bigint): boolean {
    switch (family) {
        case BINDING:
            // A value frame declares no blob.
            return (
                type === BINDINGS ||
                (type >= FIRST_BLOB && type <= LAST_BLOB && type !== 11n)
            );
        case STATEMENT:
            return type === REIFIER_BINDINGS || type === ANNOTATIONS;
        case SUPPRESSION:
            return type === SUPPRESS;
        case ADJACENCY:
            return type >= QUADS && type <= EMPTY_GRAPHS;
        default:
            return type === TERMS;
    }
}

const REIFIES = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";
const TWO_64 = 1n << 64n;

/** The family, the interval and the claimed `(key, position, ordinal)` triples of an admitted index. */
export interface SourceClaims {
    readonly family: number;
    readonly first: bigint;
    readonly count: bigint;
    readonly triples: ReadonlySet<string>;
}

function hex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("hex");
}

function triple(key: Uint8Array, position: number, ordinal: bigint): string {
    return `${hex(key)}/${position}/${ordinal}`;
}

/** Reads the claims of a `source_index` that passed admission (P5-23g). */
export function sourceClaims(
    content: Uint8Array,
    payload: Uint8Array,
): SourceClaims {
    const header = new Decoder(content, 0);
    header.record(5);
    const family = contentCode(header, 6);
    contentCode(header, 1);
    contentCode(header, 2);
    const first = header.uint();
    const count = header.uint();
    const decoder = new Decoder(payload, 0);
    const triples = new Set<string>();
    const groups = decoder.head(4);
    for (let group = 0n; group < groups; group++) {
        decoder.record(5);
        const key = decoder.byteString();
        const position = Number(decoder.uint());
        const base = decoder.uint();
        if (!decoder.boolean()) {
            let ordinal = base;
            triples.add(triple(key, position, ordinal));
            for (let step = decoder.head(4); step > 0n; step--) {
                ordinal += decoder.uint();
                triples.add(triple(key, position, ordinal));
            }
        } else {
            const bitmap = decoder.byteString();
            bitmap.forEach((byte, index) => {
                for (let bit = 0; bit < 8; bit++) {
                    if ((byte & (1 << bit)) !== 0) {
                        triples.add(
                            triple(
                                key,
                                position,
                                base + BigInt(index * 8 + bit),
                            ),
                        );
                    }
                }
            });
        }
    }
    return { family, first, count, triples };
}

/** A declaration of a blob of a frame: the qualified name and the index of its pack member (P4 5). */
export interface SourceDeclaration {
    readonly position: number;
    readonly member: number | undefined;
    readonly algorithm: bigint;
    readonly digest: Uint8Array;
}

/** What the comparison reads of a covered ordinary frame, as it stood when the frame arrived. */
export interface CoveredFrame {
    readonly type: bigint | undefined;
    /** The item position of the frame, by which declarations and records are found. */
    readonly position: number;
    /** The ordinary position of the frame, in which the groups name it. */
    readonly ordinary: number;
    readonly reserved: bigint;
    /** The rows of a row frame that was decoded, `undefined` otherwise. */
    readonly rows: readonly CapturedRow[] | undefined;
    /** The slots of the definitions that a `terms` frame gave, `undefined` when it gave none. */
    readonly terms:
        { readonly start: number; readonly end: number } | undefined;
    readonly record: RecordFrame | undefined;
    /** Whether the frame is not folded or stands after a lost item: it gives no key (P5-23h). */
    readonly unavailable: boolean;
}

/** What the derivation reads of the segment. */
export interface SourceInputs {
    readonly dictionary: Dictionary;
    readonly digests: TermDigests;
    readonly typedValues: ReadonlyMap<number, TypedKey>;
    readonly declarations: ReadonlyMap<number, readonly SourceDeclaration[]>;
}

function key(tuple: readonly unknown[]): Uint8Array {
    return sha256(encodeCanonical(tuple));
}

const RESIDUAL = key([]);
const RESIDUAL_ORDERED = new Uint8Array(17);
const REIFIES_DIGEST = sha256(encodeCanonical([1, REIFIES]));

/** The ordered key of a typed value (P5-23h): its kind byte and a body of 16 bytes. */
function orderedKey(value: TypedKey): Uint8Array {
    const out = new Uint8Array(17);
    out[0] = value.kind;
    const put = (at: number, width: number, amount: bigint): void => {
        let rest = amount;
        for (let index = width - 1; index >= 0; index--) {
            out[at + index] = Number(rest & 0xffn);
            rest >>= 8n;
        }
    };
    switch (value.kind) {
        case 1:
        case 2:
            put(1, 16, value.key[0]);
            break;
        case 3:
            put(1, 16, value.key[0] + TWO_64);
            break;
        case 4:
            put(1, 12, value.key[0] + TWO_64);
            put(13, 4, value.key[1]);
            break;
        default:
            out.set(
                sha256(value.octets ?? new Uint8Array()).subarray(0, 16),
                1,
            );
    }
    return out;
}

/** The keys of the occurrences of one frame, by ordinal, and whether every occurrence was derived. */
interface Derived {
    readonly keys: [bigint, Uint8Array][];
    complete: boolean;
}

/** The derived terms of an occurrence: the digests, or the residual rule, or no derivation. */
type Occurrence = readonly Uint8Array[] | "residual" | "unavailable";

function combine(states: readonly TermState[]): Occurrence {
    if (states.includes("residual")) return "residual";
    if (states.includes("unavailable")) return "unavailable";
    return states as readonly Uint8Array[];
}

/** The state of a leaf: only a leaf of tag 1 names a term of the dictionary; the others are foreign (P3-46). */
function leafState(leaf: Leaf, state: (id: bigint) => TermState): TermState {
    return leaf.tag === 1 ? state(leaf.id) : "residual";
}

/** Replaces each leaf of an entry by its digest, as the key of a suppression entry has it (P5-23h). */
function entryValue(
    entry: RecordFrame["items"][number]["entry"],
    state: (id: bigint) => TermState,
): Uint8Array | "residual" | "unavailable" {
    const leaves = entry.leaves.map((leaf) =>
        leaf === null ? null : leafState(leaf, state),
    );
    const present = leaves.filter((one): one is TermState => one !== null);
    const combined = combine(present);
    if (typeof combined === "string") return combined;
    const digests = [...combined];
    const next = (): Uint8Array => digests.shift() as Uint8Array;
    const option = (leaf: Leaf | null): unknown =>
        leaf === null ? [1] : [2, next()];
    let body: unknown;
    switch (entry.kind) {
        case 1:
        case 3:
        case 4:
            body = next();
            break;
        case 2:
        case 7:
            body = [next(), next(), next(), option(entry.leaves[3])];
            break;
        case 5:
            body = nameValue(entry.referent as Referent);
            break;
        case 6:
            body = [next(), next(), option(entry.leaves[2])];
            break;
        default:
            body = [next(), referentValue(entry.referent as Referent)];
    }
    return key(["hide", [entry.kind, body]]);
}

/** Derives the keys of one covered frame for `family` (P5-23h); the frame's contribution is empty for other types. */
export function deriveFrame(
    family: number,
    frame: CoveredFrame,
    inputs: SourceInputs,
): Derived {
    const out: Derived = { keys: [], complete: true };
    const { dictionary, digests } = inputs;
    const type = frame.type;
    const state = (id: bigint, readable = true): TermState => {
        if (id >= frame.reserved) return "unavailable";
        const kind = dictionary.kindOf(id);
        if (kind === 5 || kind === 7) return "residual";
        return readable ? digests.of(id) : "unavailable";
    };
    const emit = (ordinal: bigint, ...keys: Uint8Array[]): void => {
        for (const one of keys) out.keys.push([ordinal, one]);
    };
    /** Emits the keys of an occurrence, the residual alone when a term depends on a block of tag 5 or 7. */
    const occurrence = (
        ordinal: bigint,
        states: readonly TermState[],
        keys: (digests: readonly Uint8Array[]) => Uint8Array[],
    ): void => {
        const terms = combine(states);
        if (terms === "residual") emit(ordinal, RESIDUAL);
        else if (terms === "unavailable") out.complete = false;
        else emit(ordinal, ...keys(terms));
    };
    const graph = (row: CapturedRow, at: number): TermState =>
        row.ids.length > at
            ? state(row.ids[at], row.readable[at])
            : new Uint8Array();
    const rowState = (row: CapturedRow, index: number): TermState =>
        state(row.ids[index], row.readable[index]);

    if (type === TERMS && (family === DICTIONARY || family === TYPED_VALUE)) {
        if (frame.terms === undefined) {
            out.complete = false;
            return out;
        }
        for (let slot = frame.terms.start; slot < frame.terms.end; slot++) {
            const ordinal = BigInt(slot - frame.terms.start);
            const id = dictionary.idOf(slot);
            const kind = dictionary.kinds[slot];
            if (family === TYPED_VALUE) {
                if (kind === 7) emit(ordinal, RESIDUAL_ORDERED);
                else if (kind === 6) {
                    const value = inputs.typedValues.get(slot);
                    if (value === undefined) out.complete = false;
                    else emit(ordinal, orderedKey(value));
                }
                continue;
            }
            const definition = dictionary.definitions[slot];
            const term = digests.of(id);
            if (term === "residual") emit(ordinal, RESIDUAL);
            else if (term === "unavailable") out.complete = false;
            else {
                emit(ordinal, key(["def", term]));
                if (definition?.kind === "triple") {
                    [
                        definition.subject,
                        definition.predicate,
                        definition.object,
                    ].forEach((part, index) =>
                        emit(ordinal, key(["part", index, digests.of(part)])),
                    );
                }
            }
        }
        return out;
    }
    if (type === BINDINGS && family === BINDING && frame.record !== undefined) {
        frame.record.items.forEach((item, index) => {
            const ordinal = BigInt(index);
            const leaf = leafState(item.entry.leaves[0] as Leaf, (id) =>
                state(id),
            );
            const termState =
                typeof leaf !== "string" && item.status !== "kept"
                    ? "unavailable"
                    : leaf;
            occurrence(ordinal, [termState], ([term]) => [
                key(["term", term]),
                key(["ref", referentValue(item.entry.referent as Referent)]),
            ]);
        });
        return out;
    }
    if (
        type === SUPPRESS &&
        family === SUPPRESSION &&
        frame.record !== undefined
    ) {
        frame.record.items.forEach((item, index) => {
            const value = entryValue(item.entry, (id) => state(id));
            if (value === "residual") emit(BigInt(index), RESIDUAL);
            else if (value === "unavailable" || item.status !== "kept") {
                out.complete = false;
            } else emit(BigInt(index), value);
        });
        return out;
    }
    if (
        type !== undefined &&
        type >= FIRST_BLOB &&
        type <= LAST_BLOB &&
        family === BINDING
    ) {
        for (const one of inputs.declarations.get(frame.position) ?? []) {
            emit(
                BigInt(one.member ?? 0),
                key(["decl", [one.algorithm, one.digest]]),
            );
        }
        return out;
    }
    const wantsRows =
        (family === STATEMENT &&
            (type === REIFIER_BINDINGS || type === ANNOTATIONS)) ||
        (family === ADJACENCY &&
            (type === QUADS ||
                type === REIFIER_BINDINGS ||
                type === ANNOTATIONS ||
                type === EMPTY_GRAPHS));
    if (!wantsRows) return out;
    if (frame.rows === undefined) {
        out.complete = false;
        return out;
    }
    frame.rows.forEach((row, index) => {
        const ordinal = BigInt(index);
        if (type === EMPTY_GRAPHS) {
            occurrence(ordinal, [rowState(row, 0)], ([name]) => [
                key(["empty", name]),
            ]);
        } else if (type === REIFIER_BINDINGS) {
            const reifier = rowState(row, 0);
            const target = rowState(row, 1);
            if (family === ADJACENCY) {
                occurrence(
                    ordinal,
                    [reifier, target, graph(row, 2)],
                    ([r, t, g]) => adjacency(g, REIFIES_DIGEST, r, t),
                );
                return;
            }
            const triple = dictionary.definitions[dictionary.slot(row.ids[1])];
            const parts =
                triple?.kind === "triple"
                    ? [triple.subject, triple.predicate, triple.object].map(
                          (part) => digests.of(part),
                      )
                    : (["unavailable"] as TermState[]);
            occurrence(
                ordinal,
                [reifier, target, graph(row, 2), ...parts],
                ([r, t, g, ...components]) => [
                    key(["r", g, r]),
                    key(["target", t]),
                    ...components.map((component, at) =>
                        key(["part", at, component]),
                    ),
                ],
            );
        } else {
            const grafted = graph(row, 3);
            const [subject, predicate, object] = [0, 1, 2].map((at) =>
                rowState(row, at),
            );
            occurrence(
                ordinal,
                [subject, predicate, object, grafted],
                ([s, p, o, g]) =>
                    family === ADJACENCY
                        ? adjacency(g, p, s, o)
                        : type === ANNOTATIONS
                          ? [key(["r", g, s]), key(["ap", p]), key(["ao", o])]
                          : [],
            );
        }
    });
    return out;
}

function adjacency(
    g: Uint8Array,
    p: Uint8Array,
    s: Uint8Array,
    o: Uint8Array,
): Uint8Array[] {
    return [key(["out", g, p, s]), key(["in", g, p, o]), key(["pred", g, p])];
}

/**
 * Compares the claimed triples of an index with the derived ones over its covered frames
 * (P5-23h). A derived triple that is not claimed, or a claimed triple of a frame whose
 * derivation is complete that is not derived, is proved false; otherwise only complete equality
 * verifies.
 */
export function compareSource(
    claims: SourceClaims,
    covered: readonly CoveredFrame[],
    blocked: boolean,
    inputs: SourceInputs,
): ClaimVerdict {
    const derived = new Set<string>();
    const complete = new Set<number>();
    let all = !blocked;
    for (const frame of covered) {
        const type = frame.type;
        if (
            type !== undefined &&
            type !== SEALED &&
            type <= LAST_KNOWN_TYPE &&
            !contributes(claims.family, type)
        ) {
            // No record of the frame gives a key, whatever its state: a posting claimed at
            // its position is false.
            complete.add(frame.ordinary);
            continue;
        }
        // Such a frame is unavailable as a whole: no posting at it, or missing from it, is judged.
        if (frame.unavailable) {
            all = false;
            continue;
        }
        const one = deriveFrame(claims.family, frame, inputs);
        for (const [ordinal, derivedKey] of one.keys) {
            derived.add(triple(derivedKey, frame.ordinary, ordinal));
        }
        if (one.complete) complete.add(frame.ordinary);
        else all = false;
    }
    for (const wanted of derived) {
        if (!claims.triples.has(wanted)) return "contradicted";
    }
    for (const claimed of claims.triples) {
        const position = Number(claimed.split("/")[1]);
        if (complete.has(position) && !derived.has(claimed)) {
            return "contradicted";
        }
    }
    return all ? "verified" : "unverified";
}
