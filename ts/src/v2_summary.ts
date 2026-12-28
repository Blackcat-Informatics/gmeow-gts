// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The comparison of the claims of a segment summary against the clear row occurrences of its
//! interval (P5-23b, P5-23c): the `value_range` entry against the objects of the quads of one
//! predicate, and the `membership` entry against the digests of every top-level term of the rows.
//! The comparison reads only what the rows named when they arrived and gives no finding of its own.

import { Buffer } from "node:buffer";
import { sha256 } from "@noble/hashes/sha2.js";
import { encodeCanonical } from "./browser_wire.js";
import { Decoder } from "./v2_decoder.js";
import type { Dictionary } from "./v2_content.js";
import { toUint8 } from "./v2_labelling.js";
import { contentCode, readValue } from "./v2_typed_judge.js";

/** The state of one claim of an index frame after its comparison (P5-23c, P5-23g). */
export type ClaimVerdict = "verified" | "unverified" | "contradicted";

/** The top-level terms of one row of a row frame, with whether each was readable when the row arrived. */
export interface CapturedRow {
    readonly ids: readonly bigint[];
    readonly readable: readonly boolean[];
    /** Whether the own definition of a term that the row may name is of tag 5 or 7. */
    readonly residual: readonly boolean[];
}

/** The ordered pair that a typed value of the kinds `bool`, `uint`, `int` and `time` takes in a bound. */
export type BoundKey = readonly [bigint, bigint];

/** The typed value of an inline `literal_value` term, in the order of P5 4.5. */
export interface TypedKey {
    readonly kind: number;
    readonly key: BoundKey;
    /** The octets of a value of the kind `octets`, which a source index hashes (P5 4.7). */
    readonly octets?: Uint8Array;
}

/** The `value_range` entry of a summary. */
export interface RangeClaim {
    readonly predicate: bigint;
    readonly kind: number;
    readonly low: BoundKey;
    readonly high: BoundKey;
}

/** The `membership` entry of a summary. */
export interface FilterClaim {
    readonly hashes: number;
    readonly seed: Uint8Array;
    readonly bits: Uint8Array;
}

/** The interval and the claims of an admitted summary. */
export interface SummaryClaims {
    readonly first: bigint;
    readonly count: bigint;
    readonly range?: RangeClaim;
    readonly filter?: FilterClaim;
}

/** Reads the claims of a summary that passed admission (P5 4.5). */
export function summaryClaims(
    content: Uint8Array,
    payload: Uint8Array,
): SummaryClaims {
    const header = new Decoder(content, 0);
    header.record(2);
    const first = header.uint();
    const count = header.uint();
    const decoder = new Decoder(payload, 0);
    const size = decoder.head(4);
    let range: RangeClaim | undefined;
    let filter: FilterClaim | undefined;
    for (let entry = 0n; entry < size; entry++) {
        decoder.record(3);
        const kind = contentCode(decoder, 2);
        contentCode(decoder, 2);
        decoder.record(4);
        if (kind === 1) {
            const predicate = decoder.uint();
            decoder.text();
            const low = readValue(decoder);
            const high = readValue(decoder);
            range = { predicate, kind: low.kind, low: low.key, high: high.key };
        } else {
            const bits = decoder.uint();
            const hashes = Number(decoder.uint());
            const seed = decoder.byteString(8);
            filter = {
                hashes,
                seed,
                bits: decoder.byteString(Number(bits / 8n)),
            };
        }
    }
    return { first, count, range, filter };
}

/** Whether every bit that the digest `d` selects is set in the filter (P5-23b). */
function contains(filter: FilterClaim, digest: Uint8Array): boolean {
    const modulus = BigInt(filter.bits.length) * 8n;
    for (let index = 0; index < filter.hashes; index++) {
        const message = new Uint8Array(1 + 8 + digest.length);
        message[0] = index;
        message.set(filter.seed, 1);
        message.set(digest, 9);
        const position = Number(
            BigInt(`0x${Buffer.from(sha256(message)).toString("hex")}`) %
                modulus,
        );
        if ((filter.bits[position >> 3] & (1 << (position & 7))) === 0) {
            return false;
        }
    }
    return true;
}

/** The text that a byte string of valid UTF-8 holds. */
function textOf(bytes: string): string {
    return Buffer.from(toUint8(bytes)).toString("utf8");
}

/**
 * The state of a term for its digest: the digest, `residual` for a term that a block of tag 5 or 7
 * defines or a triple that holds one, and `unavailable` for a term without a readable definition.
 */
export type TermState = Uint8Array | "residual" | "unavailable";

/**
 * The digests `D` of the terms of a dictionary (P5-23b): computed once for each definition, with
 * the digests of the components of a triple reused.
 */
export class TermDigests {
    private readonly cache = new Map<bigint, TermState>();
    private readonly texts = new Map<string, Uint8Array>();

    constructor(private readonly dictionary: Dictionary) {}

    /** The digest of the term `id`, or the reason that none can be formed from its definition. */
    of(id: bigint): TermState {
        const stack = [id];
        while (stack.length > 0) {
            const next = stack[stack.length - 1];
            if (this.cache.has(next)) {
                stack.pop();
                continue;
            }
            const slot = this.dictionary.slot(next);
            const definition = this.dictionary.definitions[slot];
            const kind = this.dictionary.kindOf(next);
            if (kind === 5 || kind === 7) {
                this.cache.set(next, "residual");
                stack.pop();
                continue;
            }
            if (definition === undefined) {
                this.cache.set(next, "unavailable");
                stack.pop();
                continue;
            }
            if (definition.kind === "triple") {
                const parts = [
                    definition.subject,
                    definition.predicate,
                    definition.object,
                ];
                const missing = parts.filter((part) => !this.cache.has(part));
                if (missing.length > 0) {
                    stack.push(...missing);
                    continue;
                }
                const states = parts.map(
                    (part) => this.cache.get(part) as TermState,
                );
                this.cache.set(
                    next,
                    states.includes("residual")
                        ? "residual"
                        : states.includes("unavailable")
                          ? "unavailable"
                          : digest([3, ...states]),
                );
            } else if (definition.kind === "iri") {
                this.cache.set(next, digest([1, textOf(definition.text)]));
            } else if (definition.kind === "blank") {
                this.cache.set(next, digest([0, definition.label]));
            } else {
                const [form, suffix] =
                    definition.language === null
                        ? [1, definition.datatype]
                        : [
                              definition.direction === null
                                  ? 2
                                  : definition.direction === "ltr"
                                    ? 3
                                    : 4,
                              definition.language,
                          ];
                let shared = this.texts.get(suffix);
                if (shared === undefined) {
                    shared = digest(textOf(suffix));
                    this.texts.set(suffix, shared);
                }
                this.cache.set(
                    next,
                    digest([2, textOf(definition.lexical), form, shared]),
                );
            }
            stack.pop();
        }
        return this.cache.get(id) as TermState;
    }
}

function digest(record: unknown): Uint8Array {
    return sha256(encodeCanonical(record));
}

function compareKeys(left: BoundKey, right: BoundKey): number {
    return left[0] < right[0]
        ? -1
        : left[0] > right[0]
          ? 1
          : left[1] < right[1]
            ? -1
            : left[1] > right[1]
              ? 1
              : 0;
}

/** The row frames of the interval of one summary, in ordinary order: `undefined` rows are not decoded. */
export interface IntervalFrame {
    readonly type: bigint;
    readonly rows: readonly CapturedRow[] | undefined;
}

/** What the comparison reads of the dictionary of the segment. */
export interface SummaryInputs {
    readonly dictionary: Dictionary;
    readonly digests: TermDigests;
    readonly typedValues: ReadonlyMap<number, TypedKey>;
    /** Whether the predicate id of the range names a term that is readable at the summary. */
    readonly predicateReadable: boolean;
}

/** The two verdicts of a summary, `undefined` for an entry that it does not hold. */
export interface SummaryVerdicts {
    readonly range?: ClaimVerdict;
    readonly membership?: ClaimVerdict;
}

function verdict(unknown: boolean, bad: boolean): ClaimVerdict {
    return unknown ? "unverified" : bad ? "contradicted" : "verified";
}

/**
 * Compares the claims of a summary with the row occurrences of its interval (P5-23c). `blocked`
 * says that a sealed frame, a frame of unknown type or a frame in doubt stands at or before the
 * summary, so that nothing is verified or contradicted.
 */
export function compareSummary(
    claims: SummaryClaims,
    frames: readonly IntervalFrame[],
    blocked: boolean,
    inputs: SummaryInputs,
): SummaryVerdicts {
    const { dictionary, digests, typedValues } = inputs;
    const { range, filter } = claims;
    const predicate = range === undefined ? undefined : range.predicate;
    const predicateDefinition =
        predicate === undefined || !inputs.predicateReadable
            ? undefined
            : dictionary.definitions[dictionary.slot(predicate)];
    const selected =
        predicate === undefined ? undefined : dictionary.alike(predicate);
    let unknownRange =
        blocked || (range !== undefined && !inputs.predicateReadable);
    let badRange =
        predicateDefinition !== undefined && predicateDefinition.kind !== "iri";
    let unknownFilter = blocked;
    let badFilter = false;
    let low: BoundKey | undefined;
    let high: BoundKey | undefined;
    for (const frame of frames) {
        if (frame.rows === undefined) {
            unknownFilter = true;
            if (frame.type === 2n) unknownRange = true;
            continue;
        }
        for (const row of frame.rows) {
            if (filter !== undefined) {
                row.ids.forEach((id, index) => {
                    const known = row.readable[index]
                        ? digests.of(id)
                        : "unavailable";
                    if (typeof known === "string") unknownFilter = true;
                    else if (!contains(filter, known)) badFilter = true;
                });
            }
            if (
                range === undefined ||
                frame.type !== 2n ||
                predicateDefinition?.kind !== "iri"
            ) {
                continue;
            }
            if (!row.readable[1]) {
                unknownRange = true;
            } else if (dictionary.alike(row.ids[1]) === selected) {
                // A tag 5 or 7 definition has the wrong object form, whatever a rebuild gives.
                if (row.residual[2]) {
                    badRange = true;
                    continue;
                }
                if (!row.readable[2]) {
                    unknownRange = true;
                    continue;
                }
                const value = typedValues.get(dictionary.slot(row.ids[2]));
                if (value === undefined || value.kind !== range.kind) {
                    badRange = true;
                    continue;
                }
                if (low === undefined || compareKeys(value.key, low) < 0) {
                    low = value.key;
                }
                if (high === undefined || compareKeys(value.key, high) > 0) {
                    high = value.key;
                }
            }
        }
    }
    if (
        range !== undefined &&
        (low === undefined ||
            high === undefined ||
            compareKeys(low, range.low) !== 0 ||
            compareKeys(high, range.high) !== 0)
    ) {
        badRange = true;
    }
    return {
        ...(range === undefined
            ? {}
            : { range: verdict(unknownRange, badRange) }),
        ...(filter === undefined
            ? {}
            : { membership: verdict(unknownFilter, badFilter) }),
    };
}
