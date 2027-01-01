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

import { V2InvariantError } from "./v2_invariant.js";
import { Buffer, isUtf8 } from "node:buffer";
import { contextHash } from "./v2_integrity.js";
import { encodeCanonical } from "./browser_wire.js";
import {
    LabellingTerms,
    fromUint8,
    toUint8,
    type Bytes,
    type LabellingLine,
    type LabellingTerm,
} from "./v2_labelling.js";
import { RdfCursor, RdfProjectionError, requireRdf } from "./v2_rdf_cursor.js";
import { notImplemented, unknownType } from "./v2_scope.js";
import type { HeaderError } from "./v2_decoder.js";
import { indexFailsAfterStop } from "./v2_prefix.js";
import { decodedOf } from "./v2_result_opaque.js";
import {
    compareSummary,
    summaryClaims,
    TermDigests,
    type CapturedRow,
    type ClaimVerdict,
    type IntervalFrame,
    type TypedKey,
} from "./v2_summary.js";
import {
    compareSource,
    sourceClaims,
    type SourceDeclaration,
} from "./v2_source_index.js";
import { closingIndex, PARITY } from "./v2_frame.js";
import type { FindingCode, OpaqueReason, Reason } from "./v2_read_result.js";
import type { AdmissionFailure } from "./v2_admission.js";
import { checkPayload, inheritDepth, refuseDeep } from "./v2_payload.js";
import {
    typedFailureOf,
    type WireFrame,
    type WireSegment,
} from "./v2_segment.js";
import {
    recordOf,
    slotOf,
    type Resolver,
    type Value,
} from "./v2_record_lines.js";
import {
    readRecordFrame,
    type Leaf,
    type WireEntry,
} from "./v2_record_wire.js";

/** The frame types of the content that this module forms (P2 4.2). */
const TERMS_FRAME = 1n;
const QUADS_FRAME = 2n;
const REIFIER_BINDINGS_FRAME = 3n;
const ANNOTATIONS_FRAME = 4n;
const EMPTY_GRAPHS_FRAME = 5n;
const BINDINGS_FRAME = 6n;
const SUPPRESS_FRAME = 7n;

/** The frame types whose content this module forms; their fold state is `folded` (P7 1.3). */
export const FORMED_CONTENT_TYPES: readonly bigint[] = [
    TERMS_FRAME,
    QUADS_FRAME,
    REIFIER_BINDINGS_FRAME,
    ANNOTATIONS_FRAME,
    EMPTY_GRAPHS_FRAME,
    BINDINGS_FRAME,
    SUPPRESS_FRAME,
];

/** The `term_order` value `arrival` (P2 4.3). */
const TERM_ORDER_ARRIVAL = 2n;
/** The `row_order` value `canonical` (P2 4.3); `unordered` is the other value of the registry. */
const ROW_ORDER_CANONICAL = 1n;

/** The `term_kind` values of the formed kinds (P2 4.3). */
const KIND_IRI = 1;
const KIND_LITERAL = 2;
const KIND_BLANK = 3;
const KIND_TRIPLE = 4;
const KIND_LITERAL_REF = 5;
const KIND_VALUE = 6;
const KIND_VALUE_REF = 7;

/** The rank of each kind in the order of terms (P3 11.1). */
const KEY_IRI = 0;
const KEY_LITERAL = 1;
const KEY_LITERAL_REF = 2;
const KEY_VALUE = 3;
const KEY_VALUE_REF = 4;
const KEY_BLANK = 5;
const KEY_TRIPLE = 6;

/** The `literal_form` values (P2 4.3). */
const FORM_TYPED = 1;
const FORM_LANGUAGE = 2;
const FORM_LANGUAGE_LTR = 3;

/** The generated datatype texts of a language literal (P3 1.1). */
const RDF_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
const RDF_DIR_LANG_STRING =
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString";

/** The line kinds of L1 that this module forms (L1 3.7). */
export const LINE_QUAD = 0x40 as const;
export const LINE_BINDING = 0x41 as const;
export const LINE_ANNOTATION = 0x42 as const;
export const LINE_EMPTY_GRAPH = 0x43 as const;
export const LINE_RECORD = 0x44 as const;
/** The hash context of the digests of nested terms (P1 15) and the payload of their record (P3 6.2a). */
const NESTED_TERM_CONTEXT = "gts2 nested term";
export const NESTED_TERM_PAYLOAD = fromUint8(
    Uint8Array.of(0x82, 0x05, 0x84, 0x81, 1, 0x81, 1, 0x81, 1, 0x81, 1),
);

/** The text that a byte string of valid UTF-8 holds. */
function utf8Text(bytes: Bytes): string {
    return Buffer.from(bytes, "latin1").toString("utf8");
}
/** The `record_kind` `value` of P3 6.2. */
const RECORD_VALUE = 4n;

/** The largest count and total of L1 (L1 8.6): the width refusal. */
const MAX_COUNT = (1n << 64n) - 1n;

/**
 * The key of a term in the order of P3 11.1: its kind's rank and then the fields of the key of the
 * kind. Byte strings compare as code units, which is the bytewise order.
 */
export type OrderKey = readonly (number | bigint | string)[];

function compareKeys(left: OrderKey, right: OrderKey): number {
    const length = Math.min(left.length, right.length);
    for (let index = 0; index < length; index++) {
        const a = left[index];
        const b = right[index];
        if (a < b) return -1;
        if (a > b) return 1;
    }
    return left.length - right.length;
}

/** A readable term of the dictionary, in the value that P3 4.1 gives it. */
export type Definition =
    | {
          /** A triple term, held by the ids of its three components (P3-106). */
          readonly kind: "triple";
          readonly subject: bigint;
          readonly predicate: bigint;
          readonly object: bigint;
      }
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
    /** Set at the first refusal: every later `terms` frame that reaches its charge is refused (P3-102). */
    refused?: boolean;
}

/** Raised for a `terms` frame that the total formed length refuses, with the `count` of its finding (P3 2.3). */
class FormedRefused extends Error {
    constructor(readonly count: bigint) {
        super("total_formed");
    }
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
    /** Whether a row that names an unreadable term was held, so that the fold has no content digest (P3 6.1). */
    readonly held: boolean;
    /** Whether the own fold of the segment holds an item, with the values of its own segment alone (P3 2.6). */
    readonly ownHeld: boolean;
    /** The lines of `lines` that are the record lines of bindings and entries, which the fold of the file builds anew (P3 6.3). */
    readonly recordLines: ReadonlySet<LabellingLine>;
    /** The positions of the `terms` frames with a term that the capacity of the reader left unreadable (P3 7.2). */
    readonly refusedValues: ReadonlySet<number>;
    /** The dictionary of the segment, in which a pair of another segment finds its node (P3 6.3). */
    readonly dictionary: Dictionary;
    /** The bindings and entries of the folded frames of the segment, in item order. */
    readonly records: readonly RecordFrame[];
    /** The rows that the fold accepts from `quads` frames, by the term id of their predicate (P5 4.1). */
    readonly predicateRows: ReadonlyMap<bigint, bigint>;
    /** Whether the count of an annotation line passed `2^64 - 1`, the width refusal of the labelling (P3 6.5). */
    readonly widthRefused: boolean;
    /** The findings of the content phase, by the position of the frame that gives them. */
    readonly findings: readonly ContentFinding[];
    /** The state of each claim of an index frame after its comparison (P5-23c), in item order. */
    readonly claims: readonly IndexClaim[];
    /** The frames that the content phase leaves opaque, with the reasons that apply to each (P2-30). */
    readonly applies: ReadonlyMap<number, ReadonlySet<OpaqueReason>>;
}

/** The state of one claim of the index frame at `position` (P5-23c). */
export interface IndexClaim {
    readonly position: number;
    readonly claim: "summary_range" | "summary_membership" | "source_index";
    readonly verdict: ClaimVerdict;
}

/** A binding or an entry of a folded frame, with the status that P3-47 gives it. */
export interface RecordItem {
    readonly entry: WireEntry;
    readonly status: "kept" | "dropped" | "held";
    /** Whether a value of another segment alone makes a term of it readable (P3 2.6). */
    readonly foreign: boolean;
}

/** The items of a folded `bindings` or `suppress` frame. */
export interface RecordFrame {
    readonly position: number;
    readonly suppress: boolean;
    readonly items: readonly RecordItem[];
}

/** A finding of the content phase at the frame at `position`. */
export interface ContentFinding {
    readonly position: number;
    readonly code: FindingCode;
    readonly reason?: Reason;
    readonly subject?: { readonly kind: "frame_type"; readonly code: bigint };
    readonly count?: bigint;
}

/** What the content phase needs to know of the segment and of the read (P3 2.8, 3.4). */
export interface ContentContext {
    /** The position of the first item that is opaque or a damaged region: later frames are in doubt. */
    readonly doubtAt: number;
    /** The position of the last valid commit, 0 when none. */
    readonly lastCommit: number;
    /** Whether the read has the access `forward`: a commit then releases no hidden id (P3-117). */
    readonly forward: boolean;
    /** The reason that the content of each frame of the blob part is malformed, by position (P4 3). */
    readonly blobErrors: ReadonlyMap<number, RdfProjectionError>;
    /** The first violation of the admitted frames of registry version 3 that fold no content, by position (P7 R11). */
    readonly admitted: ReadonlyMap<number, AdmissionFailure>;
    /** The findings of the admission and comparison of the string indexes, by position (P5 4.6). */
    readonly stringIndexFindings: readonly {
        readonly position: number;
        readonly code: FindingCode;
        readonly reason: Reason;
        readonly subject?: ContentFinding["subject"];
    }[];
    /** Whether the segment holds a `keys` or `sealed` frame, and whether its header has `canonical` (P8-28). */
    readonly sealedSegment: boolean;
    readonly canonicalClaimed: boolean;
    /** The positions of the sealed frames that opened and are judged as their inner frame (P8 6.7). */
    readonly opened: ReadonlySet<number>;
    /** The positions of the sealed frames whose critical inner type stops the fold (P8-33). */
    readonly stops: ReadonlySet<number>;
    /** The content of each sealed `terms` frame refused for depth, by position (P3 2.1). */
    readonly reserves: ReadonlyMap<number, Uint8Array>;
    /** The blob declarations of the segment, by the position of the frame that gives them (P4 5). */
    readonly declarations: ReadonlyMap<number, readonly SourceDeclaration[]>;
    /** The values that stand before the frame at a position of this segment (P3 2.6). */
    readonly valueAt?: (position: number) => ValueLookup;
    /** The registry version that the reader implements. */
    readonly registry: bigint;
    /** The registry version of the header of the segment, when it is readable. */
    readonly segmentRegistry?: bigint;
    /** The pairs of a digest and a length already reported missing, over the segments of the file. */
    readonly reported: Set<string>;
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
function weightOf(definition: Exclude<Definition, { kind: "triple" }>): bigint {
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
function labelledTerm(
    definition: Exclude<Definition, { kind: "triple" }>,
    ordinal: number,
): LabellingTerm {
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
    | { readonly kind: typeof KIND_BLANK; readonly labels: Uint8Array[] }
    | { readonly kind: typeof KIND_VALUE; readonly values: TypedValue[] }
    | {
          readonly kind: typeof KIND_LITERAL_REF;
          readonly digests: Uint8Array[];
          readonly lengths: bigint[];
          readonly forms: number[];
          readonly datatypes: bigint[];
          readonly languageIndexes: bigint[];
      }
    | {
          readonly kind: typeof KIND_VALUE_REF;
          readonly digests: Uint8Array[];
          readonly lengths: bigint[];
      }
    | {
          readonly kind: typeof KIND_TRIPLE;
          readonly subjects: bigint[];
          readonly predicates: bigint[];
          readonly objects: bigint[];
      };

/** A typed value of P3 1.5: the `value_kind` and the value (a time is `[seconds, nanoseconds]`). */
interface TypedValue {
    readonly kind: number;
    readonly value: boolean | bigint | readonly [bigint, bigint] | Uint8Array;
}

const OLDEST_SECOND = -62135596800n;
const LATEST_SECOND = 253402300799n;
const MAX_NANOSECOND = 999999999n;

/** Reads one `typed_value` (P3 1.5) and judges its range (P3-86). */
function readTypedValue(cursor: RdfCursor): TypedValue {
    const size = cursor.array();
    requireRdf(size > 0n, "wrong_length");
    const kind = cursor.code(5n);
    requireRdf(size === (kind === 4 ? 3n : 2n), "wrong_length");
    switch (kind) {
        case 1:
            return { kind, value: cursor.bool() };
        case 2:
            return { kind, value: cursor.uint() };
        case 3:
            return { kind, value: cursor.int() };
        case 4: {
            const seconds = cursor.int();
            requireRdf(
                seconds >= OLDEST_SECOND && seconds <= LATEST_SECOND,
                "out_of_range",
            );
            const nanoseconds = cursor.uint();
            requireRdf(nanoseconds <= MAX_NANOSECOND, "out_of_range");
            return { kind, value: [seconds, nanoseconds] };
        }
        default:
            return { kind, value: cursor.body(2) };
    }
}

const XSD = "http://www.w3.org/2001/XMLSchema#";
const VALUE_DATATYPES = [
    "boolean",
    "nonNegativeInteger",
    "integer",
    "dateTime",
    "hexBinary",
];

/** The lexical form and the datatype that a typed value generates (P3 1.5). */
function literalOfValue(typed: TypedValue): {
    lexical: Bytes;
    datatype: Bytes;
} {
    const datatype = XSD + VALUE_DATATYPES[typed.kind - 1];
    const value = typed.value;
    let lexical: string;
    if (typeof value === "boolean") {
        lexical = value ? "true" : "false";
    } else if (typeof value === "bigint") {
        lexical = value.toString();
    } else if (value instanceof Uint8Array) {
        lexical = [...value]
            .map((byte) => byte.toString(16).padStart(2, "0"))
            .join("")
            .toUpperCase();
    } else {
        const [seconds, nanoseconds] = value;
        const date = new Date(Number(seconds) * 1000)
            .toISOString()
            .slice(0, 19);
        const fraction =
            nanoseconds === 0n
                ? ""
                : `.${nanoseconds.toString().padStart(9, "0").replace(/0+$/u, "")}`;
        lexical = `${date}${fraction}Z`;
    }
    return { lexical, datatype };
}

/** The kind and the ordered pair of a typed value, as the bounds of a summary compare them (P5 4.5). */
function typedKey(typed: TypedValue): TypedKey {
    const value = typed.value;
    if (typeof value === "boolean") {
        return { kind: typed.kind, key: [value ? 1n : 0n, 0n] };
    }
    if (typeof value === "bigint")
        return { kind: typed.kind, key: [value, 0n] };
    if (value instanceof Uint8Array) {
        return { kind: typed.kind, key: [0n, 0n], octets: value };
    }
    return { kind: typed.kind, key: [value[0], value[1]] };
}

/** The key of a typed value in the order of P3 11.1. */
function valueKey(typed: TypedValue): OrderKey {
    const value = typed.value;
    if (typeof value === "boolean") {
        return [KEY_VALUE, typed.kind, value ? 1n : 0n];
    }
    if (typeof value === "bigint") return [KEY_VALUE, typed.kind, value];
    if (value instanceof Uint8Array) {
        return [KEY_VALUE, typed.kind, fromUint8(value)];
    }
    return [KEY_VALUE, typed.kind, value[0], value[1]];
}

/** A digest of a block of tag 5 or 7, whose length is the digest length of the hash algorithm (P3-10). */
function digestOf(cursor: RdfCursor): Uint8Array {
    const bytes = cursor.body(2);
    requireRdf(bytes.length === 32, "wrong_length");
    return bytes;
}

/** Reads one block as its own tag shapes it (P3 2.2, step 2 of 1.4); the tag is judged against its run later (P3-9). */
function readBlock(cursor: RdfCursor): Block {
    const arity = cursor.array();
    requireRdf(arity > 0n, "wrong_length");
    const kind = cursor.code(7n);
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
        case KIND_TRIPLE: {
            requireRdf(arity === 4n, "wrong_length");
            const subjects = cursor.list(() => cursor.uint());
            const predicates = cursor.list(() => cursor.uint());
            const objects = cursor.list(() => cursor.uint());
            return { kind, subjects, predicates, objects };
        }
        case KIND_LITERAL_REF: {
            requireRdf(arity === 6n, "wrong_length");
            const digests = cursor.list(() => digestOf(cursor));
            const lengths = cursor.list(() => cursor.uint());
            const forms = cursor.list(() => cursor.code(4n));
            const datatypes = cursor.list(() => cursor.uint());
            const languageIndexes = cursor.list(() => cursor.uint());
            return {
                kind,
                digests,
                lengths,
                forms,
                datatypes,
                languageIndexes,
            };
        }
        case KIND_VALUE_REF: {
            requireRdf(arity === 3n, "wrong_length");
            const digests = cursor.list(() => digestOf(cursor));
            const lengths = cursor.list(() => cursor.uint());
            return { kind, digests, lengths };
        }
        case KIND_VALUE: {
            requireRdf(arity === 2n, "wrong_length");
            return { kind, values: cursor.list(() => readTypedValue(cursor)) };
        }
        default:
            throw new V2InvariantError(
                `a block tag ${kind} is not a term kind`,
            );
    }
}

/** The lists of a block against the count of its run, in the order of its fields (P3-8). */
function countBlock(block: Block, count: bigint): void {
    const lists: (readonly unknown[])[] =
        block.kind === KIND_IRI
            ? [block.prefixes, block.lengths]
            : block.kind === KIND_BLANK
              ? [block.labels]
              : block.kind === KIND_TRIPLE
                ? [block.subjects, block.predicates, block.objects]
                : block.kind === KIND_VALUE
                  ? [block.values]
                  : block.kind === KIND_VALUE_REF
                    ? [block.digests, block.lengths]
                    : block.kind === KIND_LITERAL
                      ? [block.prefixes, block.lengths]
                      : [block.digests, block.lengths];
    for (const list of lists) {
        requireRdf(BigInt(list.length) === count, "inconsistent_counts");
    }
    if (block.kind === KIND_LITERAL || block.kind === KIND_LITERAL_REF) {
        requireRdf(BigInt(block.forms.length) === count, "inconsistent_counts");
        const typed = block.forms.filter((form) => form === FORM_TYPED).length;
        requireRdf(block.datatypes.length === typed, "inconsistent_counts");
        requireRdf(
            block.languageIndexes.length === block.forms.length - typed,
            "inconsistent_counts",
        );
    }
}

/**
 * Adds one triple term of a `triple` block (P3 2.4, 2.8): a component that is not smaller than the
 * term's own id is a forward reference; a component of a kind that its position forbids breaks the
 * position rules; a triple whose components are all readable is readable.
 */
function pushTriple(
    dictionary: Dictionary,
    terms: { readonly inDoubt: boolean; readonly problems: Set<FindingCode> },
    subject: bigint,
    predicate: bigint,
    object: bigint,
): void {
    const own = dictionary.reserved;
    const components = [subject, predicate, object];
    // The key and the depth of the term: a component of a term that is not decoded has no key (P3 2.9).
    let depth: number | undefined = 0;
    for (const component of components) {
        if (component >= own) {
            depth = undefined;
            break;
        }
        const known = dictionary.depths[dictionary.slot(component)];
        if (known === undefined) {
            const kind = dictionary.kindOf(component);
            if (kind !== undefined && (kind === KIND_TRIPLE || kind > 7)) {
                depth = undefined;
                break;
            }
        } else {
            depth = Math.max(depth, known);
        }
    }
    const key: OrderKey | undefined =
        depth === undefined
            ? undefined
            : [KEY_TRIPLE, depth + 1, subject, predicate, object];
    let definition: Definition | undefined;
    if (components.some((component) => component >= own)) {
        terms.problems.add("forward_reference");
    } else if (
        !validPosition(dictionary, subject, [KIND_IRI, KIND_BLANK]) ||
        !validPosition(dictionary, predicate, [KIND_IRI])
    ) {
        terms.problems.add("position_constraint");
    } else if (
        !terms.inDoubt &&
        components.every(
            (component) =>
                dictionary.definitions[dictionary.slot(component)] !==
                undefined,
        )
    ) {
        definition = { kind: "triple", subject, predicate, object };
    }
    dictionary.tripleObjects[dictionary.definitions.length] = object;
    dictionary.push(
        KIND_TRIPLE,
        definition,
        key,
        depth === undefined ? undefined : depth + 1,
        true,
        JSON.stringify([
            4,
            dictionary.alike(subject),
            dictionary.alike(predicate),
            dictionary.alike(object),
        ]),
    );
}

/** Whether the term `id` may stand in a slot that takes the kinds `valid` (P3 1.2). */
function validPosition(
    dictionary: Dictionary,
    id: bigint,
    valid: readonly number[],
): boolean {
    const kind = dictionary.kindOf(id);
    return kind === undefined || kind > 7 || valid.includes(kind);
}

/**
 * The terms of a segment, by id, in the order of its `terms` frames (P3 2.1, 4.1). A term that is
 * unreadable, in doubt or reserved by an opaque frame holds an id and no definition.
 */
export class Dictionary {
    readonly definitions: (Definition | undefined)[] = [];
    /** The ids of terms that only a value of another segment makes readable: the own fold of a segment holds them (P3 2.6). */
    readonly foreign = new Set<number>();
    /** The `term_kind` of each id, for the position rules (P3 1.2). */
    readonly kinds: number[] = [];
    /** The order key of each id (P3 11.1), absent for a term of a frame that is not decoded. */
    readonly keys: (OrderKey | undefined)[] = [];
    /** The depth of each triple term, 0 for another term of a decoded frame, absent otherwise (P3 11.1). */
    readonly depths: (number | undefined)[] = [];
    /** The written form of each term of a decoded frame, by which two terms are written alike (P3 3.3). */
    readonly written: (string | undefined)[] = [];
    /** The object id of each triple term of a decoded frame, readable or not (P3 6.5). */
    readonly tripleObjects: (bigint | undefined)[] = [];
    /** The first id that each term draws on: a triple term draws on its components (P3 2.8). */
    readonly sources: number[] = [];
    /** Whether the frame that reserves each id is decoded and folded (P3 6.5, the nested candidates). */
    readonly folded: boolean[] = [];
    /** The ids of the readable `literal_value` terms and their `value_kind`, the pairs of VALUES (P3 5.1). */
    readonly values: { readonly id: number; readonly kind: number }[] = [];
    /** The typed value of each readable inline `literal_value` term, by slot, for the range of a summary (P5-23b). */
    readonly typedValues = new Map<number, TypedKey>();
    /** The key that the next canonical frame follows: the last key of the frame before it (P3 2.9). */
    previousKey: OrderKey | undefined;

    private blanks: Set<string> | undefined;

    /** Whether a readable blank term has `label` (P3 6.3): a node of the segment named by a pair. */
    hasBlank(label: Uint8Array): boolean {
        if (this.blanks === undefined) {
            this.blanks = new Set();
            this.definitions.forEach((definition) => {
                if (definition?.kind === "blank") {
                    this.blanks!.add(
                        Buffer.from(definition.label).toString("hex"),
                    );
                }
            });
        }
        return this.blanks.has(Buffer.from(label).toString("hex"));
    }

    /** The typed value of a readable term (P3 1.1); a blank node names `ordinal` (P3 6.1). */
    valueOf(id: bigint, ordinal: number): Value {
        const definition = this.definitions[this.slot(id)] as Definition;
        switch (definition.kind) {
            case "triple":
                return {
                    kind: "triple",
                    subject: this.valueOf(definition.subject, ordinal),
                    predicate: this.valueOf(definition.predicate, ordinal),
                    object: this.valueOf(definition.object, ordinal),
                };
            case "blank":
                return { kind: "blank", ordinal, label: definition.label };
            case "iri":
            case "literal":
                return definition;
        }
    }

    /**
     * The runs of ids that opaque `terms` frames reserve, in id order. No array holds such an id:
     * it is an unreadable term of the kind of its run, and a run takes one entry whatever its count
     * (P3 2.1, AN ID IS A uint). `slot` is the number of held ids before the run and `held` the
     * number of reserved ids up to its end.
     */
    private readonly gaps: {
        readonly start: bigint;
        readonly end: bigint;
        readonly kind: number;
        readonly slot: number;
        readonly held: bigint;
    }[] = [];

    /** Reserves the next `count` ids for a run of `kind` that no array holds. */
    reserveGap(count: bigint, kind: number): void {
        const start = this.reserved;
        this.gaps.push({
            start,
            end: start + count,
            kind,
            slot: this.definitions.length,
            held: this.gapTotal + count,
        });
    }

    private get gapTotal(): bigint {
        return this.gaps.length === 0
            ? 0n
            : this.gaps[this.gaps.length - 1].held;
    }

    /** The number of leading runs that `before` accepts; it accepts a prefix of them. */
    private runsBefore(
        before: (gap: { start: bigint; slot: number }) => boolean,
    ): number {
        let low = 0;
        let high = this.gaps.length;
        while (low < high) {
            const middle = (low + high) >> 1;
            if (before(this.gaps[middle])) low = middle + 1;
            else high = middle;
        }
        return low;
    }

    /** The index in the arrays of an id, which is negative for an id of a reserved run. */
    slot(id: bigint): number {
        const count = this.runsBefore((gap) => gap.start <= id);
        if (count === 0) return Number(id);
        const gap = this.gaps[count - 1];
        return id < gap.end ? -1 : Number(id - gap.held);
    }

    /** The id that the array index `slot` holds. */
    idOf(slot: number): bigint {
        const count = this.runsBefore((gap) => gap.slot <= slot);
        return BigInt(slot) + (count === 0 ? 0n : this.gaps[count - 1].held);
    }

    /** The `term_kind` of an id, for the ids of the reserved runs as well. */
    kindOf(id: bigint): number | undefined {
        const count = this.runsBefore((gap) => gap.start <= id);
        const gap = count === 0 ? undefined : this.gaps[count - 1];
        if (gap !== undefined && id < gap.end) return gap.kind;
        return this.kinds[this.slot(id)];
    }

    /** Whether the term `id` draws on an id before `cutoff` (P3 2.8). */
    drawnBefore(id: bigint, cutoff: bigint): boolean {
        const source = this.sources[this.slot(id)];
        return source === undefined ? id < cutoff : this.idOf(source) < cutoff;
    }

    /** The id that the next `terms` frame expects as its base (P3 2.1). */
    get reserved(): bigint {
        return BigInt(this.definitions.length) + this.gapTotal;
    }

    /**
     * The identity of an id for the repeat of annotation rows: terms written alike share it, and an
     * id that no decoded frame defines is its own (P3 3.3).
     */
    alike(id: bigint): string {
        const written = this.written[this.slot(id)];
        return written === undefined ? `i${id}` : `w(${written})`;
    }

    /** Adds one term of `kind`, with its definition when it is readable. */
    push(
        kind: number,
        definition: Definition | undefined,
        key?: OrderKey,
        depth?: number,
        folded = true,
        written?: string,
    ): void {
        const id = this.kinds.length;
        if (
            definition?.kind === "triple" &&
            [definition.subject, definition.predicate, definition.object].some(
                (part) => this.foreign.has(this.slot(part)),
            )
        ) {
            this.foreign.add(id);
        }
        this.written.push(written);
        this.kinds.push(kind);
        this.definitions.push(definition);
        this.keys.push(key);
        this.depths.push(depth ?? (key === undefined ? undefined : 0));
        this.folded.push(folded);
        this.sources.push(
            definition?.kind === "triple"
                ? Math.min(
                      this.sources[this.slot(definition.subject)],
                      this.sources[this.slot(definition.predicate)],
                      this.sources[this.slot(definition.object)],
                  )
                : id,
        );
    }

    /** Drops every id from `length` on. */
    truncate(length: number): void {
        this.definitions.length = length;
        this.kinds.length = length;
        this.keys.length = length;
        this.depths.length = length;
        this.sources.length = length;
        this.folded.length = length;
        this.written.length = length;
        this.tripleObjects.length = Math.min(this.tripleObjects.length, length);
        for (const id of [...this.foreign]) {
            if (id >= length) this.foreign.delete(id);
        }
        while (this.values.length > 0 && this.values.at(-1)!.id >= length) {
            this.values.pop();
        }
        for (const slot of [...this.typedValues.keys()]) {
            if (slot >= length) this.typedValues.delete(slot);
        }
    }
}

/**
 * Interns typed values into a labelled set (P3 6.2a): a triple term in a slot has depth one and a
 * nested component is its term node, whose record line is added once.
 */
export class ValueTerms {
    constructor(
        readonly terms: LabellingTerms,
        private readonly weights: Map<number, bigint>,
        private readonly nodes: Map<string, number>,
        private readonly addLine: (key: string, line: LabellingLine) => void,
    ) {}

    /** The label of a term as it stands in a slot or in a record's term list. */
    term(value: Value): number {
        if (value.kind !== "triple") return this.plain(value);
        const components = [value.subject, value.predicate, value.object];
        const parts = components.map((component) => this.lowered(component));
        const label = this.terms.add({
            kind: "triple",
            subject: parts[0],
            predicate: parts[1],
            object: parts[2],
        });
        this.weights.set(
            label,
            parts.reduce(
                (sum, part, index) =>
                    sum +
                    (components[index].kind === "triple"
                        ? 9n
                        : (this.weights.get(part) ?? 0n)),
                1n,
            ),
        );
        return label;
    }

    private plain(value: Exclude<Value, { kind: "triple" }>): number {
        const definition: Exclude<Definition, { kind: "triple" }> =
            value.kind === "blank"
                ? { kind: "blank", label: value.label }
                : value;
        const label = this.terms.add(
            labelledTerm(
                definition,
                value.kind === "blank" ? value.ordinal : 0,
            ),
        );
        this.weights.set(label, weightOf(definition));
        return label;
    }

    private lowered(value: Value): number {
        return value.kind === "triple" ? this.node(value) : this.plain(value);
    }

    private node(value: Extract<Value, { kind: "triple" }>): number {
        const digest = this.digestOf(value);
        const key = fromUint8(digest);
        const known = this.nodes.get(key);
        if (known !== undefined) return known;
        const label = this.terms.add({
            kind: "blank",
            source: fromUint8(encodeCanonical([digest])),
        });
        this.nodes.set(key, label);
        this.weights.set(label, 9n);
        const parts = [value.subject, value.predicate, value.object].map(
            (component) => this.lowered(component),
        );
        this.addLine(`n|${label}`, {
            kind: LINE_RECORD,
            terms: [label, ...parts],
            payload: NESTED_TERM_PAYLOAD,
        });
        return label;
    }

    private digestOf(value: Extract<Value, { kind: "triple" }>): Uint8Array {
        return contextHash(
            NESTED_TERM_CONTEXT,
            encodeCanonical(
                [value.subject, value.predicate, value.object].map(
                    (component) => this.sourceOf(component),
                ),
            ),
        );
    }

    private sourceOf(value: Value): Uint8Array {
        switch (value.kind) {
            case "triple":
                return encodeCanonical([this.digestOf(value)]);
            case "blank":
                return encodeCanonical([
                    0,
                    contextHash(
                        NESTED_TERM_CONTEXT,
                        encodeCanonical([value.ordinal, value.label]),
                    ),
                ]);
            case "iri":
                return encodeCanonical(
                    encodeCanonical([1, utf8Text(value.text)]),
                );
            case "literal": {
                const typed = value.language === null;
                const form = typed
                    ? 1
                    : value.direction === null
                      ? 2
                      : value.direction === "ltr"
                        ? 3
                        : 4;
                return encodeCanonical(
                    encodeCanonical([
                        2,
                        utf8Text(value.lexical),
                        form,
                        utf8Text(typed ? value.datatype : value.language),
                    ]),
                );
            }
        }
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
    /** The term node of each nested term, by the digest of the term (P3 6.2a). */
    private readonly nodes = new Map<string, number>();
    private rows: bigint;
    /** The bindings and entries of the folded frames, the record lines they give and the ids their leaves name. */
    readonly recordFrames: RecordFrame[] = [];
    readonly recordLines = new Set<LabellingLine>();
    readonly leafIds: bigint[] = [];
    /** The terms frames that hold an unreadable term whose value a refused rebuild would give (P3 7.2). */
    readonly refusedValues = new Set<number>();
    readonly predicateRows = new Map<bigint, bigint>();
    widthRefused = false;
    readonly values = new ValueTerms(
        this.terms,
        this.weights,
        this.nodes,
        (key, line) => this.add(key, line),
    );

    /** Whether the frame in hand declares canonical order, and the last row of the nearest earlier frame of each type. */
    canonical = false;
    readonly lastRow = new Map<bigint, readonly bigint[] | undefined>();

    /**
     * Checks the declared order of the rows of a frame of `type`, whose keys are `keys` in the
     * order of the frame: strictly ascending, and above the last row of the nearest earlier frame
     * of the type when that frame declared canonical order and was decoded (P3 3.4).
     */
    checkOrder(type: bigint, keys: readonly (readonly bigint[])[]): void {
        if (!this.canonical) {
            this.lastRow.set(type, undefined);
            return;
        }
        let last = this.lastRow.get(type);
        for (const key of keys) {
            if (last !== undefined && compareKeys(key, last) <= 0) {
                this.problems.add("declared_order_violated");
            }
            last = key;
        }
        this.lastRow.set(type, last);
    }

    /** The rows of the row frame in hand, kept for the summaries of the segment (P5-23c). */
    capture: CapturedRow[] | undefined;

    /** Keeps the top-level terms of a row as they stand when it arrives, before its terms are resolved. */
    note(ids: readonly bigint[]): void {
        this.capture?.push({
            ids,
            readable: ids.map(
                (id) =>
                    id < this.dictionary.reserved &&
                    this.dictionary.definitions[this.dictionary.slot(id)] !==
                        undefined &&
                    !this.inDoubt &&
                    !this.dictionary.drawnBefore(id, this.cutoff),
            ),
            residual: ids.map((id) => {
                if (id >= this.dictionary.reserved || this.inDoubt)
                    return false;
                const kind = this.dictionary.kindOf(id);
                return (
                    (kind === 5 || kind === 7) &&
                    !this.dictionary.drawnBefore(id, this.cutoff)
                );
            }),
        });
    }

    /** Whether the rows of the frame in hand are in doubt, and the first id they may name. */
    inDoubt = false;
    cutoff = 0n;
    /** The findings of the rows of the frame in hand, and whether the fold holds a row. */
    problems = new Set<FindingCode>();
    held = false;
    /** Whether the own fold of the segment holds a row, which a value of another segment alone makes readable (P3 2.6). */
    ownHeld = false;

    constructor(
        private readonly dictionary: Dictionary,
        private readonly ordinal: number,
        private readonly ledger: LineLedger,
    ) {
        this.rows = ledger.reserved;
    }

    /**
     * The ids of the slots of a row, or `undefined` when the row is dropped or held (P3 3.4, 2.8):
     * an id that no frame reserves is a forward reference; an id that is in doubt, unreadable or
     * hidden holds the row; an id of a kind that its position forbids drops it.
     */
    resolve(
        slots: readonly (readonly [bigint, readonly number[]])[],
    ): bigint[] | undefined {
        if (slots.some(([id]) => id >= this.dictionary.reserved)) {
            this.problems.add("forward_reference");
            return undefined;
        }
        for (const [id] of slots) {
            if (
                this.inDoubt ||
                this.dictionary.definitions[this.dictionary.slot(id)] ===
                    undefined ||
                this.dictionary.drawnBefore(id, this.cutoff)
            ) {
                this.problems.add("opaque_term");
                this.held = true;
                return undefined;
            }
        }
        if (
            slots.some(([id]) =>
                this.dictionary.foreign.has(this.dictionary.slot(id)),
            )
        ) {
            this.ownHeld = true;
        }
        for (const [id, valid] of slots) {
            const kind = this.dictionary.kindOf(id);
            if (
                kind !== undefined &&
                valid.length > 0 &&
                !valid.includes(kind)
            ) {
                this.problems.add("position_constraint");
                return undefined;
            }
        }
        return slots.map(([id]) => id);
    }

    /**
     * Judges one `bindings` or `suppress` frame (P3 7.1, 9.1): the grammar and the counts refuse the
     * frame as malformed; each item is then dropped for an id that is not defined at the frame, held
     * for an unreadable term or leaf, or kept (P3-47, P3-73), and a kept item adds the record line that
     * the segment's own fold gives it, whose pairs name no node there (P3 6.3).
     */
    recordFrame(frame: WireFrame, suppress: boolean): void {
        const count = (() => {
            const cursor = new RdfCursor(contentOf(frame).content);
            cursor.record(1);
            const entries = cursor.uint();
            cursor.end();
            return entries;
        })();
        const entries = readRecordFrame(
            suppress,
            contentOf(frame).payload,
            count,
        );
        // The nested candidates of the leaves count in the size (P3 6.5): a component that is a leaf of
        // tag 3 now, a component that is a term id when the dictionary is complete.
        let nested = 0n;
        const walk = (leaf: Leaf | null): void => {
            if (leaf === null || leaf.tag !== 3) return;
            for (const part of leaf.parts) {
                if (part.tag === 3) nested += 1n;
                else if (part.tag === 1) this.leafIds.push(part.id);
                walk(part);
            }
        };
        entries.forEach((entry) => entry.leaves.forEach(walk));
        this.reserveRows(count + nested);
        const resolver: Resolver = {
            id: (id) => this.dictionary.valueOf(id, this.ordinal),
            pair: () => undefined,
        };
        const items: RecordItem[] = entries.map((entry) => {
            const leaves = entry.leaves.filter(
                (leaf): leaf is Leaf => leaf !== null,
            );
            const ids = leaves.flatMap(idsOf);
            let status: RecordItem["status"] = "kept";
            if (ids.some((id) => id >= this.dictionary.reserved)) {
                this.problems.add("forward_reference");
                status = "dropped";
            } else if (
                ids.some(
                    (id) =>
                        this.inDoubt ||
                        this.dictionary.definitions[
                            this.dictionary.slot(id)
                        ] === undefined ||
                        this.dictionary.drawnBefore(id, this.cutoff),
                ) ||
                leaves.some((leaf) => this.unreadableLeaf(leaf))
            ) {
                this.problems.add("opaque_term");
                this.held = true;
                status = "held";
            }
            const foreign =
                status === "kept" &&
                ids.some((id) =>
                    this.dictionary.foreign.has(this.dictionary.slot(id)),
                );
            if (foreign) this.ownHeld = true;
            if (status === "kept" && !foreign) {
                const body = recordOf(
                    entry,
                    entry.leaves.map((leaf) =>
                        leaf === null ? null : slotOf(leaf, resolver),
                    ),
                );
                const labels = body.terms.map((term) => this.values.term(term));
                const payload = fromUint8(body.payload);
                const key = `r|${labels.join(",")}|${payload}`;
                if (!this.lines.has(key)) {
                    const line: LabellingLine = {
                        kind: LINE_RECORD,
                        terms: labels,
                        payload,
                    };
                    this.lines.set(key, line);
                    this.recordLines.add(line);
                }
            }
            return { entry, status, foreign };
        });
        this.recordFrames.push({ position: frame.position, suppress, items });
    }

    /** Whether a leaf of tag 3 breaks the position rules at some depth (P3 6.3, POSITIONS IN A LEAF). */
    private unreadableLeaf(leaf: Leaf): boolean {
        if (leaf.tag !== 3) return false;
        const [subject, predicate] = leaf.parts;
        const kindOf = (part: Leaf): number | undefined =>
            part.tag === 1 ? this.dictionary.kindOf(part.id) : undefined;
        const subjectOk =
            subject.tag === 2 ||
            (subject.tag === 1 &&
                [KIND_IRI, KIND_BLANK].includes(kindOf(subject) ?? 0));
        const predicateOk =
            predicate.tag === 1 && kindOf(predicate) === KIND_IRI;
        return (
            !subjectOk ||
            !predicateOk ||
            leaf.parts.some((part) => this.unreadableLeaf(part))
        );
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

    /** The identity of an id for the repeat of annotation rows (P3 3.3). */
    alike(id: bigint): string {
        return this.dictionary.alike(id);
    }

    /** The labelled term of an id, interned on its first use (P3 6.1). */
    term(id: bigint): number {
        const known = this.labels.get(this.dictionary.slot(id));
        if (known !== undefined) return known;
        const definition = this.dictionary.definitions[
            this.dictionary.slot(id)
        ] as Definition;
        if (definition.kind === "triple") {
            // A triple term of a slot has depth one: a nested component is its term node (P3 6.2a).
            const parts = [
                definition.subject,
                definition.predicate,
                definition.object,
            ].map((component) => this.lowered(component));
            const label = this.terms.add({
                kind: "triple",
                subject: parts[0],
                predicate: parts[1],
                object: parts[2],
            });
            this.labels.set(this.dictionary.slot(id), label);
            this.weights.set(
                label,
                parts.reduce(
                    (sum, part, index) =>
                        sum +
                        (this.isTriple(
                            [
                                definition.subject,
                                definition.predicate,
                                definition.object,
                            ][index],
                        )
                            ? 9n
                            : (this.weights.get(part) ?? 0n)),
                    1n,
                ),
            );
            return label;
        }
        const label = this.terms.add(labelledTerm(definition, this.ordinal));
        this.labels.set(this.dictionary.slot(id), label);
        this.weights.set(label, weightOf(definition));
        return label;
    }

    private isTriple(id: bigint): boolean {
        return (
            this.dictionary.definitions[this.dictionary.slot(id)]?.kind ===
            "triple"
        );
    }

    /** `N(x)` of P3 6.2a: the term node of a triple term, any other term as it is. */
    private lowered(id: bigint): number {
        return this.isTriple(id) ? this.node(id) : this.term(id);
    }

    /**
     * The term node of a nested term and its record line, made once for each nested term (P3 6.2a).
     * The node is a blank node whose source identifier is `E([d(x)])`.
     */
    private node(id: bigint): number {
        const digest = fromUint8(this.digestOf(id));
        const known = this.nodes.get(digest);
        if (known !== undefined) return known;
        const definition = this.dictionary.definitions[
            this.dictionary.slot(id)
        ] as Extract<Definition, { kind: "triple" }>;
        const label = this.terms.add({
            kind: "blank",
            source: fromUint8(encodeCanonical([toUint8(digest)])),
        });
        this.nodes.set(digest, label);
        this.weights.set(label, 9n);
        const parts = [
            definition.subject,
            definition.predicate,
            definition.object,
        ].map((component) => this.lowered(component));
        this.add(`n|${label}`, {
            kind: LINE_RECORD,
            terms: [label, ...parts],
            payload: NESTED_TERM_PAYLOAD,
        });
        return label;
    }

    /** `d(x)`: the digest of a nested term from the sources of its components (P3 6.2a). */
    private digestOf(id: bigint): Uint8Array {
        const definition = this.dictionary.definitions[
            this.dictionary.slot(id)
        ] as Extract<Definition, { kind: "triple" }>;
        return contextHash(
            NESTED_TERM_CONTEXT,
            encodeCanonical(
                [
                    definition.subject,
                    definition.predicate,
                    definition.object,
                ].map((component) => this.sourceOf(component)),
            ),
        );
    }

    /** `K(c)`: the source of a component of a nested term (P3 6.2a). */
    private sourceOf(id: bigint): Uint8Array {
        const definition = this.dictionary.definitions[
            this.dictionary.slot(id)
        ] as Definition;
        switch (definition.kind) {
            case "triple":
                return encodeCanonical([this.digestOf(id)]);
            case "blank":
                return encodeCanonical([
                    0,
                    contextHash(
                        NESTED_TERM_CONTEXT,
                        encodeCanonical([this.ordinal, definition.label]),
                    ),
                ]);
            case "iri":
                return encodeCanonical(
                    encodeCanonical([1, utf8Text(definition.text)]),
                );
            case "literal": {
                const typed = definition.language === null;
                const form = typed
                    ? 1
                    : definition.direction === null
                      ? 2
                      : definition.direction === "ltr"
                        ? 3
                        : 4;
                return encodeCanonical(
                    encodeCanonical([
                        2,
                        utf8Text(definition.lexical),
                        form,
                        utf8Text(
                            typed ? definition.datatype : definition.language,
                        ),
                    ]),
                );
            }
        }
    }

    /** Adds a line whose identity is `key`; an equal line is one line (P3 5.1, item 1). */
    add(key: string, line: LabellingLine): void {
        if (!this.lines.has(key)) this.lines.set(key, line);
    }

    /**
     * Adds an annotation line, whose count adds up with the counts of equal lines (P3 5.1). A sum
     * above `2^64 - 1` is delivered as `2^64 - 1` and is the width refusal (P3 6.5).
     */
    addCounted(key: string, line: LabellingLine): void {
        const existing = this.lines.get(key);
        if (existing === undefined) {
            this.lines.set(key, line);
            return;
        }
        const total = (existing.count ?? 0n) + (line.count ?? 0n);
        if (total > MAX_COUNT) this.widthRefused = true;
        this.lines.set(key, {
            ...existing,
            count: total > MAX_COUNT ? MAX_COUNT : total,
        });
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
    terms: TermsFrame,
): bigint {
    const { content, payload } = contentOf(frame);
    return decodeTermsRecord(content, payload, dictionary, formed, terms);
}

/** The value declarations that stand before a `terms` frame provide the octets of the terms that name them (P3 2.6). */
export type ValueLookup = (
    digest: string,
    length: bigint,
) => {
    readonly declared: boolean;
    readonly octets: Uint8Array | undefined;
    /** Whether a value of the frame's own segment provides the octets. */
    readonly own: boolean;
    /** Whether the capacity of the reader refused the rebuild of a candidate. */
    readonly refused: boolean;
};

/** What a `terms` frame is judged with: whether it is in doubt, the findings it gives and the values it can read. */
export interface TermsFrame {
    readonly inDoubt: boolean;
    readonly problems: Set<FindingCode>;
    /** The values that stand before the frame; absent for a frame that reads none. */
    readonly values?: ValueLookup;
    /** The pairs of a digest and a length that no declaration before the frame provides. */
    readonly missing?: Set<string>;
    /** Set when a term is unreadable while the capacity refused the rebuild of a candidate of its value (P3 7.2). */
    refusedValue?: boolean;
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
    terms: TermsFrame = {
        inDoubt: false,
        problems: new Set(),
    },
): bigint {
    // Step 1 of P3 1.4: the fields in the order of the record, each judged at its place.
    const record = (() => {
        const cursor = new RdfCursor(content);
        cursor.record(4);
        const base = cursor.uint();
        requireRdf(base === dictionary.reserved, "inconsistent_counts");
        const listed = cursor.array();
        requireRdf(listed > 0n, "out_of_range");
        const runs: { kind: number; count: bigint }[] = [];
        for (let index = 0n; index < listed; index++) {
            cursor.record(2);
            const kind = cursor.code(7n);
            requireRdf(
                index === 0n || kind !== runs[runs.length - 1].kind,
                "not_deterministic",
            );
            runs.push({ kind, count: cursor.positive() });
        }
        const reserving = runs.reduce((sum, run) => sum + run.count, 0n);
        requireRdf(base + reserving <= 1n << 64n, "out_of_range");
        const order = cursor.code(2n);
        const restart = cursor.positive();
        cursor.end();
        return { base, runs, order: BigInt(order), restart };
    })();
    const canonical = record.order !== TERM_ORDER_ARRIVAL;

    const parsed = (() => {
        const cursor = new RdfCursor(payload);
        cursor.record(2);
        const listed = cursor.list(() => readBlock(cursor));
        const languages = cursor.list(() => {
            const bytes = cursor.body(3);
            requireRdf(isUtf8(bytes), "wrong_type");
            return fromUint8(bytes);
        });
        cursor.end();
        // Step 3 of P3 1.4: the number of blocks, the lists of each block, then the tags (P3-8, P3-9).
        requireRdf(listed.length === record.runs.length, "inconsistent_counts");
        listed.forEach((block, index) =>
            countBlock(block, record.runs[index].count),
        );
        listed.forEach((block, index) =>
            requireRdf(
                block.kind === record.runs[index].kind,
                "forbidden_combination",
            ),
        );
        const blocks = record.runs.map((run, index) => ({
            run,
            block: listed[index],
        }));
        return { blocks, languages };
    })();

    // The charge of the frame is admitted before any text of it is formed (P3-101, P3-102).
    let charge = 0n;
    for (const { block } of parsed.blocks) {
        if ("prefixes" in block) {
            charge += block.prefixes.reduce((sum, prefix) => sum + prefix, 0n);
        }
    }
    if (formed.refused === true || formed.kept + charge > formed.limit) {
        formed.refused = true;
        const total = formed.kept + charge;
        throw new FormedRefused(total > MAX_COUNT ? MAX_COUNT : total);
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
        if (block.kind === KIND_TRIPLE) {
            requireRdf(
                BigInt(block.subjects.length) === run.count &&
                    BigInt(block.predicates.length) === run.count &&
                    BigInt(block.objects.length) === run.count,
                "inconsistent_counts",
            );
            block.subjects.forEach((subject, index) => {
                pushTriple(
                    dictionary,
                    terms,
                    subject,
                    block.predicates[index],
                    block.objects[index],
                );
            });
            continue;
        }
        if (block.kind === KIND_LITERAL_REF || block.kind === KIND_VALUE_REF) {
            const lookup = terms.values;
            if (lookup === undefined) {
                throw notImplemented(
                    "a term of kind 5 or 7 outside the terms frames of a segment (P3 2.6)",
                );
            }
            requireRdf(
                BigInt(block.digests.length) === run.count &&
                    BigInt(block.lengths.length) === run.count,
                "inconsistent_counts",
            );
            const referenceOf = (index: number) => {
                const digest = Buffer.from(block.digests[index]).toString(
                    "hex",
                );
                const length = block.lengths[index];
                return { digest, length, ...lookup(digest, length) };
            };
            if (block.kind === KIND_VALUE_REF) {
                block.digests.forEach((digest, index) => {
                    const reference = referenceOf(index);
                    let definition: Definition | undefined;
                    if (reference.octets === undefined) {
                        if (reference.refused) terms.refusedValue = true;
                        if (!reference.declared) {
                            terms.missing?.add(
                                `${reference.digest}/${reference.length}`,
                            );
                        }
                    } else if (!terms.inDoubt) {
                        definition = {
                            kind: "literal",
                            lexical: [...reference.octets]
                                .map((byte) =>
                                    byte.toString(16).padStart(2, "0"),
                                )
                                .join("")
                                .toUpperCase(),
                            datatype: XSD + "hexBinary",
                            language: null,
                            direction: null,
                        };
                        dictionary.values.push({
                            id: dictionary.definitions.length,
                            kind: 5,
                        });
                    }
                    if (definition !== undefined && !reference.own) {
                        dictionary.foreign.add(dictionary.kinds.length);
                    }
                    dictionary.push(
                        KIND_VALUE_REF,
                        definition,
                        [KEY_VALUE_REF, fromUint8(digest), reference.length],
                        undefined,
                        true,
                        JSON.stringify([
                            7,
                            reference.digest,
                            String(reference.length),
                        ]),
                    );
                });
                continue;
            }
            const typed = block.forms.filter(
                (form) => form === FORM_TYPED,
            ).length;
            requireRdf(
                BigInt(block.forms.length) === run.count,
                "inconsistent_counts",
            );
            requireRdf(block.datatypes.length === typed, "inconsistent_counts");
            requireRdf(
                block.languageIndexes.length === block.forms.length - typed,
                "inconsistent_counts",
            );
            let datatypeAt = 0;
            let languageAt = 0;
            block.digests.forEach((digest, index) => {
                const own = dictionary.reserved;
                const reference = referenceOf(index);
                const form = block.forms[index];
                const wellFormed =
                    reference.octets === undefined || isUtf8(reference.octets);
                if (!wellFormed) terms.problems.add("ill_formed_term");
                let datatypeText: Bytes | undefined;
                let language: Bytes | undefined;
                let datatypeKey: string | undefined;
                let definition: Definition | undefined;
                let reached = wellFormed;
                if (form === FORM_TYPED) {
                    const datatypeId = block.datatypes[datatypeAt++];
                    datatypeKey = dictionary.alike(datatypeId);
                    if (datatypeId < own) {
                        const known =
                            dictionary.keys[dictionary.slot(datatypeId)];
                        if (dictionary.kindOf(datatypeId) === KIND_IRI) {
                            const datatype =
                                dictionary.definitions[
                                    dictionary.slot(datatypeId)
                                ];
                            if (typeof known?.[1] === "string") {
                                datatypeText = known[1];
                            }
                            if (wellFormed && datatype?.kind !== "iri") {
                                reached = false;
                            }
                        } else if (wellFormed) {
                            terms.problems.add("position_constraint");
                            reached = false;
                        }
                    } else if (wellFormed) {
                        terms.problems.add("forward_reference");
                        reached = false;
                    }
                } else {
                    language = languageOf(block.languageIndexes[languageAt++]);
                }
                if (reached && reference.octets === undefined) {
                    if (reference.refused) terms.refusedValue = true;
                    if (!reference.declared) {
                        terms.missing?.add(
                            `${reference.digest}/${reference.length}`,
                        );
                    }
                } else if (
                    reached &&
                    reference.octets !== undefined &&
                    !terms.inDoubt
                ) {
                    const lexical = fromUint8(reference.octets);
                    if (form === FORM_TYPED) {
                        const datatype =
                            dictionary.definitions[
                                dictionary.slot(block.datatypes[datatypeAt - 1])
                            ];
                        if (datatype?.kind === "iri") {
                            definition = {
                                kind: "literal",
                                lexical,
                                datatype: datatype.text,
                                language: null,
                                direction: null,
                            };
                        }
                    } else {
                        const direction =
                            form === FORM_LANGUAGE
                                ? null
                                : form === FORM_LANGUAGE_LTR
                                  ? "ltr"
                                  : "rtl";
                        definition = {
                            kind: "literal",
                            lexical,
                            datatype:
                                direction === null
                                    ? RDF_LANG_STRING
                                    : RDF_DIR_LANG_STRING,
                            language: language as Bytes,
                            direction,
                        };
                    }
                }
                const formValue = form === FORM_TYPED ? datatypeText : language;
                if (definition !== undefined && !reference.own) {
                    dictionary.foreign.add(dictionary.kinds.length);
                }
                dictionary.push(
                    KIND_LITERAL_REF,
                    definition,
                    typeof formValue === "string"
                        ? [
                              KEY_LITERAL_REF,
                              fromUint8(digest),
                              reference.length,
                              form,
                              formValue,
                          ]
                        : undefined,
                    undefined,
                    true,
                    JSON.stringify([
                        5,
                        reference.digest,
                        String(reference.length),
                        form,
                        datatypeKey ?? language,
                    ]),
                );
            });
            continue;
        }
        if (block.kind === KIND_VALUE) {
            requireRdf(
                BigInt(block.values.length) === run.count,
                "inconsistent_counts",
            );
            for (const typed of block.values) {
                const { lexical, datatype } = literalOfValue(typed);
                if (!terms.inDoubt) {
                    dictionary.values.push({
                        id: dictionary.definitions.length,
                        kind: typed.kind,
                    });
                    dictionary.typedValues.set(
                        dictionary.definitions.length,
                        typedKey(typed),
                    );
                }
                dictionary.push(
                    KIND_VALUE,
                    terms.inDoubt
                        ? undefined
                        : {
                              kind: "literal",
                              lexical,
                              datatype,
                              language: null,
                              direction: null,
                          },
                    valueKey(typed),
                    undefined,
                    true,
                    JSON.stringify([6, String(valueKey(typed))]),
                );
            }
            continue;
        }
        if (block.kind === KIND_BLANK) {
            requireRdf(
                BigInt(block.labels.length) === run.count,
                "inconsistent_counts",
            );
            for (const label of block.labels) {
                dictionary.push(
                    KIND_BLANK,
                    terms.inDoubt ? undefined : { kind: "blank", label },
                    [KEY_BLANK, fromUint8(label)],
                    undefined,
                    true,
                    JSON.stringify([3, fromUint8(label)]),
                );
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
                if (!isUtf8(text)) {
                    terms.problems.add("ill_formed_term");
                    dictionary.push(
                        KIND_IRI,
                        undefined,
                        [KEY_IRI, fromUint8(text)],
                        undefined,
                        true,
                        JSON.stringify([1, fromUint8(text)]),
                    );
                    continue;
                }
                dictionary.push(
                    KIND_IRI,
                    terms.inDoubt
                        ? undefined
                        : { kind: "iri", text: fromUint8(text) },
                    [KEY_IRI, fromUint8(text)],
                    undefined,
                    true,
                    JSON.stringify([1, fromUint8(text)]),
                );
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
            const own = dictionary.reserved;
            const wellFormed = isUtf8(text);
            if (!wellFormed) terms.problems.add("ill_formed_term");
            const lexical = wellFormed ? fromUint8(text) : undefined;
            if (block.forms[index] === FORM_TYPED) {
                const datatypeId = block.datatypes[datatypeAt++];
                let definition: Definition | undefined;
                if (wellFormed) {
                    if (datatypeId >= own) {
                        terms.problems.add("forward_reference");
                    } else {
                        const kind = dictionary.kindOf(datatypeId);
                        const datatype =
                            dictionary.definitions[dictionary.slot(datatypeId)];
                        if (kind !== KIND_IRI) {
                            terms.problems.add("position_constraint");
                        } else if (datatype?.kind === "iri" && !terms.inDoubt) {
                            definition = {
                                kind: "literal",
                                lexical: lexical as Bytes,
                                datatype: datatype.text,
                                language: null,
                                direction: null,
                            };
                        }
                    }
                }
                const datatypeText =
                    datatypeId < own &&
                    dictionary.kindOf(datatypeId) === KIND_IRI
                        ? dictionary.keys[dictionary.slot(datatypeId)]?.[1]
                        : undefined;
                dictionary.push(
                    KIND_LITERAL,
                    definition,
                    typeof datatypeText === "string"
                        ? [
                              KEY_LITERAL,
                              fromUint8(text),
                              block.forms[index],
                              datatypeText,
                          ]
                        : undefined,
                    undefined,
                    true,
                    JSON.stringify([
                        2,
                        fromUint8(text),
                        1,
                        dictionary.alike(datatypeId),
                    ]),
                );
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
            dictionary.push(
                KIND_LITERAL,
                wellFormed && !terms.inDoubt
                    ? {
                          kind: "literal",
                          lexical: lexical as Bytes,
                          datatype:
                              direction === null
                                  ? RDF_LANG_STRING
                                  : RDF_DIR_LANG_STRING,
                          language,
                          direction,
                      }
                    : undefined,
                [KEY_LITERAL, fromUint8(text), form, language],
                undefined,
                true,
                JSON.stringify([2, fromUint8(text), form, language]),
            );
        });
    }
    requireRdf(used === parsed.languages.length, "not_deterministic");
    const own = dictionary.keys.slice(dictionary.slot(record.base));
    if (canonical) {
        // One linear pass that holds the previous term; a term whose key cannot be formed is skipped (P3 2.9).
        let last = dictionary.previousKey;
        let lastInFrame: OrderKey | undefined;
        for (const key of own) {
            if (key === undefined) continue;
            if (last !== undefined && compareKeys(key, last) <= 0) {
                terms.problems.add("declared_order_violated");
            }
            last = lastInFrame = key;
        }
        dictionary.previousKey = lastInFrame;
        // One literal stored in two kinds breaks the declaration (P3-89).
        const storedAs = new Map<string, number>();
        for (
            let id = dictionary.slot(record.base);
            id < dictionary.definitions.length;
            id++
        ) {
            const definition = dictionary.definitions[id];
            if (definition?.kind !== "literal") continue;
            const identity = JSON.stringify([
                definition.lexical,
                definition.datatype,
                definition.language,
                definition.direction,
            ]);
            const kind = dictionary.kinds[id];
            if ((storedAs.get(identity) ?? kind) !== kind) {
                terms.problems.add("declared_order_violated");
            }
            storedAs.set(identity, storedAs.get(identity) ?? kind);
        }
    } else {
        dictionary.previousKey = undefined;
    }
    // The terms stored as typed values count in the size of the fold (P3 6.5).
    return record.runs
        .filter((run) => run.kind === KIND_VALUE || run.kind === KIND_VALUE_REF)
        .reduce((sum, run) => sum + run.count, 0n);
}

/** The term ids that a leaf names, at any depth. */
function idsOf(leaf: Leaf): bigint[] {
    if (leaf.tag === 1) return [leaf.id];
    return leaf.tag === 3 ? leaf.parts.flatMap(idsOf) : [];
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
function rowCountOf(frame: WireFrame, fold: Fold): bigint {
    const { content } = contentOf(frame);
    return (() => {
        const cursor = new RdfCursor(content);
        cursor.record(2);
        const order = cursor.code(2n);
        const count = cursor.positive();
        cursor.end();
        fold.canonical = BigInt(order) === ROW_ORDER_CANONICAL;
        return count;
    })();
}

/** The payload of a row frame, decoded by `read` (P3 3.1). */
function payloadOf<T>(frame: WireFrame, read: (cursor: RdfCursor) => T): T {
    const { payload } = contentOf(frame);
    return (() => {
        const cursor = new RdfCursor(payload);
        const value = read(cursor);
        cursor.end();
        return value;
    })();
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

/**
 * Judges one `quads` frame, and adds its quad lines to the fold (P3 3, 4.2, 5.1). A row whose id is
 * not defined, or whose position fails P3 1.2, refuses the frame; equal rows are one line.
 *
 * @returns the row count of the frame, which the size of the fold counts (P3 6.5).
 */
function decodeQuads(frame: WireFrame, fold: Fold): void {
    const rowCount = fold.reserveRows(rowCountOf(frame, fold));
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
    fold.checkOrder(
        QUADS_FRAME,
        graphs.map((graph, index) => [
            graph ?? -1n,
            predicates[index],
            columns.objects[index],
            columns.subjects[index],
        ]),
    );
    for (let index = 0; index < Number(rowCount); index++) {
        const graph = graphs[index];
        fold.note([
            columns.subjects[index],
            predicates[index],
            columns.objects[index],
            ...(graph === null ? [] : [graph]),
        ]);
        const ids = fold.resolve([
            [columns.subjects[index], [KIND_IRI, KIND_BLANK]],
            [predicates[index], [KIND_IRI]],
            [columns.objects[index], []],
            ...(graph === null
                ? []
                : [[graph, [KIND_IRI, KIND_BLANK]] as const]),
        ]);
        if (ids === undefined) continue;
        const terms = ids.slice(0, 3).map((id) => fold.term(id));
        const graphLabel = graph === null ? null : fold.term(graph);
        fold.add(`q|${terms.join(",")}|${graphLabel ?? "-"}`, {
            kind: LINE_QUAD,
            terms,
            graph: graphLabel,
        });
        fold.predicateRows.set(
            predicates[index],
            (fold.predicateRows.get(predicates[index]) ?? 0n) + 1n,
        );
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
    const rowCount = fold.reserveRows(rowCountOf(frame, fold));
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
    const identities = new Set<string>();
    for (let index = 0; index < Number(rowCount); index++) {
        requireRdf(columns.counts[index] > 0n, "out_of_range");
        const graph = graphs[index];
        const key = JSON.stringify(
            [
                columns.reifiers[index],
                columns.predicates[index],
                columns.objects[index],
                graph,
            ].map((id) => (id === null ? null : fold.alike(id))),
        );
        requireRdf(!identities.has(key), "unordered_or_repeated");
        identities.add(key);
    }
    fold.checkOrder(
        ANNOTATIONS_FRAME,
        graphs.map((graph, index) => [
            graph ?? -1n,
            columns.reifiers[index],
            columns.predicates[index],
            columns.objects[index],
        ]),
    );
    for (let index = 0; index < Number(rowCount); index++) {
        const graph = graphs[index];
        fold.note([
            columns.reifiers[index],
            columns.predicates[index],
            columns.objects[index],
            ...(graph === null ? [] : [graph]),
        ]);
        const ids = fold.resolve([
            [columns.reifiers[index], [KIND_IRI, KIND_BLANK]],
            [columns.predicates[index], [KIND_IRI]],
            [columns.objects[index], []],
            ...(graph === null
                ? []
                : [[graph, [KIND_IRI, KIND_BLANK]] as const]),
        ]);
        if (ids === undefined) continue;
        const terms = ids.slice(0, 3).map((id) => fold.term(id));
        const graphLabel = graph === null ? null : fold.term(graph);
        fold.addCounted(`a|${terms.join(",")}|${graphLabel ?? "-"}`, {
            kind: LINE_ANNOTATION,
            terms,
            graph: graphLabel,
            count: columns.counts[index],
        });
    }
}

/**
 * Judges one `reifier_bindings` frame, and adds its binding lines to the fold (P3 3, 4.2): the
 * reifier is an `iri` or a `blank` and the triple a `triple` term. An exact repeat is one line.
 */
function decodeReifierBindings(frame: WireFrame, fold: Fold): void {
    const rowCount = fold.reserveRows(rowCountOf(frame, fold));
    const columns = payloadOf(frame, (cursor) => {
        cursor.record(3);
        const graphs = graphRunsOf(cursor);
        const reifiers = cursor.deltas(0n);
        const triples = cursor.deltas(0n);
        return { graphs, reifiers, triples };
    });
    requireRdf(
        BigInt(columns.reifiers.length) === rowCount &&
            BigInt(columns.triples.length) === rowCount,
        "inconsistent_counts",
    );
    const graphs = graphOfEachRow(columns.graphs, rowCount);
    fold.checkOrder(
        REIFIER_BINDINGS_FRAME,
        graphs.map((graph, index) => [
            graph ?? -1n,
            columns.reifiers[index],
            columns.triples[index],
        ]),
    );
    for (let index = 0; index < Number(rowCount); index++) {
        const graph = graphs[index];
        fold.note([
            columns.reifiers[index],
            columns.triples[index],
            ...(graph === null ? [] : [graph]),
        ]);
        const ids = fold.resolve([
            [columns.reifiers[index], [KIND_IRI, KIND_BLANK]],
            [columns.triples[index], [KIND_TRIPLE]],
            ...(graph === null
                ? []
                : [[graph, [KIND_IRI, KIND_BLANK]] as const]),
        ]);
        if (ids === undefined) continue;
        const terms = ids.slice(0, 2).map((id) => fold.term(id));
        const graphLabel = graph === null ? null : fold.term(graph);
        fold.add(`b|${terms.join(",")}|${graphLabel ?? "-"}`, {
            kind: LINE_BINDING,
            terms,
            graph: graphLabel,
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
        (() => {
            const cursor = new RdfCursor(content);
            cursor.record(1);
            const count = cursor.positive();
            cursor.end();
            return count;
        })(),
    );
    const graphs = payloadOf(frame, (cursor) => {
        cursor.record(1);
        return cursor.deltas(0n);
    });
    requireRdf(BigInt(graphs.length) === rowCount, "inconsistent_counts");
    for (const graph of graphs) {
        fold.note([graph]);
        const ids = fold.resolve([[graph, [KIND_IRI, KIND_BLANK]]]);
        if (ids === undefined) continue;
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
    context: ContentContext,
): ContentOutcome {
    const dictionary = new Dictionary();
    const fold = new Fold(dictionary, ordinal, ledger);
    const findings: ContentFinding[] = [];
    const claims: IndexClaim[] = [];
    const applies = new Map<number, Set<OpaqueReason>>();
    try {
        const trail = judgeFrames(
            segment,
            fold,
            dictionary,
            formed,
            context,
            findings,
            applies,
        );
        judgeIndexClaims(
            trail,
            fold.recordFrames,
            dictionary,
            context,
            applies,
            findings,
            claims,
        );
        // The nested candidates of the terms frames count in the size (P3 6.5).
        let candidates = 0n;
        dictionary.tripleObjects.forEach((object) => {
            if (
                object !== undefined &&
                dictionary.kindOf(object) === KIND_TRIPLE &&
                dictionary.folded[dictionary.slot(object)]
            ) {
                candidates += 1n;
            }
        });
        // The nested candidates of the leaves of the bindings and entries: a component that is a term id
        // reserved with the kind `triple` by a folded `terms` frame (P3 6.5).
        for (const id of fold.leafIds) {
            if (
                dictionary.kindOf(id) === KIND_TRIPLE &&
                dictionary.folded[dictionary.slot(id)]
            ) {
                candidates += 1n;
            }
        }
        fold.reserveRows(candidates);
    } catch (error) {
        if (error instanceof SizeRefused) {
            return { tag: "size_refused", size: error.size };
        }
        throw error;
    }
    if (fold.size > ledger.limit) {
        return { tag: "size_refused", size: fold.size };
    }
    // Each readable typed value gives one record line, the pair of VALUES (P3 5.1, 6.2).
    for (const { id, kind } of dictionary.values) {
        const label = fold.term(dictionary.idOf(id));
        const payload = fromUint8(
            encodeCanonical([RECORD_VALUE, [BigInt(kind), [1n]]]),
        );
        fold.add(`r|${label}|${payload}`, {
            kind: LINE_RECORD,
            terms: [label],
            payload,
        });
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
            held: fold.held,
            ownHeld: fold.held || fold.ownHeld,
            recordLines: fold.recordLines,
            refusedValues: fold.refusedValues,
            dictionary,
            records: fold.recordFrames,
            predicateRows: fold.predicateRows,
            widthRefused: fold.widthRefused,
            findings,
            claims,
            applies,
        },
    };
}

/** The identity of a line in the union of 5.1 item 1: its kind and slots, without an annotation's count. */
export function lineKey(line: LabellingLine): string {
    return `${line.kind}|${line.terms.join(",")}|${line.graph ?? "-"}|${line.payload ?? ""}`;
}

/**
 * The fold of a file from the own folds of its segments in file order (P3 5.1 item 1): the union of
 * their lines, the counts of equal annotations added, and an empty graph that another line carries
 * removed. A blank node names its segment (P3 6.1), so equal labels of two segments stay two nodes.
 * The size is the sum of the sizes of the own folds, taken before the union (P3 6.5).
 */
export function unionFolds(
    folds: readonly ContentFold[],
    extend?: (values: ValueTerms, add: (line: LabellingLine) => void) => void,
): ContentFold {
    const terms = new LabellingTerms();
    const weights = new Map<number, bigint>();
    const lines = new Map<string, LabellingLine>();
    let size = 0n;
    let widthRefused = false;
    for (const own of folds) {
        size += own.size;
        const known = own.terms.terms;
        const map: number[] = [];
        known.forEach((term, index) => {
            const label = terms.add(
                term.kind === "triple"
                    ? {
                          kind: "triple",
                          subject: map[term.subject],
                          predicate: map[term.predicate],
                          object: map[term.object],
                      }
                    : term,
            );
            map.push(label);
            weights.set(label, own.termWeights.get(index) ?? 0n);
        });
        for (const line of own.lines) {
            // The record lines of bindings and entries are built anew, with the pairs resolved (P3 6.3).
            if (own.recordLines.has(line)) continue;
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
                if (total > MAX_COUNT) widthRefused = true;
                lines.set(key, {
                    ...existing,
                    count: total > MAX_COUNT ? MAX_COUNT : total,
                });
            }
        }
    }
    extend?.(
        new ValueTerms(terms, weights, new Map(), (_, line) => {
            const key = lineKey(line);
            if (!lines.has(key)) lines.set(key, line);
        }),
        (line) => {
            const key = lineKey(line);
            if (!lines.has(key)) lines.set(key, line);
        },
    );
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
        held: folds.some((own) => own.held),
        ownHeld: folds.some((own) => own.held),
        recordLines: new Set(),
        refusedValues: new Set(),
        dictionary: new Dictionary(),
        records: [],
        predicateRows: new Map(),
        widthRefused: widthRefused || folds.some((own) => own.widthRefused),
        findings: [],
        claims: [],
        applies: new Map(),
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
    if (line.kind === LINE_QUAD || line.kind === LINE_BINDING) {
        return 2n + terms + graph;
    }
    if (line.kind === LINE_ANNOTATION) return 10n + terms + graph;
    if (line.kind === LINE_RECORD) {
        return 17n + BigInt(line.payload?.length ?? 0) + terms;
    }
    return 1n + terms;
}

const KEYS_FRAME = 17n;
const INDEX_FRAME = 15n;
const STRUCTURAL_INDEX_FRAME = 21n;

/** Whether the content record of a `terms` frame states an id base other than `expected` (P3-6). */
export function idBaseDiffers(content: Uint8Array, expected: bigint): boolean {
    try {
        const cursor = new RdfCursor(content);
        cursor.record(4);
        return cursor.uint() !== expected;
    } catch (error) {
        if (error instanceof RdfProjectionError) return false;
        throw error;
    }
}

/**
 * Whether `segment` holds a `keys` or `sealed` frame for a reader of version `registry`, so that it
 * has no closing index and claims no canonical form (P8-28).
 */
export function isSealedSegment(
    segment: WireSegment,
    registry: bigint,
): boolean {
    return (
        registry >= 2n &&
        segment.frames.some(
            ({ frameType }) =>
                frameType === KEYS_FRAME || frameType === SEALED_FRAME,
        )
    );
}

/** The failure that the check of the index `frame` recorded for its payload (P5 4.3). */
function indexFailure(
    segment: WireSegment,
    frame: WireFrame,
): HeaderError | undefined {
    const outcome = segment.indexes.find(
        (index) => index.position === frame.position,
    )?.outcome;
    return outcome?.kind === "malformed_payload" ? outcome.error : undefined;
}

/**
 * Settles `frame.payload` when it holds an item deeper than the nesting limit (P1 6.3a, "Shallow
 * findings"). The payload check has judged the typed failures that the frame alone decides; this
 * adds what only the fold of the segment knows: the running count of terms, the interval of a
 * summary and the end of the fold. A payload with a failure that stands is verified and any other
 * is refused. A reference takes the refusal that its target has in the end (P1-40c), whatever its
 * link, so the frames are settled in item order. No rule of a part judges any other frame with a
 * broken link or a malformed envelope, so what the wire read decided for it stands. A second call
 * for the same fold changes nothing.
 */
function settleDepth(
    segment: WireSegment,
    frame: WireFrame,
    stopped: boolean,
    dictionary: Dictionary,
    context: ContentContext,
): void {
    const { payload, envelope, referring } = frame;
    if (context.registry < 3n) return;
    const held = "frame" in envelope ? envelope.frame : undefined;
    const unread = frame.link.state === "broken" || held === undefined;
    if (referring?.storage.kind === "reference") {
        const { target: at } = referring.storage;
        const target = segment.ordinary[Number(at)]?.payload;
        const found = target?.state;
        if (
            found?.kind === "unchecked" &&
            found.refusal.kind === "nesting_depth"
        ) {
            if (inheritDepth(payload, found.refusal)) {
                frame.typedFailure = undefined;
            }
            return;
        }
        // The target is verified after all, so the reference has its own checks to pass.
        if (
            found?.kind === "verified" &&
            payload.inherited &&
            payload.state.kind === "unchecked" &&
            payload.state.refusal.kind === "nesting_depth"
        ) {
            const registry = context.segmentRegistry ?? 0n;
            payload.state = checkPayload(
                referring,
                context.registry,
                registry,
                found,
            );
            payload.inherited = false;
            if (unread) {
                refuseDeep(frame.frameType, payload, context.registry);
            }
            frame.typedFailure =
                held &&
                typedFailureOf(held, payload, registry, context.registry);
        }
    }
    if (unread) return;
    const state = payload.state;
    if (state.kind === "unchecked" && state.refusal.kind === "nesting_depth") {
        // The rules of the content record that only the fold can judge come before the payload.
        // The check of an index records a failure only where it stands before the refused item. An
        // unknown inner type stops the fold only once its sealed frame is opened (P8-33), so in a
        // segment with such frames the payload of an index after the stop is read again.
        const version = context.segmentRegistry ?? 0n;
        const fails =
            indexFailure(segment, frame) !== undefined ||
            (stopped &&
                context.sealedSegment &&
                indexFailsAfterStop(frame, version, context.registry)) ||
            (!stopped &&
                (frame.frameType === TERMS_FRAME
                    ? idBaseDiffers(held.content, dictionary.reserved)
                    : frame.frameType === SUMMARY_FRAME &&
                      context.admitted.has(frame.position)));
        if (fails && state.decoded !== undefined) {
            payload.state = { kind: "verified", decoded: state.decoded };
        }
    } else if (
        stopped &&
        frame.frameType !== INDEX_FRAME &&
        frame.frameType !== STRUCTURAL_INDEX_FRAME
    ) {
        // No rule of a part judges a frame after the end of the fold, except those of an index.
        refuseDeep(frame.frameType, payload, context.registry);
        if (payload.state.kind !== "verified") frame.typedFailure = undefined;
    }
}

/**
 * Judges the frames of a segment in item order, and adds their rows and terms to the fold (P3 2 to
 * 5). The payload of a frame that holds an item deeper than the nesting limit is settled in place.
 */
function judgeFrames(
    segment: WireSegment,
    fold: Fold,
    dictionary: Dictionary,
    formed: FormedLedger,
    context: ContentContext,
    findings: ContentFinding[],
    applies: Map<number, Set<OpaqueReason>>,
): TrailFrame[] {
    let hiddenBefore = 0n;
    let stopped = false;
    if (context.sealedSegment && context.canonicalClaimed) {
        // A sealed segment claims no canonical form, with any value of the claim (P8-28).
        findings.push({
            position: 0,
            code: "malformed_value",
            reason: "forbidden_combination",
        });
    }
    const trail: TrailFrame[] = [];
    let ordinary = 0;
    for (const frame of segment.frames) {
        const type = frame.frameType;
        const entry: TrailFrame = {
            frame,
            ordinary: frame.transparent ? undefined : ordinary++,
            reserved: dictionary.reserved,
            cutoff:
                context.forward || frame.position >= context.lastCommit
                    ? hiddenBefore
                    : 0n,
            rows: undefined,
        };
        trail.push(entry);
        settleDepth(segment, frame, stopped, dictionary, context);
        if (frame.futureGeometry) {
            // A parity frame of a later geometry is a frame of unknown type, opaque (P1 3.1).
            applies.set(
                frame.position,
                new Set(
                    stopped
                        ? ["unknown_frame_type", "stopped"]
                        : ["unknown_frame_type"],
                ),
            );
            if (!stopped && decodedOf(frame) !== undefined) {
                findings.push({
                    position: frame.position,
                    code: "unknown_enumeration_value",
                    reason: "unknown_frame_type",
                    subject: { kind: "frame_type", code: 16n },
                });
            }
            continue;
        }
        if (context.sealedSegment && closingIndex(type, context.registry)) {
            // A sealed segment holds no closing index, before a stop or after it (P8-28).
            // An item has one `malformed_value`, so an earlier one stands for this (P1-9).
            const reported =
                "error" in frame.envelope ||
                (frame.payload.state.kind === "damaged" &&
                    frame.payload.state.damage === "codec_constraint");
            if (!reported) {
                findings.push({
                    position: frame.position,
                    code: "malformed_value",
                    reason: "forbidden_combination",
                });
            }
            applies.set(frame.position, new Set(["malformed"]));
            if (frame.link.state === "broken" && !frame.transparent) {
                hiddenBefore = dictionary.reserved;
            }
            continue;
        }
        const failure =
            frame.payload.state.kind === "verified"
                ? indexFailure(segment, frame)
                : undefined;
        if (failure !== undefined) {
            // An index whose payload is outside its grammar is opaque as malformed, before a stop
            // or after it (P5 4.3).
            findings.push({
                position: frame.position,
                code: "malformed_value",
                reason: failure.reason,
            });
            applies.set(frame.position, new Set(["malformed"]));
            continue;
        }
        if (stopped && type !== PARITY) {
            // Every later frame but parity is opaque and folds nothing, transparent or not (P7 1.3).
            applies.set(frame.position, new Set(["stopped"]));
            continue;
        }
        if (context.stops.has(frame.position)) {
            stopped = true;
            continue;
        }
        const previousCutoff = hiddenBefore;
        // A broken ordinary link hides the ids that came before it from the frames after it (P3 2.8).
        if (frame.link.state === "broken" && !frame.transparent) {
            hiddenBefore = dictionary.reserved;
        }
        if (
            type !== undefined &&
            (context.segmentRegistry ?? 0n) > context.registry &&
            unknownType(type, context.registry)
        ) {
            // A frame of a type that this reader does not hold is opaque; a critical one stops the fold.
            const critical = frame.critical;
            applies.set(
                frame.position,
                new Set([
                    critical ? "unsupported_critical" : "unknown_frame_type",
                ]),
            );
            if (critical) stopped = true;
            continue;
        }
        // A value of a later version makes the frame one of unknown type (P2-62). The finding of an
        // inner value names the type of the outer envelope (P8-33).
        const unknownValue = (held: bigint, critical: boolean): void => {
            const code = context.opened.has(frame.position)
                ? SEALED_FRAME
                : held;
            findings.push({
                position: frame.position,
                code: critical
                    ? "unsupported_critical"
                    : "unknown_enumeration_value",
                ...(critical ? {} : { reason: "unknown_frame_type" }),
                subject: { kind: "frame_type", code },
            });
            applies.set(
                frame.position,
                new Set([
                    critical ? "unsupported_critical" : "unknown_frame_type",
                ]),
            );
            if (critical) stopped = true;
        };
        const check = segment.indexes.find(
            (index) => index.position === frame.position,
        );
        if (
            check?.outcome.kind === "unknown_enumeration" &&
            type !== undefined &&
            "frame" in frame.envelope
        ) {
            // An index with a value of a later version is a frame of unknown type (P2-62).
            unknownValue(type, frame.envelope.frame.critical);
            continue;
        }
        const malformed = (error: RdfProjectionError): void => {
            // A value that only a newer registry holds makes the frame one of unknown type (P2-62).
            if (
                error.unknown &&
                type !== undefined &&
                (context.segmentRegistry ?? 0n) > context.registry &&
                "frame" in frame.envelope
            ) {
                unknownValue(type, frame.envelope.frame.critical);
                return;
            }
            findings.push({
                position: frame.position,
                code: "malformed_value",
                reason: error.message as Reason,
            });
            applies.set(frame.position, new Set(["malformed"]));
        };
        const blobError = context.blobErrors.get(frame.position);
        if (blobError !== undefined) {
            malformed(blobError);
            continue;
        }
        const admitted = context.admitted.get(frame.position);
        if (admitted !== undefined && decodedOf(frame) !== undefined) {
            malformed(new RdfProjectionError(admitted.reason, admitted.newer));
            continue;
        }
        const indexFindings = context.stringIndexFindings.filter(
            (finding) => finding.position === frame.position,
        );
        if (
            type !== undefined &&
            "frame" in frame.envelope &&
            indexFindings.some(
                (finding) => finding.code === "unknown_enumeration_value",
            )
        ) {
            unknownValue(type, frame.envelope.frame.critical);
            continue;
        }
        if (indexFindings.length > 0) {
            for (const finding of indexFindings) {
                findings.push({ ...finding, position: frame.position });
            }
            if (
                indexFindings.some(
                    (finding) => finding.code === "malformed_value",
                )
            ) {
                applies.set(frame.position, new Set(["malformed"]));
            }
            continue;
        }
        const sealedRuns = context.reserves.get(frame.position);
        if (sealedRuns !== undefined) {
            reserveRuns(
                sealedRuns,
                dictionary,
                (context.segmentRegistry ?? 0n) > context.registry,
            );
        }
        if (
            type !== TERMS_FRAME &&
            type !== QUADS_FRAME &&
            type !== REIFIER_BINDINGS_FRAME &&
            type !== ANNOTATIONS_FRAME &&
            type !== EMPTY_GRAPHS_FRAME &&
            type !== BINDINGS_FRAME &&
            type !== SUPPRESS_FRAME
        ) {
            continue;
        }
        const decoded = decodedOf(frame);
        const inDoubt = frame.position >= context.doubtAt;
        const problems = new Set<FindingCode>();
        // A typed failure before an item deeper than the limit is the finding of the frame; only
        // the id base of a `terms` frame is judged before it.
        const typed =
            context.registry >= 3n &&
            !(
                type === TERMS_FRAME &&
                idBaseDiffers(frame.content, dictionary.reserved)
            )
                ? frame.typedFailure
                : undefined;
        const judgeTyped = (): void => {
            if (typed !== undefined) throw new RdfProjectionError(typed.reason);
        };
        if (type === TERMS_FRAME) {
            const start = dictionary.definitions.length;
            if (decoded !== undefined && "frame" in frame.envelope) {
                try {
                    judgeTyped();
                    const missing = new Set<string>();
                    const termsFrame: TermsFrame = {
                        inDoubt,
                        problems,
                        values: context.valueAt?.(frame.position),
                        missing,
                    };
                    fold.reserveRows(
                        decodeTerms(frame, dictionary, formed, termsFrame),
                    );
                    entry.terms = { start, end: dictionary.definitions.length };
                    if (termsFrame.refusedValue) {
                        fold.refusedValues.add(frame.position);
                    }
                    for (const pair of missing) {
                        if (context.reported.has(pair)) continue;
                        context.reported.add(pair);
                        findings.push({
                            position: frame.position,
                            code: "missing_dependency",
                            reason: "value",
                        });
                    }
                } catch (error) {
                    dictionary.truncate(start);
                    if (error instanceof FormedRefused) {
                        findings.push({
                            position: frame.position,
                            code: "exceeds_capacity",
                            reason: "total_formed",
                            count: error.count,
                        });
                        applies.set(
                            frame.position,
                            new Set(["exceeds_capacity"]),
                        );
                        reserveRuns(
                            frame.content,
                            dictionary,
                            (context.segmentRegistry ?? 0n) > context.registry,
                        );
                        dictionary.previousKey = undefined;
                        continue;
                    }
                    if (!(error instanceof RdfProjectionError)) throw error;
                    malformed(error);
                    reserveRuns(
                        frame.content,
                        dictionary,
                        (context.segmentRegistry ?? 0n) > context.registry,
                    );
                    dictionary.previousKey = undefined;
                }
            } else {
                reserveRuns(
                    frame.content,
                    dictionary,
                    (context.segmentRegistry ?? 0n) > context.registry,
                );
                dictionary.previousKey = undefined;
            }
        } else if (decoded !== undefined) {
            fold.inDoubt = inDoubt;
            fold.cutoff =
                context.forward || frame.position >= context.lastCommit
                    ? previousCutoff
                    : 0n;
            fold.problems = problems;
            const decode =
                type === QUADS_FRAME
                    ? decodeQuads
                    : type === REIFIER_BINDINGS_FRAME
                      ? decodeReifierBindings
                      : type === ANNOTATIONS_FRAME
                        ? decodeAnnotations
                        : type === BINDINGS_FRAME || type === SUPPRESS_FRAME
                          ? (one: WireFrame, into: Fold) =>
                                into.recordFrame(one, type === SUPPRESS_FRAME)
                          : decodeEmptyGraphs;
            if (
                type !== undefined &&
                type >= QUADS_FRAME &&
                type <= EMPTY_GRAPHS_FRAME
            ) {
                entry.rows = [];
                fold.capture = entry.rows;
            }
            try {
                judgeTyped();
                decode(frame, fold);
            } catch (error) {
                if (!(error instanceof RdfProjectionError)) throw error;
                entry.rows = undefined;
                malformed(error);
                fold.lastRow.set(type, undefined);
            } finally {
                fold.capture = undefined;
            }
        } else {
            fold.lastRow.set(type, undefined);
        }
        for (const code of problems) {
            findings.push({ position: frame.position, code });
        }
    }
    return trail;
}

/** What the summaries of a segment need of each frame that they may cover (P5-23c). */
interface TrailFrame {
    readonly frame: WireFrame;
    /** The ordinary position of the frame, absent for a transparent frame. */
    readonly ordinary: number | undefined;
    /** The first id that no frame before this one reserves. */
    readonly reserved: bigint;
    /** The first id that the frame may name (P3 2.8). */
    readonly cutoff: bigint;
    /** The rows of a row frame that was decoded, `undefined` otherwise. */
    rows: CapturedRow[] | undefined;
    /** The slots of the definitions that a decoded `terms` frame gave. */
    terms?: { readonly start: number; readonly end: number };
}

const SUMMARY_FRAME = 22n;
const SEALED_FRAME = 18n;

const SOURCE_INDEX_FRAME = 26n;

/**
 * Compares the claims of each admitted summary and source index with the clear occurrences of its
 * interval and gives `index_claim_failed` for each claim that the occurrences contradict (P5-23c,
 * P5-23h). A claim whose comparison is not available is unverified and gives no finding.
 */
function judgeIndexClaims(
    trail: readonly TrailFrame[],
    recordFrames: readonly RecordFrame[],
    dictionary: Dictionary,
    context: ContentContext,
    applies: ReadonlyMap<number, ReadonlySet<OpaqueReason>>,
    findings: ContentFinding[],
    claims: IndexClaim[],
): void {
    if (
        !trail.some(
            (entry) =>
                entry.frame.frameType === SUMMARY_FRAME ||
                entry.frame.frameType === SOURCE_INDEX_FRAME,
        )
    ) {
        return;
    }
    const records = new Map(recordFrames.map((one) => [one.position, one]));
    const digests = new TermDigests(dictionary);
    const byOrdinary: TrailFrame[] = [];
    let blocked = false;
    let added = false;
    for (const entry of trail) {
        const { frame } = entry;
        const type = frame.frameType;
        const reasons = applies.get(frame.position);
        if (
            type === undefined ||
            type === SEALED_FRAME ||
            frame.futureGeometry ||
            frame.position >= context.doubtAt ||
            reasons?.has("unknown_frame_type") ||
            reasons?.has("unsupported_critical") ||
            reasons?.has("stopped")
        ) {
            blocked = true;
        }
        if (entry.ordinary === undefined) continue;
        byOrdinary.push(entry);
        const payload = decodedOf(frame);
        if (
            (type !== SUMMARY_FRAME && type !== SOURCE_INDEX_FRAME) ||
            payload === undefined ||
            !("frame" in frame.envelope) ||
            frame.link.state === "broken" ||
            context.admitted.has(frame.position) ||
            reasons !== undefined
        ) {
            continue;
        }
        if (type === SOURCE_INDEX_FRAME) {
            const source = sourceClaims(frame.envelope.frame.content, payload);
            const verdict = compareSource(
                source,
                byOrdinary
                    .slice(
                        Number(source.first),
                        Number(source.first + source.count),
                    )
                    .map((one) => ({
                        type: one.frame.frameType,
                        position: one.frame.position,
                        ordinary: one.ordinary as number,
                        reserved: one.reserved,
                        rows: one.rows,
                        terms: one.terms,
                        record: records.get(one.frame.position),
                        unavailable:
                            one.frame.link.state === "broken" ||
                            decodedOf(one.frame) === undefined ||
                            applies.has(one.frame.position) ||
                            context.stops.has(one.frame.position) ||
                            one.frame.position >= context.doubtAt,
                    })),
                blocked,
                {
                    dictionary,
                    digests,
                    typedValues: dictionary.typedValues,
                    declarations: context.declarations,
                },
            );
            claims.push({
                position: frame.position,
                claim: "source_index",
                verdict,
            });
            if (verdict === "contradicted") {
                findings.push({
                    position: frame.position,
                    code: "index_claim_failed",
                    reason: "source_index",
                });
                added = true;
            }
            continue;
        }
        const summary = summaryClaims(frame.envelope.frame.content, payload);
        const covered: IntervalFrame[] = byOrdinary
            .slice(Number(summary.first), Number(summary.first + summary.count))
            .filter((one) => {
                const kind = one.frame.frameType;
                return kind !== undefined && kind >= 2n && kind <= 5n;
            })
            .map((one) => ({
                type: one.frame.frameType as bigint,
                rows: one.rows,
            }));
        const predicate = summary.range?.predicate;
        const verdicts = compareSummary(summary, covered, blocked, {
            dictionary,
            digests,
            typedValues: dictionary.typedValues,
            predicateReadable:
                predicate !== undefined &&
                predicate < entry.reserved &&
                dictionary.definitions[dictionary.slot(predicate)] !==
                    undefined &&
                !dictionary.drawnBefore(predicate, entry.cutoff),
        });
        for (const [claim, state] of [
            ["summary_range", verdicts.range],
            ["summary_membership", verdicts.membership],
        ] as const) {
            if (state === undefined) continue;
            claims.push({ position: frame.position, claim, verdict: state });
            if (state === "contradicted") {
                findings.push({
                    position: frame.position,
                    code: "index_claim_failed",
                    reason: claim,
                });
                added = true;
            }
        }
    }
    if (added) findings.sort((left, right) => left.position - right.position);
}

/** The number of `term_kind` values of the registry (P2-86). */
const TERM_KINDS = 7n;

/**
 * The runs of the content record of a `terms` frame and the ids they reserve after `reserved`, or
 * `undefined` for a record without them. A `term_kind` outside the registry makes them not well
 * formed, except a nonzero one in a segment `newer` than the reader (P3-5).
 *
 * @throws RdfProjectionError when the runs are not well formed.
 */
function runsOf(
    content: Uint8Array,
    reserved: bigint,
    newer: boolean,
): { runs: { kind: bigint; count: bigint }[]; total: bigint } | undefined {
    const cursor = new RdfCursor(content);
    const size = cursor.array();
    if (size < 2n) return undefined;
    // The `id_base` is judged by the frame, not by its reservation (P3-6).
    cursor.skip();
    const runs = cursor.list(() => {
        cursor.record(2);
        const kind = cursor.uint();
        const count = cursor.positive();
        return { kind, count };
    });
    if (runs.length === 0) return undefined;
    let total = 0n;
    runs.forEach((run, index) => {
        requireRdf(
            run.kind !== 0n && (run.kind <= TERM_KINDS || newer),
            "unregistered_value",
        );
        requireRdf(
            index === 0 || run.kind !== runs[index - 1].kind,
            "not_deterministic",
        );
        total += run.count;
    });
    requireRdf(reserved + total <= 1n << 64n, "out_of_range");
    return { runs, total };
}

/**
 * The first id that no `terms` frame reserves after one with this content record, when `reserved`
 * was that id before it. Every frame with well-formed runs reserves, folded or not (P3 2.1).
 */
export function reservedAfter(
    content: Uint8Array,
    reserved: bigint,
    newer: boolean,
): bigint {
    try {
        return reserved + (runsOf(content, reserved, newer)?.total ?? 0n);
    } catch (error) {
        if (!(error instanceof RdfProjectionError)) throw error;
        return reserved;
    }
}

/**
 * Reserves the ids that the runs of the content record of a `terms` frame name, for a frame that is
 * opaque or malformed: its terms are unknown but the ids of the frames after it are not moved.
 */
function reserveRuns(
    content: Uint8Array,
    dictionary: Dictionary,
    newer: boolean,
): void {
    try {
        const listed = runsOf(content, dictionary.reserved, newer);
        if (listed === undefined) return;
        for (const run of listed.runs) {
            dictionary.reserveGap(run.count, Number(run.kind));
        }
    } catch (error) {
        if (!(error instanceof RdfProjectionError)) throw error;
    }
}
