// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The key table of a segment (P8 section 4) and the resolution of the segment key of a key
//! entry (P8 section 9.4): the judgement of a `keys` frame and its recipient entries, the table
//! that the applied frames build, and the unwraps of the candidates under the work budget.

import { Decoder, HeaderError, type HeaderReason } from "./v2_decoder.js";
import {
    PRIMITIVE,
    STAGE,
    primitiveCharge,
    type WorkBudget,
} from "./v2_budget.js";
import type { FindingCode } from "./v2_read_result.js";
import type { RecipientKeyEntry, SegmentKeyEntry } from "./v2_key_input.js";
import { unwrapSegmentKey, wrapInfo } from "./v2_hpke.js";
import { MAX_KEY_CONTEXT, AES_256_GCM_SIV } from "./v2_sealed.js";
import { HPKE_BASE_XWING } from "./v2_key_input.js";

const DIGEST_LENGTH = 32;
const ENCAPSULATION_LENGTH = 1120;
const WRAPPED_LENGTH = 48;

/** A finding of the sealed opening, at the frame that it is reported at (P8 3.4). */
export interface SealFinding {
    code: FindingCode;
    reason?: string;
    position: number;
    count?: bigint;
    /** The offset and length of the frame's item, for the findings that carry them (P2 5.1). */
    offset?: number;
    length?: number;
    /** The subject of a finding that names a value, such as the frame type of `unsupported_critical`. */
    subject?: { kind: "frame_type" | "codec"; code: bigint };
    /** The step of reading that gives the finding, when it is not the one of its code (P7 3). */
    step?: number;
}

/** A recipient entry that the rules of P8 9.3 admit, with the fields of P8 9.2. */
export interface AdmittedRecipient {
    suite: bigint;
    recipientKeyId: Uint8Array;
    targetKeyId: Uint8Array;
    encapsulation: Uint8Array;
    wrapped: Uint8Array;
}

/** A key entry of the table with its admitted recipient entries (P8 4.3). */
export interface KeyTableEntry {
    keyId: Uint8Array;
    cipher: bigint;
    context: Uint8Array;
    /** The key index: the zero-based position of the entry in the table. */
    keyIndex: bigint;
    recipients: AdmittedRecipient[];
}

/**
 * What the envelope and the payload of one `keys` frame give to its judgement (P8 4.2, 4.3,
 * P8-59). `payload` is the decoded payload, which the container has verified.
 */
export interface KeysFrameInput {
    position: number;
    /** Whether the frame is stored `stored_plain` (P8-12). */
    storedPlain: boolean;
    /** The clear content record of the frame, `keys.content`. */
    content: Uint8Array;
    /** The decoded payload, `keys_payload`. */
    payload: Uint8Array;
    /** Whether the segment's registry version is above the reader's (P8 4.2). */
    newer: boolean;
    /** The key entries already in the table, each with its key identifier (P8-14). */
    tableKeyIds: readonly Uint8Array[];
    /** The key indexes of the sealed frames before this frame in the segment (P8-49, P8-61). */
    sealedBefore: ReadonlySet<bigint>;
    /**
     * The key index of the next item that is not a transparent frame, when that item is a sealed
     * frame; `undefined` when it is another item or the segment ends (P8-61).
     */
    nextSealedKeyIndex: bigint | undefined;
}

/** The judgement of one `keys` frame: applied with its entry, or refused with one finding. */
export type KeysJudgement =
    | {
          tag: "applied";
          entry: KeyTableEntry;
          /** The 9.3 findings of the entries that break a rule, one for each such entry. */
          findings: SealFinding[];
      }
    | { tag: "refused"; reason: HeaderReason | "forbidden_combination" };

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
    return (
        left.length === right.length &&
        left.every((byte, index) => byte === right[index])
    );
}

/** The bytewise order of P8-57: a proper prefix sorts before the longer string. */
function compareBytes(left: Uint8Array, right: Uint8Array): number {
    const common = Math.min(left.length, right.length);
    for (let index = 0; index < common; index++) {
        if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
}

/** Decodes `keys_payload` (P8 4.2) as a deterministic value; the first violation gives its reason. */
function decodePayload(
    payload: Uint8Array,
    newer: boolean,
):
    | {
          tag: "ok";
          entries: KeyEntryFields[];
          recipients: {
              suite: bigint;
              recipientKeyId: Uint8Array;
              targetKeyId: Uint8Array;
              encapsulation: Uint8Array;
              wrapped: Uint8Array;
          }[];
      }
    | { tag: "malformed"; reason: HeaderReason | "forbidden_combination" } {
    const decoder = new Decoder(payload, 0);
    try {
        decoder.record(2);
        const entryCount = decoder.head(4);
        const entries = [];
        for (let index = 0n; index < entryCount; index++) {
            decoder.record(3);
            const keyId = decoder.byteString(DIGEST_LENGTH);
            const cipher = decoder.uint();
            // Code 0 is never a value of a later version (P8-59).
            if (cipher === 0n || (cipher !== AES_256_GCM_SIV && !newer)) {
                throw decoder.error("unregistered_value");
            }
            const context = decoder.byteString();
            entries.push({ keyId, cipher, context });
        }
        const recipientCount = decoder.head(4);
        const recipients = [];
        for (let index = 0n; index < recipientCount; index++) {
            decoder.record(5);
            const suite = decoder.uint();
            if (suite === 0n || (suite !== HPKE_BASE_XWING && !newer)) {
                throw decoder.error("unregistered_value");
            }
            const recipientKeyId = decoder.byteString(DIGEST_LENGTH);
            const targetKeyId = decoder.byteString(DIGEST_LENGTH);
            const encapsulation = decoder.byteString();
            const wrapped = decoder.byteString();
            recipients.push({
                suite,
                recipientKeyId,
                targetKeyId,
                encapsulation,
                wrapped,
            });
        }
        if (decoder.offset !== payload.length) {
            return { tag: "malformed", reason: "wrong_length" };
        }
        return { tag: "ok", entries, recipients };
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
}

/**
 * Judges one `keys` frame in the order of P8-59 and applies it or refuses it (P8 4.2, 4.3,
 * 9.3). A refused frame adds no entry and none of its recipient entries is tried (P8-13). The
 * rules of one recipient entry (P8-48, P8-49, P8-57) cost that entry only, and are judged on a
 * frame that has no other violation.
 */
export function judgeKeysFrame(input: KeysFrameInput): KeysJudgement {
    if (!input.storedPlain) {
        return { tag: "refused", reason: "forbidden_combination" };
    }
    const counts = judgeCounts(input.content);
    if (counts.tag === "malformed") {
        return { tag: "refused", reason: counts.reason };
    }
    const [declaredEntries, declaredRecipients] = counts.counts;
    if (declaredEntries + declaredRecipients < 1n) {
        return { tag: "refused", reason: "out_of_range" };
    }
    const decoded = decodePayload(input.payload, input.newer);
    if (decoded.tag === "malformed") {
        return { tag: "refused", reason: decoded.reason };
    }
    if (BigInt(decoded.entries.length) !== declaredEntries) {
        return { tag: "refused", reason: "inconsistent_counts" };
    }
    if (BigInt(decoded.recipients.length) !== declaredRecipients) {
        return { tag: "refused", reason: "inconsistent_counts" };
    }
    for (const entry of decoded.entries) {
        if (entry.context.length > MAX_KEY_CONTEXT) {
            return { tag: "refused", reason: "wrong_length" };
        }
    }
    // The layout of P8-61: exactly one key entry, which the next item uses first.
    const index = BigInt(input.tableKeyIds.length);
    if (decoded.entries.length !== 1) {
        return { tag: "refused", reason: "unordered_or_repeated" };
    }
    const [entry] = decoded.entries;
    if (
        input.nextSealedKeyIndex !== index ||
        input.sealedBefore.has(index) ||
        input.tableKeyIds.some((id) => sameBytes(id, entry.keyId))
    ) {
        return { tag: "refused", reason: "unordered_or_repeated" };
    }
    return judgeRecipients(input, entry, index, decoded.recipients);
}

/** A key entry as the payload holds it (P8 4.2), before the table judges it. */
interface KeyEntryFields {
    keyId: Uint8Array;
    cipher: bigint;
    context: Uint8Array;
}

/** A recipient entry as the payload holds it (P8 4.2), before the rules of P8 9.3. */
interface RecipientFields {
    suite: bigint;
    recipientKeyId: Uint8Array;
    targetKeyId: Uint8Array;
    encapsulation: Uint8Array;
    wrapped: Uint8Array;
}

function judgeCounts(
    content: Uint8Array,
):
    | { tag: "ok"; counts: [bigint, bigint] }
    | { tag: "malformed"; reason: HeaderReason } {
    const decoder = new Decoder(content, 0);
    try {
        decoder.record(2);
        const entryCount = decoder.uint();
        const recipientCount = decoder.uint();
        if (decoder.offset !== content.length) {
            return { tag: "malformed", reason: "wrong_length" };
        }
        return { tag: "ok", counts: [entryCount, recipientCount] };
    } catch (error) {
        if (error instanceof HeaderError) {
            return { tag: "malformed", reason: error.reason };
        }
        throw error;
    }
}

/** The rules of P8 9.3 for each recipient entry of an applied frame, in list order. */
function judgeRecipients(
    input: KeysFrameInput,
    entry: KeyEntryFields,
    index: bigint,
    recipients: RecipientFields[],
): KeysJudgement {
    const findings: SealFinding[] = [];
    const admitted: AdmittedRecipient[] = [];
    let previous:
        { recipientKeyId: Uint8Array; targetKeyId: Uint8Array } | undefined;
    const reject = (reason: string): void => {
        findings.push({
            code: "malformed_value",
            reason,
            position: input.position,
        });
    };
    for (const row of recipients) {
        const pair = {
            recipientKeyId: row.recipientKeyId,
            targetKeyId: row.targetKeyId,
        };
        const inOrder = previous === undefined || pairOrder(previous, pair) < 0;
        previous = pair;
        if (row.suite !== HPKE_BASE_XWING) {
            // A suite the reader does not hold: not tried, and no rule of 9.3 is judged (P8 4.2).
            continue;
        }
        if (
            row.encapsulation.length !== ENCAPSULATION_LENGTH ||
            row.wrapped.length !== WRAPPED_LENGTH
        ) {
            reject("wrong_length");
            continue;
        }
        // P8-49: the target is an entry of the table once this frame's entry is added.
        const targetIndex = sameBytes(row.targetKeyId, entry.keyId)
            ? index
            : input.tableKeyIds.findIndex((id) =>
                  sameBytes(id, row.targetKeyId),
              );
        if (targetIndex < 0) {
            reject("out_of_range");
            continue;
        }
        // P8-49, first use: the target has no sealed frame earlier in the segment.
        if (input.sealedBefore.has(BigInt(targetIndex))) {
            reject("unordered_or_repeated");
            continue;
        }
        if (!inOrder) {
            reject("unordered_or_repeated");
            continue;
        }
        admitted.push({
            suite: row.suite,
            recipientKeyId: row.recipientKeyId,
            targetKeyId: row.targetKeyId,
            encapsulation: row.encapsulation,
            wrapped: row.wrapped,
        });
    }
    return {
        tag: "applied",
        entry: {
            keyId: entry.keyId,
            cipher: entry.cipher,
            context: entry.context,
            keyIndex: index,
            recipients: admitted,
        },
        findings,
    };
}

/** The order of P8-57 on the pair `(recipient_key_id, target_key_id)`. */
function pairOrder(
    left: { recipientKeyId: Uint8Array; targetKeyId: Uint8Array },
    right: { recipientKeyId: Uint8Array; targetKeyId: Uint8Array },
): number {
    const first = compareBytes(left.recipientKeyId, right.recipientKeyId);
    return first !== 0
        ? first
        : compareBytes(left.targetKeyId, right.targetKeyId);
}

/**
 * The sealing input of the read after the tag-9 schedule (P8 4.4): the segment keys and the
 * recipient keys, each validated, as the schedule returns them.
 */
export interface ValidatedSealing {
    segmentKeys: readonly SegmentKeyEntry[];
    recipientKeys: readonly RecipientKeyEntry[];
}

/** The outcome of the segment-key resolution of one key entry (P8 9.4). */
export type Resolution =
    | { tag: "key"; segmentKey: Uint8Array; unwrapFailures: number }
    | { tag: "conflict"; unwrapFailures: number }
    | { tag: "not_held"; unwrapFailures: number };

/**
 * Resolves the segment key of a key entry (P8 9.4), once for the read. Each admitted recipient
 * entry whose recipient key the reader holds is unwrapped after its tag-1 debit, in entry
 * order; the key that the sealing input lists directly is a candidate without a debit.
 *
 * `header` is the segment's `h0`. A failed debit throws `BudgetExhausted` from the budget.
 */
export function resolveSegmentKey(
    entry: KeyTableEntry,
    header: Uint8Array,
    sealing: ValidatedSealing,
    budget: WorkBudget,
): Resolution {
    if (entry.cipher !== AES_256_GCM_SIV) {
        return { tag: "not_held", unwrapFailures: 0 };
    }
    const candidates: Uint8Array[] = [];
    const direct = sealing.segmentKeys.find((key) =>
        sameBytes(key.keyId, entry.keyId),
    );
    if (direct !== undefined) candidates.push(direct.segmentKey);
    let unwrapFailures = 0;
    for (const recipient of entry.recipients) {
        const held = sealing.recipientKeys.find(
            (key) =>
                key.suite === recipient.suite &&
                sameBytes(key.recipientKeyId, recipient.recipientKeyId),
        );
        if (held === undefined) continue;
        budget.debit(
            STAGE.sealedKeyResolution,
            primitiveCharge(PRIMITIVE.unwrap, recipient.wrapped.length),
        );
        const info = wrapInfo(
            header,
            recipient.suite,
            recipient.recipientKeyId,
            recipient.targetKeyId,
        );
        const unwrapped = unwrapSegmentKey(
            held.seed,
            recipient.encapsulation,
            recipient.wrapped,
            info,
        );
        if (unwrapped === undefined) {
            unwrapFailures++;
        } else {
            candidates.push(unwrapped);
        }
    }
    if (candidates.length === 0) {
        return { tag: "not_held", unwrapFailures };
    }
    const [first, ...rest] = candidates;
    if (rest.some((other) => !sameBytes(other, first))) {
        return { tag: "conflict", unwrapFailures };
    }
    return { tag: "key", segmentKey: first, unwrapFailures };
}
