// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The findings of a read and their order (P7 section 1.4): each finding stands in one list and
//! each list is sorted by the number of the step of the procedure that produced it, then by
//! position (absent first), then by its encoding.

import { encodeCanonical } from "./browser_wire.js";
import {
    writeFinding,
    type Finding,
    type FindingCode,
    type Reason,
} from "./v2_read_result.js";

/** A finding with the step of the procedure of P7 section 3 that produced it. */
export interface StepFinding extends Finding {
    step: number;
}

/** The step of each finding code; a code several steps produce takes its commonest producer's. */
const STEPS: Record<FindingCode, number> = {
    empty_input: 1,
    not_this_format: 1,
    unsupported_generation: 1,
    undelimitable_input: 2,
    torn_tail: 2,
    read_failed: 2,
    unsupported_registry_version: 3,
    lineage_begins: 3,
    lineage_mismatch: 3,
    malformed_value: 11,
    unknown_enumeration_value: 11,
    unsupported_critical: 11,
    chain_break: 5,
    healed_link: 5,
    stored_check_mismatch: 6,
    damaged_frame: 7,
    parity_damaged: 8,
    parity_mismatch: 8,
    parity_unexplained: 8,
    parity_stale: 8,
    repair_failed: 9,
    repaired: 9,
    unprotected_tail: 10,
    declared_order_violated: 11,
    forward_reference: 16,
    position_constraint: 16,
    ill_formed_term: 16,
    opaque_term: 16,
    commit_count_mismatch: 13,
    commit_root_mismatch: 13,
    uncommitted_tail: 13,
    unreferenced_unit: 14,
    conflicting_declaration: 16,
    missing_dependency: 17,
    suppression_unmatched: 17,
    binding_unanchored: 17,
    // The segment's list; the file's list gives its own step.
    labelling_refused: 15,
    index_claim_failed: 19,
    seal_scope_violated: 14,
    signature_invalid: 20,
    signature_unverified: 20,
    profile_violation: 21,
    profile_not_checked: 21,
    canonical_violated: 22,
    exceeds_capacity: 11,
    proof_malformed: 11,
    proof_failed: 11,
    proof_holds: 11,
    conversion_stopped: 11,
    segment_key_not_held: 11,
    unwrap_failed: 11,
    key_conflict: 11,
    seal_failed: 11,
};

const CAPACITY_STEPS: Partial<Record<Reason, number>> = {
    item_count: 2,
    stored_size: 7,
    decoded_size: 7,
    total_decoded: 7,
    total_rebuilt: 14,
    total_formed: 11,
    nesting_depth: 7,
};

/** The step of a finding of `code` with `reason`. */
export function stepOf(code: FindingCode, reason: Reason | undefined): number {
    if (code === "exceeds_capacity") {
        return (
            (reason === undefined ? undefined : CAPACITY_STEPS[reason]) ?? 11
        );
    }
    if (
        code === "unknown_enumeration_value" &&
        (reason === "unknown_frame_type" || reason === "unknown_item_kind")
    ) {
        // The items step judges an envelope's frame type and an item's kind.
        return 4;
    }
    if (code === "missing_dependency") {
        if (reason === "chunk") return 14;
        if (reason === "value") return 16;
    }
    // A rebuild whose bytes disagree with its declaration (P7 3, R14).
    if (reason === "blob_length" || reason === "blob_digest") return 14;
    return STEPS[code];
}

/** A finding of `code` that names no more than the fields given. */
export function found(
    code: FindingCode,
    fields: Partial<Omit<StepFinding, "code">> = {},
): StepFinding {
    return {
        code,
        reason: fields.reason,
        subject: fields.subject,
        position: fields.position,
        offset: fields.offset,
        length: fields.length,
        count: fields.count,
        step: fields.step ?? stepOf(code, fields.reason),
    };
}

function compare(left: Uint8Array, right: Uint8Array): number {
    const n = Math.min(left.length, right.length);
    for (let i = 0; i < n; i++) {
        if (left[i] !== right[i]) return left[i] - right[i];
    }
    return left.length - right.length;
}

/** The findings in the order of P7 section 1.4: step, then position (absent first), then encoding. */
export function sortFindings(findings: readonly StepFinding[]): Finding[] {
    const keyed = findings.map((finding) => ({
        finding,
        encoded: encodeCanonical(writeFinding(finding)),
    }));
    keyed.sort((a, b) => {
        if (a.finding.step !== b.finding.step) {
            return a.finding.step - b.finding.step;
        }
        const left = a.finding.position;
        const right = b.finding.position;
        if ((left === undefined) !== (right === undefined)) {
            return left === undefined ? -1 : 1;
        }
        if (left !== undefined && right !== undefined && left !== right) {
            return left < right ? -1 : 1;
        }
        return compare(a.encoded, b.encoded);
    });
    return keyed.map(({ finding }) => {
        return {
            code: finding.code,
            reason: finding.reason,
            subject: finding.subject,
            position: finding.position,
            offset: finding.offset,
            length: finding.length,
            count: finding.count,
        };
    });
}
