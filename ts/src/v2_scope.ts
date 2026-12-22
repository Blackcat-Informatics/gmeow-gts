// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The refusal of a P7 feature that the TypeScript read producers do not form (P7 section 3).
//!
//! A reader that does not implement a rule refuses the file with this error rather than give a
//! result that the rule could change. Every producer names the missing feature in the message.

/** Registry of new read results under P2 section 3. */
export const READER_REGISTRY_VERSION = 3n;

/** The message prefix of every refusal of a feature that a read producer does not form. */
export const NOT_IMPLEMENTED_PREFIX = "P7 read_result not implemented:";

/**
 * The refusal of a feature of P7 that the producer does not form, as a RangeError whose message
 * begins with {@link NOT_IMPLEMENTED_PREFIX} and names the feature.
 */
export function notImplemented(feature: string): RangeError {
    return new RangeError(`${NOT_IMPLEMENTED_PREFIX} ${feature}`);
}

/** The last frame type that registry version `3` defines: a larger one is of a later registry (P2 4.2). */
export const LAST_KNOWN_TYPE = 26n;

/** Whether `type` is one that a reader of registry version `registry` does not define (P2 4.2): a type above 26, or one that a later registry defines. */
export function unknownType(type: bigint, registry: bigint): boolean {
    return (
        type > LAST_KNOWN_TYPE ||
        (type >= 19n && registry < 3n) ||
        (type >= 17n && registry < 2n)
    );
}
