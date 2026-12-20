// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The record of a binding or of a suppression entry (P3 6.2, 6.3): a leaf resolved to its slot, and
//! the payload and the term list of the record line that the item gives the labelled set.

import type { Bytes } from "./v2_labelling.js";
import {
    encodePayload,
    nameValue,
    referentValue,
    type Leaf,
    type WireEntry,
} from "./v2_record_wire.js";

/** The typed value of a term (P3 1.1); a blank node names its segment (P3 6.1). */
export type Value =
    | { readonly kind: "iri"; readonly text: Bytes }
    | {
          readonly kind: "literal";
          readonly lexical: Bytes;
          readonly datatype: Bytes;
          readonly language: Bytes | null;
          readonly direction: "ltr" | "rtl" | null;
      }
    | {
          readonly kind: "blank";
          readonly ordinal: number;
          readonly label: Uint8Array;
      }
    | {
          readonly kind: "triple";
          readonly subject: Value;
          readonly predicate: Value;
          readonly object: Value;
      };

/** A leaf resolved (P3 6.3): a term, a pair that names no node, or a triple with an unnamed component. */
export type Slot =
    | { readonly tag: 1; readonly value: Value }
    | {
          readonly tag: 2;
          readonly frame: Uint8Array;
          readonly label: Uint8Array;
      }
    | { readonly tag: 3; readonly parts: readonly Slot[] };

/** How a leaf finds its terms: by id in the segment of the entry, and by pair through the holder. */
export interface Resolver {
    id(id: bigint): Value;
    pair(frame: Uint8Array, label: Uint8Array): Value | undefined;
}

/** Resolves a leaf (P3 6.3): a triple whose components are all named is the triple term. */
export function slotOf(leaf: Leaf, resolver: Resolver): Slot {
    if (leaf.tag === 1) return { tag: 1, value: resolver.id(leaf.id) };
    if (leaf.tag === 2) {
        const value = resolver.pair(leaf.frame, leaf.label);
        return value === undefined
            ? { tag: 2, frame: leaf.frame, label: leaf.label }
            : { tag: 1, value };
    }
    const parts = leaf.parts.map((part) => slotOf(part, resolver));
    if (parts.every((part) => part.tag === 1)) {
        const [subject, predicate, object] = parts.map(
            (part) => (part as { value: Value }).value,
        );
        return {
            tag: 1,
            value: { kind: "triple", subject, predicate, object },
        };
    }
    return { tag: 3, parts };
}

function wireOf(slot: Slot): unknown {
    if (slot.tag === 1) return [1];
    if (slot.tag === 2) return [2, slot.frame, slot.label];
    return [3, ...slot.parts.map(wireOf)];
}

function termsOf(slot: Slot): Value[] {
    if (slot.tag === 1) return [slot.value];
    if (slot.tag === 2) return [];
    return slot.parts.flatMap(termsOf);
}

/** Whether a slot names no node: a pair, or a triple that holds one (P3 6.3). */
export function unnamed(slot: Slot): boolean {
    return slot.tag !== 1;
}

/** The payload and the term list of the record line of an item (P3 6.2). */
export interface RecordBody {
    readonly payload: Uint8Array;
    readonly terms: readonly Value[];
}

/** The record of `entry` with its resolved `slots`, in the order of the wire record. */
export function recordOf(
    entry: WireEntry,
    slots: readonly (Slot | null)[],
): RecordBody {
    const option = (slot: Slot | null): unknown =>
        slot === null ? [1] : [2, wireOf(slot)];
    const terms = slots.flatMap((slot) => (slot === null ? [] : termsOf(slot)));
    const wire = (index: number): unknown => wireOf(slots[index] as Slot);
    if (entry.kind === 0) {
        return {
            payload: encodePayload(1, [
                wire(0),
                referentValue(entry.referent!),
            ]),
            terms,
        };
    }
    let body: unknown[];
    switch (entry.kind) {
        case 1:
        case 3:
        case 4:
            body = [entry.kind, wire(0)];
            break;
        case 2:
        case 7:
            body = [entry.kind, wire(0), wire(1), wire(2), option(slots[3])];
            break;
        case 5:
            body = [5, nameValue(entry.referent!)];
            break;
        case 6:
            body = [6, wire(0), wire(1), option(slots[2])];
            break;
        default:
            body = [8, wire(0), referentValue(entry.referent!)];
    }
    return { payload: encodePayload(2, body), terms };
}
