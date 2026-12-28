// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 observation of a working file over storage with stable identity and durable barriers:
//! selection under a shared lock and the freeze of the selected image into its manifest.

import { encodeCanonical } from "./browser_wire.js";
import { concat, Pin, require, UnsupportedState } from "./v2_state_image.js";
import {
    digest,
    HEADER,
    ZERO,
    type Layout,
    type State,
} from "./v2_state_recovery.js";
import type { Meter } from "./v2_state_slots.js";

/** A stable locked identity. Reads and writes are exact or throw. */
export interface LockedFile {
    /** The whole file, or a `StorageError` or `IncompleteState` when it cannot be read exactly. */
    snapshot(expectedSize: number): Uint8Array;
    permitted(offset: number, size: number): boolean;
    /** Throws `PermissionDenied` for an unauthorized or certified extent. */
    write(offset: number, data: Uint8Array): void;
    /** Throws `StorageError` when the durability barrier fails. */
    flush(): void;
}

/**
 * Storage that holds a shared or exclusive lock for the duration of `use`.
 *
 * An implementation refuses unsupported storage before calling `use`, and supplies durable
 * barriers, stable identity, isolated slot writes and an independently enforced write fence.
 */
export interface Storage {
    locked<T>(exclusive: boolean, use: (file: LockedFile) => T): T;
}

/** Durability or publication is uncertain. Retry in recovery-only mode. */
export class Indeterminate extends Error {
    constructor(message: string) {
        super(message);
        this.name = "Indeterminate";
    }
}

/** A write to an unauthorized or certified extent. */
export class PermissionDenied extends Error {
    constructor(message = "unauthorized or certified working extent") {
        super(message);
        this.name = "PermissionDenied";
    }
}

function snapshot(file: LockedFile, layout: Layout, meter: Meter): Uint8Array {
    meter.debit({ read: layout.size });
    const data = file.snapshot(layout.size);
    require(data instanceof Uint8Array);
    return data;
}

/**
 * Select under a shared lock. A freeze first verifies a durable snapshot.
 *
 * @throws Indeterminate when the freeze barrier fails.
 */
export function recover(
    storage: Storage,
    layout: Layout,
    meter: Meter,
    freeze = false,
): State {
    return storage.locked(false, (file) => {
        if (freeze) {
            try {
                file.flush();
            } catch (error) {
                throw new Indeterminate(
                    `freeze barrier: ${error instanceof Error ? error.message : error}`,
                );
            }
        }
        return layout.recover(snapshot(file, layout, meter), meter);
    });
}

/** Encode the P12-14 manifest of an observation without graph or projection. */
export function frozenManifest(
    release: Uint8Array,
    definition: Pin,
    instance: Uint8Array,
    epoch: bigint,
    schema: Pin,
    layout: Pin,
    generation: bigint,
    image: Pin,
): Uint8Array {
    return encodeCanonical([
        "gts2 frozen state",
        1n,
        release,
        definition.record(),
        instance,
        epoch,
        schema.record(),
        layout.record(),
        generation,
        image.record(),
        [1n],
        [1n],
    ]);
}

/**
 * The immutable P4 payloads of a direct observation, the image and its manifest.
 *
 * The caller checks disclosure authority and persists both together. This operation makes no
 * currency, graph or projection claim.
 */
export function freezeBlobs(
    storage: Storage,
    layout: Layout,
    meter: Meter,
): [Uint8Array, Uint8Array] {
    const state = recover(storage, layout, meter, true);
    const manifest = frozenManifest(
        layout.release,
        layout.definition,
        layout.instance,
        layout.epoch,
        layout.schema,
        layout.placement,
        state.generation,
        new Pin(digest(state.image, meter), state.image.length),
    );
    return [state.image, manifest];
}

function selectionBytes(value: bigint, n: number): Uint8Array {
    const out = new Uint8Array(Math.floor((n + 7) / 8));
    for (let i = 0; i < out.length; i++) {
        out[i] = Number((value >> BigInt(8 * i)) & 0xffn);
    }
    return out;
}

function decisionBody(
    generation: bigint,
    image: Uint8Array,
    invocation: Uint8Array,
    request: Uint8Array,
    ids: Uint8Array[],
    selection: bigint,
    meter: Meter,
): Uint8Array {
    const bits = selectionBytes(selection, ids.length);
    const clock = new Uint8Array(8);
    for (let i = 0; i < 8; i++)
        clock[i] = Number((generation >> BigInt(8 * i)) & 0xffn);
    return concat(
        clock,
        digest(image, meter),
        invocation,
        request,
        digest(concat(bits, ...ids), meter),
        bits,
    );
}

/**
 * Build an unpublished revision 2 image. The caller persists and verifies it before exposure.
 *
 * @throws UnsupportedState for a revision 1 layout, which is read-only.
 * @throws StateCapacity when a charge or the key ledger refuses.
 */
export function initialBytes(layout: Layout, meter: Meter): Uint8Array {
    if (layout.revision !== 2)
        throw new UnsupportedState("revision 1 is read-only");
    meter.debit({ write: layout.size });
    layout.key?.ledger.reserveEncryptions(2 * (layout.pages.length + 1));
    const parts: Uint8Array[] = [layout.prefix, HEADER];
    const ids: Uint8Array[] = [];
    for (const [bank, slots] of layout.banks.entries()) {
        const pages = layout.parts(layout.initial);
        for (const [index, slot] of slots.slice(0, -1).entries()) {
            const prepared = slot.prepare(
                concat(new Uint8Array(8), pages[index]),
                layout.key,
                meter,
            );
            if (bank === 0) ids.push(prepared[2]);
            parts.push(slot.envelope(prepared));
        }
        const last = slots[slots.length - 1];
        const plain = decisionBody(
            0n,
            layout.initial,
            ZERO,
            ZERO,
            ids,
            0n,
            meter,
        );
        parts.push(last.envelope(last.prepare(plain, layout.key, meter)));
    }
    return concat(...parts, layout.terminal);
}
