// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 fixed-address recovery over a locked, complete file snapshot, and the layout that an
//! independently pinned release defines for it.

import { encodeCanonical } from "./browser_wire.js";
import { decodeHeader } from "./v2_header.js";
import { contextHash } from "./v2_integrity.js";
import { V2Range } from "./v2_range.js";
import {
    concat,
    decodeRecord,
    equalBytes,
    Field,
    fields,
    hexOf,
    IncompleteState,
    InvalidContinuation,
    InvalidMigration,
    InvalidState,
    number,
    occupy,
    octets,
    OpaqueState,
    PAGES,
    Pin,
    require,
    UnsupportedState,
    validateImage,
    unitDigest,
    type Assets,
    type Debit,
    type Tree,
} from "./v2_state_image.js";
import { Meter, Slot, type Protection } from "./v2_state_slots.js";

/** The header of a working file's segment: registry version 3. */
export const HEADER = encodeCanonical([1n, 2n, 3n, 1n, [1n], [1n], [1n]]);
export const ZERO = new Uint8Array(32);
const COMMIT = 14;

/** The unit digest of `raw`, charged to the meter. */
export function digest(raw: Uint8Array, meter: Meter): Uint8Array {
    meter.debit({ hashed: raw.length, crypto: 1 });
    return unitDigest(raw);
}

export function leInt(raw: Uint8Array): bigint {
    let value = 0n;
    for (let index = raw.length - 1; index >= 0; index--) {
        value = (value << 8n) | BigInt(raw[index]);
    }
    return value;
}

/** One verified decision. Never substitute a page from another selection. */
export interface State {
    readonly generation: bigint;
    readonly bank: number;
    readonly invocation: Uint8Array;
    readonly request: Uint8Array;
    readonly selection: bigint;
    readonly identifiers: Uint8Array[];
    readonly pageGenerations: bigint[];
    readonly image: Uint8Array;
    /** Generation, invocation and request of every intact decision, oldest first. */
    readonly decisions: [bigint, Uint8Array, Uint8Array][];
}

interface Choice {
    generation: bigint;
    bank: number;
    body: Uint8Array;
    selection: bigint;
}

/** The fixed addresses of a working file and the checks of its recovery. */
export class Layout {
    constructor(
        readonly prefix: Uint8Array,
        readonly release: Uint8Array,
        readonly definition: Pin,
        readonly instance: Uint8Array,
        readonly schema: Pin,
        readonly placement: Pin,
        readonly revision: number,
        readonly pages: number[],
        readonly initialDigest: Uint8Array,
        readonly initial: Uint8Array,
        readonly fields: ReadonlyMap<number, Field>,
        readonly objects: ReadonlySet<string>,
        readonly banks: Slot[][],
        readonly terminal: Uint8Array,
        readonly terminalIdentifier: Uint8Array,
        readonly key: Protection | null,
        readonly epoch: bigint,
    ) {}

    get size(): number {
        const last = this.banks[1][this.banks[1].length - 1];
        return last.end + this.terminal.length;
    }

    /** The pages of an image, in order. */
    parts(image: Uint8Array): Uint8Array[] {
        const parts: Uint8Array[] = [];
        let at = 0;
        for (const n of this.pages) {
            parts.push(image.subarray(at, at + n));
            at += n;
        }
        return parts;
    }

    /**
     * The layout never changes: an image holds the admitted image except inside field and
     * presence masks, on recovery as well.
     */
    checkValues(image: Uint8Array): void {
        require(image.length === this.initial.length);
        const occupied = new Uint8Array(image.length);
        for (const column of this.fields.values()) {
            for (let i = 0; i < column.count; i++) {
                const value = column.decode(image, i);
                if (column.kind === "object" && value !== null) {
                    require(
                        value instanceof Uint8Array &&
                            this.objects.has(hexOf(value)),
                    );
                }
                const first = column.address(i);
                occupy(occupied, first, first + column.width);
                if (column.presence !== null) {
                    const bit = column.presence + i;
                    occupy(occupied, bit, bit + 1);
                }
            }
        }
        for (let i = 0; i < image.length; i++) {
            require((image[i] & ~occupied[i] & 0xff) === 0);
        }
    }

    /**
     * Require the fixed bytes of every slot and the terminal frame.
     *
     * @throws IncompleteState when the snapshot is shorter than the layout.
     */
    verifyStructure(raw: Uint8Array): void {
        if (raw.length < this.size) throw new IncompleteState();
        const head = concat(this.prefix, HEADER);
        require(
            raw.length === this.size &&
                equalBytes(raw.subarray(0, head.length), head),
        );
        for (const bank of this.banks) {
            for (const slot of bank) slot.checkShape(raw);
        }
        require(
            equalBytes(
                raw.subarray(raw.length - this.terminal.length),
                this.terminal,
            ),
        );
    }

    /** Check both decisions first, then verify only the selected pages. */
    recover(raw: Uint8Array, meter: Meter): State {
        this.verifyStructure(raw);
        const choices: Choice[] = [];
        const n = this.pages.length;
        for (const bank of [0, 1]) {
            const slots = this.banks[bank];
            const opened = slots[slots.length - 1].open(raw, this.key, meter);
            if (opened === null) continue;
            const [body] = opened;
            const generation = leInt(body.subarray(0, 8));
            const selection =
                this.revision === 2
                    ? leInt(body.subarray(136))
                    : ((1n << BigInt(n)) - 1n) * BigInt(bank);
            require(selection < 1n << BigInt(n));
            if (generation === 0n) {
                require(equalBytes(body.subarray(40, 104), concat(ZERO, ZERO)));
                require(equalBytes(body.subarray(8, 40), this.initialDigest));
                require(this.revision === 1 || selection === 0n);
            } else {
                require(!equalBytes(body.subarray(40, 72), ZERO));
            }
            choices.push({ generation, bank, body, selection });
        }
        if (choices.length === 0) throw new InvalidState("no intact decision");
        choices.sort((a, b) =>
            a.generation < b.generation
                ? -1
                : a.generation > b.generation
                  ? 1
                  : a.bank - b.bank,
        );
        const all = [...choices];
        if (choices.length === 2) {
            const [a, b] = choices;
            if (a.generation === b.generation) {
                require(
                    a.generation === 0n &&
                        equalBytes(
                            a.body.subarray(0, 104),
                            b.body.subarray(0, 104),
                        ),
                );
                require(this.revision === 1 || equalBytes(a.body, b.body));
                choices.pop();
            } else {
                require(a.generation + 1n === b.generation);
            }
        }
        const { generation, bank, body, selection } =
            choices[choices.length - 1];
        const chunks: Uint8Array[] = [];
        const ids: Uint8Array[] = [];
        const generations: bigint[] = [];
        for (let i = 0; i < n; i++) {
            const which = Number((selection >> BigInt(i)) & 1n);
            const opened = this.banks[which][i].open(raw, this.key, meter);
            if (opened === null)
                throw new InvalidState("selected page integrity");
            const [clear, identifier] = opened;
            const written = leInt(clear.subarray(0, 8));
            require(
                written <= generation &&
                    (this.revision === 2 || written === generation),
            );
            generations.push(written);
            ids.push(identifier);
            chunks.push(clear.subarray(8));
        }
        const image = concat(...chunks);
        require(
            equalBytes(
                body.subarray(104, 136),
                digest(concat(body.subarray(136), ...ids), meter),
            ),
        );
        require(equalBytes(body.subarray(8, 40), digest(image, meter)));
        if (generation === 0n) require(equalBytes(image, this.initial));
        this.checkValues(image);
        return {
            generation,
            bank,
            invocation: body.slice(40, 72),
            request: body.slice(72, 104),
            selection,
            identifiers: ids,
            pageGenerations: generations,
            image,
            decisions: all.map((c): [bigint, Uint8Array, Uint8Array] => [
                c.generation,
                c.body.slice(40, 72),
                c.body.slice(72, 104),
            ]),
        };
    }
}

/** What the layout of a release needs from the read that admitted it. */
export interface ReleaseRead {
    /** Every frame after the last valid commit is a closing index. */
    readonly tailIndexesOnly: boolean;
}

export interface LayoutInput {
    prefix: Uint8Array;
    release: Uint8Array;
    definition: Pin;
    assets: Assets;
    maxElements: number;
    key: Protection | null;
    revision: number;
    predecessor: [Pin, Pin] | null;
    debit: Debit;
}

/**
 * Build the layout of a release that `read` admitted from exactly `prefix`, with the assets that
 * the caller resolved under its own authority.
 *
 * Epoch zero needs no predecessor. A later epoch requires the independently admitted pins of the
 * immediately preceding definition and frozen manifest.
 *
 * @throws InvalidContinuation when the definition does not continue that predecessor.
 * @throws InvalidMigration when its migration record does not bind that predecessor.
 * @throws OpaqueState when the definition names a page key that the caller does not hold.
 * @throws InvalidState for any other contradiction.
 */
export function layoutFromRelease(
    read: ReleaseRead,
    input: LayoutInput,
): Layout {
    const { prefix, release, definition, assets, predecessor, revision } =
        input;
    require(revision === 1 || revision === 2);
    require(read.tailIndexesOnly);
    const get = (pin: Pin): Uint8Array => assets.need(pin);
    const d = fields(decodeRecord(get(definition), PAGES), 10);
    require(d[0] === "gts2 state" && number(d[1]) === 1n);
    const epoch = number(d[3]);
    if (epoch === 0n && predecessor === null) {
        require(equalBytes(encodeCanonical(d[9]), Uint8Array.of(0x81, 0x01)));
    } else {
        checkLineage(d, predecessor, get);
        checkMigration(d, predecessor, get);
    }
    const key = input.key;
    const clear = encodeCanonical(d[8]);
    if (equalBytes(clear, encodeCanonical(["clear", [1n]]))) {
        require(key === null);
    } else {
        const [mode, option] = fields(d[8], 2);
        const [tag, keyId] = fields(option, 2);
        require(mode === "private" && number(tag) === 2n);
        octets(keyId);
        if (key === null || !equalBytes(keyId as Uint8Array, key.keyId)) {
            throw new OpaqueState();
        }
    }
    const initial = get(Pin.parse(d[6]));
    const objects = assets.digests();
    const table = validateImage(
        initial,
        d[7],
        get(Pin.parse(d[4])),
        get(Pin.parse(d[5])),
        get,
        objects,
        input.maxElements,
        input.debit,
    );
    const pages = (d[7] as Tree[]).map((n) => Number(n));
    const opener = decodeHeader(HEADER, 0).identifier;
    if (opener === undefined) throw new InvalidState("unsupported header");
    let end = prefix.length + HEADER.length;
    const decisionSize =
        136 + (revision === 2 ? Math.floor((pages.length + 7) / 8) : 0);
    const lengths = [...pages.map((n) => 8 + n), decisionSize];
    const banks: Slot[][] = [];
    for (const bank of [0, 1]) {
        const slots: Slot[] = [];
        for (const [i, n] of lengths.entries()) {
            const slot = new Slot(
                end,
                opener,
                release,
                definition,
                revision,
                bank,
                i,
                n,
                key,
            );
            slots.push(slot);
            end = slot.end;
        }
        banks.push(slots);
    }
    const [terminal, terminalIdentifier] = terminalFrame(opener);
    return new Layout(
        prefix,
        release,
        definition,
        octets(d[2]),
        Pin.parse(d[4]),
        Pin.parse(d[5]),
        revision,
        pages,
        Pin.parse(d[6]).digest,
        initial,
        table,
        objects,
        banks,
        terminal,
        terminalIdentifier,
        key,
        epoch,
    );
}

/** The terminal commit frame after the last slot, and its identifier. */
function terminalFrame(opener: Uint8Array): [Uint8Array, Uint8Array] {
    const range = new V2Range();
    range.push(opener);
    const content = [0n, range.root()];
    const payloadDigest = contextHash("gts2 payload", new Uint8Array(0));
    const body = concat(
        ...[BigInt(COMMIT), false, false, content, 0n, payloadDigest].map(
            (field) => encodeCanonical(field),
        ),
    );
    const identifier = contextHash(
        "gts2 frame",
        Uint8Array.of(0x87, 0x58, 0x20),
        opener,
        body,
    );
    const frame = concat(
        Uint8Array.of(0x8b, 0x02),
        body,
        Uint8Array.of(0x81, 0x01, 0x40),
        encodeCanonical(identifier),
        Uint8Array.of(0x80),
    );
    return [frame, identifier];
}

/**
 * Require the same instance and exactly the next epoch (P12-3).
 *
 * Check the immediate predecessor only, without recursing through migrations. Epoch zero never
 * continues anything.
 *
 * @throws InvalidContinuation when the definition cannot continue its predecessor.
 * @throws UnsupportedState when the definition needs a predecessor that is not admitted.
 */
export function checkLineage(
    d: Tree[],
    predecessor: [Pin, Pin] | null,
    get: (pin: Pin) => Uint8Array,
): void {
    if (predecessor === null) {
        throw new UnsupportedState(
            "migrated state needs an admitted predecessor",
        );
    }
    const epoch = number(d[3]);
    if (epoch === 0n)
        throw new InvalidContinuation("epoch zero has no predecessor");
    let same: boolean;
    let before: bigint;
    try {
        const previous = fields(decodeRecord(get(predecessor[0]), PAGES), 10);
        require(previous[0] === "gts2 state" && number(previous[1]) === 1n);
        same = equalBytes(octets(previous[2]), octets(d[2]));
        before = number(previous[3]);
    } catch (error) {
        if (error instanceof InvalidState) {
            throw new InvalidContinuation("predecessor definition");
        }
        throw error;
    }
    if (!same || before + 1n !== epoch) {
        throw new InvalidContinuation("instance or epoch");
    }
}

/**
 * Require the migration to bind the predecessor pins and the initial image.
 *
 * @throws InvalidMigration when it does not.
 * @throws UnsupportedState when the definition needs a predecessor that is not admitted.
 */
export function checkMigration(
    d: Tree[],
    predecessor: [Pin, Pin] | null,
    get: (pin: Pin) => Uint8Array,
): void {
    if (predecessor === null) {
        throw new UnsupportedState(
            "migrated state needs an admitted predecessor",
        );
    }
    const [oldDefinition, oldManifest] = predecessor;
    let migration: Tree[];
    try {
        const [tag, pin] = fields(d[9], 2);
        require(number(tag) === 2n);
        migration = fields(decodeRecord(get(Pin.parse(pin))), 3);
    } catch (error) {
        if (error instanceof InvalidState)
            throw new InvalidMigration("migration record");
        throw error;
    }
    const expected = [oldDefinition.record(), oldManifest.record(), d[6]];
    if (!equalBytes(encodeCanonical(migration), encodeCanonical(expected))) {
        throw new InvalidMigration("migration pins");
    }
}
