// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 section 10: verify a checkpoint and handoff between two working files.
//!
//! The verifier takes every release identifier, extent, pin, key, grant, head, asset name and
//! field mapping from its caller. Nothing in either file supplies that authority. The operation
//! writes no working byte and invokes no guest.

import { timingSafeEqual } from "node:crypto";
import { encodeCanonical } from "./browser_wire.js";
import { DEFAULT_CAPACITY, type ReadCapacity } from "./v2_payload.js";
import {
    admitRelease,
    OPEN_VIEW,
    type FileAdmission,
    type Release,
    type Trust,
    type View,
} from "./v2_state_release.js";
import {
    Assets,
    decodeRecord,
    equalBytes,
    fields,
    IncompleteState,
    InvalidContinuation,
    InvalidMigration,
    InvalidState,
    number,
    octets,
    OpaqueState,
    PAGES,
    Pin,
    require,
    StateCapacity,
    unitDigest,
    UnsupportedState,
    validateImage,
    type Debit,
} from "./v2_state_image.js";
import {
    freezeBlobs,
    Indeterminate,
    PermissionDenied,
    recover,
    type Storage,
} from "./v2_state_publication.js";
import {
    checkLineage,
    digest,
    layoutFromRelease,
    leInt,
    type Layout,
    type State,
} from "./v2_state_recovery.js";
import { Meter, Protection, type KeyLedger } from "./v2_state_slots.js";
import {
    DEFAULT_HANDOFF_LIMITS,
    Work,
    type HandoffLimits,
} from "./v2_state_work.js";

export {
    DEFAULT_HANDOFF_LIMITS,
    Work,
    type HandoffLimits,
} from "./v2_state_work.js";
export type {
    FileAdmission,
    SlotListing,
    Trust,
    View,
} from "./v2_state_release.js";

/** The trusted head of an instance: its epoch, its generation and the pin of its manifest. */
export interface Head {
    instance: Uint8Array;
    epoch: bigint;
    generation: bigint;
    manifest: Pin;
}

export type Freshness = "current" | "stale" | "unknown" | "invalid";

/** Compare an observed head with the trusted one: `unknown` when there is no trusted head. */
export function compareHead(local: Head, trusted: Head | null): Freshness {
    if (trusted === null) return "unknown";
    if (!equalBytes(local.instance, trusted.instance)) return "invalid";
    if (
        local.epoch !== trusted.epoch ||
        local.generation !== trusted.generation
    ) {
        const behind =
            local.epoch < trusted.epoch ||
            (local.epoch === trusted.epoch &&
                local.generation < trusted.generation);
        return behind ? "stale" : "unknown";
    }
    return local.manifest.equals(trusted.manifest) ? "current" : "invalid";
}

/** Copy an old value, or publish it as an asset and store its digest. */
export interface FieldMap {
    source: number;
    target: number;
    publish?: string;
}

/**
 * Return the request body that each recovered decision commits to, in the order of
 * `State.decisions`. The application defines the request grammar and the invocation identifiers,
 * and throws `InvalidState` for a decision whose generation or invocation it does not accept.
 */
export type History = (layout: Layout, state: State) => Uint8Array[];

export type Verdict =
    "verified" | "invalid" | "opaque" | "unsupported" | string;

/** Each constituent outcome. A field stays `null` when its check never ran. */
export interface Handoff {
    sourceAdmitted: boolean;
    successorAdmitted: boolean;
    source: string | null;
    continuation: string | null;
    mapping: string | null;
    completeness: string | null;
    keyRotation: string | null;
    initialization: string | null;
    successorFreshness: string | null;
    selectedBank: [bigint, bigint] | null;
    /**
     * True only when the whole handoff verified through the candidate's initialization: the
     * source is admitted, frozen to its admitted pins and current, and the continuation, key
     * rotation, mapping and both candidate banks hold. A refused check, a capacity exit or an
     * uncertainty leaves it false. The candidate's own currency gates only `dependentEffects`.
     */
    export: boolean;
    status: "complete" | "capacity";
    capacity: [string, number] | null;
    keyUses: number;
    dependentEffects: number;
    guestInvocations: number;
    workingBytesWritten: number;
    charges: Record<string, number>;
    /** The observation of the source, whether or not export holds: its image and manifest. */
    frozen: [Uint8Array, Uint8Array] | null;
    sourceAssets: Assets;
    /** Protected payload bytes and successful opens of the source selection. */
    selectionOpens: [number, number];
    /** Protected payload bytes and successful opens of the candidate's two banks. */
    candidateOpens: [number, number];
}

function newHandoff(): Handoff {
    return {
        sourceAdmitted: false,
        successorAdmitted: false,
        source: null,
        continuation: null,
        mapping: null,
        completeness: null,
        keyRotation: null,
        initialization: null,
        successorFreshness: null,
        selectedBank: null,
        export: false,
        status: "complete",
        capacity: null,
        keyUses: 0,
        dependentEffects: 0,
        guestInvocations: 0,
        workingBytesWritten: 0,
        charges: {},
        frozen: null,
        sourceAssets: new Assets(),
        selectionOpens: [0, 0],
        candidateOpens: [0, 0],
    };
}

/** Count the reservations that precede each use of a secret. */
class CountingLedger implements KeyLedger {
    uses = 0;

    constructor(private readonly inner: KeyLedger) {}

    reserveEncryptions(count: number): void {
        this.inner.reserveEncryptions(count);
        this.uses += count;
    }

    reserveFailedOpen(): void {
        this.inner.reserveFailedOpen();
        this.uses += 1;
    }

    releaseSuccessfulOpen(): void {
        this.inner.releaseSuccessfulOpen();
    }
}

function snapshotOf(storage: Storage, size: number): Uint8Array {
    const raw = storage.locked(false, (file) => file.snapshot(size));
    require(raw instanceof Uint8Array && raw.length === size);
    return raw;
}

/** Charge each schema field to the pass. No other charge applies. */
function fieldsDebit(work: Work): Debit {
    return (resource, n) => {
        if (resource === "fields") work.debit("fields", n);
    };
}

function layoutOf(
    release: Release,
    admission: FileAdmission,
    prefix: Uint8Array,
    predecessor: [Pin, Pin],
    work: Work,
    key: Protection,
    assets: Assets = release.assets,
): Layout {
    return layoutFromRelease(release.read, {
        prefix,
        release: admission.release,
        definition: need(admission.assets, "definition"),
        assets,
        maxElements: work.limits.fields,
        key,
        revision: 2,
        predecessor,
        debit: fieldsDebit(work),
    });
}

function need<T>(map: ReadonlyMap<string, T>, name: string): T {
    const value = map.get(name);
    if (value === undefined) throw new InvalidState(`asset ${name}`);
    return value;
}

/** Compare each slot's extent, identifier and generation, outside the meter. */
function inventory(
    raw: Uint8Array,
    layout: Layout,
    admitted: FileAdmission,
    limits: HandoffLimits,
): boolean {
    const listing = admitted.slots;
    const slots = layout.banks.flat();
    if (slots.length !== listing.length || layout.size !== raw.length)
        return false;
    const probe = new Meter({
        read: raw.length,
        write: 0,
        hashed: limits.bytesHashed,
        crypto: limits.cryptographicOperations,
    });
    for (const [index, slot] of slots.entries()) {
        const wanted = listing[index];
        if (
            slot.offset !== wanted.offset ||
            slot.end - slot.offset !== wanted.length
        ) {
            return false;
        }
        const opened = slot.open(raw, layout.key, probe);
        if (opened === null || !equalBytes(opened[1], wanted.identifier))
            return false;
        if (leInt(opened[0].subarray(0, 8)) !== wanted.generation) return false;
    }
    return equalBytes(layout.terminalIdentifier, admitted.terminalCommit);
}

/** Require each intact decision to commit to the request the caller derives. */
function checkHistory(
    layout: Layout,
    state: State,
    history: History,
    work: Work,
): void {
    const bodies = history(layout, state);
    require(bodies.length === state.decisions.length && bodies.length === 2);
    for (const [index, [, , committed]] of state.decisions.entries()) {
        require(equalBytes(committed, digest(bodies[index], work.meter)));
    }
}

/**
 * Apply the authorized mapping to the old image. The caller compares every byte later.
 *
 * @throws UnsupportedState for a field that is repeated or carries presence, which the mapping
 *   does not convert.
 */
function mapImage(
    old: Layout,
    image: Uint8Array,
    next: Layout,
    mapping: readonly FieldMap[],
    assets: ReadonlyMap<string, Pin>,
    work: Work,
): Uint8Array {
    const output = new Uint8Array(next.initial.length);
    for (const row of mapping) {
        const before = old.fields.get(row.source);
        const after = next.fields.get(row.target);
        if (before === undefined || after === undefined) {
            throw new InvalidState("mapped field");
        }
        if (
            before.count !== 1 ||
            after.count !== 1 ||
            after.presence !== null
        ) {
            throw new UnsupportedState("mapped field shape");
        }
        let value = before.decode(image, 0);
        if (!(value instanceof Uint8Array))
            throw new InvalidState("mapped value");
        if (row.publish !== undefined) {
            const pin = need(assets, row.publish);
            work.meter.debit({ hashed: value.length, crypto: 1 });
            require(Pin.of(value).equals(pin));
            value = pin.digest;
        }
        require(value.length * 8 === after.width && after.start % 8 === 0);
        output.set(value, after.start / 8);
    }
    return output;
}

/** Verify both banks and both decisions. Selected-page recovery cannot. */
function initialization(
    storage: Storage,
    layout: Layout,
    work: Work,
): bigint[] {
    const meter = work.meter;
    const raw = storage.locked(false, (file) => {
        try {
            file.flush();
        } catch (error) {
            throw new Indeterminate(
                `initialization barrier: ${error instanceof Error ? error.message : error}`,
            );
        }
        meter.debit({ read: layout.size });
        return file.snapshot(layout.size);
    });
    layout.verifyStructure(raw);
    const opened: [Uint8Array, Uint8Array][][] = [];
    for (const bank of layout.banks) {
        const row: [Uint8Array, Uint8Array][] = [];
        for (const slot of bank) {
            const item = slot.open(raw, layout.key, meter);
            if (item === null) throw new InvalidState("slot integrity");
            row.push(item);
        }
        opened.push(row);
    }
    const pages = layout.parts(layout.initial);
    const ids: Uint8Array[] = [];
    for (const [which, slots] of opened.entries()) {
        for (const [i, page] of pages.entries()) {
            const [clear, identifier] = slots[i];
            const expected = new Uint8Array(8 + page.length);
            expected.set(page, 8);
            require(equalBytes(clear, expected));
            if (which === 0) ids.push(identifier);
        }
    }
    const bits = new Uint8Array(Math.floor((pages.length + 7) / 8));
    const image = digest(layout.initial, meter);
    const listed = new Uint8Array(bits.length + ids.length * 32);
    listed.set(bits);
    ids.forEach((id, i) => listed.set(id, bits.length + i * 32));
    const directory = digest(listed, meter);
    const selections: bigint[] = [];
    for (const slots of opened) {
        const [body] = slots[slots.length - 1];
        require(body.length === 136 + bits.length);
        require(body.subarray(0, 8).every((b) => b === 0));
        require(equalBytes(body.subarray(8, 40), image));
        require(body.subarray(40, 104).every((b) => b === 0));
        require(equalBytes(body.subarray(104, 136), directory));
        require(equalBytes(body.subarray(136), bits));
        selections.push(leInt(body.subarray(136)));
    }
    return selections;
}

/**
 * Judge a writable clone of a frozen image.
 *
 * A clone is valid when it starts a new instance at epoch zero without a migration, takes the
 * admitted frozen image as its initial data and holds fresh key material. The lineage check of
 * P12-3 against the source's admitted definition and frozen manifest decides whether it continues
 * the source; a clone at epoch zero never does. The image validation charges `work` as the main
 * path does.
 *
 * @throws StateCapacity at the first refused charge.
 */
export function checkClone(
    definition: Uint8Array,
    sourceInstance: Uint8Array,
    predecessor: [Pin, Pin],
    sourceKey: Protection,
    frozen: Uint8Array,
    assets: Assets,
    key: Protection,
    work: Work,
): { verdict: "valid" | "invalid"; continues: boolean } {
    const d = fields(decodeRecord(definition, PAGES), 10);
    const get = (pin: Pin): Uint8Array => assets.need(pin);
    try {
        require(d[0] === "gts2 state" && number(d[1]) === 1n);
        require(
            number(d[3]) === 0n &&
                equalBytes(encodeCanonical(d[9]), Uint8Array.of(0x81, 0x01)),
        );
        require(!equalBytes(octets(d[2]), sourceInstance));
        require(Pin.parse(d[6]).equals(Pin.of(frozen)));
        const [, option] = fields(d[8], 2);
        const [, keyId] = fields(option, 2);
        require(
            equalBytes(keyId as Uint8Array, key.keyId) &&
                !equalBytes(keyId as Uint8Array, sourceKey.keyId),
        );
        require(!timingSafeEqual(key.secret, sourceKey.secret));
        validateImage(
            frozen,
            d[7],
            get(Pin.parse(d[4])),
            get(Pin.parse(d[5])),
            get,
            assets.digests(),
            work.limits.fields,
            fieldsDebit(work),
        );
    } catch (error) {
        if (error instanceof InvalidState)
            return { verdict: "invalid", continues: false };
        throw error;
    }
    try {
        checkLineage(d, predecessor, get);
    } catch (error) {
        if (error instanceof InvalidContinuation) {
            return { verdict: "valid", continues: false };
        }
        throw error;
    }
    return { verdict: "valid", continues: true };
}

/** Try one exclusive write. Report its disposition and the bytes it changed. */
export function attemptWrite(
    storage: Storage,
    size: number,
    offset: number,
    data: Uint8Array,
): { outcome: "written" | "denied"; changedBytes: number } {
    return storage.locked(true, (file) => {
        const before = file.snapshot(size);
        let outcome: "written" | "denied" = "written";
        if (!file.permitted(offset, data.length)) {
            outcome = "denied";
        } else {
            try {
                file.write(offset, data);
            } catch (error) {
                if (!(error instanceof PermissionDenied)) throw error;
                outcome = "denied";
            }
        }
        const after = file.snapshot(size);
        let changedBytes = 0;
        for (let i = 0; i < size; i++)
            if (before[i] !== after[i]) changedBytes++;
        return { outcome, changedBytes };
    });
}

/** What the caller supplies for a verification, beyond the two admitted files. */
export interface HandoffInputs {
    source: Storage;
    candidate: Storage;
    old: FileAdmission;
    next: FileAdmission;
    trust: Trust;
    /** The trusted head of the source, or `null` when none is supplied. */
    head: Head | null;
    /** The authorized field mapping, or `null` when none is supplied. */
    mapping: readonly FieldMap[] | null;
    /** `null` makes no application-level history check. */
    history: History | null;
    capacity?: ReadCapacity;
    limits?: HandoffLimits;
    view?: View;
    /** A separate trusted head of the candidate. */
    successorHead?: Head | null;
    /** The dependent effects waiting on a switch to the candidate. */
    effects?: number;
}

/**
 * Apply the checks of P12 section 10 in order and stop at the first failure.
 *
 * The verifier owns every check the procedure states: release admission and asset resolution, the
 * slot inventory, P12-7 selection, the durability barrier, repeat verification and freeze against
 * the admitted pins, the head comparison, key rotation, the lineage and mapping checks, both
 * candidate banks and the candidate's freshness. The caller supplies what the procedure leaves to
 * the host: each `FileAdmission` including its asset `namespace`, `trust`, the independently
 * trusted heads, the authorized `mapping` and `view`, and `history`. `history` derives the request
 * body that each source decision commits to, because the request grammar and the invocation
 * identifiers belong to the application; the verifier compares each committed digest with the
 * digest of the body and charges the hashing.
 *
 * The outcome reports every dimension decided before the stop. A refused charge reports
 * `capacity`, the resource and its requested total. An unavailable page key reports `source` or
 * `keyRotation` as `opaque`. A mapping that needs a repeated field or a presence bit reports
 * `mapping` as `unsupported`. The operation writes no working byte and invokes no guest.
 *
 * `head` is the trusted head of the source. Only `successorHead` can make the candidate current.
 * The result releases `effects` only when the candidate is current.
 */
export function verifyHandoff(inputs: HandoffInputs): Handoff {
    const work = new Work(inputs.limits ?? DEFAULT_HANDOFF_LIMITS);
    const result = newHandoff();
    const ledgers = [
        new CountingLedger(inputs.old.pageKey.ledger),
        new CountingLedger(inputs.next.pageKey.ledger),
    ];
    try {
        verify(
            result,
            work,
            inputs,
            inputs.old.pageKey.withLedger(ledgers[0]),
            inputs.next.pageKey.withLedger(ledgers[1]),
        );
    } catch (error) {
        if (!(error instanceof StateCapacity)) throw error;
        result.status = "capacity";
        result.capacity = [error.resource, error.requested];
    }
    result.keyUses = ledgers.reduce((sum, ledger) => sum + ledger.uses, 0);
    result.charges = work.totals();
    result.workingBytesWritten = work.meter.write;
    return result;
}

function verify(
    result: Handoff,
    work: Work,
    inputs: HandoffInputs,
    oldKey: Protection,
    newKey: Protection,
): void {
    const { source, candidate, old, next, trust, head, mapping, history } =
        inputs;
    const capacity = inputs.capacity ?? DEFAULT_CAPACITY;
    const view = inputs.view ?? OPEN_VIEW;
    const meter = work.meter;
    // 1. Admit the source and the candidate.
    const oldRaw = snapshotOf(source, old.length);
    let released: Release;
    let oldLayout: Layout;
    try {
        released = admitRelease(oldRaw, old, trust, OPEN_VIEW, work, capacity);
        require(released.completeness === "verified");
        oldLayout = layoutOf(
            released,
            old,
            oldRaw.subarray(0, old.immutableLength),
            old.predecessor,
            work,
            oldKey,
        );
        require(oldLayout.size === old.length && oldLayout.epoch === old.epoch);
    } catch (error) {
        if (error instanceof OpaqueState) {
            result.source = "opaque";
            return;
        }
        if (
            error instanceof InvalidState ||
            error instanceof UnsupportedState
        ) {
            result.source = "invalid";
            return;
        }
        throw error;
    }
    const newRaw = snapshotOf(candidate, next.length);
    let arrived: Release;
    try {
        arrived = admitRelease(newRaw, next, trust, view, work, capacity);
    } catch (error) {
        if (error instanceof InvalidState) {
            result.completeness = "invalid";
            return;
        }
        throw error;
    }
    result.completeness = arrived.completeness;
    result.sourceAssets = released.assets;
    if (arrived.completeness !== "verified") return;
    result.sourceAdmitted = inventory(oldRaw, oldLayout, old, work.limits);
    // Any uncertainty about the source withholds export and every effect.
    if (!result.sourceAdmitted) return;
    // 2. Freeze the source and compare it with the trusted head.
    const mark: [number, number] = [meter.openedBytes, meter.opened];
    let state: State;
    let image: Uint8Array;
    let manifest: Uint8Array;
    let frozen: Pin;
    try {
        state = recover(source, oldLayout, meter);
        require(state.generation === old.generation);
        [image, manifest] = freezeBlobs(source, oldLayout, meter);
        result.selectionOpens = [
            meter.openedBytes - mark[0],
            meter.opened - mark[1],
        ];
        require(equalBytes(image, state.image));
        if (history !== null) checkHistory(oldLayout, state, history, work);
        frozen = new Pin(digest(manifest, meter), manifest.length);
        require(frozen.equals(old.manifest));
        require(
            new Pin(digest(image, meter), image.length).equals(
                old.selectedImage,
            ),
        );
    } catch (error) {
        if (error instanceof Indeterminate) {
            result.source = "indeterminate";
            return;
        }
        if (error instanceof InvalidState || error instanceof IncompleteState) {
            result.source = "invalid";
            return;
        }
        throw error;
    }
    result.frozen = [image, manifest];
    result.source = compareHead(
        {
            instance: oldLayout.instance,
            epoch: oldLayout.epoch,
            generation: state.generation,
            manifest: frozen,
        },
        head,
    );
    if (result.source !== "current") return;
    // 3. Check the mapping in the separately admitted successor.
    const arriving = arrived.assets;
    if (
        timingSafeEqual(oldKey.secret, newKey.secret) ||
        equalBytes(oldKey.keyId, newKey.keyId)
    ) {
        result.keyRotation = "invalid";
        return;
    }
    result.keyRotation = "verified";
    const newPrefix = newRaw.subarray(0, next.immutableLength);
    work.debit("pages", oldLayout.pages.length);
    // The lineage check decides the continuation before anything else of the successor is
    // judged. A malformed definition decides neither.
    const predecessor: [Pin, Pin] = [need(old.assets, "definition"), frozen];
    try {
        const definition = fields(
            decodeRecord(arriving.need(need(next.assets, "definition")), PAGES),
            10,
        );
        checkLineage(definition, predecessor, (pin) => arriving.need(pin));
    } catch (error) {
        if (error instanceof InvalidContinuation) {
            result.continuation = "invalid";
            return;
        }
        if (error instanceof InvalidState) {
            result.completeness = "invalid";
            return;
        }
        throw error;
    }
    result.continuation = "verified";
    let newLayout: Layout;
    try {
        newLayout = layoutOf(
            arrived,
            next,
            newPrefix,
            predecessor,
            work,
            newKey,
            arriving,
        );
    } catch (error) {
        if (error instanceof OpaqueState) {
            result.keyRotation = "opaque";
            return;
        }
        if (error instanceof InvalidMigration) {
            result.mapping = "invalid";
            return;
        }
        if (error instanceof InvalidState) {
            result.completeness = "invalid";
            return;
        }
        throw error;
    }
    work.debit("pages", newLayout.pages.length);
    let ok: boolean;
    try {
        require(mapping !== null);
        require(
            need(next.assets, "previous").equals(
                need(old.assets, "definition"),
            ),
        );
        const listedManifest = arriving.get(need(next.assets, "manifest"));
        require(
            listedManifest !== undefined &&
                equalBytes(listedManifest, manifest),
        );
        const listedImage = arriving.get(need(next.assets, "frozen"));
        require(listedImage !== undefined && equalBytes(listedImage, image));
        const mapped = mapImage(
            oldLayout,
            image,
            newLayout,
            mapping,
            next.assets,
            work,
        );
        newLayout.checkValues(mapped);
        ok =
            equalBytes(mapped, newLayout.initial) &&
            new Pin(digest(mapped, work.meter), mapped.length).equals(
                next.selectedImage,
            );
    } catch (error) {
        if (error instanceof UnsupportedState) {
            result.mapping = "unsupported";
            return;
        }
        if (!(error instanceof InvalidState)) throw error;
        ok = false;
    }
    result.mapping = ok ? "verified" : "invalid";
    if (!ok) return;
    // 4. Check the candidate's two banks and both decisions.
    result.successorAdmitted = inventory(newRaw, newLayout, next, work.limits);
    if (!result.successorAdmitted || newLayout.size !== next.length) {
        result.successorAdmitted = false;
        result.initialization = "invalid";
        return;
    }
    const opened: [number, number] = [meter.openedBytes, meter.opened];
    let selections: bigint[];
    try {
        selections = initialization(candidate, newLayout, work);
    } catch (error) {
        if (error instanceof Indeterminate) {
            result.initialization = "indeterminate";
            return;
        }
        if (error instanceof InvalidState || error instanceof IncompleteState) {
            result.initialization = "invalid";
            return;
        }
        throw error;
    }
    result.candidateOpens = [
        meter.openedBytes - opened[0],
        meter.opened - opened[1],
    ];
    if (selections[0] !== 0n || selections[1] !== 0n) {
        result.initialization = "invalid";
        return;
    }
    result.initialization = "verified";
    result.selectedBank = [state.selection, selections[0]];
    // 5. Report. A separate trusted head alone establishes the candidate's currency.
    const product = new Work(work.limits);
    const [, successorManifest] = freezeBlobs(
        candidate,
        newLayout,
        product.meter,
    );
    const fresh = new Pin(
        unitDigest(successorManifest),
        successorManifest.length,
    );
    if (!fresh.equals(next.manifest)) {
        result.initialization = "invalid";
        return;
    }
    result.export = true;
    result.successorFreshness = compareHead(
        {
            instance: newLayout.instance,
            epoch: newLayout.epoch,
            generation: 0n,
            manifest: fresh,
        },
        inputs.successorHead ?? null,
    );
    // Withhold every dependent effect unless the candidate is current.
    result.dependentEffects =
        result.successorFreshness === "current" &&
        result.sourceAdmitted &&
        result.successorAdmitted
            ? (inputs.effects ?? 0)
            : 0;
}
