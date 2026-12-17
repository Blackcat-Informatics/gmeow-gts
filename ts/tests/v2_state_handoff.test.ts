// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P12 checkpoint and handoff jobs (P12 section 10) against the shared vector pair.
//!
//! The harness owns what the procedure leaves to the host: the synthetic invocation history of
//! the source, the `urn:handoff:` naming of the release assets, the field mapping, the file
//! locking and the key counters. Each job runs on its own copies of the pair under `.stage/`. An
//! edit changes an admitted input or a file byte. The harness compares only the dimensions that
//! the vector's result object names, and it takes their values from the engine.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
    closeSync,
    copyFileSync,
    fstatSync,
    mkdirSync,
    openSync,
    readFileSync,
    readSync,
    writeFileSync,
    writeSync,
} from "node:fs";
import { test } from "node:test";
import { cborItemLength, encodeCanonical } from "../src/browser_wire.js";
import { decodeHeader } from "../src/v2_header.js";
import { heldKeyIdentifier } from "../src/v2_verifier_keys.js";
import {
    attemptWrite,
    checkClone,
    DEFAULT_HANDOFF_LIMITS,
    verifyHandoff,
    Work,
    type FieldMap,
    type FileAdmission,
    type Handoff,
    type HandoffInputs,
    type HandoffLimits,
    type Head,
    type History,
    type SlotListing,
    type Trust,
    type View,
} from "../src/v2_state_handoff.js";
import {
    decodeRecord,
    IncompleteState,
    Pin,
    require,
    StateCapacity,
    StorageError,
    type Tree,
} from "../src/v2_state_image.js";
import {
    PermissionDenied,
    type LockedFile,
    type Storage,
} from "../src/v2_state_publication.js";
import { Meter, Protection, type KeyLedger } from "../src/v2_state_slots.js";
import {
    layoutFromRelease,
    type Layout,
    type State,
} from "../src/v2_state_recovery.js";
import { freezeBlobs, initialBytes } from "../src/v2_state_publication.js";
import { admitRelease, OPEN_VIEW } from "../src/v2_state_release.js";
import {
    definitionRecord,
    FixtureCompositeKey,
    migrationRecord,
    writeRelease,
} from "./v2_state_release_fixture.js";

const ROOT = new URL("../../../", import.meta.url);
const CORPUS = new URL("vectors/v2/", ROOT);
const PAIR = "P12/working-state-handoff/pair.json";
const SCRATCH = new URL(".stage/handoff-ts/", ROOT);
const INSTANCE_B = new Uint8Array(32).fill(0x42);
/** The fixture names each release asset `urn:handoff:<key of assets>`. */
const NAMESPACE = "urn:handoff:";
const MAPPING: FieldMap[] = [
    { source: 1, target: 1, publish: "record" },
    { source: 2, target: 2 },
];

const unhex = (text: string): Uint8Array =>
    new Uint8Array(Buffer.from(text, "hex"));
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const DOC: Json = JSON.parse(readFileSync(new URL(PAIR, CORPUS), "utf8"));

/** Counters that start with the encryptions already spent. */
class Ledger implements KeyLedger {
    encryptions: number;
    failures = 0;

    constructor(spent: number) {
        this.encryptions = spent;
    }

    reserveEncryptions(count: number): void {
        if (this.encryptions + count > 2 ** 32) {
            throw new StateCapacity("encryptions", this.encryptions + count);
        }
        this.encryptions += count;
    }

    reserveFailedOpen(): void {
        if (this.failures >= 1024) {
            throw new StateCapacity("failed opens", this.failures + 1);
        }
        this.failures += 1;
    }

    releaseSuccessfulOpen(): void {
        this.failures -= 1;
    }
}

/** A ledger whose evidence is missing. Every use is refused before the key. */
class Unknown implements KeyLedger {
    reserveEncryptions(): void {
        throw new StateCapacity("counter evidence", 0);
    }

    reserveFailedOpen(): void {
        throw new StateCapacity("counter evidence", 0);
    }

    releaseSuccessfulOpen(): void {
        throw new StateCapacity("counter evidence", 0);
    }
}

/** A working file on a POSIX host that guarantees isolated durable writes. */
class StateFile implements Storage {
    constructor(
        private readonly path: URL,
        private readonly immutable: number,
        private readonly failingBarrier = false,
    ) {}

    locked<T>(exclusive: boolean, use: (file: LockedFile) => T): T {
        const fd = openSync(this.path, exclusive ? "r+" : "r");
        try {
            const extent = fstatSync(fd).size;
            const immutable = this.immutable;
            const failing = this.failingBarrier;
            const file: LockedFile = {
                snapshot(expected: number): Uint8Array {
                    if (extent < expected) throw new IncompleteState();
                    if (extent !== expected) {
                        throw new PermissionDenied(
                            "working extent changed or certified",
                        );
                    }
                    const raw = new Uint8Array(expected);
                    if (readSync(fd, raw, 0, expected, 0) !== expected) {
                        throw new StorageError("short working file read");
                    }
                    return raw;
                },
                permitted(offset: number): boolean {
                    return exclusive && offset >= immutable;
                },
                write(offset: number, data: Uint8Array): void {
                    if (
                        !exclusive ||
                        offset < immutable ||
                        offset + data.length > extent
                    ) {
                        throw new PermissionDenied();
                    }
                    if (
                        writeSync(fd, data, 0, data.length, offset) !==
                        data.length
                    ) {
                        throw new StorageError("short working file write");
                    }
                },
                flush(): void {
                    if (failing)
                        throw new StorageError("durability barrier failed");
                },
            };
            return use(file);
        } finally {
            closeSync(fd);
        }
    }
}

/**
 * The fixture's synthetic invocation history of the source. Invocation number n of 1 through 14
 * repeats byte n 32 times and expects generation n minus one. Each request sets one field element
 * to the draft.
 */
class Request {
    constructor(
        readonly actor: Uint8Array,
        readonly audience: Uint8Array,
        readonly field = 2,
        readonly element = 0,
    ) {}

    body(layout: Layout, n: number, value: Uint8Array): Uint8Array {
        return encodeCanonical([
            layout.release,
            layout.definition.record(),
            BigInt(n - 1),
            new Uint8Array(32).fill(n),
            this.actor,
            this.audience,
            [
                "changes",
                [[BigInt(this.field), BigInt(this.element), [2n, value]]],
            ],
        ]);
    }

    history: History = (layout: Layout, state: State): Uint8Array[] => {
        const column = layout.fields.get(this.field);
        require(column !== undefined);
        const value = column.decode(state.image, this.element);
        require(value instanceof Uint8Array, "draft value");
        return state.decisions.map(([generation, invocation]) => {
            require(generation > 0n &&
                generation < 256n &&
                invocation.every(
                    (byte) => byte === Number(generation),
                ), "invocation history");
            return this.body(layout, Number(generation), value);
        });
    };
}

const pin = (value: Json): Pin => new Pin(unhex(value[0][1]), value[1]);

function admission(c: Json, ledger: KeyLedger, directory: URL): FileAdmission {
    const raw = readFileSync(new URL(c.input_file, directory));
    assert.equal(raw.length, c.length);
    assert.equal(createHash("sha256").update(raw).digest("hex"), c.sha256);
    const [keyId, secret] = c.external_page_key.map(unhex);
    return {
        release: unhex(c.release),
        length: c.length,
        immutableLength: c.immutable_length,
        segmentKey: {
            keyId: unhex(c.external_segment_key[0]),
            segmentKey: unhex(c.external_segment_key[1]),
        },
        pageKey: new Protection(keyId, secret, ledger),
        epoch: BigInt(c.epoch),
        generation: BigInt(c.generation),
        predecessor: [pin(c.predecessor[0]), pin(c.predecessor[1])],
        assets: new Map(
            Object.entries(c.assets).map(([name, p]) => [name, pin(p)]),
        ),
        slots: c.slots.map((s: Json): SlotListing => ({
            offset: s.offset,
            length: s.length,
            identifier: unhex(s.identifier),
            generation: BigInt(s.generation),
        })),
        terminalCommit: unhex(c.terminal_commit),
        selectedImage: pin(c.selected_image),
        manifest: pin(c.manifest),
        namespace: NAMESPACE,
    };
}

const heldKey = () => {
    const publicKey = new Uint8Array(
        readFileSync(new URL("P12/validator.bin", CORPUS)),
    );
    return {
        keyId: heldKeyIdentifier(2n, publicKey),
        algorithm: 2n,
        publicKey,
    };
};

/** Admit a slot listing whose first identifier differs from the file's. */
function damaged(slots: SlotListing[]): SlotListing[] {
    return [{ ...slots[0], identifier: new Uint8Array(32) }, ...slots.slice(1)];
}

const LISTINGS = ["listing-source", "listing-successor"];
/** The controls that edit the candidate release and write it again under the fixture key. */
const REBUILT = [
    "substituted-manifest",
    "skipped-epoch",
    "wrong-instance",
    "changed-value",
];
/** The public test seed of vectors/v2/P12/INDEX.md. */
const SIGNER = new FixtureCompositeKey(
    Uint8Array.from([
        ...new Uint8Array(32).fill(0x53),
        ...new Uint8Array(32).fill(0x54),
    ]),
);

/** The segment key context of the keys frame that follows the header of a prefix. */
function keysContext(prefix: Uint8Array): Uint8Array {
    const start = decodeHeader(prefix, 0).nextOffset;
    const frame = decodeRecord(
        prefix.subarray(start, start + cborItemLength(prefix, start)),
    );
    const table = decodeRecord(frame[8] as Uint8Array);
    return ((table[0] as Tree[])[0] as Tree[])[2] as Uint8Array;
}

/**
 * Write the candidate again with one named edit, signed under the P6 key. Rebuild every
 * dependent record, pin, outer encoding and signature. The edit reaches the working segment only
 * where the edited release still admits a layout. The two continuity edits keep the original
 * working segment, which no check reads once the continuation fails.
 */
function rebuild(
    label: string,
    scratch: URL,
    next: FileAdmission,
    raw: Uint8Array,
    trust: Trust,
): FileAdmission {
    const held = admitRelease(raw, next, trust, OPEN_VIEW, new Work());
    const bodies = new Map<string, Uint8Array>(
        [...next.assets].map(([name, p]) => [name, held.assets.need(p)]),
    );
    const need = (name: string): Uint8Array => bodies.get(name) as Uint8Array;
    const d = decodeRecord(need("definition"));
    const parts = {
        instance: d[2] as Uint8Array,
        epoch: d[3] as bigint,
        schema: Pin.parse(d[4]),
        layout: Pin.parse(d[5]),
        initial: Pin.parse(d[6]),
        pages: d[7] as bigint[],
        keyId: ((d[8] as Tree[])[1] as Tree[])[1] as Uint8Array,
        migration: Pin.parse((d[9] as Tree[])[1]) as Pin | null,
    };
    assert.deepEqual(
        definitionRecord(parts),
        need("definition"),
        "the definition re-encodes",
    );
    const [oldDefinition, oldManifestRead] = decodeRecord(
        need("migration"),
    ).map((p) => Pin.parse(p));
    let oldManifest = oldManifestRead;
    if (label === "substituted-manifest") {
        const manifest = decodeRecord(need("manifest"));
        manifest[2] = next.release;
        bodies.set("manifest", encodeCanonical(manifest));
        oldManifest = Pin.of(need("manifest"));
        bodies.set(
            "migration",
            migrationRecord(oldDefinition, oldManifest, parts.initial),
        );
    } else if (label === "skipped-epoch") {
        parts.epoch = 9n;
    } else if (label === "wrong-instance") {
        parts.instance = INSTANCE_B;
    } else if (label === "changed-value") {
        const initial = need("initial");
        const changed = new Uint8Array(initial);
        changed.set(new TextEncoder().encode("other"), initial.length - 5);
        bodies.set("initial", changed);
        parts.initial = Pin.of(changed);
        bodies.set(
            "migration",
            migrationRecord(oldDefinition, oldManifest, parts.initial),
        );
    } else {
        throw new Error(`no signed rebuild for ${label}`);
    }
    parts.migration = Pin.of(need("migration"));
    bodies.set("definition", definitionRecord(parts));
    const written = writeRelease(
        [...next.assets.keys()].map((name): [string, Uint8Array] => [
            name,
            need(name),
        ]),
        {
            segmentKey: next.segmentKey,
            context: keysContext(raw.subarray(0, next.immutableLength)),
            signer: trust.key.keyId,
            sign: (message) => SIGNER.sign(message),
        },
    );
    const tail = raw.subarray(next.immutableLength);
    let slots = next.slots;
    let manifest = next.manifest;
    const path = new URL("successor.gts", scratch);
    let data: Uint8Array;
    if (label === "substituted-manifest" || label === "changed-value") {
        const rebuilt = admitRelease(
            written.prefix,
            {
                ...next,
                release: written.release,
                length: written.prefix.length,
                immutableLength: written.prefix.length,
                assets: written.assets,
            },
            trust,
            OPEN_VIEW,
            new Work(),
        );
        const layout = layoutFromRelease(rebuilt.read, {
            prefix: written.prefix,
            release: written.release,
            definition: written.assets.get("definition") as Pin,
            assets: rebuilt.assets,
            maxElements: DEFAULT_HANDOFF_LIMITS.fields,
            key: new Protection(
                next.pageKey.keyId,
                next.pageKey.secret,
                new Ledger(0),
            ),
            revision: 2,
            predecessor: [oldDefinition, oldManifest],
            debit: (_resource, n) =>
                assert.ok(n <= DEFAULT_HANDOFF_LIMITS.fields),
        });
        const meter = new Meter({
            read: 1 << 24,
            write: 1 << 24,
            hashed: 2 ** 30,
            crypto: 1 << 16,
        });
        data = initialBytes(layout, meter);
        writeFileSync(path, data);
        slots = layout.banks.flat().map((slot): SlotListing => ({
            offset: slot.offset,
            length: slot.end - slot.offset,
            identifier: data.slice(slot.idAt, slot.idAt + 32),
            generation: 0n,
        }));
        const [, frozen] = freezeBlobs(
            new StateFile(path, written.prefix.length),
            layout,
            meter,
        );
        manifest = Pin.of(frozen);
    } else {
        data = new Uint8Array([...written.prefix, ...tail]);
        writeFileSync(path, data);
    }
    return {
        ...next,
        release: written.release,
        length: data.length,
        immutableLength: written.prefix.length,
        assets: written.assets,
        slots,
        manifest,
        selectedImage: written.assets.get("initial") as Pin,
    };
}

interface Run {
    result: Handoff;
    extra: Record<string, unknown>;
}

/** Run one job on fresh copies. Return the engine result and the scenario facts. */
function scenario(label: string | null, doc: Json = DOC): Run {
    const [oldCase, newCase] = doc.cases;
    const copies = new URL(`${label ?? "pair"}/`, SCRATCH);
    mkdirSync(copies, { recursive: true });
    for (const c of doc.cases) {
        copyFileSync(
            new URL(`P12/working-state-handoff/${c.input_file}`, CORPUS),
            new URL(c.input_file, copies),
        );
    }
    let old = admission(
        oldCase,
        label === "lost-ledger"
            ? new Unknown()
            : new Ledger(oldCase.encryptions),
        copies,
    );
    let next = admission(newCase, new Ledger(newCase.encryptions), copies);
    const key = heldKey();
    if (hex(key.keyId) !== doc.publisher_key_id) {
        throw new Error("publisher key identifier mismatch");
    }
    const trust: Trust = { key, trusted: new Set([hex(key.keyId)]) };
    const w = doc.source_witness;
    const trusted: Head = {
        instance: unhex(w[0]),
        epoch: BigInt(w[1]),
        generation: BigInt(w[2]),
        manifest: pin(w[3]),
    };
    let head: Head | null = trusted;
    const request = new Request(
        new Uint8Array(32).fill(0x61),
        new Uint8Array(32).fill(0x62),
    );
    let limits: HandoffLimits = DEFAULT_HANDOFF_LIMITS;
    let view: View = {
        hidden: new Set(),
        omitted: new Set(),
        denied: new Set(),
    };
    // Dependent effects that wait on a switch to the candidate. The pair only verifies. The
    // `interrupted` control asks to switch with one effect waiting, while the external witness
    // still holds the source head.
    const effects =
        label === "interrupted" || LISTINGS.includes(label ?? "") ? 1 : 0;
    let successorHead: Head | null = null;
    if (LISTINGS.includes(label ?? "")) {
        successorHead = {
            instance: trusted.instance,
            epoch: next.epoch,
            generation: 0n,
            manifest: next.manifest,
        };
    }
    let mapping: FieldMap[] | null = MAPPING;
    if (REBUILT.includes(label ?? "")) {
        assert.deepEqual(
            SIGNER.publicBytes(),
            key.publicKey,
            "the fixture seed matches the publisher key",
        );
        next = rebuild(
            label as string,
            copies,
            next,
            new Uint8Array(readFileSync(new URL("successor.gts", copies))),
            trust,
        );
    }
    if (label === "listing-source") old = { ...old, slots: damaged(old.slots) };
    else if (label === "listing-successor")
        next = { ...next, slots: damaged(next.slots) };
    let source: Storage = new StateFile(
        new URL("source.gts", copies),
        old.immutableLength,
    );
    const candidate: Storage = new StateFile(
        new URL("successor.gts", copies),
        next.immutableLength,
    );
    if (label === "stale") head = { ...trusted, generation: 15n };
    else if (label === "behind") head = { ...trusted, generation: 13n };
    else if (label === "unwitnessed") head = null;
    else if (label === "hidden" || label === "missing" || label === "denied") {
        const digest = new Set([hex(pin(doc.record).digest)]);
        view = {
            hidden: label === "hidden" ? digest : new Set(),
            omitted: label === "missing" ? digest : new Set(),
            denied: label === "denied" ? digest : new Set(),
        };
    } else if (label === "missing-map") mapping = null;
    else if (label === "bad-bank" || label === "bad-decision") {
        const slot = next.slots[label === "bad-bank" ? 2 : 3];
        const path = new URL("successor.gts", copies);
        const data = new Uint8Array(readFileSync(path));
        data[slot.offset + Math.floor(slot.length / 2)] ^= 1;
        writeFileSync(path, data);
    } else if (label === "barrier") {
        source = new StateFile(
            new URL("source.gts", copies),
            old.immutableLength,
            true,
        );
    } else if (label === "reuse") {
        next = {
            ...next,
            pageKey: new Protection(
                next.pageKey.keyId,
                old.pageKey.secret,
                next.pageKey.ledger,
            ),
        };
    } else if (label === "foreign-key") {
        old = {
            ...old,
            pageKey: new Protection(
                new Uint8Array(32),
                old.pageKey.secret,
                old.pageKey.ledger,
            ),
        };
    } else if (label === "foreign-successor-key") {
        next = {
            ...next,
            pageKey: new Protection(
                new Uint8Array(32),
                next.pageKey.secret,
                next.pageKey.ledger,
            ),
        };
    } else if (label === "no-credit") {
        limits = { ...DEFAULT_HANDOFF_LIMITS, cryptographicOperations: 0 };
    }
    const inputs: HandoffInputs = {
        source,
        candidate,
        old,
        next,
        trust,
        head,
        mapping,
        history: request.history,
        limits,
        view,
        successorHead,
        effects,
    };
    const result = verifyHandoff(inputs);
    let extra: Record<string, unknown> = {};
    if (label === "certified" || label === "clone") {
        // Both scenarios start from the admitted pair of the main path.
        assert.ok(
            result.source === "current" && result.successorAdmitted,
            `${label}: the pair was not admitted`,
        );
    }
    if (label === "certified") {
        const written = attemptWrite(
            source,
            old.length,
            0,
            Uint8Array.of(0xff),
        );
        extra = { write: written.outcome, changed_bytes: written.changedBytes };
    } else if (label === "clone") {
        extra = clone(old, result);
    }
    return { result, extra };
}

/** Create instance B from the admitted frozen image without a migration. */
function clone(
    old: FileAdmission,
    result: Handoff,
    limits: HandoffLimits = DEFAULT_HANDOFF_LIMITS,
): Record<string, unknown> {
    assert.ok(result.frozen !== null, "no frozen image");
    const [image, manifest] = result.frozen;
    const fresh = new Protection(
        new Uint8Array(32).fill(0x77),
        new Uint8Array(32).fill(0x78),
        new Ledger(0),
    );
    const definitionPin = old.assets.get("definition") as Pin;
    const definition: Tree[] = decodeRecord(
        result.sourceAssets.need(definitionPin),
    );
    definition[2] = INSTANCE_B;
    definition[3] = 0n;
    definition[6] = Pin.of(image).record();
    definition[8] = ["private", [2n, fresh.keyId]];
    definition[9] = [1n];
    const assets = result.sourceAssets.clone();
    assets.set(Pin.of(image), image);
    const judged = checkClone(
        encodeCanonical(definition),
        unhex(DOC.instance),
        [definitionPin, Pin.of(manifest)],
        old.pageKey,
        image,
        assets,
        fresh,
        new Work(limits),
    );
    return { clone: judged.verdict, continuation: judged.continues };
}

const UNDECIDED = Symbol("undecided");

/** Every dimension the engine decided. A check that never ran is undecided. */
function observed(
    r: Handoff,
    extra: Record<string, unknown>,
): Record<string, unknown> {
    const decided = <T>(value: T | null): T | typeof UNDECIDED =>
        value === null ? UNDECIDED : value;
    const row: Record<string, unknown> = {
        source: decided(r.source),
        continuation: decided(r.continuation),
        mapping: decided(r.mapping),
        record: decided(r.completeness),
        key_rotation: decided(r.keyRotation),
        initialization: decided(r.initialization),
        successor_freshness: decided(r.successorFreshness),
        selected_bank: r.selectedBank
            ? r.selectedBank.map((n) => Number(n))
            : UNDECIDED,
        working_bytes_written: r.workingBytesWritten,
        guest_invocations: r.guestInvocations,
        source_admitted: r.sourceAdmitted,
        successor_admitted: r.successorAdmitted,
        export: r.export,
        status: r.status,
        key_uses: r.keyUses,
        dependent_effects: r.dependentEffects,
        requested: r.capacity ? r.capacity[1] : UNDECIDED,
        image: r.frozen
            ? hex(r.frozen[0])
            : r.status === "capacity"
              ? null
              : UNDECIDED,
    };
    return { ...row, ...extra };
}

/**
 * Project the engine's observation onto the dimensions the vector names. A named dimension the
 * engine did not decide fails the job, so no observation can be present without its check.
 */
function report(
    label: string | null,
    run: Run,
    doc: Json = DOC,
): Record<string, unknown> {
    const names = Object.keys(
        label === null
            ? doc.result
            : doc.controls.find((c: Json) => c.label === label).result,
    );
    const row = observed(run.result, run.extra);
    const undecided = names.filter(
        (k) => row[k] === undefined || row[k] === UNDECIDED,
    );
    assert.deepEqual(undecided, [], `${label ?? "pair"}: check not decided`);
    return Object.fromEntries(names.map((k) => [k, row[k]]));
}

test("the FX-113 pair reproduces the vector result", () => {
    assert.deepEqual(report(null, scenario(null)), DOC.result);
});

const CONTROLS = new Set<string>([
    ...REBUILT,
    "stale",
    "behind",
    "unwitnessed",
    "hidden",
    "missing",
    "denied",
    "missing-map",
    "bad-bank",
    "bad-decision",
    "barrier",
    "certified",
    "reuse",
    "lost-ledger",
    "no-credit",
    "interrupted",
    "clone",
]);

for (const control of DOC.controls as Json[]) {
    if (!CONTROLS.has(control.label)) continue;
    test(`the control ${control.label} is refused with the vector outcome`, () => {
        assert.deepEqual(
            report(control.label, scenario(control.label)),
            control.result,
        );
    });
}
