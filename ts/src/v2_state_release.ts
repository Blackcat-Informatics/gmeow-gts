// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Admission of an immutable release prefix and resolution of its named assets (P12 section 10,
//! step 2): the release is read as one sealed segment under the supplied segment key, and each
//! asset is the blob member that its `urn:handoff:` name is bound to.

import { READER_REGISTRY_VERSION } from "./v2_scope.js";
import { UINT_MAX, WorkBudget, BudgetExhausted } from "./v2_budget.js";
import { Dictionary, decodeTermsRecord } from "./v2_content.js";
import { scheduleKeyInput, type SegmentKeyEntry } from "./v2_key_input.js";
import { utf8Bytes } from "./v2_labelling.js";
import { DEFAULT_CAPACITY, type ReadCapacity } from "./v2_payload.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import { openSealedSegment, type InnerFrame } from "./v2_sealed_segment.js";
import { readWireStructure, verifyWireSignatures } from "./v2_segment.js";
import type { HeldKey } from "./v2_signature.js";
import {
    Assets,
    equalBytes,
    fields,
    hexOf,
    InvalidState,
    number,
    octets,
    decodeRecord,
    Pin,
    require,
    StateCapacity,
    unitDigest,
} from "./v2_state_image.js";
import type { Protection } from "./v2_state_slots.js";
import type { ReleaseRead } from "./v2_state_recovery.js";
import type { Work } from "./v2_state_work.js";

/** The registry version that the verifier declares for a release read. */
const REGISTRY = 3n;
const KEYS = 17n;
const SEALED = 18n;
const COMMIT = 14n;
const CLOSING = [15n, 21n];
/** The frame types of the inner records that a release carries. */
const TERMS = 1n;
const BINDINGS = 6n;
const MEMBERS = 10n;
const PACK = 13n;
const BLOB = 9;

/** Where each slot of a working file lies, and the identifier and generation it holds. */
export interface SlotListing {
    offset: number;
    length: number;
    identifier: Uint8Array;
    generation: bigint;
}

/** Independently admitted facts about one working file. */
export interface FileAdmission {
    release: Uint8Array;
    length: number;
    immutableLength: number;
    segmentKey: SegmentKeyEntry;
    pageKey: Protection;
    epoch: bigint;
    generation: bigint;
    predecessor: [Pin, Pin];
    assets: ReadonlyMap<string, Pin>;
    slots: SlotListing[];
    terminalCommit: Uint8Array;
    selectedImage: Pin;
    manifest: Pin;
    /** Each key of `assets` names its member by this prefix, as an IRI. */
    namespace: string;
}

/** The publisher's P6 key and the key identifiers trusted for both releases. */
export interface Trust {
    key: HeldKey;
    trusted: ReadonlySet<string>;
}

/** What the authorized caller can see or fetch, by P4 name digest in hexadecimal. */
export interface View {
    hidden: ReadonlySet<string>;
    omitted: ReadonlySet<string>;
    denied: ReadonlySet<string>;
}

export const OPEN_VIEW: View = {
    hidden: new Set(),
    omitted: new Set(),
    denied: new Set(),
};

/** The outcome of reading the assets of a release. */
export type Completeness = "verified" | "opaque" | "unavailable" | "incomplete";

/** An admitted release: its read, the assets its names resolve to and their completeness. */
export interface Release {
    read: ReleaseRead;
    assets: Assets;
    completeness: Completeness;
}

type Names = Map<string, Set<string>>;
type Members = Map<string, Uint8Array>;

/** The IRI of each term of a binding and the digest of the blob that it binds, when both exist. */
function bindingRows(
    payload: Uint8Array,
): [bigint | null, Uint8Array | null][] {
    const rows: [bigint | null, Uint8Array | null][] = [];
    for (const entry of decodeRecord(payload)) {
        const [leaf, referent] = fields(entry, 2);
        if (!Array.isArray(leaf)) throw new InvalidState("binding leaf");
        let term: bigint | null = null;
        if (leaf.length === 2 && number(leaf[0]) === 1n) term = number(leaf[1]);
        if (!Array.isArray(referent))
            throw new InvalidState("binding referent");
        let blob: Uint8Array | null = null;
        if (referent.length === 2 && number(referent[0]) === 1n) {
            const [algorithm, digest] = fields(referent[1], 2);
            if (number(algorithm) === 1n) blob = octets(digest);
        }
        rows.push([term, blob]);
    }
    return rows;
}

/** The IRIs bound to blobs, and the blob members declared before the commit at `commit`. */
function resolve(
    folded: [number, InnerFrame][],
    commit: number,
    work: Work,
): [Names, Members] {
    const dictionary = new Dictionary();
    const formed = { kept: 0n, limit: UINT_MAX };
    const names: Names = new Map();
    const members: Members = new Map();
    for (const [position, inner] of folded) {
        switch (inner.frameType) {
            case TERMS:
                try {
                    decodeTermsRecord(
                        inner.content,
                        inner.decoded,
                        dictionary,
                        formed,
                    );
                } catch (error) {
                    if (
                        error instanceof RangeError ||
                        error instanceof RdfProjectionError
                    ) {
                        throw new InvalidState("terms frame");
                    }
                    throw error;
                }
                break;
            case BINDINGS:
                for (const [term, blob] of bindingRows(inner.decoded)) {
                    work.debit("references", 1);
                    if (term === null || blob === null) continue;
                    const definition = dictionary.definitions[Number(term)];
                    if (definition?.kind !== "iri") continue;
                    const set = names.get(definition.text) ?? new Set<string>();
                    set.add(hexOf(blob));
                    names.set(definition.text, set);
                }
                break;
            case PACK: {
                let pack;
                try {
                    pack = decodePack(inner.content, inner.decoded);
                } catch (error) {
                    if (error instanceof RdfProjectionError) {
                        throw new InvalidState("pack frame");
                    }
                    throw error;
                }
                if (position >= commit) break;
                for (const [index, { record }] of pack.members.entries()) {
                    if (record.kind === BLOB) {
                        members.set(record.digest, pack.bodies[index].slice());
                    }
                }
                break;
            }
            case MEMBERS:
                break;
            default:
                throw new InvalidState("unsupported release content");
        }
    }
    return [names, members];
}

/** Bind each asset of `admission` to its blob member and judge the completeness of the set. */
function bindAssets(
    admission: FileAdmission,
    view: View,
    work: Work,
    names: Names,
    members: Members,
): [Assets, Completeness] {
    const assets = new Assets();
    const blocked = new Set<Completeness>();
    for (const [suffix, pin] of admission.assets) {
        work.debit("references", 1);
        const digest = hexOf(pin.digest);
        const bound = names.get(utf8Bytes(admission.namespace + suffix));
        if (view.hidden.has(digest)) {
            blocked.add("opaque");
        } else if (view.denied.has(digest)) {
            blocked.add("unavailable");
        } else if (
            view.omitted.has(digest) ||
            bound === undefined ||
            bound.size === 0
        ) {
            blocked.add("incomplete");
        } else if (
            bound.size !== 1 ||
            !bound.has(digest) ||
            !members.has(digest)
        ) {
            throw new InvalidState(`asset ${suffix}`);
        } else {
            const body = members.get(digest) as Uint8Array;
            work.debit("decodedBytes", body.length);
            work.meter.debit({ hashed: body.length, crypto: 1 });
            require(
                body.length === pin.size &&
                    equalBytes(unitDigest(body), pin.digest),
            );
            assets.set(pin, body);
        }
    }
    const order: Completeness[] = ["opaque", "unavailable", "incomplete"];
    return [assets, order.find((cause) => blocked.has(cause)) ?? "verified"];
}

/**
 * Read the immutable prefix and resolve every required asset by its IRI.
 *
 * The read declares registry version 3. It requires one segment of linked, verified frames with
 * no finding, a complete sealed view, a last valid commit whose identifier is the admitted
 * release, and a valid signature of a trusted key that authenticates that commit. An asset that
 * the `view` hides, omits or denies is reported by its cause in the completeness, in the order
 * opaque, unavailable, incomplete.
 *
 * @throws InvalidState when the release or a required asset is not as the admission states.
 * @throws StateCapacity when a charge or the read capacity refuses.
 */
export function admitRelease(
    raw: Uint8Array,
    admission: FileAdmission,
    trust: Trust,
    view: View,
    work: Work,
    capacity: ReadCapacity = DEFAULT_CAPACITY,
): Release {
    require(raw.length >= admission.immutableLength);
    const prefix = raw.subarray(0, admission.immutableLength);
    work.debit("inputBytes", prefix.length);
    const budget = new WorkBudget(UINT_MAX, UINT_MAX);
    const schedule = scheduleKeyInput(
        {
            trustedKeys: [...trust.trusted].map((id) => Buffer.from(id, "hex")),
            heldKeys: [trust.key],
            sealingInput: {
                segmentKeys: [admission.segmentKey],
                recipientKeys: [],
            },
        },
        budget,
    );
    if (schedule.tag !== "validated") throw new InvalidState("sealing input");
    try {
        const wire = readWireStructure(
            prefix,
            capacity,
            REGISTRY,
            schedule.verifier,
        );
        verifyWireSignatures(
            wire,
            prefix,
            capacity,
            REGISTRY,
            schedule.verifier,
        );
        require(wire.stop === undefined && wire.prefixFailure === undefined);
        require(wire.resyncRefusal === undefined && wire.segments.length === 1);
        const segment = wire.segments[0];
        require(segment.opener.kind === "header");
        require(
            segment.endOffset === prefix.length &&
                segment.framingFailure === undefined,
        );
        require(
            segment.resyncRefusal === undefined &&
                segment.resumptions.length === 0,
        );
        require(
            segment.closing.length === 0 && segment.parityFindings.length === 0,
        );
        require(
            segment.parityRefusal === undefined && segment.anchor === undefined,
        );
        require(
            segment.indexes.every(
                (index) =>
                    index.outcome.kind === "checked" &&
                    !Object.values(index.outcome.claims).includes(false),
            ),
        );
        const commits = segment.commits;
        require(commits !== undefined && "checks" in commits);
        require(commits.checks.every((check) => check.valid));
        const opened = openSealedSegment({
            segment,
            sealing: schedule,
            budget,
            read: { failedOpenings: new Map() },
            decodedLimit: capacity.decodedBytesPerFrame,
            readerRegistry: READER_REGISTRY_VERSION,
            decodedTotalLimit: capacity.decodedBytesPerRead,
            innerDecoded: { total: 0n },
        });
        if (opened.findings.length > 0 || opened.unopened > 0) {
            throw new InvalidState("incomplete sealed view");
        }
        const position = commits.lastValidPosition;
        if (position === undefined) throw new InvalidState("missing commit");
        const folded: [number, InnerFrame][] = [];
        let tailIndexesOnly = true;
        for (const frame of segment.frames) {
            require("frame" in frame.envelope, "frame envelope");
            require(frame.link.state === "linked");
            require(
                frame.payload.state.kind === "verified" &&
                    frame.typedFailure === undefined,
            );
            const type = frame.frameType;
            if (
                frame.position > position &&
                !CLOSING.includes(type as bigint)
            ) {
                tailIndexesOnly = false;
            }
            if (type === KEYS) {
                const keys = opened.keys.find(
                    (k) => k.position === frame.position,
                );
                if (!keys?.applied)
                    throw new InvalidState("incomplete sealed view");
            } else if (type === SEALED) {
                const outcome = opened.frames.find(
                    (f) => f.position === frame.position,
                );
                if (
                    outcome?.fold.state !== "folded" ||
                    outcome.inner === undefined
                ) {
                    throw new InvalidState("incomplete sealed view");
                }
                folded.push([frame.position, outcome.inner]);
            } else if (type !== COMMIT && !CLOSING.includes(type as bigint)) {
                throw new InvalidState("unsupported release content");
            }
        }
        const commit = segment.frames.find(
            (frame) => frame.position === position,
        );
        if (
            commit === undefined ||
            commit.link.effectiveIdentifier === undefined ||
            !equalBytes(commit.link.effectiveIdentifier, admission.release)
        ) {
            throw new InvalidState("release mismatch");
        }
        require(commit.signatures.some(
            (signature) =>
                signature.status === "valid" &&
                trust.trusted.has(hexOf(signature.keyId)) &&
                signature.authenticated,
        ), "unauthenticated release");
        const [names, members] = resolve(folded, position, work);
        const [assets, completeness] = bindAssets(
            admission,
            view,
            work,
            names,
            members,
        );
        return { read: { tailIndexesOnly }, assets, completeness };
    } catch (error) {
        if (error instanceof BudgetExhausted) {
            throw new StateCapacity("release capacity", 0);
        }
        throw error;
    }
}
