// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { READER_REGISTRY_VERSION } from "../src/v2_scope.js";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { DEFAULT_CAPACITY } from "../src/v2_payload.js";
import { readWire } from "../src/v2_segment.js";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { decodeReadResult } from "../src/v2_read_result.js";
import { xwingPublicKey, xwingEncapsulate } from "../src/v2_xwing.js";
import { recipientKeyIdentifier } from "../src/v2_key_input.js";
import { wrapInfo, wrapSegmentKey, unwrapSegmentKey } from "../src/v2_hpke.js";
import {
    deriveSealKeys,
    decodeSealedContent,
    gcmsivDecrypt,
    gcmsivEncrypt,
    openSealed,
    padmeLength,
    parseSealedInner,
    sealPlaintext,
} from "../src/v2_sealed.js";
import { openSealedSegment } from "../src/v2_sealed_segment.js";
import { INNER_SEALED_MEMBERS } from "../src/v2_sealed.js";
import {
    judgeMemberLayout,
    type MemberPassOutcome,
} from "../src/v2_sealed_members.js";
import type { WireFrame } from "../src/v2_segment.js";
import { encodeCanonical } from "../src/browser_wire.js";
import { Segment } from "./v2_state_release_fixture.js";

const P8 = new URL("../../../vectors/v2/P8/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

interface Case {
    label: string;
    input_file?: string;
    read_result?: string;
    read?: {
        sealing_input?: {
            segment_keys: { key_id: string; segment_key: string }[];
            recipient_keys: {
                suite: number;
                recipient_key_id: string;
                seed: string;
            }[];
        };
    };
    [field: string]: unknown;
}

function entryOf(
    directory: URL,
    name: string,
): { name: string; cases: Case[] } {
    return JSON.parse(readFileSync(new URL(`${name}.json`, directory), "utf8"));
}

function caseOf(directory: URL, name: string, label: string): Case {
    const found = entryOf(directory, name).cases.find((c) => c.label === label);
    assert.ok(found, `${name} ${label} is in the corpus`);
    return found;
}

function sealingOf(c: Case) {
    const input = c.read?.sealing_input ?? {
        segment_keys: [],
        recipient_keys: [],
    };
    return {
        segmentKeys: input.segment_keys.map((e) => ({
            keyId: hex(e.key_id),
            segmentKey: hex(e.segment_key),
        })),
        recipientKeys: input.recipient_keys.map((e) => ({
            suite: BigInt(e.suite),
            recipientKeyId: hex(e.recipient_key_id),
            seed: hex(e.seed),
        })),
    };
}

function openFile(name: string, c: Case) {
    const data = Uint8Array.from(
        readFileSync(new URL(c.input_file as string, P8)),
    );
    const wire = readWire(data, DEFAULT_CAPACITY, []);
    const opened = wire.segments.map((segment) =>
        openSealedSegment({
            segment,
            sealing: sealingOf(c),
            budget: new WorkBudget(UINT_MAX, UINT_MAX),
            read: { failedOpenings: new Map() },
            decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
            readerRegistry: READER_REGISTRY_VERSION,
            decodedTotalLimit: DEFAULT_CAPACITY.decodedBytesPerRead,
            innerDecoded: { total: 0n },
        }),
    );
    return { wire, opened, name };
}

test("HMAC-SHA-256 with the 32-byte key of P8 4 gives the recorded known answer", () => {
    const c = entryOf(P8, "p8-hmac-kat").cases[0];
    assert.equal(
        toHex(hmac(sha256, hex(c.key as string), hex(c.message as string))),
        c.hmac_sha256,
    );
});

test("the key schedule of P8 5 derives the recorded K_aead and K_commit for the worked segment key", () => {
    const c = caseOf(P8, "p8-key-schedule", "worked-example-13.1");
    const keys = deriveSealKeys(hex(c.segment_key as string));
    assert.equal(toHex(keys.aead), c.k_aead);
    assert.equal(toHex(keys.commit), c.k_commit);
});

test("the HKDF-SHA-256 of the key schedule matches the RFC 5869 cases of the corpus", () => {
    for (const c of entryOf(P8, "p8-key-schedule").cases.filter(
        (x) => x.okm !== undefined,
    )) {
        const prk = extract(
            sha256,
            hex(c.ikm as string),
            hex(c.salt as string),
        );
        assert.equal(toHex(prk), c.prk, c.label);
        const okm = expand(
            sha256,
            prk,
            hex(c.info as string),
            c.length as number,
        );
        assert.equal(toHex(okm), c.okm, c.label);
    }
});

test("AES-256-GCM-SIV matches the 24 known answers of RFC 8452 that P8 2 cites", () => {
    const cases = entryOf(P8, "p8-aead-kat").cases;
    assert.equal(cases.length, 24);
    for (const c of cases) {
        const key = hex(c.key as string);
        const nonce = hex(c.nonce as string);
        const aad = hex(c.aad as string);
        const plaintext = hex(c.plaintext as string);
        const sealed = gcmsivEncrypt(key, nonce, aad, plaintext);
        assert.equal(toHex(sealed), c.result, c.label);
        assert.deepEqual(
            gcmsivDecrypt(key, nonce, aad, sealed),
            plaintext,
            c.label,
        );
    }
});

test("the wrap of P8 9.2 gives the recorded X-Wing key, encapsulation, wrapped key and unwrapped key", () => {
    const c = caseOf(P8, "p8-wrap-kat", "");
    const r = c.result as Record<string, string>;
    const seed = hex(c.read?.sealing_input?.recipient_keys[0].seed as string);
    const eseed = Uint8Array.from({ length: 64 }, (_, i) => 0x80 + i);
    const publicKey = xwingPublicKey(seed);
    assert.equal(toHex(publicKey), r.pk);
    const recipientKeyId = recipientKeyIdentifier(1n, publicKey);
    assert.equal(toHex(recipientKeyId), r.recipient_key_id);
    const header = readWire(
        Uint8Array.from(readFileSync(new URL(c.input_file as string, P8))),
        DEFAULT_CAPACITY,
        [],
    ).segments[0].opener;
    assert.equal(header.kind, "header");
    if (header.kind !== "header" || header.identifier === undefined) return;
    const targetKeyId = Uint8Array.from({ length: 32 }, () => 0x11);
    const info = wrapInfo(header.identifier, 1n, recipientKeyId, targetKeyId);
    assert.equal(toHex(info), r.info);
    assert.equal(
        toHex(xwingEncapsulate(publicKey, eseed).sharedSecret),
        r.shared_secret,
    );
    const segmentKey = Uint8Array.from({ length: 32 }, (_, i) => i);
    const wrapped = wrapSegmentKey(publicKey, eseed, info, segmentKey);
    assert.equal(toHex(wrapped.encapsulation), r.encapsulation);
    assert.equal(toHex(wrapped.wrapped), r.wrapped);
    assert.equal(toHex(segmentKey), r.unwrapped_sk);
    assert.deepEqual(
        unwrapSegmentKey(seed, wrapped.encapsulation, wrapped.wrapped, info),
        segmentKey,
    );
});

test("an unwrap whose tag does not verify is refused, not thrown (P8 9.2, 9.4)", () => {
    const c = caseOf(P8, "p8-wrap-kat", "");
    const seed = hex(c.read?.sealing_input?.recipient_keys[0].seed as string);
    const r = c.result as Record<string, string>;
    const wrapped = hex(r.wrapped).slice();
    wrapped[0] ^= 1;
    const info = hex(r.info);
    assert.equal(
        unwrapSegmentKey(seed, hex(r.encapsulation), wrapped, info),
        undefined,
    );
});

test("the 13.4 sealed frame opens under the segment key and reseals to its recorded bytes", () => {
    const c = caseOf(P8, "p8-seal-kat", "");
    const { wire, opened } = openFile("p8-seal-kat", c);
    const segment = wire.segments[0];
    assert.equal(segment.opener.kind, "header");
    if (
        segment.opener.kind !== "header" ||
        segment.opener.identifier === undefined
    )
        return;
    const header = segment.opener.identifier;
    assert.deepEqual(
        opened[0].frames.map((o) => o.fold),
        [{ state: "folded" }, { state: "folded" }],
    );
    assert.deepEqual(
        opened[0].frames.map((o) => o.inner?.innerType),
        [9n, 10n],
    );
    const frame = segment.frames.find((f) => f.position === 2);
    assert.ok(frame && "frame" in frame.envelope);
    if (!frame || !("frame" in frame.envelope)) return;
    const content = decodeSealedContent(frame.envelope.frame.content);
    assert.equal(content.tag, "ok");
    if (content.tag !== "ok") return;
    const segmentKey = hex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    );
    const keyId = hex("11".repeat(32));
    const context = new TextEncoder().encode("file-1");
    const outcome = openSealed({
        segmentKey,
        headerIdentifier: header,
        keyId,
        context,
        content: content.content,
        ciphertext: frame.envelope.frame.storedPayload,
    });
    assert.equal(outcome.tag, "opened");
    if (outcome.tag !== "opened") return;
    const resealed = sealPlaintext({
        segmentKey,
        headerIdentifier: header,
        keyId,
        context,
        keyIndex: content.content.keyIndex,
        ordinal: content.content.ordinal,
        plaintext: outcome.plaintext,
    });
    assert.equal(toHex(resealed.content.sv), toHex(content.content.sv));
    assert.equal(
        toHex(resealed.ciphertext),
        toHex(frame.envelope.frame.storedPayload),
    );
});

test("a keyless reader of the 13.4 file reports one segment_key_not_held with count 2 and no fold", () => {
    const c = caseOf(P8, "p8-seal-kat-keyless", "");
    const { opened } = openFile("p8-seal-kat-keyless", c);
    assert.deepEqual(opened[0].findings, [
        { code: "segment_key_not_held", position: 2, count: 2n },
    ]);
    assert.equal(opened[0].unopened, 2);
});

test("a ciphertext that the cipher accepts under a wrong commitment is seal_failed with commitment", () => {
    const c = entryOf(P8, "p8-committing-ciphertext").cases[0];
    const { opened } = openFile("p8-committing-ciphertext", c);
    assert.deepEqual(opened[0].findings, [
        {
            code: "seal_failed",
            reason: "commitment",
            position: 2,
            offset: opened[0].findings[0].offset,
            length: opened[0].findings[0].length,
        },
    ]);
    assert.deepEqual(opened[0].frames[0].fold, {
        state: "opaque",
        reason: "damaged",
    });
});

test("a changed byte 0 of the synthetic value is seal_failed with aead, and the frame is damaged", () => {
    const c = entryOf(P8, "p8-16.5-mutations").cases[0];
    const { opened } = openFile("p8-16.5-mutations", c);
    assert.equal(opened[0].findings[0].code, "seal_failed");
    assert.equal(opened[0].findings[0].reason, "aead");
    assert.deepEqual(opened[0].frames[0].payload, "damaged");
});

test("two keys that unwrap to different segment keys give key_conflict and open nothing", () => {
    const c = caseOf(P8, "p8-recipient-conflict", "both");
    const { opened } = openFile("p8-recipient-conflict", c);
    assert.ok(opened[0].findings.some((f) => f.code === "key_conflict"));
    assert.ok(opened[0].frames.every((o) => o.fold.state === "opaque"));
});

test("the recorded read results of the sealed corpus cases match the opener's outcomes", () => {
    const names = [
        "p8-seal-kat",
        "p8-wrap-kat",
        "p8-seal-scope",
        "p8-sealed-pack",
        "p8-sealed-storage",
        "p8-recipient-conflict",
    ];
    for (const name of names) {
        for (const c of entryOf(P8, name).cases) {
            if (!c.read_result || !c.input_file) continue;
            const recorded = decodeReadResult(hex(c.read_result));
            if (recorded.file.tag !== "second_generation") continue;
            const { opened } = openFile(name, c);
            const sealedFolds = recorded.file.segments.flatMap((s) =>
                s.frames
                    .filter((f) => f.frameType === 18n)
                    .map((f) => [Number(f.position), f.fold]),
            );
            const ours = opened.flatMap((seg) =>
                seg.frames.map((o) => [o.position, o.fold]),
            );
            assert.deepEqual(ours, sealedFolds, `${name} ${c.label}`);
        }
    }
});

test("the sealed member index of P8 8.3 gives the recorded layout and claim findings", () => {
    const names = [
        "p8-members",
        "p8-members-order",
        "p8-members-first-below-boundary",
        "p8-members-first-names-neighbour",
        "p8-members-layout-empty",
        "p8-members-layout-misplaced",
        "p8-members-layout-missing-small",
    ];
    const judged = (code: string, reason: string | undefined): boolean =>
        (code === "index_claim_failed" && reason === "sealed_members") ||
        (code === "malformed_value" && reason === "unordered_or_repeated");
    for (const name of names) {
        for (const c of entryOf(P8, name).cases) {
            if (!c.read_result || !c.input_file) continue;
            const recorded = decodeReadResult(hex(c.read_result));
            if (recorded.file.tag !== "second_generation") continue;
            const { opened } = openFile(name, c);
            const expected = recorded.file.segments
                .flatMap((s) => [
                    ...s.findings,
                    ...s.frames.flatMap((f) => f.findings),
                ])
                .filter((x) => judged(x.code, x.reason))
                .map((x) => `${x.position}:${x.code}:${x.reason}`)
                .sort();
            const ours = opened
                .flatMap((seg) => seg.findings)
                .filter((x) => judged(x.code, x.reason))
                .map((x) => `${x.position}:${x.code}:${x.reason}`)
                .sort();
            assert.deepEqual(ours, expected, `${name} ${c.label}`);
        }
    }
});

const PARTIAL = new URL(
    "../../../vectors/v2/proposals/sealed-member-partial-reads/",
    import.meta.url,
);

interface TraceFrame {
    o: number;
    outer: string;
    transparent?: boolean;
    key?: string | null;
    inner?: string;
    counted?: boolean;
    members?: number;
    first?: number;
    count_ok?: boolean;
    order_ok?: boolean;
    opener?: boolean;
    unidentified?: boolean;
}

test("the member layout admits and breaks the frames of the partial-read traces (P8-62)", () => {
    const traces = JSON.parse(
        readFileSync(new URL("cases.json", PARTIAL), "utf8"),
    ) as {
        cases: {
            name: string;
            frames: TraceFrame[];
            expect: { admitted: number[]; findings: { ordinal: number }[] };
        }[];
    };
    // An unresolved frame with no identifier is no candidate and admits no index (P8-62).
    const unidentified = {
        name: "frame-with-no-identifier-before-an-index",
        frames: [
            { o: 1, outer: "sealed", key: "K", inner: "pack", members: 1 },
            { o: 2, outer: "sealed", key: "K", inner: "unresolved" },
            {
                o: 2,
                outer: "sealed",
                key: "K",
                inner: "sealed_members",
                first: 0,
                count_ok: true,
                order_ok: true,
            },
        ].map((f, i): TraceFrame => ({
            ...f,
            counted: true,
            unidentified: i === 1,
        })),
        expect: { admitted: [], findings: [{ ordinal: 2 }] },
    };
    for (const c of [...traces.cases, unidentified]) {
        // A trace across two segments is judged by the reader, not by one pass.
        if (c.frames.some((f) => f.opener)) continue;
        const frames: WireFrame[] = [];
        const outcomes = new Map<number, MemberPassOutcome>();
        const keys = new Map<number, bigint | undefined>();
        const ordinals = new Map<number, number>();
        const add = (
            frameType: bigint,
            transparent: boolean,
            ordinal: number,
            unidentified = false,
        ): number => {
            const position = frames.length;
            frames.push({
                position,
                frameType,
                transparent,
                link: {
                    effectiveIdentifier: unidentified
                        ? undefined
                        : new Uint8Array(32),
                },
            } as unknown as WireFrame);
            ordinals.set(position, ordinal);
            return position;
        };
        add(17n, false, 0);
        for (const f of c.frames) {
            const sealed = f.outer === "sealed";
            const position = add(
                sealed ? 18n : 99n,
                f.transparent === true,
                f.o,
                f.unidentified,
            );
            if (!sealed) continue;
            keys.set(
                position,
                f.key === null ? undefined : BigInt(f.key === "K2" ? 1 : 0),
            );
            const resolved =
                f.inner !== "unresolved" && f.inner !== "unattributed";
            outcomes.set(position, {
                resolved,
                innerType:
                    f.inner === "pack"
                        ? 9n
                        : f.inner === "sealed_members"
                          ? INNER_SEALED_MEMBERS
                          : 1n,
                packMembers:
                    f.inner === "pack" && f.counted
                        ? new Array(f.members).fill({
                              kind: 1n,
                              digest: new Uint8Array(32),
                          })
                        : undefined,
                memberIndex:
                    f.inner === "sealed_members" && f.count_ok && f.order_ok
                        ? { first: BigInt(f.first ?? 0), entries: [] }
                        : undefined,
            });
        }
        const { broken } = judgeMemberLayout({
            frames,
            outcomes,
            keyIndexOf: (frame) => keys.get(frame.position),
            spanOf: (position) => ({ offset: position, length: 1 }),
            forward: true,
        });
        // A count or order mismatch is refused by P8-43, before the layout.
        const local = c.frames
            .filter((f) => f.count_ok === false || f.order_ok === false)
            .map((f) => f.o);
        assert.deepEqual(
            broken.map((position) => ordinals.get(position)),
            c.expect.findings
                .map((f) => f.ordinal)
                .filter((o) => !local.includes(o)),
            c.name,
        );
    }
});

interface Expected {
    opening: { reason: string; position: number }[];
    index: { reason: string; position: number }[];
    claims: { position: number }[];
}

test("a forward read of the partial-read inputs gives the layout findings and no member claim (P7 R19)", () => {
    const physical = new URL("physical/", PARTIAL);
    const { cases, sealing_input } = JSON.parse(
        readFileSync(new URL("cases.json", physical), "utf8"),
    ) as {
        sealing_input: NonNullable<Case["read"]>["sealing_input"];
        cases: {
            name: string;
            input: { file?: string };
            // A case over two segments gives one expectation for each of them.
            expect: Expected | { segments: Expected[] };
        }[];
    };
    for (const c of cases) {
        if (c.input.file === undefined) continue;
        const parts = "segments" in c.expect ? c.expect.segments : [c.expect];
        const data = Uint8Array.from(
            readFileSync(new URL(c.input.file, physical)),
        );
        for (const forward of [false, true]) {
            const findings = readWire(
                data,
                DEFAULT_CAPACITY,
                [],
            ).segments.flatMap(
                (segment) =>
                    openSealedSegment({
                        segment,
                        sealing: sealingOf({
                            label: c.name,
                            read: {
                                sealing_input: {
                                    recipient_keys: [],
                                    ...sealing_input,
                                },
                            },
                        } as Case),
                        budget: new WorkBudget(UINT_MAX, UINT_MAX),
                        read: { failedOpenings: new Map() },
                        decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
                        readerRegistry: READER_REGISTRY_VERSION,
                        decodedTotalLimit: DEFAULT_CAPACITY.decodedBytesPerRead,
                        innerDecoded: { total: 0n },
                        forward,
                    }).findings,
            );
            const positions = (code: string, reason: string): number[] =>
                findings
                    .filter((x) => x.code === code && x.reason === reason)
                    .map((x) => x.position ?? -1)
                    .sort((a, b) => a - b);
            const label = `${c.name} forward=${forward}`;
            assert.deepEqual(
                positions("malformed_value", "unordered_or_repeated"),
                // A `keys` frame out of place is a finding of the opening procedure (P8-61).
                parts
                    .flatMap((e) => [...e.opening, ...e.index])
                    .filter((f) => f.reason === "unordered_or_repeated")
                    .map((f) => f.position)
                    .sort((a, b) => a - b),
                label,
            );
            assert.deepEqual(
                positions("index_claim_failed", "sealed_members"),
                forward
                    ? []
                    : parts.flatMap((e) => e.claims.map((f) => f.position)),
                label,
            );
        }
    }
});

test("padme of P8 6.5 gives the values of its examples and of the table of 13.6", () => {
    assert.equal(padmeLength(82), 88);
    assert.equal(padmeLength(100), 104);
    assert.equal(padmeLength(129), 144);
    assert.equal(padmeLength(1000), 1024);
    assert.equal(padmeLength(1025), 1088);
    assert.equal(padmeLength(89), 96);
    assert.equal(padmeLength(44), 44);
    assert.equal(padmeLength(1 << 27), 1 << 27);
});

test("P8 step 8 checks the segment registry and snapshot storage before decoding", () => {
    // [type, [], 0, digest, storage, h''] with Padmé padding.
    function inner(type: number, storage: string) {
        const raw = hex(
            `86${type.toString(16).padStart(2, "0")}80005820${"00".repeat(32)}${storage}40`,
        );
        const padded = new Uint8Array(padmeLength(raw.length));
        padded.set(raw);
        return padded;
    }
    const forbidden = { tag: "malformed", reason: "forbidden_combination" };
    const snapshot = inner(11, "8101");
    assert.deepEqual(parseSealedInner(snapshot, 2n), forbidden);
    assert.equal(parseSealedInner(snapshot, 3n).tag, "record");
    assert.deepEqual(parseSealedInner(inner(11, "820201"), 3n), forbidden);
    assert.deepEqual(parseSealedInner(inner(11, "820300"), 3n), forbidden);
    const future = inner(12, "8101");
    assert.deepEqual(parseSealedInner(future, 3n), {
        tag: "malformed",
        reason: "unregistered_value",
    });
    assert.equal(parseSealedInner(future, 4n).tag, "unknown");
    // A tag or a codec that the reader does not hold waits for step 9 in a newer segment only,
    // codec 0 never does, and a compressed record has a decoded length (P8-32, P8-33).
    const unregistered = { tag: "malformed", reason: "unregistered_value" };
    assert.equal(parseSealedInner(inner(11, "820405"), 4n).tag, "record");
    assert.deepEqual(parseSealedInner(inner(11, "820405"), 3n), unregistered);
    assert.deepEqual(parseSealedInner(inner(11, "820200"), 4n), unregistered);
    assert.deepEqual(parseSealedInner(inner(11, "820202"), 3n), unregistered);
    assert.deepEqual(parseSealedInner(inner(12, "820201"), 4n), forbidden);
    // The record is a root of its own: the content of an unknown type is admitted with its
    // deepest item at depth 1024 and refused at 1025 (P8 7.2, DEPTH).
    for (const [arrays, tag] of [
        [1022, "unknown"],
        [1023, "too_deep"],
    ] as const) {
        const raw = hex(
            `860c${"81".repeat(arrays)}00005820${"00".repeat(32)}810140`,
        );
        const padded = new Uint8Array(padmeLength(raw.length));
        padded.set(raw);
        assert.equal(parseSealedInner(padded, 4n).tag, tag, `${arrays}`);
    }
});

// The decoded inner payload is a root of its own too.
test("a sealed payload past the nesting limit is refused and the fold goes on", () => {
    const key = {
        keyId: new Uint8Array(32).fill(1),
        segmentKey: new Uint8Array(32).fill(2),
    };
    const context = new Uint8Array(16);
    // A violation that stands before the refused item replaces the refusal.
    for (const [body, arrays, outcome] of [
        ["", 1022, ["folded", []]],
        ["", 1023, ["opaque", ["nesting_depth"]]],
        ["82a0", 1023, ["opaque", ["wrong_type"]]],
    ] as const) {
        const segment = new Segment(key, context, 3n);
        segment.put(
            17n,
            [1n, 0n],
            encodeCanonical([[[key.keyId, 1n, context]], []]),
        );
        // A snapshot body `[role, item]`; the arrays wrap the one value of `item`.
        segment.seal(11n, [], hex(`8201${body}${"81".repeat(arrays)}00`));
        const wire = readWire(segment.data, DEFAULT_CAPACITY, []);
        const opened = openSealedSegment({
            segment: wire.segments[0],
            sealing: { segmentKeys: [key], recipientKeys: [] },
            budget: new WorkBudget(UINT_MAX, UINT_MAX),
            read: { failedOpenings: new Map() },
            decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
            readerRegistry: READER_REGISTRY_VERSION,
            decodedTotalLimit: DEFAULT_CAPACITY.decodedBytesPerRead,
            innerDecoded: { total: 0n },
        });
        assert.deepEqual(
            [
                opened.frames[0].fold.state,
                opened.findings.map((finding) => finding.reason),
            ],
            outcome,
            `${arrays}`,
        );
    }
});

// The stop is found in item order with the expected `id_base`, which the opened `terms` frames
// move too (P1 3.3, P3 1.4). A frame with another `id_base` is malformed and stops nothing.
test("a later value after an opened terms frame stops the sealed frames after it", () => {
    const key = {
        keyId: new Uint8Array(32).fill(1),
        segmentKey: new Uint8Array(32).fill(2),
    };
    const context = new Uint8Array(16);
    const terms = encodeCanonical([
        [[1n, [0n], [1n], new TextEncoder().encode("a")]],
        [],
    ]);
    for (const [base, fold] of [
        [1n, "opaque"],
        [0n, "folded"],
    ] as const) {
        const segment = new Segment(key, context, 4n);
        segment.put(
            17n,
            [1n, 0n],
            encodeCanonical([[[key.keyId, 1n, context]], []]),
        );
        segment.seal(1n, [0n, [[1n, 1n]], 2n, 1n], terms);
        // The order 9 is a value of a later version.
        segment.put(1n, [base, [[1n, 1n]], 9n, 1n], terms);
        segment.seal(1n, [1n, [[1n, 1n]], 2n, 1n], terms);
        const wire = readWire(segment.data, DEFAULT_CAPACITY, []);
        const opened = openSealedSegment({
            segment: wire.segments[0],
            sealing: { segmentKeys: [key], recipientKeys: [] },
            budget: new WorkBudget(UINT_MAX, UINT_MAX),
            read: { failedOpenings: new Map() },
            decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
            readerRegistry: READER_REGISTRY_VERSION,
            decodedTotalLimit: DEFAULT_CAPACITY.decodedBytesPerRead,
            innerDecoded: { total: 0n },
        });
        assert.deepEqual(
            opened.frames.map((one) => one.fold.state),
            ["folded", fold],
            `id_base ${base}`,
        );
    }
});

// An inner frame exists once steps 8 and 9 have passed, so its runs reserve (P8 6.7, P3 2.1).
test("a sealed terms frame refused for depth still reserves its ids", () => {
    const key = {
        keyId: new Uint8Array(32).fill(1),
        segmentKey: new Uint8Array(32).fill(2),
    };
    const context = new Uint8Array(16);
    const segment = new Segment(key, context, 4n);
    segment.put(
        17n,
        [1n, 0n],
        encodeCanonical([[[key.keyId, 1n, context]], []]),
    );
    // A block of a term kind that only a newer registry holds, with a value past the limit.
    segment.seal(
        1n,
        [0n, [[9n, 1n]], 2n, 1n],
        hex(`82818209${"81".repeat(1022)}8080`),
    );
    const wire = readWire(segment.data, DEFAULT_CAPACITY, []);
    const opened = openSealedSegment({
        segment: wire.segments[0],
        sealing: { segmentKeys: [key], recipientKeys: [] },
        budget: new WorkBudget(UINT_MAX, UINT_MAX),
        read: { failedOpenings: new Map() },
        decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
        readerRegistry: READER_REGISTRY_VERSION,
        decodedTotalLimit: DEFAULT_CAPACITY.decodedBytesPerRead,
        innerDecoded: { total: 0n },
    });
    assert.equal(opened.frames[0].fold.state, "opaque");
    assert.ok(opened.frames[0].reserves !== undefined);
});
