// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { DEFAULT_CAPACITY } from "../src/v2_payload.js";
import { readWire } from "../src/v2_segment.js";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { encodeReadStopped, decodeReadResult } from "../src/v2_read_result.js";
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
    sealPlaintext,
} from "../src/v2_sealed.js";
import { openSealedSegment } from "../src/v2_sealed_segment.js";
import { walkSealedCryptographic } from "../src/v2_sealed_walk.js";
import type { CallerKeyInput } from "../src/v2_key_input.js";

const P8 = new URL("../../../vectors/v2/P8/", import.meta.url);
const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);
const hex = (value: string): Uint8Array =>
    Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (bytes: Uint8Array): string =>
    Buffer.from(bytes).toString("hex");

interface Case {
    label: string;
    input_file?: string;
    read_result?: string;
    read?: {
        sealing_input?: {
            segment_keys: { key_id: string; segment_key: string }[];
            recipient_keys: { suite: number; recipient_key_id: string; seed: string }[];
        };
    };
    [field: string]: unknown;
}

function entryOf(directory: URL, name: string): { name: string; cases: Case[] } {
    return JSON.parse(readFileSync(new URL(`${name}.json`, directory), "utf8"));
}

function caseOf(directory: URL, name: string, label: string): Case {
    const found = entryOf(directory, name).cases.find((c) => c.label === label);
    assert.ok(found, `${name} ${label} is in the corpus`);
    return found;
}

function sealingOf(c: Case) {
    const input = c.read?.sealing_input ?? { segment_keys: [], recipient_keys: [] };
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
    const data = Uint8Array.from(readFileSync(new URL(c.input_file as string, P8)));
    const wire = readWire(data, DEFAULT_CAPACITY, []);
    const opened = wire.segments.map((segment) =>
        openSealedSegment({
            segment,
            sealing: sealingOf(c),
            budget: new WorkBudget(UINT_MAX, UINT_MAX),
            read: { failedOpenings: new Map() },
            decodedLimit: DEFAULT_CAPACITY.decodedBytesPerFrame,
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
    for (const c of entryOf(P8, "p8-key-schedule").cases.filter((x) => x.okm !== undefined)) {
        const prk = extract(sha256, hex(c.ikm as string), hex(c.salt as string));
        assert.equal(toHex(prk), c.prk, c.label);
        const okm = expand(sha256, prk, hex(c.info as string), c.length as number);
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
        assert.deepEqual(gcmsivDecrypt(key, nonce, aad, sealed), plaintext, c.label);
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
    assert.equal(toHex(xwingEncapsulate(publicKey, eseed).sharedSecret), r.shared_secret);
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
    if (segment.opener.kind !== "header" || segment.opener.identifier === undefined) return;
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
    const segmentKey = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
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
    assert.equal(toHex(resealed.ciphertext), toHex(frame.envelope.frame.storedPayload));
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
        { code: "seal_failed", reason: "commitment", position: 2, offset: opened[0].findings[0].offset, length: opened[0].findings[0].length },
    ]);
    assert.deepEqual(opened[0].frames[0].fold, { state: "opaque", reason: "damaged" });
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
                .flatMap((s) => [...s.findings, ...s.frames.flatMap((f) => f.findings)])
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

test("the sealed-example credits of P7 2.2 stop and complete as the corpus records", () => {
    const entry = JSON.parse(
        readFileSync(new URL("read__budget__sealed-example.json", P7), "utf8"),
    ) as { cases: (Case & { capacity: Record<string, number | string>; read_stopped?: string; result?: Record<string, unknown> })[] };
    for (const c of entry.cases) {
        const data = Uint8Array.from(readFileSync(new URL(c.input_file as string, P7)));
        const credit = (value: unknown): bigint =>
            typeof value === "number" && value >= Number.MAX_SAFE_INTEGER
                ? UINT_MAX
                : BigInt(value as number);
        const read = c.read as unknown as {
            trusted_keys: string[];
            held_keys: [string, number, string][];
            sealing_input: { segment_keys: { key_id: string; segment_key: string }[]; recipient_keys: { suite: number; recipient_key_id: string; seed: string }[] };
        };
        const input: CallerKeyInput = {
            trustedKeys: read.trusted_keys.map(hex),
            heldKeys: read.held_keys.map(([keyId, algorithm, publicKey]) => ({
                keyId: hex(keyId),
                algorithm: BigInt(algorithm),
                publicKey: hex(publicKey),
            })),
            sealingInput: {
                segmentKeys: read.sealing_input.segment_keys.map((e) => ({
                    keyId: hex(e.key_id),
                    segmentKey: hex(e.segment_key),
                })),
                recipientKeys: read.sealing_input.recipient_keys.map((e) => ({
                    suite: BigInt(e.suite),
                    recipientKeyId: hex(e.recipient_key_id),
                    seed: hex(e.seed),
                })),
            },
        };
        const budget = new WorkBudget(
            credit(c.capacity.labelling_units),
            credit(c.capacity.cryptographic_units),
        );
        const outcome = walkSealedCryptographic(data, input, budget);
        if (c.read_stopped !== undefined) {
            assert.equal(outcome.tag, "stopped", c.label);
            if (outcome.tag === "stopped") {
                assert.equal(
                    toHex(encodeReadStopped(outcome.stopped)),
                    c.read_stopped,
                    c.label,
                );
            }
        } else {
            assert.deepEqual(outcome, { tag: "walked", remaining: 0n }, c.label);
        }
    }
});
