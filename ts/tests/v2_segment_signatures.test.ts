// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { readWire, type WireRead } from "../src/index.js";
import { decodeReadResult } from "../src/v2_read_result.js";
import { COMPOSITE_ALGORITHM, type HeldKey } from "../src/v2_signature.js";

const P6 = new URL("../../../vectors/v2/P6/", import.meta.url);
const bytes = (name: string): Uint8Array =>
    new Uint8Array(readFileSync(new URL(name, P6)));

const signer = JSON.parse(
    readFileSync(new URL("sign-composite-reproduce.json", P6), "utf8"),
).cases[0];
const heldKey: HeldKey = {
    keyId: Uint8Array.from(Buffer.from(signer.signer.key_id, "hex")),
    algorithm: COMPOSITE_ALGORITHM,
    publicKey: bytes(signer.public_key_file),
};

function signatures(read: WireRead) {
    return read.segments.flatMap((segment) =>
        segment.frames.flatMap((frame) => frame.signatures),
    );
}

/** The results of the signatures of every frame of the vector, in order. */
function results(name: string): (string | undefined)[][] {
    const read = readWire(bytes(name), undefined, [heldKey]);
    assert.equal(read.stop, undefined, name);
    return signatures(read).map((signature) => [
        signature.status,
        signature.reason,
    ]);
}

/** The status and reason that the corpus states for the vector's single signature. */
function expected(name: string): (string | undefined)[] {
    const description = JSON.parse(
        readFileSync(new URL(name.replace(/\.bin$/, ".json"), P6), "utf8"),
    );
    const [status, reason] = description.cases[0].result.result;
    return [status, reason ?? undefined];
}

test("each signature of a frame is verified against the held keys, with the corpus outcome", () => {
    for (const name of [
        "composite-honest.bin",
        "composite-both.bin",
        "composite-classical-nonce.bin",
        "composite-classical-scalar.bin",
        "composite-classical-small-order.bin",
        "composite-ed25519-zeroed.bin",
        "composite-halves-two-keys.bin",
        "composite-halves-two-subjects.bin",
    ]) {
        assert.deepEqual(results(name), [expected(name)], name);
    }
});

test("a known registry rejects the complete mixed list before verification", () => {
    const entry = JSON.parse(
        readFileSync(new URL("sig-list-reader-registry.json", P6), "utf8"),
    ).cases[0];
    const declared = decodeReadResult(Buffer.from(entry.read_result, "hex"));
    const data = bytes(entry.input_file);
    const run = (reader: bigint, credit: bigint) =>
        readWire(data, undefined, declared.inputs.heldKeys, reader, {
            cryptographicUnits: credit,
        });
    assert.deepEqual(run(1n, 566n), {
        kind: "budget",
        resource: "cryptographic",
        stage: 5,
    });
    const older = run(1n, 634n);
    assert.ok("segments" in older);
    assert.deepEqual(
        signatures(older).map((s) => s.algorithm),
        [2n, 3n],
    );
    for (const reader of [2n, 3n]) {
        const known = run(reader, 566n);
        assert.ok("segments" in known);
        const frame = known.segments[0].frames.at(-1)!;
        assert.ok("error" in frame.envelope);
        assert.equal(frame.envelope.error.reason, "unregistered_value");
        assert.deepEqual(frame.signatures, []);
    }
});

test("two records of one key in one frame give two results in order", () => {
    assert.deepEqual(results("composite-hedged.both.bin"), [
        ["valid", undefined],
        ["valid", undefined],
    ]);
});

test("wire signature coverage and authentication match the P6 frame results", () => {
    for (const name of [
        "auth-commit-valid",
        "auth-commit-bad-count",
        "auth-commit-bad-root",
        "auth-commit-malformed",
        "auth-untrusted",
        "auth-broken-middle",
        "auth-later-registry",
        "auth-payload-damaged",
        "auth-transparent-never",
        "auth-two-commits-two-signers",
        "sig-two-after-detached-frame",
        "sig-commit-after-detached-frame",
        "sig-resumed-frame-anchor-true",
    ]) {
        const { cases } = JSON.parse(
            readFileSync(new URL(name + ".json", P6), "utf8"),
        );
        for (const entry of cases) {
            const expected = decodeReadResult(
                Uint8Array.from(Buffer.from(entry.read_result, "hex")),
            );
            assert.ok(expected.file.tag === "second_generation", name);
            const actual = readWire(
                bytes(entry.input_file),
                expected.capacity,
                expected.inputs.heldKeys,
                expected.registryVersion,
                {
                    trustedKeys: expected.inputs.trustedKeys,
                    cryptographicUnits: expected.capacity.cryptographicUnits,
                },
            );
            assert.ok("segments" in actual, name);
            assert.deepEqual(
                actual.segments.map((s) =>
                    s.frames.map((f) => [BigInt(f.position), f.signatures]),
                ),
                expected.file.segments.map((s) =>
                    s.frames.map((f) => [f.position, f.signatures]),
                ),
                name,
            );
        }
    }
});

test("trusted identifiers are charged before held keys, including each offered duplicate", () => {
    const data = bytes("composite-honest.bin");
    for (const [trustedKeys, cost] of [
        [[heldKey.keyId], 640n],
        [[heldKey.keyId, heldKey.keyId], 658n],
    ] as const) {
        const read = (cryptographicUnits: bigint) =>
            readWire(data, undefined, [heldKey], 1n, {
                trustedKeys,
                cryptographicUnits,
            });
        assert.deepEqual(read(cost - 1n), {
            kind: "budget",
            resource: "cryptographic",
            stage: 5,
        });
        const result = read(cost);
        assert.ok("segments" in result);
        assert.equal(signatures(result)[0].authenticated, true);
    }
    const trustedKeys = [heldKey.keyId, heldKey.keyId];
    assert.deepEqual(
        readWire(data, undefined, [], 1n, {
            trustedKeys,
            cryptographicUnits: 23n,
        }),
        { kind: "budget", resource: "cryptographic", stage: 9 },
    );
    const trustedOnly = readWire(data, undefined, [], 1n, {
        trustedKeys,
        cryptographicUnits: 24n,
    });
    assert.ok("segments" in trustedOnly);
    assert.equal(signatures(trustedOnly)[0].reason, "key_not_held");
    assert.equal(signatures(trustedOnly)[0].authenticated, false);
});

test("a frame that is not signed, or whose key is not held, has no verified signature", () => {
    const read = readWire(bytes("composite-honest.bin"));
    const outcomes = read.segments.flatMap((segment) =>
        segment.frames.flatMap((frame) =>
            frame.signatures.map((signature) => [
                signature.status,
                signature.reason,
            ]),
        ),
    );
    assert.deepEqual(outcomes, [["unverified", "key_not_held"]]);
});

test("a composite held under part of its key gives the corpus outcome of the held-key vectors", () => {
    for (const name of [
        "composite-ed25519-key-only.json",
        "composite-key-mismatch-ed25519.json",
    ]) {
        const vector = JSON.parse(readFileSync(new URL(name, P6), "utf8"))
            .cases[0];
        const held: HeldKey[] = vector.read.held_keys.map(
            ([keyId, algorithm, publicKey]: [string, number, string]) => ({
                keyId: Uint8Array.from(Buffer.from(keyId, "hex")),
                algorithm,
                publicKey: Uint8Array.from(Buffer.from(publicKey, "hex")),
            }),
        );
        const read = readWire(bytes(vector.input_file), undefined, held);
        const outcomes = read.segments.flatMap((segment) =>
            segment.frames.flatMap((frame) =>
                frame.signatures.map((signature) => [
                    signature.status,
                    signature.reason,
                ]),
            ),
        );
        assert.deepEqual(
            outcomes,
            [[vector.result[0], vector.result[1]]],
            name,
        );
    }
});

test("the wire reader charges raw key entries and each eligible composite verification", () => {
    const data = bytes("composite-honest.bin");
    for (const [keys, cryptographicUnits, stage] of [
        [[heldKey], 565n, 9],
        [[heldKey], 633n, 5],
        [[heldKey], 634n, undefined],
        [[heldKey, heldKey], 1395n, 5],
        [[heldKey, heldKey], 1396n, undefined],
    ] as const) {
        const result = readWire(data, undefined, keys, 1n, {
            cryptographicUnits,
        });
        if (stage === undefined) {
            assert.ok("segments" in result);
            assert.equal(signatures(result)[0].status, "valid");
        } else {
            assert.deepEqual(result, {
                kind: "budget",
                resource: "cryptographic",
                stage,
            });
        }
    }
    assert.deepEqual(
        readWire(new Uint8Array(), undefined, [heldKey], 1n, {
            cryptographicUnits: 0n,
        }),
        { kind: "budget", resource: "cryptographic", stage: 9 },
    );
    let observations = 0;
    assert.deepEqual(
        readWire(data, undefined, [heldKey], 1n, {
            cryptographicUnits: 0n,
            // Entry, empty trusted-list ordering, then the unpaid held scan.
            cancelled: () => ++observations === 3,
        }),
        { kind: "cancelled" },
    );
    const absent = readWire(data, undefined, [], 1n, {
        cryptographicUnits: 0n,
    });
    assert.ok("segments" in absent);
    assert.equal(signatures(absent)[0].reason, "key_not_held");
});

test("tag 9 accepts full-width CBOR key lengths before P6 checks the held key", () => {
    const key = { ...heldKey, publicKey: new Uint8Array(65536) };
    // E([bytes32, 2, bytes65536]) has 65577 bytes; scan 8199, identify 8256.
    const credit = 16455n;
    const result = readWire(
        bytes("composite-honest.bin"),
        undefined,
        [key],
        1n,
        { cryptographicUnits: credit },
    );
    assert.ok("segments" in result);
    assert.equal(signatures(result)[0].reason, "key_mismatch");
    assert.deepEqual(
        readWire(new Uint8Array(), undefined, [key], 1n, {
            cryptographicUnits: credit - 1n,
        }),
        { kind: "budget", resource: "cryptographic", stage: 9 },
    );
});

test("cancellation observed after framing replaces the read before a short signature debit", () => {
    const data = bytes("composite-honest.bin");
    const subarray = data.subarray.bind(data);
    let readStarted = false;
    data.subarray = (begin, end) => {
        readStarted = true;
        return subarray(begin, end);
    };
    const result = readWire(data, undefined, [heldKey], 1n, {
        cryptographicUnits: 633n,
        cancelled: () => readStarted,
    });
    assert.deepEqual(result, { kind: "cancelled" });
});
