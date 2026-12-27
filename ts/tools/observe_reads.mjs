// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Runs the shared v2 read vectors of a work list through the TypeScript engine.
//
// usage: node observe_reads.mjs WORK_TSV OBSERVATIONS_JSONL
//
// The work list is the one scripts/v2_read_work.py writes. The engine is the build of ts/src in
// ../dist. Run through scripts/count_ts_reads.py, which also compares the observations.
import { readFileSync, writeFileSync } from "node:fs";
import { readResult } from "../dist/v2_read.js";
import { encodeReadResult } from "../dist/v2_read_result.js";
import { WorkBudget } from "../dist/v2_budget.js";

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b) => Buffer.from(b).toString("hex");

// Integers beyond 2^53 are kept exact: every integer in a declaration is a bigint.
function parse(text) {
    return JSON.parse(text, (_k, v, ctx) =>
        typeof v === "number" && Number.isInteger(v) && /^\d+$/.test(ctx.source) ? BigInt(ctx.source) : v,
    );
}

function plan(text) {
    const d = parse(text);
    const c = d.capacity;
    const capacity = {
        storedBytesPerFrame: c.stored_bytes_per_frame,
        decodedBytesPerFrame: c.decoded_bytes_per_frame,
        labellingUnits: c.labelling_units,
        labelledLines: c.labelled_lines,
        decodedBytesPerRead: c.decoded_bytes_per_read,
        rebuiltBytesPerRead: d.rebuilt_bytes_per_read,
        formedBytesPerRead: d.formed_bytes_per_read,
        labelledBytesPerRead: c.labelled_bytes_per_read,
        cryptographicUnits: d.cryptographic_units,
        itemsPerRead: c.items_per_read,
        access: c.access,
    };
    const input = {
        trustedKeys: (d.trusted_keys ?? []).map(hex),
        heldKeys: (d.held_keys ?? []).map(([id, alg, key]) => ({
            keyId: hex(id),
            algorithm: BigInt(alg),
            publicKey: hex(key),
        })),
    };
    const s = d.sealing_input;
    if (s !== null && typeof s === "object") {
        input.sealingInput = {
            segmentKeys: (s.segment_keys ?? []).map((k) => ({ keyId: hex(k.key_id), segmentKey: hex(k.segment_key) })),
            recipientKeys: (s.recipient_keys ?? []).map((k) => ({
                suite: BigInt(k.suite),
                recipientKeyId: hex(k.recipient_key_id),
                seed: hex(k.seed),
            })),
        };
    }
    // Not expressible in the engine's read input: profiles, holds_reference_encoder, registry_version.
    return {
        registryVersion: BigInt(d.registry_version ?? 3),
        holdsReferenceEncoder: d.holds_reference_encoder === true,
        profiles: (d.profiles ?? []).map(([profile, checks]) => ({ profile: BigInt(profile), checks: BigInt(checks) })),
        readers: d.readers === 2n || d.readers === 2 ? "first_and_second" : "second_only",
        capacity,
        input,
        budget: new WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits),
    };
}

// The profile report of a read (PF suites): each failed check of a profile, with its count of
// items, summed over every finding that names it, in ascending order of the check.
function profileReport(result) {
    const failed = new Map();
    const visit = (value) => {
        if (value === null || typeof value !== "object") return;
        if (value.code === "profile_violation" && value.subject?.kind === "profile") {
            const check = BigInt(value.subject.check);
            const count = value.count === undefined ? 0n : BigInt(value.count);
            failed.set(check, (failed.get(check) ?? 0n) + count);
        }
        for (const child of Object.values(value)) visit(child);
    };
    visit(result);
    const profile = [...failed.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return { profile: profile.map((check) => [Number(check), Number(failed.get(check))]), core: [] };
}

function observation(fields) {
    const row = { id: fields[0], suite_sha256: fields[1], input_sha256: fields[2] };
    try {
        const read = { ...plan(fields[4]), data: Uint8Array.from(readFileSync(fields[3])) };
        const outcome = readResult(read);
        if (outcome.tag === "read_stopped") {
            row.error = "read-stopped";
        } else if (outcome.tag === "sealing_input_refused") {
            process.stderr.write(`${fields[0]}: sealing_input_refused: ${outcome.reason}\n`);
            row.error = "sealing-input-refused";
        } else {
            row.read_result = toHex(encodeReadResult(outcome.result));
            if (fields[5] === "profile") row.result = profileReport(outcome.result);
        }
    } catch (e) {
        process.stderr.write(`${fields[0]}: ${e?.name}: ${e?.message}\n`);
        delete row.read_result;
        row.error = e?.name ?? "error";
    }
    return row;
}

if (process.argv.length !== 4) {
    process.stderr.write("usage: node observe_reads.mjs WORK_TSV OBSERVATIONS_JSONL\n");
    process.exit(2);
}
const lines = readFileSync(process.argv[2], "utf8").split("\n");
// A row that declares the P7 4.4 reference encoder needs GTS_ZSTD_REFERENCE. Without it the engine
// cannot hold the encoder, so the run stops here rather than observe a read other than the declared one.
if (process.env.GTS_ZSTD_REFERENCE === undefined) {
    for (const line of lines) {
        if (line === "") continue;
        const f = line.split("\t");
        // A line with the wrong field count is reported by the loop below.
        if (f.length === 6 && parse(f[4]).holds_reference_encoder === true) {
            process.stderr.write("GTS_ZSTD_REFERENCE is unset, and the work list declares the reference encoder\n");
            process.exit(2);
        }
    }
}
const out = [];
for (let n = 0; n < lines.length; n++) {
    if (lines[n] === "") continue;
    const f = lines[n].split("\t");
    if (f.length !== 6) {
        process.stderr.write(`work line ${n + 1}: bad field count\n`);
        process.exit(2);
    }
    out.push(JSON.stringify(observation(f)));
}
writeFileSync(process.argv[3], out.join("\n") + "\n");
