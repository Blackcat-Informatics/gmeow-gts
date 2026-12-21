// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { V2SegmentWriter } from "../src/v2_writer.js";
import { checkPrefixes, type CommitReport } from "../src/v2_prefix.js";
import { readWire } from "../src/v2_segment.js";

const P5 = new URL("../../../vectors/v2/P5/", import.meta.url);

function structural(name: string, version = 3n) {
    const bytes = readFileSync(
        new URL("structural-index-" + name + ".bin", P5),
    );
    const read = readWire(bytes, undefined, [], version);
    assert.equal(read.stop, undefined);
    return { bytes, segment: read.segments[0] };
}
test("P5 structural writer reproduces the committed prefix, index, offsets and locator", () => {
    const { bytes, segment } = structural("claims-hold");
    assert.deepEqual(segment.closing, []);
    assert.ok(segment.commits && "checks" in segment.commits);
    assert.equal(segment.commits.uncommittedTail, undefined);
    const outcome = segment.indexes[0].outcome;
    assert.equal(outcome.kind, "checked");
    assert.deepEqual(outcome.claims, {
        headMatches: true,
        rootMatches: true,
        typeRunsMatch: true,
        directoryMatches: true,
        membersMatch: true,
    });
    const writer = new V2SegmentWriter({ structuralIndex: true });
    for (const entry of segment.frames) {
        if (entry.frameType === 14n) break;
        assert.ok("frame" in entry.envelope);
        const frame = entry.envelope.frame;
        writer.append(
            Number(frame.frameType),
            frame.content,
            frame.storedPayload,
        );
    }
    writer.commit();
    writer.appendStructuralIndex();
    assert.deepEqual(writer.finishIndexed(), bytes);
});

test("P5 structural claims fail independently and a statistics field is malformed", () => {
    for (const [name, key] of [
        ["head", "headMatches"],
        ["type-runs", "typeRunsMatch"],
        ["range-root", "rootMatches"],
    ] as const) {
        const { segment } = structural("claims-false." + name);
        const outcome = segment.indexes[0].outcome;
        assert.equal(outcome.kind, "checked");
        assert.deepEqual(
            Object.keys(outcome.claims).filter(
                (k) => !outcome.claims[k as keyof typeof outcome.claims],
            ),
            [key],
        );
    }
    const { segment } = structural("statistics-malformed");
    assert.equal(segment.indexes[0].outcome.kind, "malformed_payload");
    assert.equal(segment.frames.at(-1)?.typedFailure?.reason, "wrong_length");
    const earlier = structural("unread-by-version-2", 2n).segment;
    assert.deepEqual(earlier.indexes, []);
    assert.ok(earlier.commits && "checks" in earlier.commits);
    assert.equal(earlier.commits.uncommittedTail?.count, 1n);
});

function segmentOf(name: string) {
    const read = readWire(new Uint8Array(readFileSync(new URL(name, P5))));
    assert.equal(read.stop, undefined);
    assert.equal(read.segments.length, 1);
    const segment = read.segments[0];
    assert.ok(segment !== undefined);
    return segment;
}

function report(name: string): CommitReport {
    const commits = segmentOf(name).commits;
    assert.ok(commits !== undefined && "checks" in commits);
    return commits;
}

test("a commit that states the count and the root of its prefix holds and commits the frames before it", () => {
    const commits = report("commit-valid.bin");
    assert.deepEqual(
        commits.checks.map((check) => [check.valid, check.ordinaryPosition]),
        [[true, 2n]],
    );
    assert.equal(commits.lastValidPosition, 4);
    assert.equal(commits.committedFrames, 3n);
    // The ordinary frame after the commit is uncommitted; the index after it is not counted.
    assert.deepEqual(commits.uncommittedTail, { position: 5, count: 1n });
});

test("a commit whose count or root differs from its prefix does not hold, and commits nothing", () => {
    const count = report("commit-count-mismatch.bin");
    assert.deepEqual(
        count.checks.map((check) => [check.countMatches, check.rootMatches]),
        [[false, true]],
    );
    assert.equal(count.lastValidPosition, undefined);
    assert.equal(count.committedFrames, 0n);
    const root = report("commit-root-mismatch.bin");
    assert.deepEqual(
        root.checks.map((check) => [check.countMatches, check.rootMatches]),
        [[true, false]],
    );
    assert.equal(root.committedFrames, 0n);
});

test("a segment without a commit leaves all its frames uncommitted", () => {
    const commits = report("commit-none.bin");
    assert.deepEqual(commits.checks, []);
    assert.deepEqual(commits.uncommittedTail, { position: 1, count: 2n });
});

test("an index that is wrong in one claim fails that claim alone", () => {
    for (const [name, claim] of [
        ["index-each-claim.graph_directory.bin", "directoryMatches"],
        ["index-each-claim.pack_members.bin", "membersMatch"],
        ["index-each-claim.head.bin", "headMatches"],
        ["index-each-claim.range_root.bin", "rootMatches"],
        ["index-each-claim.type_runs.bin", "typeRunsMatch"],
    ] as const) {
        const [check] = segmentOf(name).indexes;
        assert.ok(check?.outcome.kind === "checked", name);
        const claims = check.outcome.claims;
        for (const key of Object.keys(claims) as (keyof typeof claims)[]) {
            // The statistics and content digest of a fold are a value, not a boolean claim.
            if (key === "own") continue;
            assert.equal(claims[key], key !== claim, `${name} ${key}`);
        }
    }
});

test("a commit whose content is outside its grammar is opaque and not a commit, and the segment's other commits are still checked", () => {
    // A commit whose content is the empty array, not `[count: uint, root: digest]` (P5 2.2).
    const malformed = {
        position: 1,
        frameType: 14n,
        envelope: {
            frame: { frameType: 14n, content: Uint8Array.of(0x80) },
        },
        link: { state: "linked" as const, effectiveIdentifier: new Uint8Array(32) },
        payload: {
            state: { kind: "verified" as const, decoded: new Uint8Array() },
        },
        unknownTypeStopsFold: false,
    };
    const checked = checkPrefixes(new Uint8Array(32), [malformed], 67108864n, 3n);
    assert.equal(checked.ok, true);
    if (!checked.ok) return;
    assert.deepEqual(checked.report.checks, []);
    assert.equal(checked.report.lastValidPosition, undefined);
    assert.equal(checked.report.malformed.length, 1);
    assert.equal(checked.report.malformed[0].position, 1);
});
