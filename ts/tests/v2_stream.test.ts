// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { UINT_MAX, WorkBudget } from "../src/v2_budget.js";
import { readResult, type WholeRead } from "../src/v2_read.js";
import {
    decodeReadResult,
    type Access,
    type Capacity,
} from "../src/v2_read_result.js";

const P7 = new URL("../../../vectors/v2/P7/", import.meta.url);

/** The recorded capacity of the case `stream-order`, with the access and the labelling credit given. */
function capacityOf(access: Access, labellingUnits: bigint): Capacity {
    const entry = JSON.parse(
        readFileSync(new URL("stream-order.json", P7), "utf8"),
    );
    const cap = entry.cases[0].capacity;
    return {
        storedBytesPerFrame: BigInt(cap.stored_bytes_per_frame),
        decodedBytesPerFrame: BigInt(cap.decoded_bytes_per_frame),
        labellingUnits,
        cryptographicUnits:
            cap.cryptographic_units >= Number.MAX_SAFE_INTEGER
                ? UINT_MAX
                : BigInt(cap.cryptographic_units),
        labelledLines: BigInt(cap.labelled_lines),
        decodedBytesPerRead: BigInt(cap.decoded_bytes_per_read),
        itemsPerRead: BigInt(cap.items_per_read),
        rebuiltBytesPerRead: BigInt(cap.rebuilt_bytes_per_read),
        formedBytesPerRead: BigInt(cap.formed_bytes_per_read),
        labelledBytesPerRead: BigInt(cap.labelled_bytes_per_read),
        access,
    };
}

/** The read of the case `stream-order` at the given access and labelling credit. */
function readOfStreamOrder(access: Access, labellingUnits: bigint): WholeRead {
    const entry = JSON.parse(
        readFileSync(new URL("stream-order.json", P7), "utf8"),
    );
    const c = entry.cases[0];
    const recorded = decodeReadResult(
        Uint8Array.from(Buffer.from(c.read_result as string, "hex")),
    );
    const capacity = capacityOf(access, labellingUnits);
    return {
        data: Uint8Array.from(readFileSync(new URL(c.input_file, P7))),
        capacity,
        input: {
            trustedKeys: recorded.inputs.trustedKeys,
            heldKeys: recorded.inputs.heldKeys,
        },
        budget: new WorkBudget(
            capacity.labellingUnits,
            capacity.cryptographicUnits,
        ),
    };
}

test("a forward read runs no labelling, so it forms the result at a labelling credit that stops a whole read", () => {
    const forward = readResult(readOfStreamOrder("forward", 0n));
    assert.equal(forward.tag, "read_result");
    if (forward.tag !== "read_result") return;
    assert.equal(forward.result.capacity.access, "forward");
    const { file } = forward.result;
    assert.equal(file.tag, "second_generation");
    if (file.tag !== "second_generation") return;
    assert.equal(file.contentDigest, undefined);
    assert.equal(file.segments[0].contentDigest, undefined);

    const whole = readResult(readOfStreamOrder("whole", 0n));
    assert.equal(whole.tag, "read_stopped");
    if (whole.tag !== "read_stopped") return;
    assert.equal(whole.stopped.tag, "budget");
    if (whole.stopped.tag === "budget") {
        assert.equal(whole.stopped.resource, "labelling");
    }
});
