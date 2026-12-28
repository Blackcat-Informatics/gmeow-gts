// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The claim of a snapshot locator (P1 section 2.6a step 3): its distance to the observed opener,
//! and the header, root and commit of the dedicated close of a publication (P10 QD-3 and QD-5). No
//! earlier frame is read and no publication is resolved.

import { Buffer } from "node:buffer";
import { Decoder, HeaderError } from "./v2_decoder.js";
import { COMMIT, SNAPSHOT } from "./v2_frame.js";
import { contextHash } from "./v2_integrity.js";
import type { WireFrame, WireSegment } from "./v2_segment.js";

const CLOSE_LIMIT = 418n;
const PAGE_LIMIT = 4096n;

function plainUnsigned(frame: WireFrame | undefined, type: bigint) {
    if (frame === undefined || !("frame" in frame.envelope)) return undefined;
    const envelope = frame.envelope.frame;
    return frame.link.state === "linked" &&
        envelope.frameType === type &&
        !envelope.critical &&
        !envelope.transparent &&
        envelope.storage.kind === "plain" &&
        envelope.signatures.length === 0
        ? envelope
        : undefined;
}

/** `[payload_digest, back, encoded_length, decoded_length]` with `0 < encoded <= back <= origin`. */
function located(
    decoder: Decoder,
    origin: bigint,
): { encoded: bigint; decoded: bigint } {
    decoder.record(4);
    decoder.byteString(32);
    const back = decoder.uint();
    const encoded = decoder.uint();
    const decoded = decoder.uint();
    if (encoded === 0n || encoded > back || back > origin) {
        throw decoder.error("out_of_range");
    }
    return { encoded, decoded };
}

/** Whether `payload` is the role-1 root `[1, [1, option(binding), located]]` of a publication. */
function rootShape(payload: Uint8Array, origin: bigint): boolean {
    const decoder = new Decoder(payload, 0);
    try {
        decoder.record(2);
        if (decoder.uint() !== 1n) return false;
        decoder.record(3);
        if (decoder.uint() !== 1n) return false;
        let small = true;
        decoder.option((binding) => {
            binding.record(4);
            binding.byteString(32);
            binding.code(2);
            small = located(binding, origin).decoded <= PAGE_LIMIT;
            binding.option((authority) => located(authority, origin));
        });
        const directory = located(decoder, origin);
        return (
            small &&
            directory.encoded <= PAGE_LIMIT &&
            directory.decoded <= PAGE_LIMIT &&
            decoder.offset === payload.length
        );
    } catch (error) {
        if (error instanceof HeaderError) return false;
        throw error;
    }
}

/**
 * Whether no check contradicts the claim of the snapshot locator that is the fourth item of
 * `segment` and records `distance`. A root that capacity leaves unchecked contradicts nothing.
 */
export function snapshotClaim(segment: WireSegment, distance: bigint): boolean {
    const [first, second, third, locator] = segment.items;
    const opener = segment.opener;
    const extent = BigInt(locator.offset - first.offset);
    if (
        distance !== extent ||
        extent > CLOSE_LIMIT ||
        first.kind !== "header" ||
        second.kind !== "frame" ||
        third.kind !== "frame" ||
        opener.kind !== "header" ||
        opener.header.registryVersion !== 3n ||
        opener.header.profile !== undefined ||
        opener.header.canonical !== undefined ||
        opener.header.lineage !== undefined
    ) {
        return false;
    }
    const [rootFrame, commitFrame] = segment.frames;
    const root = plainUnsigned(rootFrame, SNAPSHOT);
    const commit = plainUnsigned(commitFrame, COMMIT);
    if (
        root === undefined ||
        commit === undefined ||
        root.content.length !== 1 ||
        commit.decodedLength !== 0n ||
        commit.storedPayload.length !== 0 ||
        !Buffer.from(commit.payloadDigest).equals(
            contextHash("gts2 payload", new Uint8Array(0)),
        )
    ) {
        return false;
    }
    const commits = segment.commits;
    if (commits !== undefined && "checks" in commits) {
        const check = commits.checks.find(
            (one) => one.position === commitFrame.position,
        );
        if (check !== undefined && !(check.countMatches && check.rootMatches)) {
            return false;
        }
    } else if (commits !== undefined) {
        return false;
    }
    const state = rootFrame.payload.state;
    if (state.kind === "unchecked") return true;
    return (
        state.kind === "verified" &&
        rootShape(state.decoded, BigInt(second.offset))
    );
}
