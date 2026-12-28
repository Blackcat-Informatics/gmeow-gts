// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The reference encoder of the storage level (P7 4.4): libzstd 1.5.7 at the compression level 12
//! and the window log 26, on the x86-64 architecture. The engine holds it only when the
//! environment variable `GTS_ZSTD_REFERENCE` names a build of `reference/zstd_reference.c` that
//! links libzstd 1.5.7. No other runtime or version stands in for it.

import { execFileSync } from "node:child_process";
import { Buffer } from "node:buffer";
import { zstdHeader } from "./v2_integrity.js";

/** The version number of libzstd 1.5.7. */
const REFERENCE_LIBRARY_VERSION = "10507";
const MAXIMUM_BUFFER = 1 << 30;

/** The environment variable that names the reference encoder program. */
export const REFERENCE_ENCODER_VARIABLE = "GTS_ZSTD_REFERENCE";

/** The one program that holds the reference encoder, or `undefined` when this runtime holds none. */
export function referenceEncoderProgram(): string | undefined {
    const program = process.env[REFERENCE_ENCODER_VARIABLE];
    if (program === undefined || program === "" || process.arch !== "x64") {
        return undefined;
    }
    try {
        const version = execFileSync(program, ["--version"], {
            encoding: "utf8",
        }).trim();
        return version === REFERENCE_LIBRARY_VERSION ? program : undefined;
    } catch {
        return undefined;
    }
}

/**
 * The compressed storage of `payload` by the choice of P7 4.2, or `undefined` for plain storage:
 * the payload is compressed only from 64 bytes and only when the frame is at least 16 bytes
 * shorter and begins with the header that P1 assigns to its length.
 *
 * @throws Error when the program of the reference encoder fails.
 */
export function compressedPayload(
    payload: Uint8Array,
    program: string,
): Uint8Array | undefined {
    if (payload.length < 64) return undefined;
    const encoded = execFileSync(program, [], {
        input: payload,
        maxBuffer: MAXIMUM_BUFFER,
    });
    const header = zstdHeader(payload.length);
    if (
        encoded.length + 16 < payload.length &&
        Buffer.from(encoded.subarray(0, header.length)).equals(header)
    ) {
        return encoded;
    }
    return undefined;
}
