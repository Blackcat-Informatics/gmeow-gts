// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { encodeCanonical } from "./browser_wire.js";
import { toNQuads } from "./nquads.js";
import { Read } from "./reader.js";

/**
 * The first-generation reader in the form P9-3 returns unchanged: the deterministic CBOR array
 * `[nquads, diagnostics]`, `nquads` the N-Quads text of the folded graph and each diagnostic
 * `[code, detail, frame_index]`, the index `null` when the diagnostic names no frame. No rule of the
 * second generation applies.
 */
export function readFirstGeneration(data: Uint8Array): Uint8Array {
    const graph = Read(data, true);
    return encodeCanonical([
        toNQuads(graph),
        graph.diagnostics.map((d) => [
            d.code,
            d.detail,
            d.frameIndex === undefined ? null : d.frameIndex,
        ]),
    ]);
}
