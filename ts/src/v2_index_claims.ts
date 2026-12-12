// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import { Buffer } from "node:buffer";
import { decodeRowFrame, Dictionary, Malformed } from "./v2_sparse_content.js";
import { decodePack } from "./v2_rdf_rebuild.js";
import { RdfProjectionError } from "./v2_rdf_cursor.js";

type Graph = bigint | null;
type Run = [number, number, number, number];

/** The directory and member lists over ordinary positions (P5 section 4.1). */
export class CoveredClaims {
    private readonly graphs = new Map<Graph, Run[]>();
    private readonly last = new Map<number, { graph: Graph; run: Run }>();
    private readonly units: Array<[Buffer, number, number]> = [];
    private position = 0;
    rowsKnown = true;
    packsKnown = true;
    observe(
        type: bigint | undefined,
        content?: Uint8Array,
        payload?: Uint8Array,
    ): void {
        const position = this.position++;
        const kind = Number(type);
        if (kind >= 2 && kind <= 5 && this.rowsKnown) {
            if (!content || !payload) {
                this.rowsKnown = false;
                return;
            }
            try {
                const { rows } = decodeRowFrame(
                    kind,
                    content,
                    payload,
                    new Dictionary(),
                    0n,
                );
                for (const { graph, index } of rows) {
                    const previous = this.last.get(kind);
                    if (previous?.graph === graph) {
                        previous.run[3]++;
                        continue;
                    }
                    const run: Run = [kind, position, index, 1];
                    const ranges = this.graphs.get(graph) ?? [];
                    ranges.push(run);
                    this.graphs.set(graph, ranges);
                    this.last.set(kind, { graph, run });
                }
            } catch (error) {
                if (!(error instanceof Malformed)) throw error;
                this.rowsKnown = false;
            }
        } else if (kind === 13 && this.packsKnown) {
            if (!content || !payload) {
                this.packsKnown = false;
                return;
            }
            try {
                const { members } = decodePack(content, payload);
                for (const [index, { record }] of members.entries()) {
                    if (record.kind < 10)
                        this.units.push([
                            Buffer.from(record.digest, "hex"),
                            position,
                            index,
                        ]);
                }
            } catch (error) {
                if (!(error instanceof RdfProjectionError)) throw error;
                this.packsKnown = false;
            }
        }
    }
    directory() {
        return [...this.graphs]
            .sort(([a], [b]) =>
                a === b ? 0 : a === null || (b !== null && a < b) ? -1 : 1,
            )
            .map(([graph, ranges]) => [
                graph === null ? [1] : [2, graph],
                ranges,
            ]);
    }
    members() {
        return this.units.sort(
            (a, b) => Buffer.compare(a[0], b[0]) || a[1] - b[1] || a[2] - b[2],
        );
    }
}
