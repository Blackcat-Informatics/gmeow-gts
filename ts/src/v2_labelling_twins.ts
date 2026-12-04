// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * Exact transposition tests of blank nodes (L1 7.10) and the union-find of the tests
 * that passed. The charge of a test is the start charge of every line that holds one
 * of the two nodes, whether the test passes or fails (L1 8.1 (f)).
 */

import {
    type Bytes,
    type CompareSources,
    type Lookup,
    LabellingInput,
    blockUnits,
    need,
} from "./v2_labelling.js";

/** An exact line-set index of the lines of one top component. */
export class TwinIndex {
    readonly #source: LabellingInput;
    readonly #incident = new Map<Bytes, Set<number>>();
    readonly #charges = new Map<number, bigint>();
    readonly #names = new Map<Bytes, number>();
    readonly #encoded = new Set<Bytes>();

    constructor(
        source: LabellingInput,
        lines: Iterable<number>,
        lineNodes: ReadonlyArray<ReadonlySet<Bytes>>,
    ) {
        this.#source = source;
        for (const line of lines) {
            for (const node of need(lineNodes[line], "line nodes")) {
                const perNode = this.#incident.get(node) ?? new Set<number>();
                perNode.add(line);
                this.#incident.set(node, perNode);
                if (!this.#names.has(node)) {
                    this.#names.set(node, this.#names.size);
                }
            }
            const [length] = source.freeShape(line);
            this.#charges.set(line, 1n + blockUnits(length));
        }
        const named: Lookup = {
            has: (node) => this.#names.has(node),
            get: (node) => this.#names.get(node),
        };
        for (const line of this.#charges.keys()) {
            this.#encoded.add(source.mask(line, named));
        }
    }

    /** The twin units of a test of the pair, made before the test (L1 8.6, item 7). */
    charge(left: Bytes, right: Bytes): bigint {
        let units = 0n;
        for (const line of this.#affected([left, right])) {
            units += need(this.#charges.get(line), "line charge");
        }
        return units;
    }

    /** Checks the transposition of the pair and returns the pass and the units charged. */
    test(left: Bytes, right: Bytes): [boolean, bigint] {
        const affected = this.#affected([left, right]);
        let units = 0n;
        for (const line of affected) {
            units += need(this.#charges.get(line), "line charge");
        }
        const passes = this.#matches(
            affected,
            new Map([
                [left, right],
                [right, left],
            ]),
        );
        return [passes, units];
    }

    /** Verifies that an exact permutation of the indexed nodes preserves the lines. */
    preserves(moved: ReadonlyMap<Bytes, Bytes>): boolean {
        const keys = [...moved.keys()];
        const images = new Set(moved.values());
        if (
            keys.length !== images.size ||
            !keys.every((key) => images.has(key)) ||
            !keys.every((key) => this.#names.has(key))
        ) {
            return false;
        }
        const affected = new Set<number>();
        for (const node of keys) {
            for (const line of this.#incident.get(node) ?? []) {
                affected.add(line);
            }
        }
        return this.#matches(affected, moved);
    }

    #affected(nodes: readonly Bytes[]): Set<number> {
        const affected = new Set<number>();
        for (const node of nodes) {
            for (const line of this.#incident.get(node) ?? []) {
                affected.add(line);
            }
        }
        return affected;
    }

    #matches(
        affected: ReadonlySet<number>,
        moved: ReadonlyMap<Bytes, Bytes>,
    ): boolean {
        const positions: Lookup = {
            has: (node) => moved.has(node) || this.#names.has(node),
            get: (node) => {
                const image = moved.get(node);
                return image === undefined
                    ? this.#names.get(node)
                    : need(this.#names.get(image), "moved image");
            },
        };
        for (const line of affected) {
            if (!this.#encoded.has(this.#source.mask(line, positions))) {
                return false;
            }
        }
        return true;
    }
}

/** The union of the transpositions that passed: twin classes, by least representative. */
export class TwinClasses {
    readonly #parent = new Map<Bytes, Bytes>();

    constructor(private readonly compareSources: CompareSources) {}

    /** The representative of the class of a node, with path halving. */
    representative(node: Bytes): Bytes {
        let current = node;
        let parent = this.#parent.get(current);
        while (parent !== undefined) {
            const grandparent = this.#parent.get(parent);
            if (grandparent !== undefined) {
                this.#parent.set(current, grandparent);
            }
            current = parent;
            parent = this.#parent.get(current);
        }
        return current;
    }

    /** Joins the classes of two nodes; the larger representative is attached to the smaller. */
    join(left: Bytes, right: Bytes): void {
        const leftRoot = this.representative(left);
        const rightRoot = this.representative(right);
        if (leftRoot !== rightRoot) {
            if (this.compareSources(leftRoot, rightRoot) < 0)
                this.#parent.set(rightRoot, leftRoot);
            else this.#parent.set(leftRoot, rightRoot);
        }
    }
}
