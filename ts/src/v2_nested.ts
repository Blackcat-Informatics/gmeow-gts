// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The profile `bundle` (PF-bundle): the nested-file terms of a fold, the tree of nested reads that
//! decides checks 4 and 5, and the allowance that the outer read and its nested reads share.

import { Buffer } from "node:buffer";
import type { BlobDeclaration, BlobEntry } from "./v2_blobs.js";
import { encodeCanonical } from "./browser_wire.js";
import type { ContentFold } from "./v2_content.js";
import type { LabellingLine } from "./v2_labelling.js";
import { Catalogue, RDF_TYPE } from "./v2_profile_catalogue.js";
import type { Capacity, ReadResult } from "./v2_read_result.js";

/** The value `bundle` of the profile table (P2 4.1). */
export const BUNDLE_PROFILE = 4n;
/** The depth `Dmax` and the size `Smax` (PF-bundle section 3). */
export const DEPTH = 4;
const SIZE = 1n << 32n;

const NESTED_FILE = "https://w3id.org/gts/pf/bundle#NestedFile";
const BLOB_REFERENT = 1n;

/**
 * What the fold says of one nested-file term before any nested read: `binding` (check 1 fails),
 * `size` (check 2), `unavailable` (check 3), `unchecked` (judged by checks 1 and 2 only,
 * PF-bundle-15) or `readable` (the bytes of the blob are rebuilt).
 */
export interface NestedTerm {
    readonly kind:
        "binding" | "size" | "unavailable" | "unchecked" | "readable";
    /** `E(name)` of the bound blob name in hexadecimal, by which nested reads are ordered. */
    readonly key?: string;
    /** The blob name `[algorithm, digest]`. */
    readonly name?: readonly [bigint, Uint8Array];
    readonly bytes?: () => Uint8Array;
}

function nameKey(algorithm: bigint, digest: Uint8Array): string {
    return `${algorithm}:${Buffer.from(digest).toString("hex")}`;
}

/** The nested-file terms of `fold`, each judged by checks 1 to 3 (PF-bundle section 6). */
export function nestedTerms(
    fold: ContentFold,
    hidden: ReadonlySet<LabellingLine>,
    entries: readonly BlobEntry[],
    declarations: readonly BlobDeclaration[],
): NestedTerm[] {
    const catalogue = new Catalogue(fold, hidden);
    const nodes = catalogue.nodesOf(catalogue.iri(NESTED_FILE));
    if (catalogue.iri(RDF_TYPE) === undefined) return [];
    const byName = new Map(
        entries.map((entry) => [nameKey(entry.algorithm, entry.digest), entry]),
    );
    const verified = new Map<string, BlobDeclaration>();
    for (const declaration of declarations) {
        const key = nameKey(declaration.algorithm, declaration.digest);
        if (declaration.state === "complete" && !verified.has(key)) {
            verified.set(key, declaration);
        }
    }
    const found: NestedTerm[] = [];
    for (const node of nodes) {
        const referents = catalogue.referents.get(node) ?? [];
        if (
            referents.length !== 1 ||
            BigInt(referents[0].referent[0] as bigint) !== BLOB_REFERENT
        ) {
            found.push({ kind: "binding" });
            continue;
        }
        const wire = referents[0].referent[1] as [bigint, Uint8Array];
        const name: readonly [bigint, Uint8Array] = [BigInt(wire[0]), wire[1]];
        const key = Buffer.from(encodeCanonical([name[0], name[1]])).toString(
            "hex",
        );
        const entry = byName.get(nameKey(name[0], name[1]));
        if (entry !== undefined && entry.length > SIZE) {
            found.push({ kind: "size", key, name });
        } else if (
            entry === undefined ||
            entry.state === "external" ||
            entry.state === "incomplete"
        ) {
            found.push({ kind: "unavailable", key, name });
        } else if (entry.state === "unchecked") {
            found.push({ kind: "unchecked", key, name });
        } else {
            found.push({
                kind: "readable",
                key,
                name,
                bytes: verified.get(nameKey(name[0], name[1]))?.bytes,
            });
        }
    }
    return found;
}

/** The values that the outer read and all its nested reads share (PF-bundle section 4). */
export interface Allowance {
    items: bigint;
    decodedBytes: bigint;
    rebuiltBytes: bigint;
    formedBytes: bigint;
    labelledBytes: bigint;
    labellingUnits: bigint;
    cryptographicUnits: bigint;
}

/** What one read consumed of the allowance. */
export type Usage = Allowance;

/** The allowance at the start of the outer read: its capacity. */
export function allowanceOf(capacity: Capacity): Allowance {
    return {
        items: capacity.itemsPerRead,
        decodedBytes: capacity.decodedBytesPerRead,
        rebuiltBytes: capacity.rebuiltBytesPerRead,
        formedBytes: capacity.formedBytesPerRead,
        labelledBytes: capacity.labelledBytesPerRead,
        labellingUnits: capacity.labellingUnits,
        cryptographicUnits: capacity.cryptographicUnits,
    };
}

/** The allowance that remains when a read has consumed `usage`. */
export function spend(left: Allowance, usage: Usage): Allowance {
    const less = (limit: bigint, used: bigint): bigint =>
        limit > used ? limit - used : 0n;
    return {
        items: less(left.items, usage.items),
        decodedBytes: less(left.decodedBytes, usage.decodedBytes),
        rebuiltBytes: less(left.rebuiltBytes, usage.rebuiltBytes),
        formedBytes: less(left.formedBytes, usage.formedBytes),
        labelledBytes: less(left.labelledBytes, usage.labelledBytes),
        labellingUnits: less(left.labellingUnits, usage.labellingUnits),
        cryptographicUnits: less(
            left.cryptographicUnits,
            usage.cryptographicUnits,
        ),
    };
}

/** The capacity of a nested read: the outer capacity, with the shared values and the access `whole` (PF-bundle-14). */
export function nestedCapacity(outer: Capacity, left: Allowance): Capacity {
    return {
        ...outer,
        itemsPerRead: left.items,
        decodedBytesPerRead: left.decodedBytes,
        rebuiltBytesPerRead: left.rebuiltBytes,
        formedBytesPerRead: left.formedBytes,
        labelledBytesPerRead: left.labelledBytes,
        labellingUnits: left.labellingUnits,
        cryptographicUnits: left.cryptographicUnits,
        access: "whole",
    };
}

/** What a nested read gives the checks of the files above it. */
export interface NestedRead {
    /** The read fails the condition of check 4. */
    readonly notAFile: boolean;
    /** The result holds a finding `exceeds_capacity`. */
    readonly limited: boolean;
    /** The nested-file terms of the file: none unless it declares the profile. */
    readonly terms: readonly NestedTerm[];
    readonly usage: Usage;
    /**
     * The result of the read, completed with the findings that the checks of the profile give for
     * the nested-file terms of the file once the tree of nested reads is done (PF-bundle-12).
     */
    readonly finish: (failures: ReadonlyMap<number, bigint>) => ReadResult;
}

/** One `nested_result` of PF-bundle section 4: the blob name, the depth and the result of the nested read. */
export interface NestedResult {
    readonly name: readonly [bigint, Uint8Array];
    readonly depth: number;
    readonly result: ReadResult;
}

/** Reads one nested file under `left` and returns what it gives, or throws the stop of its read. */
export type ReadNested = (
    bytes: Uint8Array,
    left: Allowance,
    name: readonly [bigint, Uint8Array],
    depth: number,
) => NestedRead;

interface Node {
    readonly depth: number;
    readonly name?: readonly [bigint, Uint8Array];
    readonly read?: NestedRead & { readonly children: readonly string[] };
}

/** The tree of nested files, by `E(name)` in hexadecimal. */
type Tree = Map<string, Node>;

/** Whether the file `key`, or the tree below it, holds a node that satisfies `holds`. */
function below(
    tree: Tree,
    key: string,
    holds: (node: Node) => boolean,
): boolean {
    const seen = new Set<string>();
    const pending = [key];
    while (pending.length > 0) {
        const current = pending.pop() as string;
        const node = tree.get(current);
        if (seen.has(current) || node === undefined) continue;
        seen.add(current);
        if (holds(node)) return true;
        if (node.read !== undefined) pending.push(...node.read.children);
    }
    return false;
}

/** The first of the checks 1 to 5 that `term` fails, given the tree. */
function firstFailure(term: NestedTerm, tree: Tree): number | undefined {
    switch (term.kind) {
        case "binding":
            return 1;
        case "size":
            return 2;
        case "unavailable":
            return 3;
        case "unchecked":
            return undefined;
        case "readable":
            break;
    }
    const key = term.key as string;
    const node = tree.get(key);
    // A file below one that fails check 4 is not enqueued: the tree holds nothing to judge.
    if (node === undefined) return undefined;
    if (node.read === undefined) {
        if (node.depth > DEPTH) return 5;
        throw new RangeError(
            "a readable nested file within the depth bound was not read",
        );
    }
    // A capacity-limited read holds back checks 4 and 5 (PF-bundle-15).
    if (below(tree, key, (one) => one.read?.limited === true)) return undefined;
    if (node.read.notAFile) return 4;
    return below(tree, key, (one) => one.depth > DEPTH) ? 5 : undefined;
}

type Level = Map<
    string,
    { name: readonly [bigint, Uint8Array]; term?: NestedTerm }
>;

/** Adds the nested files of `found` to `level` and returns their keys. */
function enqueue(
    found: readonly NestedTerm[],
    tree: Tree,
    level: Level,
): string[] {
    const children: string[] = [];
    for (const term of found) {
        if (term.key === undefined || term.name === undefined) continue;
        children.push(term.key);
        if (tree.has(term.key)) continue;
        const held = level.get(term.key);
        if (held === undefined) {
            level.set(term.key, { name: term.name });
        }
        if (
            term.kind === "readable" &&
            level.get(term.key)?.term === undefined
        ) {
            level.set(term.key, { name: term.name, term });
        }
    }
    return children;
}

/**
 * Reads the nested files of the outer terms by ascending depth and, within a depth, by ascending
 * `E(name)`, each distinct blob once, under the allowance that the outer read and its nested reads
 * share, and returns the count of terms for which each check is the first to fail (PF-bundle
 * sections 4 and 6) with the `nested_results` of PF-bundle-12. Nested reads do not recurse.
 */
export function bundleFailures(
    outer: readonly NestedTerm[],
    outerUsage: Usage,
    capacity: Capacity,
    checks: number,
    readNested: ReadNested,
): { failures: Map<number, bigint>; nested: NestedResult[] } {
    const tree: Tree = new Map();
    let allowance = spend(allowanceOf(capacity), outerUsage);
    let level: Level = new Map();
    enqueue(outer, tree, level);
    for (let depth = 1; depth <= DEPTH; depth++) {
        const following: Level = new Map();
        for (const key of [...level.keys()].sort()) {
            if (tree.has(key)) continue;
            const { name, term } = level.get(key) as {
                name: readonly [bigint, Uint8Array];
                term?: NestedTerm;
            };
            if (term === undefined || term.bytes === undefined) {
                tree.set(key, { depth });
                continue;
            }
            const read = readNested(term.bytes(), allowance, name, depth);
            allowance = spend(allowance, read.usage);
            const children = read.notAFile
                ? []
                : enqueue(read.terms, tree, following);
            tree.set(key, { depth, name, read: { ...read, children } });
        }
        level = following;
    }
    for (const [key] of level) {
        if (!tree.has(key)) tree.set(key, { depth: DEPTH + 1 });
    }
    const nested = [...tree]
        .filter(([, node]) => node.read !== undefined)
        .sort((a, b) => a[1].depth - b[1].depth || (a[0] < b[0] ? -1 : 1))
        .map(([, node]) => {
            const read = node.read as NonNullable<Node["read"]>;
            return {
                name: node.name as readonly [bigint, Uint8Array],
                depth: node.depth,
                result: read.finish(failuresOf(read.terms, tree, checks)),
            };
        });
    return { failures: failuresOf(outer, tree, checks), nested };
}

/** The count of the terms for which each of the checks `1` to `checks` is the first to fail. */
function failuresOf(
    terms: readonly NestedTerm[],
    tree: Tree,
    checks: number,
): Map<number, bigint> {
    const failed = new Map<number, bigint>();
    for (const term of terms) {
        const check = firstFailure(term, tree);
        if (check !== undefined && check <= checks) {
            failed.set(check, (failed.get(check) ?? 0n) + 1n);
        }
    }
    return new Map([...failed].sort((a, b) => a[0] - b[0]));
}
