// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `files` (PF-files section 5): the entries of a file tree, judged over
//! the default graph of the visible dataset.

import { Buffer } from "node:buffer";
import { Catalogue, VALUE_OCTETS, VALUE_UINT } from "./v2_profile_catalogue.js";
import type { ContentFold } from "./v2_content.js";
import type { LabellingLine } from "./v2_labelling.js";

/** The value `files` of the profile table (P2 4.1). */
export const FILES_PROFILE = 5n;

const F = "https://w3id.org/gts/pf/files#";
const RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XSD_STRING = "http://www.w3.org/2001/XMLSchema#string";
const VALUE_TIME = 4;

const KINDS = [
    "RegularFile",
    "Directory",
    "SymbolicLink",
    "HardLink",
    "Fifo",
    "CharacterDevice",
    "BlockDevice",
    "Socket",
] as const;
const PERMISSIONS = [
    "OwnerRead",
    "OwnerWrite",
    "OwnerExecute",
    "GroupRead",
    "GroupWrite",
    "GroupExecute",
    "OtherRead",
    "OtherWrite",
    "OtherExecute",
    "SetUserId",
    "SetGroupId",
    "Sticky",
];
/** Each property and the range that it allows (section 2.4). */
const RANGES: ReadonlyMap<string, string> = new Map([
    ["path", "list"],
    ["kind", "kind"],
    ["permission", "permission"],
    ["modified", "time"],
    ["ownerId", "count"],
    ["groupId", "count"],
    ["ownerName", "name"],
    ["groupName", "name"],
    ["deviceMajor", "count"],
    ["deviceMinor", "count"],
    ["linkTarget", "name"],
    ["hardLinkOf", "node"],
    ["extendedAttribute", "node"],
    ["attributeName", "name"],
    ["attributeValue", "octets"],
    ["archiveRecord", "node"],
    ["recordKey", "key"],
    ["recordValue", "octets"],
]);
const ENTRY_PROPERTIES = new Set([
    "path",
    "kind",
    "permission",
    "modified",
    "ownerId",
    "groupId",
    "ownerName",
    "groupName",
    "extendedAttribute",
    "archiveRecord",
]);
const FUNCTIONAL = ["modified", "ownerId", "groupId", "ownerName", "groupName"];
const EXACTLY_ONE = [
    "deviceMajor",
    "deviceMinor",
    "linkTarget",
    "hardLinkOf",
    "attributeName",
    "attributeValue",
    "recordKey",
    "recordValue",
];
const REQUIRED: ReadonlyMap<string, readonly string[]> = new Map([
    ["CharacterDevice", ["deviceMajor", "deviceMinor"]],
    ["BlockDevice", ["deviceMajor", "deviceMinor"]],
    ["SymbolicLink", ["linkTarget"]],
    ["HardLink", ["hardLinkOf"]],
]);
const KIND_OF_PROPERTY: ReadonlyMap<string, readonly string[]> = new Map([
    ["deviceMajor", ["CharacterDevice", "BlockDevice"]],
    ["deviceMinor", ["CharacterDevice", "BlockDevice"]],
    ["linkTarget", ["SymbolicLink"]],
    ["hardLinkOf", ["HardLink"]],
]);
const INVALID_COMPONENTS = ["", ".", ".."];

/** A failed check and the number of subjects that it judged failing. */
export interface FilesViolation {
    readonly check: number;
    readonly count: bigint;
}

class Tree extends Catalogue {
    readonly property = new Map<string, number | undefined>();
    readonly kindId = new Map<string, number | undefined>();
    readonly permissionIds = new Set<number>();
    readonly nil: number | undefined;
    readonly first: number | undefined;
    readonly rest: number | undefined;
    readonly entries: number[];
    readonly entrySet: ReadonlySet<number>;

    constructor(fold: ContentFold, hidden: ReadonlySet<LabellingLine>) {
        super(fold, hidden);
        for (const name of RANGES.keys()) {
            this.property.set(name, this.iri(F + name));
        }
        this.nil = this.iri(RDF + "nil");
        this.first = this.iri(RDF + "first");
        this.rest = this.iri(RDF + "rest");
        for (const name of KINDS) this.kindId.set(name, this.iri(F + name));
        for (const name of PERMISSIONS) {
            const id = this.iri(F + name);
            if (id !== undefined) this.permissionIds.add(id);
        }
        this.entries = this.nodesOf(this.iri(F + "Entry"));
        this.entrySet = new Set(this.entries);
    }

    named(node: number, name: string): number[] {
        return this.objects(node, this.property.get(name));
    }

    octets(ref: number): Uint8Array | undefined {
        const value = this.value(ref, VALUE_OCTETS);
        return value instanceof Uint8Array ? value : undefined;
    }

    /** The kind of `node` if it has exactly one `f:kind` of the eight. */
    kindName(node: number): string | undefined {
        const found = this.named(node, "kind");
        if (found.length !== 1) return undefined;
        const path = this.named(node, "path");
        if (
            path.length === 1 &&
            path[0] === this.nil &&
            found[0] !== this.kindId.get("Directory")
        ) {
            return undefined;
        }
        return KINDS.find((name) => this.kindId.get(name) === found[0]);
    }

    /** The members of the list at `head`, `[]` for `rdf:nil` (section 2.3). */
    members(head: number): number[] | undefined {
        if (head === this.nil) return [];
        const members: number[] = [];
        const seen = new Set<number>();
        let node = head;
        while (node !== this.nil) {
            if (
                seen.has(node) ||
                this.term(node).kind !== "blank" ||
                this.into.get(node) !== 1 ||
                this.first === undefined ||
                this.rest === undefined
            ) {
                return undefined;
            }
            seen.add(node);
            const first = this.objects(node, this.first);
            const rest = this.objects(node, this.rest);
            if (first.length !== 1 || rest.length !== 1) return undefined;
            members.push(first[0]);
            node = rest[0];
        }
        return members;
    }

    path(node: number): number[] | undefined {
        const found = this.named(node, "path");
        return found.length === 1 ? this.members(found[0]) : undefined;
    }

    validComponent(ref: number): boolean {
        const octets = this.octets(ref);
        return (
            octets !== undefined &&
            !INVALID_COMPONENTS.includes(Buffer.from(octets).toString("latin1"))
        );
    }

    /** The valid paths of the entries, each as its components joined unambiguously. */
    paths(): Map<number, string[]> {
        const found = new Map<number, string[]>();
        for (const node of this.entries) {
            const path = this.path(node);
            if (
                path !== undefined &&
                path.every((m) => this.validComponent(m))
            ) {
                found.set(
                    node,
                    path.map((m) =>
                        Buffer.from(this.octets(m) as Uint8Array).toString(
                            "hex",
                        ),
                    ),
                );
            }
        }
        return found;
    }

    records(name: string): Set<number> {
        const found = new Set<number>();
        for (const node of this.out.keys()) {
            this.named(node, name).forEach((object) => found.add(object));
        }
        return found;
    }

    inRange(kind: string, ref: number): boolean {
        const term = this.term(ref);
        switch (kind) {
            case "list":
                return term.kind === "blank" || ref === this.nil;
            case "kind":
                return [...this.kindId.values()].includes(ref);
            case "permission":
                return this.permissionIds.has(ref);
            case "time":
                return this.valueKind(ref) === VALUE_TIME;
            case "count":
                return this.value(ref, VALUE_UINT) !== undefined;
            case "name": {
                const octets = this.octets(ref);
                return octets !== undefined && octets.length > 0;
            }
            case "octets":
                return this.octets(ref) !== undefined;
            case "key":
                return (
                    term.kind === "literal" &&
                    term.language === null &&
                    term.datatype === XSD_STRING &&
                    term.lexical.length > 0
                );
            default:
                return term.kind === "iri" || term.kind === "blank";
        }
    }
}

function count<T>(items: Iterable<T>, test: (item: T) => boolean): number {
    let total = 0;
    for (const item of items) if (test(item)) total++;
    return total;
}

type Judge = (tree: Tree) => number;

const JUDGES: readonly Judge[] = [
    // 1: not exactly one path statement, or a path that is not well formed.
    (tree) => count(tree.entries, (node) => tree.path(node) === undefined),
    // 2: a well-formed path with a member that is not a valid component.
    (tree) =>
        count(tree.entries, (node) => {
            const path = tree.path(node);
            return (
                path !== undefined && !path.every((m) => tree.validComponent(m))
            );
        }),
    // 3: a valid path equal to the path of another entry.
    (tree) => {
        const paths = [...tree.paths().values()].map((path) => path.join("/"));
        const seen = new Map<string, number>();
        paths.forEach((path) => seen.set(path, (seen.get(path) ?? 0) + 1));
        return count(paths, (path) => (seen.get(path) ?? 0) > 1);
    },
    // 4: a proper non-empty prefix that is the path of no directory entry.
    (tree) => {
        const paths = tree.paths();
        const directories = new Set<string>();
        for (const [node, path] of paths) {
            if (tree.kindName(node) === "Directory") {
                directories.add(path.join("/"));
            }
        }
        return count(paths.values(), (path) => {
            for (let end = 1; end < path.length; end++) {
                if (!directories.has(path.slice(0, end).join("/"))) return true;
            }
            return false;
        });
    },
    // 5: not exactly one of the eight kinds, or a root that is no directory.
    (tree) =>
        count(tree.entries, (node) => {
            const kind = tree.kindName(node);
            const found = tree.named(node, "path");
            const root = found.length === 1 && found[0] === tree.nil;
            return kind === undefined || (root && kind !== "Directory");
        }),
    // 6: a regular file without one blob binding, or another kind with one.
    (tree) =>
        count(tree.entries, (node) => {
            const kind = tree.kindName(node);
            const bindings = tree.bindings.get(node) ?? 0;
            if (kind === "RegularFile") {
                return (
                    bindings !== 1 || (tree.blobBindings.get(node) ?? 0) !== 1
                );
            }
            return kind !== undefined && bindings > 0;
        }),
    // 7: a repeated functional or exactly-one property, or a missing one.
    (tree) => {
        const failing = new Set<number>();
        for (const node of tree.out.keys()) {
            if (
                [...FUNCTIONAL, ...EXACTLY_ONE].some(
                    (name) => tree.named(node, name).length > 1,
                )
            ) {
                failing.add(node);
            }
        }
        for (const node of tree.entries) {
            const kind = tree.kindName(node);
            const required =
                kind === undefined ? undefined : REQUIRED.get(kind);
            if (required?.some((name) => tree.named(node, name).length === 0)) {
                failing.add(node);
            }
        }
        for (const [name, own] of [
            ["extendedAttribute", ["attributeName", "attributeValue"]],
            ["archiveRecord", ["recordKey", "recordValue"]],
        ] as const) {
            for (const record of tree.records(name)) {
                if (
                    own.some(
                        (property) => tree.named(record, property).length === 0,
                    )
                ) {
                    failing.add(record);
                }
            }
        }
        return failing.size;
    },
    // 8: a property statement on a subject outside the property's domain.
    (tree) => {
        const attributes = tree.records("extendedAttribute");
        const archives = tree.records("archiveRecord");
        const failing = new Set<number>();
        for (const node of tree.out.keys()) {
            for (const name of RANGES.keys()) {
                if (tree.named(node, name).length === 0) continue;
                let ok = true;
                if (ENTRY_PROPERTIES.has(name)) {
                    ok = tree.entrySet.has(node);
                } else if (KIND_OF_PROPERTY.has(name)) {
                    const kind = tree.kindName(node);
                    ok =
                        tree.entrySet.has(node) &&
                        kind !== undefined &&
                        (
                            KIND_OF_PROPERTY.get(name) as readonly string[]
                        ).includes(kind);
                } else if (
                    name === "attributeName" ||
                    name === "attributeValue"
                ) {
                    ok = attributes.has(node);
                } else if (name === "recordKey" || name === "recordValue") {
                    ok = archives.has(node);
                }
                if (!ok) failing.add(node);
            }
        }
        for (const name of ["extendedAttribute", "archiveRecord"]) {
            const counted = new Map<number, number>();
            for (const node of tree.out.keys()) {
                for (const object of tree.named(node, name)) {
                    counted.set(object, (counted.get(object) ?? 0) + 1);
                }
            }
            for (const [record, total] of counted) {
                if (total > 1) failing.add(record);
            }
        }
        return failing.size;
    },
    // 9: a property statement whose object is not of the property's range.
    (tree) => {
        const failing = new Set<number>();
        for (const node of tree.out.keys()) {
            for (const [name, kind] of RANGES) {
                if (
                    tree
                        .named(node, name)
                        .some((object) => !tree.inRange(kind, object))
                ) {
                    failing.add(node);
                }
            }
        }
        return failing.size;
    },
    // 10: a hard link whose single target is not a regular-file entry.
    (tree) =>
        count(tree.entries, (node) => {
            if (tree.kindName(node) !== "HardLink") return false;
            return tree
                .named(node, "hardLinkOf")
                .some(
                    (target) =>
                        !tree.entrySet.has(target) ||
                        tree.kindName(target) !== "RegularFile",
                );
        }),
    // 11: two attribute records of one name or two archive records of one key.
    (tree) =>
        count(tree.entries, (node) =>
            [
                ["extendedAttribute", "attributeName"],
                ["archiveRecord", "recordKey"],
            ].some(([link, name]) => {
                const seen = new Map<number, number>();
                for (const record of tree.named(node, link)) {
                    for (const object of new Set(tree.named(record, name))) {
                        seen.set(object, (seen.get(object) ?? 0) + 1);
                    }
                }
                return [...seen.values()].some((total) => total > 1);
            }),
        ),
];

/** The failing checks up to `checks`, each with its count of subjects, in the order of the checks. */
export function filesViolations(
    fold: ContentFold,
    hidden: ReadonlySet<LabellingLine>,
    checks: number,
): FilesViolation[] {
    const tree = new Tree(fold, hidden);
    const found: FilesViolation[] = [];
    JUDGES.slice(0, checks).forEach((judge, index) => {
        const total = judge(tree);
        if (total > 0) found.push({ check: index + 1, count: BigInt(total) });
    });
    return found;
}
