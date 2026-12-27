// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `rollset` (PF-rollset section 5): a catalogue of the members of a
//! rolled series of files, judged over the default graph of the visible dataset.

import { Catalogue, VALUE_OCTETS, VALUE_UINT } from "./v2_profile_catalogue.js";
import type { ContentFold } from "./v2_content.js";
import type { LabellingLine } from "./v2_labelling.js";

/** The value `rollset` of the profile table (P2 4.1). */
export const ROLLSET_PROFILE = 7n;

/** The number of checks of the profile (PF-rollset section 1). */
export const ROLLSET_CHECKS = 6;

const NAMESPACE = "https://w3id.org/gts/pf/rollset#";
const BINDS = ["content", "head", "bytes"] as const;

/** A failed check and the number of nodes that it judged failing. */
export interface RollsetViolation {
    readonly check: number;
    readonly count: bigint;
}

class Graph extends Catalogue {
    vocabulary(name: string): number | undefined {
        return this.iri(NAMESPACE + name);
    }

    statements(node: number, predicate: string): number[] {
        return this.objects(node, this.vocabulary(predicate));
    }

    /** The value of the only statement of `predicate`, if it is of `kind`. */
    one(
        node: number,
        predicate: string,
        kind: number,
    ): bigint | Uint8Array | undefined {
        const found = this.statements(node, predicate);
        return found.length === 1 ? this.value(found[0], kind) : undefined;
    }

    /** The datatype of a literal term, with `rdf:langString` and `rdf:dirLangString` for a language literal. */
    datatype(ref: number): string | undefined {
        const term = this.term(ref);
        return term.kind === "literal" ? term.datatype : undefined;
    }

    binds(node: number): string | undefined {
        const found = this.statements(node, "binds");
        if (found.length !== 1) return undefined;
        const term = this.term(found[0]);
        return term.kind === "iri"
            ? BINDS.find((name) => term.value === NAMESPACE + name)
            : undefined;
    }

    /** Check 1: one catalogue with one order predicate and one order datatype, each an IRI. */
    catalogue(): number | undefined {
        const nodes = this.nodesOf(this.vocabulary("Catalogue"));
        if (nodes.length !== 1) return undefined;
        for (const predicate of ["orderPredicate", "orderDatatype"]) {
            const found = this.statements(nodes[0], predicate);
            if (found.length !== 1 || this.term(found[0]).kind !== "iri") {
                return undefined;
            }
        }
        return nodes[0];
    }

    /** Check 2: attached, and exactly one value of each statement, in its form. */
    hasForms(member: number, attached: ReadonlySet<number>): boolean {
        if (!attached.has(member)) return false;
        for (const name of ["ordinal", "entryCount"]) {
            if (this.one(member, name, VALUE_UINT) === undefined) return false;
        }
        for (const name of ["head", "fileDigest"]) {
            if (this.one(member, name, VALUE_OCTETS) === undefined) {
                return false;
            }
        }
        for (const name of ["orderMin", "orderMax"]) {
            const found = this.statements(member, name);
            if (found.length !== 1 || this.datatype(found[0]) === undefined) {
                return false;
            }
        }
        return this.binds(member) !== undefined;
    }

    isOrdinal(
        members: ReadonlySet<number>,
        node: number,
        ordinal: bigint,
    ): boolean {
        return (
            members.has(node) &&
            this.one(node, "ordinal", VALUE_UINT) === ordinal
        );
    }
}

/**
 * The failing checks `1` to `checks` of the fold of a file, each with its count of judged nodes.
 * Check 1 judges the file as one node and ends the judgement when it fails; checks 2 to 6 judge
 * each member alone, and the first check that a member fails is its one finding.
 */
export function rollsetViolations(
    fold: ContentFold,
    hidden: ReadonlySet<LabellingLine>,
    checks: number,
): RollsetViolation[] {
    const graph = new Graph(fold, hidden);
    const catalogue = graph.catalogue();
    if (catalogue === undefined) return [{ check: 1, count: 1n }];
    const members = graph.nodesOf(graph.vocabulary("Member"));
    const nodes = new Set(members);
    const attached = new Set(graph.statements(catalogue, "member"));
    const ordinals = new Map<number, bigint>();
    for (const member of members) {
        if (graph.hasForms(member, attached)) {
            ordinals.set(
                member,
                graph.one(member, "ordinal", VALUE_UINT) as bigint,
            );
        }
    }
    const seen = new Map<bigint, number>();
    for (const ordinal of ordinals.values()) {
        seen.set(ordinal, (seen.get(ordinal) ?? 0) + 1);
    }
    const orderType = graph.term(
        graph.statements(catalogue, "orderDatatype")[0],
    );
    const orderDatatype = orderType.kind === "iri" ? orderType.value : "";
    const failed = new Map<number, bigint>();
    for (const member of members) {
        const check = firstFailure(
            graph,
            member,
            ordinals,
            seen,
            orderDatatype,
            nodes,
        );
        if (check !== undefined && check <= checks) {
            failed.set(check, (failed.get(check) ?? 0n) + 1n);
        }
    }
    return [...failed.entries()]
        .sort(([a], [b]) => a - b)
        .map(([check, count]) => ({ check, count }));
}

function firstFailure(
    graph: Graph,
    member: number,
    ordinals: ReadonlyMap<number, bigint>,
    seen: ReadonlyMap<bigint, number>,
    orderDatatype: string,
    members: ReadonlySet<number>,
): number | undefined {
    const k = ordinals.get(member);
    if (k === undefined) return 2;
    if (k < 1n || k > BigInt(members.size) || seen.get(k) !== 1) return 3;
    const predecessor = graph.statements(member, "predecessor");
    if (k === 1n) {
        if (predecessor.length > 0) return 4;
    } else if (
        predecessor.length !== 1 ||
        !graph.isOrdinal(members, predecessor[0], k - 1n)
    ) {
        return 4;
    }
    const digest = graph.statements(member, "contentDigest");
    if (graph.binds(member) === "content") {
        if (
            digest.length !== 1 ||
            graph.value(digest[0], VALUE_OCTETS) === undefined
        ) {
            return 5;
        }
    } else if (digest.length > 0) {
        return 5;
    }
    for (const name of ["orderMin", "orderMax"]) {
        if (
            graph.datatype(graph.statements(member, name)[0]) !== orderDatatype
        ) {
            return 6;
        }
    }
    return undefined;
}
