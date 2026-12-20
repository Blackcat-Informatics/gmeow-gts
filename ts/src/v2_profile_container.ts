// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of the profile `container` (PF-container section 6): the exports and observations of
//! a container archive, judged over the visible dataset and the graph states of the file.

import { Buffer } from "node:buffer";
import type { BlobEntry } from "./v2_blobs.js";
import {
    LINE_ANNOTATION,
    LINE_BINDING,
    LINE_EMPTY_GRAPH,
    LINE_QUAD,
    lineKey,
    type ContentFold,
} from "./v2_content.js";
import type { LabellingLine, LabellingTerm } from "./v2_labelling.js";
import { Catalogue } from "./v2_profile_catalogue.js";

/** The value `container` of the profile table (P2 4.1). */
export const CONTAINER_PROFILE = 6n;
/** The check that judges the header of a segment (PF-container section 6, check 14). */
export const CANONICAL_CLAIM = 14;
const CHECKS = 17;
const LATE = 15;

const NAMESPACE = "https://w3id.org/gts/pf/container#";
const VALUE_BOOL = 1;
const VALUE_UINT = 2;
const VALUE_TIME = 4;
const VALUE_OCTETS = 5;
/** The tag of the `state` referent of a binding (P3 6.2). */
const STATE_REFERENT = 3n;
const BLOB_REFERENT = 1n;

type Range =
    "iri" | "node" | "export" | "kind" | "time" | "truth" | "count" | "octets";
type Property = readonly [string, number, number | undefined, Range];

/** Name, least and greatest number of statements, and the range of the objects (3.3 and 3.4). */
const EXPORT_PROPERTIES: readonly Property[] = [
    ["previousExport", 0, 1, "export"],
    ["root", 1, 1, "iri"],
    ["retrievedBy", 1, 1, "iri"],
    ["exportedAt", 1, 1, "time"],
    ["complete", 1, 1, "truth"],
];
const OBSERVATION_PROPERTIES: readonly Property[] = [
    ["export", 1, 1, "export"],
    ["resource", 1, 1, "iri"],
    ["retrievedIri", 0, 1, "iri"],
    ["kind", 1, 1, "kind"],
    ["retrievedAt", 1, 1, "time"],
    ["lastModified", 0, 1, "time"],
    ["mediaType", 0, 1, "octets"],
    ["entityTag", 0, 1, "octets"],
    ["graph", 0, 1, "node"],
    ["status", 0, 1, "count"],
    ["auxiliaryFor", 0, 1, "iri"],
    ["contains", 0, undefined, "iri"],
    ["parent", 0, 1, "iri"],
    ["managedPredicate", 0, undefined, "iri"],
];
const KINDS = [
    "RdfResource",
    "NonRdfResource",
    "ContainerResource",
    "Unreadable",
    "Absent",
] as const;
const NAMES: readonly string[] = [
    "Export",
    "Observation",
    "relationType",
    ...KINDS,
    ...EXPORT_PROPERTIES.map(([name]) => name),
    ...OBSERVATION_PROPERTIES.map(([name]) => name),
];

/** The fold of the graph state that a commit names, with its blob set. */
export interface StateFold {
    readonly fold: ContentFold;
    readonly entries: readonly BlobEntry[];
}

/** What the checks read beside the fold of the file. */
export interface ContainerContext {
    /** The items and inner frames of the file that are `suppress` frames (check 1). */
    readonly suppressFrames: number;
    /** The blob set of the fold of the file. */
    readonly blobEntries: readonly BlobEntry[];
    /** The graph state that the commit with the effective identifier, in hexadecimal, names. */
    readonly state: (identifier: string) => StateFold | undefined;
}

/** A failed check and the number of items that it judged failing. */
export interface ContainerViolation {
    readonly check: number;
    readonly count: bigint;
}

function entryName(entry: BlobEntry): string {
    return `${entry.algorithm}:${Buffer.from(entry.digest).toString("hex")}`;
}

function sameEntry(left: BlobEntry, right: BlobEntry): boolean {
    return (
        (left.state !== "external") === (right.state !== "external") &&
        left.length === right.length &&
        left.mediaTypes.length === right.mediaTypes.length &&
        left.mediaTypes.every(
            (media, index) => media === right.mediaTypes[index],
        )
    );
}

/** The graph that a line is in: its graph slot, or its own name for an empty graph. */
function graphOf(line: LabellingLine): number | null {
    return line.kind === LINE_EMPTY_GRAPH
        ? line.terms[0]
        : (line.graph ?? null);
}

function slotsOf(line: LabellingLine): number[] {
    const graph = graphOf(line);
    return line.graph == null || line.kind === LINE_EMPTY_GRAPH
        ? [...line.terms]
        : [...line.terms, graph as number];
}

/** The fold of a state, with the terms of the file mapped into it (PF-container-13). */
class StateView {
    private readonly mapped = new Map<number, number | undefined>();
    private readonly keys: ReadonlySet<string>;

    constructor(
        private readonly file: readonly LabellingTerm[],
        readonly state: StateFold,
    ) {
        this.keys = new Set(state.fold.lines.map(lineKey));
    }

    /** The id in the state of a term of the file, `undefined` when the state does not hold it. */
    ref(id: number): number | undefined {
        if (this.mapped.has(id)) return this.mapped.get(id);
        const term = this.file[id];
        let found: number | undefined;
        if (term.kind === "triple") {
            const subject = this.ref(term.subject);
            const predicate = this.ref(term.predicate);
            const object = this.ref(term.object);
            found =
                subject === undefined ||
                predicate === undefined ||
                object === undefined
                    ? undefined
                    : this.state.fold.terms.find({
                          kind: "triple",
                          subject,
                          predicate,
                          object,
                      });
        } else {
            found = this.state.fold.terms.find(term);
        }
        this.mapped.set(id, found);
        return found;
    }

    /** Whether a line of the file is a line of the state's fold, hidden or visible. */
    holds(line: LabellingLine): boolean {
        const terms = line.terms.map((id) => this.ref(id));
        const named = line.graph != null;
        const graph = named ? this.ref(line.graph) : undefined;
        if (terms.includes(undefined) || (named && graph === undefined)) {
            return false;
        }
        return this.keys.has(
            lineKey({
                ...line,
                terms: terms as number[],
                graph: named ? graph : line.graph,
            }),
        );
    }
}

class Archive extends Catalogue {
    readonly vocabulary = new Map<string, number | undefined>();
    readonly exports: ReadonlySet<number>;
    readonly observations: ReadonlySet<number>;
    readonly kindIds: ReadonlySet<number>;
    readonly graphOwners = new Map<number, Set<number>>();

    constructor(
        fold: ContentFold,
        hidden: ReadonlySet<LabellingLine>,
        private readonly context: ContainerContext,
    ) {
        super(fold, hidden);
        for (const name of NAMES) {
            this.vocabulary.set(name, this.iri(NAMESPACE + name));
        }
        this.exports = new Set(this.nodesOf(this.vocabulary.get("Export")));
        this.observations = new Set(
            this.nodesOf(this.vocabulary.get("Observation")),
        );
        this.kindIds = new Set(
            KINDS.map((name) => this.vocabulary.get(name)).filter(
                (id): id is number => id !== undefined,
            ),
        );
        for (const observation of this.observations) {
            for (const name of this.named(observation, "graph")) {
                const owners = this.graphOwners.get(name) ?? new Set<number>();
                owners.add(observation);
                this.graphOwners.set(name, owners);
            }
        }
    }

    named(node: number, name: string): number[] {
        return this.objects(node, this.vocabulary.get(name));
    }

    one(node: number, name: string): number | undefined {
        const found = this.named(node, name);
        return found.length === 1 ? found[0] : undefined;
    }

    inRange(id: number, range: Range): boolean {
        const term = this.term(id);
        const isIri = term.kind === "iri";
        switch (range) {
            case "iri":
                return isIri;
            case "node":
                return isIri || term.kind === "blank";
            case "export":
                return isIri && this.exports.has(id);
            case "kind":
                return this.kindIds.has(id);
            case "time":
                return this.valueKind(id) === VALUE_TIME;
            case "truth":
                return this.valueKind(id) === VALUE_BOOL;
            case "count":
                return this.valueKind(id) === VALUE_UINT;
            case "octets": {
                const octets = this.value(id, VALUE_OCTETS);
                return octets instanceof Uint8Array && octets.length > 0;
            }
        }
    }

    holds(subject: number, properties: readonly Property[]): boolean {
        for (const [name, least, most, range] of properties) {
            const found = this.named(subject, name);
            if (found.length < least) return false;
            if (most !== undefined && found.length > most) return false;
            if (!found.every((id) => this.inRange(id, range))) return false;
        }
        return true;
    }

    hasAny(subject: number, names: readonly string[]): boolean {
        return names.some((name) => this.named(subject, name).length > 0);
    }

    kindName(observation: number): string | undefined {
        const found = this.one(observation, "kind");
        return found === undefined
            ? undefined
            : KINDS.find((name) => this.vocabulary.get(name) === found);
    }

    exportState(): number {
        let failed = 0;
        for (const node of this.exports) {
            const found = this.referents.get(node) ?? [];
            if (
                found.length !== 1 ||
                BigInt(found[0].referent[0] as bigint) !== STATE_REFERENT
            ) {
                failed++;
            }
        }
        return failed;
    }

    /** The place of each export when the exports form one chain, `undefined` otherwise (check 3). */
    chain(): Map<number, number> | undefined {
        const firsts = [...this.exports].filter(
            (node) => this.named(node, "previousExport").length === 0,
        );
        if (firsts.length !== 1) return undefined;
        const named = new Map<number, number>();
        for (const node of this.exports) {
            for (const earlier of this.named(node, "previousExport")) {
                named.set(earlier, (named.get(earlier) ?? 0) + 1);
            }
        }
        if ([...named.values()].some((times) => times > 1)) return undefined;
        const places = new Map<number, number>();
        for (const node of this.exports) {
            const walked = [node];
            let at = node;
            while (at !== firsts[0]) {
                const previous = this.named(at, "previousExport");
                if (
                    previous.length !== 1 ||
                    !this.exports.has(previous[0]) ||
                    walked.includes(previous[0])
                ) {
                    return undefined;
                }
                at = previous[0];
                walked.push(at);
            }
            places.set(node, walked.length - 1);
        }
        return places;
    }

    exportProperties(): number {
        let failed = 0;
        for (const node of this.exports) {
            if (
                this.term(node).kind !== "iri" ||
                !this.holds(node, EXPORT_PROPERTIES)
            ) {
                failed++;
            }
        }
        return failed;
    }

    observationProperties(): number {
        const observationNames = [
            ...OBSERVATION_PROPERTIES.map(([name]) => name),
            "relationType",
        ];
        const exportNames = EXPORT_PROPERTIES.map(([name]) => name);
        let failed = 0;
        for (const subject of this.out.keys()) {
            let wrong: boolean;
            if (this.observations.has(subject)) {
                const auxiliary = this.named(subject, "auxiliaryFor");
                const relation = this.named(subject, "relationType");
                wrong =
                    !this.holds(subject, OBSERVATION_PROPERTIES) ||
                    relation.length !== (auxiliary.length > 0 ? 1 : 0) ||
                    !relation.every((id) => this.inRange(id, "octets"));
            } else {
                wrong = this.hasAny(subject, observationNames);
            }
            if (!wrong && !this.exports.has(subject)) {
                wrong = this.hasAny(subject, exportNames);
            }
            if (wrong) failed++;
        }
        return failed;
    }

    observationDuplicate(): number {
        const byPair = new Map<string, number>();
        for (const observation of this.observations) {
            const resources = [
                ...new Set(this.named(observation, "resource")),
            ].sort((a, b) => a - b);
            const exports = [
                ...new Set(this.named(observation, "export")),
            ].sort((a, b) => a - b);
            if (resources.length > 0 && exports.length > 0) {
                const key = JSON.stringify([resources, exports]);
                byPair.set(key, (byPair.get(key) ?? 0) + 1);
            }
        }
        let failed = 0;
        for (const total of byPair.values()) if (total > 1) failed += total;
        return failed;
    }

    kindContent(): number {
        let failed = 0;
        for (const observation of this.observations) {
            const kind = this.kindName(observation);
            if (kind === undefined) continue;
            const count = (name: string): number =>
                this.named(observation, name).length;
            const found = this.referents.get(observation) ?? [];
            const blob =
                found.length === 1 &&
                BigInt(found[0].referent[0] as bigint) === BLOB_REFERENT;
            const bare = found.length === 0;
            let holds: boolean;
            switch (kind) {
                case "RdfResource":
                    holds =
                        count("graph") === 1 &&
                        bare &&
                        count("status") === 0 &&
                        count("contains") === 0;
                    break;
                case "NonRdfResource":
                    holds =
                        count("graph") === 0 &&
                        blob &&
                        count("status") === 0 &&
                        count("contains") === 0 &&
                        count("mediaType") > 0;
                    break;
                case "ContainerResource":
                    holds =
                        count("graph") <= 1 && bare && count("status") === 0;
                    break;
                case "Unreadable":
                    holds =
                        count("graph") === 0 &&
                        bare &&
                        count("status") <= 1 &&
                        count("contains") === 0;
                    break;
                default:
                    holds =
                        bare &&
                        [
                            "graph",
                            "status",
                            "contains",
                            "mediaType",
                            "entityTag",
                            "lastModified",
                        ].every((name) => count(name) === 0);
            }
            if (!holds) failed++;
        }
        return failed;
    }

    graphShared(): number {
        const shared = new Set<number>();
        for (const owners of this.graphOwners.values()) {
            if (owners.size > 1) owners.forEach((owner) => shared.add(owner));
        }
        return shared.size;
    }

    graphOrphan(): number {
        const graphs = new Set<number>();
        for (const line of this.visible) {
            const graph = graphOf(line);
            if (graph !== null) graphs.add(graph);
        }
        let failed = 0;
        for (const graph of graphs) if (!this.graphOwners.has(graph)) failed++;
        return failed;
    }

    private blanks(root: number, found: Set<number>): void {
        const pending = [root];
        while (pending.length > 0) {
            const id = pending.pop() as number;
            const term = this.term(id);
            if (term.kind === "blank") found.add(id);
            else if (term.kind === "triple") {
                pending.push(term.subject, term.predicate, term.object);
            }
        }
    }

    blankShared(): number {
        const naming = this.vocabulary.get("graph");
        const graphs = new Map<number, Set<number | null>>();
        for (const line of this.visible) {
            const found = new Set<number>();
            for (const slot of slotsOf(line)) this.blanks(slot, found);
            const excepted =
                line.kind === LINE_QUAD &&
                line.graph == null &&
                line.terms[1] === naming &&
                this.observations.has(line.terms[0]) &&
                this.term(line.terms[2]).kind === "blank"
                    ? line.terms[2]
                    : undefined;
            for (const blank of found) {
                if (blank === excepted) continue;
                const places = graphs.get(blank) ?? new Set<number | null>();
                places.add(graphOf(line));
                graphs.set(blank, places);
            }
        }
        let failed = 0;
        for (const places of graphs.values()) {
            if (
                places.size > 1 &&
                [...places].some(
                    (place) => place !== null && this.graphOwners.has(place),
                )
            ) {
                failed++;
            }
        }
        return failed;
    }

    /** Checks 11 to 13 over the current observations (PF-container section 2). */
    current(chain: ReadonlyMap<number, number>): [number, number, number] {
        const current = new Map<
            number,
            { place: number; observation: number }
        >();
        for (const observation of [...this.observations].sort(
            (a, b) => a - b,
        )) {
            const resource = this.one(observation, "resource");
            const export_ = this.one(observation, "export");
            if (resource === undefined || export_ === undefined) continue;
            const place = chain.get(export_);
            if (place === undefined) continue;
            const held = current.get(resource);
            if (held === undefined || place > held.place) {
                current.set(resource, { place, observation });
            }
        }
        const absent = this.vocabulary.get("Absent");
        const objects = (resource: number, name: string): number[] => {
            const held = current.get(resource);
            return held === undefined ? [] : this.named(held.observation, name);
        };
        const live = (resource: number): boolean => {
            const held = current.get(resource);
            return (
                held !== undefined &&
                this.one(held.observation, "kind") !== absent
            );
        };
        const lives = new Set([...current.keys()].filter(live));
        let auxiliary = 0;
        let containment = 0;
        for (const resource of lives) {
            if (
                objects(resource, "auxiliaryFor").some((named) => !live(named))
            ) {
                auxiliary++;
            }
            if (
                objects(resource, "contains").some(
                    (member) => !current.has(member),
                )
            ) {
                containment++;
            }
        }
        const children = new Map<number, number[]>();
        for (const resource of lives) {
            for (const name of ["parent", "auxiliaryFor"]) {
                for (const named of objects(resource, name)) {
                    const held = children.get(named) ?? [];
                    held.push(resource);
                    children.set(named, held);
                }
            }
        }
        let top: number | undefined;
        for (const [node, place] of chain) {
            if (top === undefined || place > (chain.get(top) as number))
                top = node;
        }
        const reachable = new Set(
            top === undefined ? [] : this.named(top, "root"),
        );
        const pending = [...reachable];
        while (pending.length > 0) {
            const holder = pending.pop() as number;
            const reached = objects(holder, "contains").filter((member) =>
                lives.has(member),
            );
            for (const resource of [
                ...reached,
                ...(children.get(holder) ?? []),
            ]) {
                if (!reachable.has(resource)) {
                    reachable.add(resource);
                    pending.push(resource);
                }
            }
        }
        let outside = 0;
        for (const resource of lives) if (!reachable.has(resource)) outside++;
        return [auxiliary, containment, outside];
    }

    private subjectOf(triple: number): number | undefined {
        const term = this.term(triple);
        return term.kind === "triple" ? term.subject : undefined;
    }

    /** Checks 15 to 17 against the graph state that each export names. */
    late(): [number, number, number] {
        const failed: [Set<number>, Set<number>, Set<number>] = [
            new Set(),
            new Set(),
            new Set(),
        ];
        const views = new Map<string, StateView | undefined>();
        const observed = new Map<number, number[]>();
        for (const observation of [...this.out.keys()].sort((a, b) => a - b)) {
            for (const export_ of this.named(observation, "export")) {
                const held = observed.get(export_) ?? [];
                held.push(observation);
                observed.set(export_, held);
            }
        }
        for (const node of [...this.exports].sort((a, b) => a - b)) {
            for (const { referent } of this.referents.get(node) ?? []) {
                if (BigInt(referent[0] as bigint) !== STATE_REFERENT) continue;
                const identifier = Buffer.from(
                    referent[1] as Uint8Array,
                ).toString("hex");
                if (!views.has(identifier)) {
                    const held = this.context.state(identifier);
                    views.set(
                        identifier,
                        held === undefined
                            ? undefined
                            : new StateView(this.terms, held),
                    );
                }
                const view = views.get(identifier);
                if (view === undefined) continue;
                for (const observation of observed.get(node) ?? []) {
                    if (this.observationLate(observation, view))
                        failed[0].add(observation);
                    if (this.graphLate(observation, view))
                        failed[1].add(observation);
                    if (this.blobLate(observation, view))
                        failed[2].add(observation);
                }
            }
        }
        return [failed[0].size, failed[1].size, failed[2].size];
    }

    /** Check 15: a line of section 2 (a) that the state does not hold. */
    private observationLate(observation: number, view: StateView): boolean {
        const reifiers = new Set<number>();
        for (const line of this.visible) {
            if (
                line.kind === LINE_BINDING &&
                line.graph == null &&
                this.subjectOf(line.terms[1]) === observation
            ) {
                reifiers.add(line.terms[0]);
            }
        }
        for (const line of this.visible) {
            if (line.graph != null) continue;
            let named = false;
            if (line.kind === LINE_QUAD) named = line.terms[0] === observation;
            else if (line.kind === LINE_BINDING) {
                named = this.subjectOf(line.terms[1]) === observation;
            } else if (line.kind === LINE_ANNOTATION) {
                named = reifiers.has(line.terms[0]);
            }
            if (named && !view.holds(line)) return true;
        }
        return false;
    }

    /** Check 16: a line of the graph of the observation that the state does not hold. */
    private graphLate(observation: number, view: StateView): boolean {
        const names = new Set(this.named(observation, "graph"));
        return this.visible.some((line) => {
            const graph = graphOf(line);
            return graph !== null && names.has(graph) && !view.holds(line);
        });
    }

    /** Check 17: the blob binding, entry or completeness differs in the state. */
    private blobLate(observation: number, view: StateView): boolean {
        const fileEntries = new Map(
            this.context.blobEntries.map((entry) => [entryName(entry), entry]),
        );
        const stateEntries = new Map(
            view.state.entries.map((entry) => [entryName(entry), entry]),
        );
        for (const { referent, line } of this.referents.get(observation) ??
            []) {
            if (BigInt(referent[0] as bigint) !== BLOB_REFERENT) continue;
            const name = referent[1] as [bigint, Uint8Array];
            const key = `${name[0]}:${Buffer.from(name[1]).toString("hex")}`;
            const entry = stateEntries.get(key);
            if (entry === undefined) return true;
            const held = fileEntries.get(key);
            if (
                !view.holds(line) ||
                held === undefined ||
                !sameEntry(entry, held) ||
                entry.state === "incomplete"
            ) {
                return true;
            }
        }
        return false;
    }
}

/** The failing checks up to `checks`, each with its count of items, in the order of the checks. */
export function containerViolations(
    fold: ContentFold,
    hidden: ReadonlySet<LabellingLine>,
    checks: number,
    context: ContainerContext,
): ContainerViolation[] {
    const archive = new Archive(fold, hidden, context);
    const chain = archive.chain();
    const defined =
        chain !== undefined &&
        archive.exportProperties() === 0 &&
        archive.observationProperties() === 0 &&
        archive.observationDuplicate() === 0;
    const current: [number, number, number] =
        chain !== undefined && defined ? archive.current(chain) : [0, 0, 0];
    const late: [number, number, number] =
        checks >= LATE ? archive.late() : [0, 0, 0];
    const found: ContainerViolation[] = [];
    for (let check = 1; check <= Math.min(checks, CHECKS); check++) {
        if (check === CANONICAL_CLAIM) continue;
        let failed: number;
        switch (check) {
            case 1:
                failed = context.suppressFrames;
                break;
            case 2:
                failed = archive.exportState();
                break;
            case 3:
                failed =
                    chain !== undefined ? 0 : Math.max(archive.exports.size, 1);
                break;
            case 4:
                failed = archive.exportProperties();
                break;
            case 5:
                failed = archive.observationProperties();
                break;
            case 6:
                failed = archive.observationDuplicate();
                break;
            case 7:
                failed = archive.kindContent();
                break;
            case 8:
                failed = archive.graphShared();
                break;
            case 9:
                failed = archive.graphOrphan();
                break;
            case 10:
                failed = archive.blankShared();
                break;
            case 11:
            case 12:
            case 13:
                failed = current[check - 11];
                break;
            default:
                failed = late[check - LATE];
        }
        if (failed > 0) found.push({ check, count: BigInt(failed) });
    }
    return found;
}
