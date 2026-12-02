<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Immutable shard sets for native queryable snapshots

Decision status is proposed. This extension defines an independently queryable set of public native GTS publications. A selected source state and its public projection bind the set. A member is also a complete snapshot of its own selected state. Different members can use different term ranks, blank labels, order sets and packing.

## Published set

The enclosing native publication binds its source, public audience and projection variant to a role 2 manifest. The decoded manifest body uses the following grammar.

```text
set_manifest = [0, 2, projection_digest, term_count, quad_count, named_graph_count,
                [order, dictionary: located, graphs: located, inventory: located]]
page = ["shards", height, [[lower, upper, target], ...]]
bound = [0] / [1, a, b, c, d] / [2]
member = [publication, state, manifest, local_dataset, extent, count, blank_map]
blank_map = [1] / [2, count, located]
```

All digests are 32 bytes. Counts, ranks, extent, height and order are P1 unsigned integers. Local child references use the native four-field form and point backwards to complete frames. Apply the same 4,096-byte decoded cap to the set manifest as to a native single-layout manifest. Pages use role 2. A reader lacking layout revision 2 reports an unsupported layout. A revision 2 claim includes revision 1 member reads.

Reconstruct the selected P3 pair `(Q, G0)` and label its import across all graphs and nested terms. The set's dictionary contains all terms in this projection and their components, including graph names occurring only in `G0`. Its global ranks, term order, family 0 dictionary and family 1 graph inventory follow the native index layout. The inventory counts the complete `Q`; it lists a zero for each explicitly empty graph. The set manifest identifies this complete projection. A shard's local projection identifies just that member's contents.

`order` chooses a registered native quad permutation. In the partition key `[1, a, b, c, d]`, the four components are the quad's **global** ranks in that order. Zero in the graph slot denotes the default graph. Compare the rank tuples lexicographically. The sentinels `[0]` and `[2]` precede and follow every key respectively. The set's layout can partition a high-degree subject between members. The full key, including its graph, gives that split a unique boundary.

## Directory and membership

The inventory root covers the half-open interval from `[0]` to `[2]`. Each nonempty page subdivides its inherited interval into consecutive, nonempty half-open intervals. The first lower bound MUST equal the parent's lower bound, each upper bound MUST equal the next lower bound and the final upper bound MUST equal the parent's upper bound. A lower bound MUST be strictly less than its upper bound. Require that finite fences contain four valid global ranks in the declared order. Reject a malformed bound, gap or overlap before routing past it. A bound belongs to the right-hand interval.

Height zero targets are member records. At positive height each target is a located directory page whose height is exactly one less. Maximum height is 64. An empty page is permitted only for an inventory root of height zero with zero total quads. A nonempty inventory can include members with zero quads. Writers partition directory pages under the publication's physical and decoded bounds and emit children before parents. A certifier checks every interval at every level. A range reader validates the complete boundary list on each deciding page against its inherited interval.

A member record identifies an immutable native publication by its P5 publication commit, selected source state, role 2 native manifest payload digest, local projected-dataset digest, byte extent and quad count. All four pins and the extent are independent checks. The resolver takes the publication pin and returns an authorized immutable object range source. Locations and URLs are transport inputs. A matching URL or local graph digest alone cannot substitute another publication. The caller's operation limits cover set, member, declaration and external object reads together. A failed resolution leaves the exact member and interval undecided.

The member uses the same public projection law, variant and audience as the set. A member query selects its pinned native manifest and verifies the member state, projected digest and count recorded here. A member authority establishes the local derivation if the caller delegates that check. The reader establishes set-wide derivation through the reconstruction below or a previously trusted result of that reconstruction bound to the set history, state, variant, public audience and manifest pin. The revision-one portable authority statement certifies a revision-one member. Certification of a set additionally covers its full routing, graph inventory and blank mappings. Independently sealed or less visible members require a separately authorized audience extension.

## Blank nodes, joins and certification

A member dictionary rank has meaning inside that member. Map scalar terms by their canonical GTS term bytes, retaining literal lexical form, language and direction. Map triple terms recursively through their components. Map each local blank to the corresponding blank of the **globally labelled import**, preserving every occurrence across graphs and nested terms. Independent local canonicalization can assign the same position to different blanks, or different positions to one shared blank.

When a member's admitted projection contains no blank, encode the map as `[1]`. Otherwise `[2, count, located]` identifies a role 2 tree in the set's representation. Its positive count gives the exclusive upper ordinal at the root. The tree uses the native directory and page bodies with family code 0. Each record contains two unsigned integers `[local_blank_position, global_blank_position]`. Sort records by local position. Directory keys are local positions and ordinal zero denotes the first record. For a given member require exact coverage of every occurring local blank, with one row per local position and distinct global positions within that member. Global positions may recur across different members. The parent field identifies the tree as a blank map. Before substituting, verify membership of both corresponding blank terms in their respective dictionaries. A missing deciding mapping prevents an exact cross-member comparison.

A certifier obtains the complete selected source projection and independently enumerates each pinned member's projection. Translate its terms into the global dictionary, check every resulting quad against its member interval and reject duplicates, missing or extra rows. In each interval the translated member set MUST equal the restriction of the independently computed global `Q`. The sums of verified member counts MUST equal `quad_count`. Check every advertised native order of each member under its local certification. Check every graph count and every explicitly empty graph in the global inventory directly against `(Q, G0)`. A local empty declaration alone cannot make an otherwise absent graph part of the selected global dataset. Distinct member graph names are united by global term identity.

## Range answers

Map bound terms into global ranks before routing. A verified absence of a bound term or a verified zero count for a requested named graph proves no quad matches. Otherwise compute the closed low and high keys of the longest bound prefix in the partition order. Use lower and upper sentinels for an unconstrained prefix. Visit every interval intersecting the requested range and apply remaining bound slots within each member. Additional certified conservative bounds can narrow this work under their own extension. Bounded reads of shard headers without a completeness certificate cannot justify pruning.

A complete scan emits each matching global quad once in the promised order. For counts and negation, require every interval that can change the result to be covered. A withheld page, member or blank map yields incomplete with the missing identity and interval; a mismatched authenticated digest or structurally invalid interval yields failure. Positive rows already verified can be reported as partial evidence. A false ASK result needs full deciding coverage. For joins evaluate over the union of global quads, comparing translated terms and retaining solution multiplicity under projection. Two distinct join solutions can project to identical rows. A full result requires coverage of all intermediate lookups from the same selected state, variant and audience. A successful ASK can return its verified witness without making a completeness claim for other solutions.

The set exposes member identities, extents, boundaries, public terms, counts and access patterns. A publication pin authenticates the offered set. A claim of currentness also requires the caller's independently authorized checkpoint. Compaction can preserve the projected dataset under a different set, state, member or publication pin.

## Worked exchange

The [two-member corpus](../../vectors/v2/proposals/snapshot-shards/cases.json) publishes the source and both members as GTS. A single subject and predicate span the partition boundary. The shared blank occupies canonical position zero in the set and the left member, and position one in the right member. The join has two distinct solutions that project to the same binding. Withholding the right member leaves one observed row in the split scan. Restricting that scan to another nonempty named graph produces a verified absence with both members and an incomplete result with zero rows if the right member is withheld. The rehashed incorrect blank mapping disagrees with the source even though its physical frames verify. The gap and overlap cases fail at the authenticated partition page before either member is read. The stale substitution is a well-formed, independently published GTS object with a different identity.
