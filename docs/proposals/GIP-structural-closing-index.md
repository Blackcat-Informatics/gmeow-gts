<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — A structural closing index without a content digest or statistics

**Decision status** — `accepted`, in the alternative form the proposal names: a lighter index frame type under the open registry version `3`. The request to state `content_digest` and `statistics` as not computed in the existing `index` is declined. Change class: core (registry version `3` assignment of `P2`, frame grammar of `P5`, reader requirements of `P5-19` and `P7`).

## Summary

A writer that appends continuously closes its segment with an index so that `sparse` access can serve it. Today the only closing index is the `index` frame of registry version `2`. Its payload carries `content_digest` and `statistics`, which describe the fold of the segment. Writing them needs the whole fold in memory and a run of the labelling `L1`, even for a segment without blank nodes. This GIP adds `structural_index`, a second, non-critical frame type of registry version `3`. It carries only the claims that need no fold: `frame_count`, `head`, `type_runs`, `graph_directory`, `range_root` and `pack_members`.

## Why the existing index stays as it is

`P2-6` requires version `2` to hold its values unchanged, and `P5-18` fixes the `index` record as a closed fixed-arity record in which every list is complete. A third state of `content_digest`, "not computed", would be a new value of an existing field of a closed record. That changes the grammar of version `2` and gives the older readers a value they cannot check. So the existing `index` is not changed, and the lighter claims go into a new frame type.

## Normative change

1. `P2`, registry version `3`, assigns a new frame type `structural_index` with the next code of the frame-type table, `critical` `false` and `transparent` `false`. Its code is assigned by section 9a, and it is provisional while version `3` is open.
2. A writer MAY write a `structural_index` frame in place of an `index` frame. Its content is `[ frame_count: uint, head: digest ]`, as for `index`, and its payload is the list below. Every list states its complete contents, in the order of the `index` payload.

   ```text
   structural_index_payload = [ type_runs:       list([ frame_type: enum(frame_type), run: uint ]),
                                graph_directory: list(graph_entry),
                                range_root:      digest,
                                pack_members:    list([ unit_digest: digest, ordinary_position: uint, member_index: uint ]) ]
   ```

   The `graph_entry` and the list rules are those of `P5`, "The `index` frame". The payload has no `statistics` and no `content_digest`.
3. A reader checks each claim of the payload against the covered frames exactly as it checks the same claim of an `index`. A structural index is not a source of `statistics` or of `content_digest`: a reader gives those only from the fold that its access mode computes, and never from the frame.
4. `P5-19` applies: under the access `whole` or `forward`, a `structural_index` changes no result except the findings of `P5` section 4.3. Under the access `sparse`, the answer is reached through the frame, and the answer states the claims it takes from it.
5. A structural index that is false is reported by the existing finding `index_claim_failed` (`P2`), as for any claim a later registry version adds. No new finding is added.
6. A writer that writes a locator (`P5-20`) names an `index` or a `structural_index` in the same segment.

## Compatibility

- Wire format and header: unchanged. A `structural_index` is a new frame type of registry version `3`.
- Readers of version `2` meet the frame as an opaque non-critical frame (`P2-58`). The fold continues, the frame changes no answer, and the reader reports the frame as unknown, as it does for any non-critical type of a later version.
- Registry: one value in the frame-type table, assigned in version `3`. The table of version `2` is unchanged.
- `P7-5`: a reader does not count a `structural_index` among the frames over which the fold is judged, as for `index`.

## Vectors

- A segment closed by a `structural_index` read under `whole`, `forward` and `sparse`, with its answers identical to those of the same segment closed by an `index` under `whole` and `forward`.
- A segment whose `structural_index` states a false `head`, a false `type_runs` and a false `range_root`, each giving `index_claim_failed`.
- A segment closed by a `structural_index` that a version-`2` reader reads as an opaque frame, with the fold unchanged.
- A `structural_index` whose payload carries a `statistics` or `content_digest` field, which is `malformed_value`, since the record is closed.

## Security and privacy

The frame is an accelerator under `sparse` access and an ordinary claim under the other modes, so a hostile writer can only make a claim that a reader checks or that the reader does not use. The claims are computed from the covered frames without labelling, so the new frame adds no labelling cost to a hostile input. The frame carries digests and counts of the segment, the same disclosure as `index` without the `statistics` and `content_digest` fields. The resource cost is one pass over the frame headers and the payload rows, bounded by the existing `index` limits. No disclosure or release coordination is needed.

## Alternatives considered

- **Declared "not computed" state in the existing `index`.** Declined, as stated above.
- **A structural index outside the file.** Rejected: an orphan or a live segment has no locator to it.
- **Adding `content_digest` as a later step at close.** Rejected: that is the fold and the labelling that the proposal asks to avoid.

## Engine plan

Every v2 engine (`rust`, `python`, `typescript`, `go`, `kotlin` and `smalltalk`) implements the reader rules of `P5` 4.1a under registry version `3`:

- it decodes a `structural_index` payload and checks its four claims by the rules of `P5` 4.3 for the same claims of an `index`;
- it reports `malformed_value` for a payload that carries `statistics` or `content_digest`, and takes neither from the frame;
- under registry version `2` it reads the frame as an opaque non-critical frame, as `P2-58` states.

The writing of a `structural_index` (`P5-18a`) is optional for every engine. The Python reference writer implements it first, because the regenerated corpus is the cross-engine evidence for the payload. An engine that writes a `structural_index` adds its case to the conformance run of `CONTRIBUTING.md`; an engine that only reads runs the same cases against the committed vectors.

The change lands with its vectors. Until they are committed, no engine claims conformance to the frame.
