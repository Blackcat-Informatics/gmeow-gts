<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for judging sealed member indexes on partial reads

Decision status: `proposed`. This proposal amends the judgment of a `sealed_members` frame in
[P8](../v2/P8.md) section 8.3 (`P8-43` and `P8-62`). It keeps every conforming writer byte and
changes only the decisions of a reader on frames that a conforming writer does not produce.

## Problem

`P8-62` judges the coverage of a `sealed_members` frame at ordinal `o` from its `first` to `o - 1`. It
breaks the layout when that coverage holds more than `Nr` members of more than one pack. A reader that
reads with the access `forward` holds only the state of `P7` section 3.8: keyed stores, counters and a
range stack. It holds no member count per pack. For a frame whose `first` is arbitrary, the coverage
depends on the sizes of the packs at ordinals from `first` upward, so the rule needs a prefix summary
of pack sizes over ordinals. The stated state does not hold one.

A writer never produces such a frame. `P8-45` writes `first` equal to the ordinal of the previous
member index under the same key index, or `0`. The rule must still give a decision for every frame a
reader meets, so this proposal makes the decision depend on state that the reader does hold.

## Per-key state

For each key index `K`, a reader holds the following. Each value is O(1).

- `A`: the ordinal of the last LAYOUT-ADMITTED `sealed_members` frame under `K`, initially `0`.
- `U`: the ordinal of the latest CANDIDATE after `A`, or none. A candidate is a sealed frame under `K`
  after `A` that is not proven to be a pack with counted members and not proven to be a non-index.
- `n`: the number of sealed packs under `K` after `A` whose members the reader counted, capped at `2`.
- `s`: the sum of the `chunk` and `blob` members of those packs, capped at `Nr + 1`.
- `S`: a flag, set when a sealed pack under `K` after `A` has members the reader did not count.

A reader also holds the key and type of the last ordinary frame of the segment. It is used only for the
neighbour check of `P8-62`, which the reader performs at the frame itself.

## Opaque frames and what they can hide

An opaque sealed frame hides an index unless its inner type is decided. The table gives each class.

| Opaque reason of the frame | Key under which it is filed | Effect on `K` |
|---|---|---|
| `missing_key`, `segment_key_not_held`, `key_conflict` | `K`, from the clear envelope | candidate; `S` set |
| `damaged`, `exceeds_capacity`, `unknown_codec`, `unsupported_critical`, `stopped`, `chain_break` | `K` | candidate; `S` set |
| `malformed`, with the inner type not decoded | `K` | candidate; `S` set |
| `malformed`, with the inner type decoded as a pack that fails a later check | `K` | not a candidate, since the frame is proven not an index; `S` set, since its members are not counted |
| `malformed`, with the inner type decoded as `sealed_members` that breaks the layout | `K` | not a candidate, since `P8-62` makes it no member index; `A` is unchanged |
| `unknown_frame_type` | none; the envelope names no key | affects no key; the neighbour check of `P8-62` for a run whose last pack or following frame it is gives no finding |

Other-key opacity has no effect on `K`, because a frame is filed under the key of its clear envelope.
A proven malformed known non-index is never counted as affirmative evidence: it is not a candidate,
and it only disables the size test through `S`. A proven breaking frame is not a member index, so it
cannot advance `A`, and it counts its packs as packs of `K` after `A` only when those packs were opened.

## Amended judgment

`P8-43` gains one clause, and `P8-62` is replaced. Both apply to a `sealed_members` frame `F` at ordinal
`o` with `first` `p`, under key index `K`, after the existing checks of `P8-43` on the entry count and
the entry order.

1. PLACE, decisive. If `p >= o`, the result is `out_of_range`, as before. Otherwise:
   1. If `U` is none, `p` MUST equal `A`. Any other `p` is `malformed_value` with reason
      `unordered_or_repeated`, and `F` breaks the layout.
   2. If `U` exists, `p` MUST satisfy `A <= p <= U`. A `p` below `A` or above `U` is decisively
      `malformed_value` with reason `unordered_or_repeated`, and `F` breaks the layout.
   3. If `A <= p <= U`, the place is UNRESOLVED. No finding is given on the place of `F` now, and the
      comparison is left to `P8-44`, which runs when the candidate is decided.
2. CUT, when the place is decided and the neighbour is decided. The coverage of `F` is judged only when
   `U` is none and `S` is clear. Then the coverage is exactly the packs under `K` after `A`, and `F`
   breaks the layout when `n = 0`, or when `n >= 2` and `s >= Nr + 1`. A single pack holding more than
   `Nr` members is not a break, because `P8-45` gives it a run of its own.
   If `U` exists or `S` is set, the cut is UNRESOLVED and no size finding is given.
3. NEIGHBOUR. The ordinary frame immediately before `F` MUST be a sealed pack under `K`, as `P8-62`
   already requires, and it is judged with the last ordinary frame pointer alone.
4. ADMISSION. `F` is LAYOUT-ADMITTED when its place and cut are decided as acceptable and its neighbour
   check passes. Then `A` becomes `o`, and `U`, `n`, `s` and `S` are reset to none, `0`, `0` and clear.
   `F` is not admitted when it breaks the layout, and then `A` is unchanged. When the place or the cut
   is UNRESOLVED, `F` is a candidate: it becomes `U`, and `A` is unchanged.
5. The decision of a frame depends only on the state above and on the frame, never on a `first` that
   names a pack the reader did not hold, so every access (`whole`, `forward` and `sparse`) gives the same
   decision for a segment, as `P7` requires. A reader on the access `whole` may compute the same
   automaton from the whole input.

The `P8-45` writer rule is unchanged. A writer writes `first` equal to the previous member index.

## Conforming writers and the unopened predecessor

A conforming `first` is the ordinal of the previous `sealed_members` frame under `K`, or `0`. When the
reader has opened that predecessor and admitted it, `p = A` and the cut is judged on the state exactly.
When the reader has not opened it, the predecessor is a candidate, so `U` is that ordinal or a later
candidate, and `A <= p <= U` holds. The reader therefore accepts a conforming later index whose
predecessor is unopened. The comparison within the window is left to `P8-44` and the size test is
omitted, because the coverage then includes an unopened candidate.

## Neighbouring cases

1. Missing preceding index, with no candidate after `A`: `p != A` is decisively `unordered_or_repeated`.
   The unamended rule gave `index_claim_failed` with reason `sealed_members` from `P8-44`. This is the one
   visible change of neighbouring outcome, and it is a reader decision, so it needs this proposal's review.
2. Lying `first` below `A` or above `U`: decisive `unordered_or_repeated`.
3. Lying `first` between `A` and `U`: UNRESOLVED. If the stream ends with it unresolved, the frame gives
   no finding, and `P8-44` gives none on the index alone.
4. More than `Nr` members across two packs with no candidate and `S` clear: a break.
5. One oversized pack alone, with no candidate and `S` clear: not a break.
6. More than `Nr` members across two packs, one of them uncounted (`S` set): UNRESOLVED, no size finding.
7. Opaque frames under another key, or an `unknown_frame_type` frame: no effect on `K`.
8. A proven malformed known non-index pack: not a candidate; `S` is set, so the size test is not decided.

## Resource argument

The decision uses `A`, `U`, `n`, `s`, `S` and the last ordinary frame pointer, which is O(1) per key
index. It needs no prefix summary, because the size test runs only when `U` is none and `S` is clear.
Then the coverage is every pack after `A`, and `n` and `s` are running sums since `A`. An arbitrary
`first` never requires the sum of packs at ordinals above it. Where `U` or `S` makes the size test
unavailable, the window is not summed at all. A sliding-window rank or select over ordinals is therefore
not needed, and neither is a bounded suffix alternative.

## Verification

This proposal has no Rust change, and no corpus vector is added with it. Its cases are described, not
pinned. It has not been checked against a reference reader. The reader change waits for the adopted
semantics, and the P8 text is not merged until the proposal process accepts it.
