<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for judging sealed member indexes on partial reads

Decision status: `proposed`. This proposal amends the judgment of a `sealed_members` frame in
[P8](../v2/P8.md) section 8.3 (`P8-43` and `P8-62`) for the accesses `whole` and `forward`. The
access `sparse` keeps its own procedure of [P7](../v2/P7.md), and `forward` never runs the `R19`
index check. The proposal keeps every conforming writer byte. It changes only the decisions of a
reader on frames that a conforming writer does not produce.

The paired logical traces are in
[vectors/v2/proposals/sealed-member-partial-reads](../../vectors/v2/proposals/sealed-member-partial-reads/cases.json)
and are checked by `python/tests/test_sealed_member_partial_reads.py`.

## Problem

`P8-62` judges the coverage of a `sealed_members` frame at ordinal `o` from its `first` to `o - 1`. It breaks
the layout when that coverage holds more than `Nr` members of more than one pack. A reader that reads with
the access `forward` holds the state of `P7` section 3.8: keyed stores, counters and a range stack. It holds
no member count per pack. For an arbitrary `first`, the coverage depends on the sizes of the packs at ordinals
from `first` upward, so the rule needs a prefix summary of pack sizes. The stated state does not hold one.

A writer never produces such a frame. `P8-45` writes `first` equal to the ordinal of the previous member
index under the same key index, or `0`. The rule must still give a decision for every frame a reader meets,
so this proposal makes each decision depend only on state the reader holds.

## Per-key state

For each key index `K`, a reader holds the following values. Each is O(1).

- `A`: the ordinal of the last LAYOUT-ADMITTED `sealed_members` frame under `K`, initially `0`.
- `U`: the ordinal of the latest CANDIDATE after `A`, or none. A candidate is an opaque sealed frame under `K`
  after `A` whose inner type is not decided. It may be a member index.
- `n`: the number of sealed packs under `K` after `A` whose members the reader counted, capped at `2`.
- `s`: the sum of the `chunk` and `blob` members of those counted packs, capped at `Nr + 1`.
- `S`: the UNCOUNTED-PACK bit, set when a sealed pack under `K` after `A` has members the reader did not count,
  or when a candidate may be a pack.
- `Q`: an AUDIT flag per admitted index, recording that its place, cut or neighbour was unresolved. `Q` never
  enters `n`, `s`, `S` or `U`.

The reader also holds the kind of the immediately preceding frame of the segment: a pack under a key (decided
or not), a candidate under a key, another frame under a key, an unknown outer frame, or an ordinary frame.

## What an opaque or undecided frame can hide

The inner type decides what a sealed frame can be. The table gives the class of each frame under a key `K`.
A frame is filed under the key of its clear envelope.

| Frame as the reader holds it | Effect on `K` |
|---|---|
| Sealed under `K`, inner type not decided (`damaged`, `exceeds_capacity`, `unknown_codec`, `unsupported_critical`, `stopped`, `chain_break`, `missing_key`, `segment_key_not_held`, `key_conflict`, or `malformed` before the inner type is known) | candidate: `U` becomes its ordinal, and `S` is set, since it may be an uncounted pack |
| Sealed under `K`, inner decoded as a pack, members counted | a pack: `n` and `s` advance |
| Sealed under `K`, inner decoded as a pack whose members are not counted (`malformed` after the inner type is known to be a pack) | a pack: `S` is set; it is not a candidate |
| Sealed under `K`, inner decoded as a registered non-pack, non-index type, or as an inner kind the reader does not hold | neither a pack nor a candidate; `S` is not set, because a non-pack cannot hold members of the coverage |
| Sealed under `K`, inner decoded as `sealed_members` | judged by the rules below |
| Outer type the reader does not hold (`unknown_frame_type`) | attributed to no key: no effect on any `K`, and the neighbour check of a frame that follows it is unresolved |
| Sealed under another key `K2` | no effect on `K`; for a neighbour check of `K` it is not a sealed pack under `K`, so it breaks the layout |

A frame whose inner type is decided as a non-index is never counted as affirmative evidence of an index. A
malformed known non-pack does not set the uncounted-pack bit.

## Judgment of a decoded `sealed_members` frame

A decoded `sealed_members` frame `F` at ordinal `o` with `first` `p`, under key `K`, is judged in this order.
The first failing step decides the finding. The steps before the place and the neighbour follow the precedence
of `P8-43`.

1. COUNTS, ORDER, RANGE, as `P8-43`. An entry count that does not match gives `inconsistent_counts`. Otherwise
   `p >= o` gives `out_of_range`. Otherwise an entry order violation gives `unordered_or_repeated`. A count
   mismatch is reported before the range, and the range before the order.
2. PREDECESSOR NON-COLLISION. A nonzero `p` that equals the ordinal of the immediately preceding frame, when that
   frame is a DECIDED pack under `K`, gives `unordered_or_repeated`. The predecessor index and the last pack of
   a run cannot be the same frame. A preceding frame that is an undecided candidate under `K` may be a pack, so
   it is not rejected here; its place is judged in step 3.
3. PLACE.
   - If `U` is none, `p` MUST equal `A`. Any other `p` gives `unordered_or_repeated`.
   - If `U` exists, `p` MUST satisfy `A <= p <= U`. A `p` below `A` or above `U` gives `unordered_or_repeated`.
     A `p` in `[A, U]` leaves the place UNRESOLVED: it is compared under `P8-44` when the candidate is decided.
4. NEIGHBOUR. The immediately preceding frame MUST be a sealed pack under `K`, as `P8-62` requires.
   - A decided pack under `K` passes.
   - An undecided candidate under `K` may be a pack, and `P8-62` counts a frame that was not opened to an inner
     frame as a pack. It passes, and the neighbour is UNRESOLVED.
   - An unknown outer frame gives an UNRESOLVED neighbour.
   - Any other frame, including an ordinary frame, a frame under another key, or a non-pack under `K`, gives
     `unordered_or_repeated`.
5. CUT. The cut is judged only when `U` is none and `S` is clear. Then the coverage is exactly the packs under
   `K` after `A`. It breaks the layout when `n = 0` (a coverage holding no sealed pack), or when `n >= 2` and
   `s >= Nr + 1` (more than one pack holding more than `Nr` members). A single pack holding more than `Nr`
   members is not a break, because `P8-45` gives it a run of its own. When `U` exists or `S` is set, the cut is
   UNRESOLVED, and no size finding is given. A breaking cut gives `unordered_or_repeated`.
6. RESULT.
   - A frame that fails step 1, 2, 3, 4 or 5 gives `malformed_value` with the reason named above. Such a frame is
     not admitted, is not a candidate and is no member index for `P8-44`. `A`, `U` and the counters stand. The
     packs it covers remain counted, because they are packs after `A`.
   - A frame that passes every step is LAYOUT-ADMITTED. It becomes the new boundary at once, even when its place,
     cut or neighbour was UNRESOLVED. Then `A := o`, `U := none`, `n := 0`, `s := 0`, `S := clear`. `Q` records
     whether any of the unresolved conditions held. `Q` is an audit result for the run ending at `o`, and it never
     affects a later judgment.

The absorbing state of an earlier draft is removed by step 6: an admitted index with an unresolved past is still
the next boundary, and later runs are judged from it. A locally broken index never becomes the boundary.

## Conforming writers and the unopened predecessor

A conforming `first` is the ordinal of the previous `sealed_members` frame under `K`, or `0`. When that predecessor
is opened and admitted, `p = A`, and the cut is judged on exact state. When the predecessor is not opened, it is a
candidate, so `U` is its ordinal or a later candidate, and `A <= p <= U` holds. The reader accepts the conforming
index, and it records the unresolved place and cut in `Q`. The predecessor may be a pack for the neighbour check,
because `P8-62` counts an unopened frame as a pack, and its members are not counted, so `S` is set.

## Resource argument

The judgment uses `A`, `U`, `n`, `s`, `S`, `Q` and the kind of the immediately preceding frame. That is O(1) per key
index, plus one audit bit per admitted index, which the reader may discard. The size test runs only when `U` is
none and `S` is clear. Then the coverage is every pack after `A`, and `n` and `s` are running sums since `A`. An
arbitrary `first` is never summed over: a `first` that is not `A` is decided by step 3 alone, or left unresolved
when it lies in a candidate window. A sliding-window rank or select over ordinals is therefore not needed.

## Neighbouring cases

The traces in the vectors pin each of these outcomes.

1. `conforming-two-runs`: a conforming writer's two runs are both admitted, with no finding.
2. `unopened-predecessor-accepted`: an unopened same-key candidate followed by a pack and an index with `first`
   equal to that candidate's ordinal is admitted and marked uncertain.
3. `decided-pack-cannot-be-predecessor`: a nonzero `first` equal to the ordinal of the preceding decided pack is
   `unordered_or_repeated`.
4. `lying-first-below-boundary`: with no candidate, a `first` other than `A` is `unordered_or_repeated`.
5. `lying-first-above-window`: a `first` above the candidate's ordinal is `unordered_or_repeated`.
6. `opaque-then-index-then-oversized-two-pack-run`: an opaque candidate, then an index that is admitted with its
   unresolved past recorded in `Q`, then a fully readable two-pack run above `Nr` on the same key, which is broken
   at its index, and a neighbouring valid run on another key, which is admitted. The broken index does not become the
   boundary.
7. `two-packs-exactly-at-the-bound`: two packs whose members total exactly `Nr` are admitted.
8. `two-packs-above-the-bound`: two packs above `Nr` are broken.
9. `one-oversized-pack-alone`: a single pack above `Nr` is not a break.
10. `other-inner-kind-sets-no-uncounted-bit`: a registered non-pack under `K` does not set `S`, so the cut is decided.
11. `unknown-outer-neighbour-is-uncertain`: an unknown outer frame before the index leaves the neighbour unresolved.
12. `locally-broken-index-is-never-a-boundary`: a broken index leaves `A` in place, so a later index with `first`
    equal to `0` is still judged against the older boundary and is broken again.
13. `reason-precedence-counts-before-first`: a count mismatch is reported before an out-of-range `first`.
14. `other-key-opacity-has-no-effect`: an opaque frame under another key does not affect a run under `K`.

## What the vectors do not check

The vectors are logical traces of frame kinds and claims. They do not check byte decoding, the claims of `P8-44`,
the run checks of `P8-45`, or the reasons of the opaque classes beyond the table above. They have not been checked
against a reference reader. The reader change waits for the adopted semantics, and the P8 text is not merged until
the proposal process accepts it.
