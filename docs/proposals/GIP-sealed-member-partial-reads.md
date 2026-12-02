<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for judging sealed member indexes on partial reads

Decision status: `proposed`. This proposal amends the judgment of a `sealed_members` frame in
[P8](../v2/P8.md) section 8.3 (`P8-43` and `P8-62`) for the accesses `whole` and `forward`. The access
`sparse` keeps its own procedure of [P7](../v2/P7.md), and `forward` runs no `sealed_members` claim, so the
claims of `P8-44` and `P8-45` remain judged by a whole read. The proposal keeps every conforming writer byte.
It changes only the decisions of a reader on frames that a conforming writer does not produce, and it
requires an amendment of the forward memory list of `P7` section 3.8.

The paired logical traces are in
[vectors/v2/proposals/sealed-member-partial-reads](../../vectors/v2/proposals/sealed-member-partial-reads/cases.json)
and are checked by `python/tests/test_sealed_member_partial_reads.py`.

## Problem

`P8-62` judges the coverage of a `sealed_members` frame at ordinal `o` from its `first` to `o - 1`. It breaks
the layout when that coverage holds more than `Nr` members of more than one pack. A reader that reads with
the access `forward` holds the state of `P7` section 3.8: keyed stores, counters and a range stack. It holds
no member count per pack. For an arbitrary `first`, the coverage depends on the sizes of the packs at ordinals
from `first` upward, so the rule needs a prefix summary of pack sizes that the stated state does not hold.

A conforming writer writes `first` equal to the ordinal of the previous member index under the same key index,
or `0` (`P8-45`). The judgment below is a function of the state of the reader, so that every frame gets a
decision.

## Per-key state and segment state

For each key index `K`, a reader holds the following values. Each is O(1).

- `A`: the ordinal of the last LAYOUT-ADMITTED `sealed_members` frame under `K`, initially `0`.
- `U`: the ordinal of the latest CANDIDATE under `K` after `A`, or none. A candidate is an undecided sealed
  frame under `K` after `A`, whose inner type the reader has not decided. It may be a member index.
- `n`: the number of sealed packs under `K` after `A` whose members the reader counted, capped at `2`.
- `s`: the sum of the `chunk` and `blob` members of those counted packs, capped at `Nr + 1`.
- `S`: the UNCOUNTED-PACK bit, set when a sealed pack under `K` after `A` has members the reader did not count,
  or when a candidate may be a pack.
- `Q`: an AUDIT flag per admitted index, recording that its place, cut or neighbour was unresolved. `Q` never
  enters `n`, `s`, `S` or `U`.

For the segment, a reader holds `L`: the ordinal of the latest sealed frame whose key index is not interpreted, or
none. Such a frame is an unattributed candidate for every key index, until an index admitted under a key passes it.
The reader also holds the kind of the immediately preceding frame: an ordinary frame, an unknown outer frame, a
pack under a key (opened or not), an undecided frame under a key, another frame under a key, an unattributed
frame, or an index.

## What an opaque or undecided frame can hide

A frame is filed under the key index of its clear envelope. The table gives its class under a key `K`.

| Frame as the reader holds it | Effect |
|---|---|
| Sealed, key index interpreted as `K`, inner type not decided (`damaged`, `exceeds_capacity`, `unknown_codec`, `unsupported_critical`, `stopped`, `missing_key`, `segment_key_not_held`, `key_conflict`, or `malformed` before the inner type is known) | under `K`: candidate, `U` becomes its ordinal, and `S` is set |
| Sealed, key index interpreted as `K`, inner decoded as a pack, members counted | under `K`: a pack, and `n` and `s` advance |
| Sealed, key index interpreted as `K`, inner decoded as a pack whose members are not counted | under `K`: a pack, and `S` is set; it is not a candidate |
| Sealed, key index interpreted as `K`, inner decoded as a registered non-pack non-index type, or as an inner kind the reader does not hold | under `K`: neither a pack nor a candidate; `S` is not set |
| Sealed, key index interpreted as `K`, inner decoded as `sealed_members` | judged by the rules below |
| Sealed, key index not interpreted (`chain_break`, or content the reader cannot type) | `L` becomes its ordinal: a candidate for every key index, with `S` set, since it may be a pack or an index of any key |
| Outer type the reader does not hold (`unknown_frame_type`) | not a sealed frame and not a pack; it is an ordinary frame for the neighbour check |

A frame whose inner type is decided as a non-index is never counted as affirmative evidence of an index. A
malformed known non-pack does not set the uncounted-pack bit.

## Judgment of a decoded `sealed_members` frame

A decoded `sealed_members` frame `F` at ordinal `o` with `first` `p`, under key index `K`, is judged in this order.
The first failing step decides the finding. Steps 1 to 4 follow the precedence of `P8-43`, then `P8-62`.

1. COUNTS, RANGE, ORDER, as `P8-43`. An entry count that does not match gives `inconsistent_counts`. Otherwise
   `p >= o` gives `out_of_range`. Otherwise an entry order violation gives `unordered_or_repeated`.
2. COLLISION. A nonzero `p` equal to the ordinal of the immediately preceding frame, when that frame is a pack
   under `K` (opened, or counted as a pack because it is not opened), or an undecided frame under `K`, gives
   `unordered_or_repeated`. That frame is the last pack of the run `F` covers, or a frame that the neighbour rule
   counts as a pack, so it cannot also be the predecessor index. This rejection comes before any unresolved
   judgment.
3. PLACE. Let `C` be the candidate of `K`: the later of `U` and `L`, when `L` is after `A`; otherwise `U`.
   - If `C` is none, `p` MUST equal `A`. Any other `p` gives `unordered_or_repeated`.
   - If `C` exists, `p` MUST satisfy `A <= p <= C`. A `p` below `A` or above `C` gives `unordered_or_repeated`.
     A `p` in `[A, C]` leaves the place UNRESOLVED.
4. NEIGHBOUR. The immediately preceding frame MUST be a sealed pack under `K`, as `P8-62` requires.
   - A pack under `K`, opened or not, passes. An opened pack is decided, and an unopened one is counted as a pack.
   - An undecided frame under `K` passes, and the neighbour is UNRESOLVED.
   - An unattributed frame passes, the neighbour is UNRESOLVED, and `S` is set.
   - An unknown outer frame, an ordinary frame, a non-pack under `K`, or a frame under another key gives
     `unordered_or_repeated`: the run is not directly followed by a pack of `K`, so the layout breaks.
5. CUT. The cut is judged only when `C` is none and `S` is clear. Then the coverage is exactly the packs under `K`
   after `A`. It breaks the layout when `n = 0`, or when `n >= 2` and `s >= Nr + 1`. A single pack holding more
   than `Nr` members is not a break, because `P8-45` gives it a run of its own. When `C` exists or `S` is set, the
   cut is UNRESOLVED, and no size finding is given.
6. RESULT.
   - A frame that fails a step gives `malformed_value` with the reason of that step. Such a frame is not admitted,
     is not a candidate, and is no member index for `P8-44`. `A`, `U`, `L` and the counters stand. The packs it
     covers remain counted, because they are packs after `A`.
   - A frame that passes every step is LAYOUT-ADMITTED. It becomes the boundary at once, even when its place,
     cut or neighbour was UNRESOLVED. Then `A := o`, `U := none`, `n := 0`, `s := 0`, `S := clear`. `Q` records
     whether an unresolved condition held. `Q` is an audit result for the run ending at `o`, and it never affects a
     later judgment. A locally broken frame never becomes the boundary.

## Conforming writers and the unopened predecessor

A conforming `first` is the ordinal of the previous `sealed_members` frame under `K`, or `0`. When the predecessor
is opened and admitted, `p = A`, and the cut is judged on exact state. When it is not opened, it is an undecided
candidate, so `C` is its ordinal or a later candidate, and `A <= p <= C` holds. The index is accepted, with its
unresolved place and cut recorded in `Q`. A conforming run's last pack lies between the predecessor and the index,
so the pack is not the predecessor, and step 2 does not reject it. An opaque last pack with `first` `0` is accepted
by the same steps.

## Resource argument

The judgment uses `A`, `U`, `L`, `n`, `s`, `S`, `Q` and the kind and ordinal of the immediately preceding frame.
That is O(1) per key index and one value for the segment, plus one audit bit per admitted index. The size test
runs only when `C` is none and `S` is clear. Then the coverage is every pack after `A`, and `n` and `s` are running
sums since `A`. An arbitrary `first` is never summed over: a `first` that is not `A` is decided by step 3 alone, or is
left unresolved when it lies in a candidate window.

## Visible changes

Against the unamended `P8-43` and `P8-62`, a whole read that opens every sealed frame gives these changes. A forward
read runs no `sealed_members` claim, so it never gave `index_claim_failed`.

1. A missing predecessor index, with no candidate after `A`: `unordered_or_repeated` at the frame. The unamended
   rule gave `index_claim_failed` with reason `sealed_members` at a later pack under `P8-44`. This is the diagnostic
   shift on a provable bad placement.
2. A `first` below `A`, or above the candidate window: `unordered_or_repeated` at the frame.
3. A `first` naming the immediately preceding pack or undecided frame: `unordered_or_repeated` at the frame.
4. A candidate that makes the size test undecided: no size finding. The unamended rule decided it from the opened
   packs. This is the loss that the uncounted-pack bit accounts for.
5. An unknown outer frame between a pack and an index: `malformed_value` with reason `unordered_or_repeated` at the
   index. A frame the reader does not hold cannot be shown to be a pack of `K`, so the layout breaks.

Every finding above is `malformed_value` with the stated reason. For a forward read, items 1 to 3 and 5 are new
findings, since a forward read gave none for these frames, and item 4 removes a size finding that needs the uncounted
members. The two accesses can still differ where total decoded-length refusal (`P7` section 3.8) stops one of them.

`P8-45`, `P8-44` and the missing-run findings of `P8-62` are unchanged for a whole read.

## Amendment required of P7 section 3.8

The forward memory list of `P7` section 3.8 must name the state of this proposal: per key index `A`, `U`, `n`, `s`
and `S`; the segment value `L`; the kind and ordinal of the immediately preceding frame; and the audit flags `Q`.
Its counters are O(1) per key index, and the list must state that they are cleared on the opener of a new read.

## Neighbouring cases

The traces in the vectors pin these outcomes. Each is one trace in `cases.json`.

1. `conforming-two-runs`: a conforming writer's two runs are admitted, with no finding.
2. `unopened-predecessor-accepted`: an undecided same-key candidate, then a pack, then an index with `first` equal
   to the candidate's ordinal, is admitted and uncertain.
3. `collision-unopened-predecessor-rejected`: an undecided same-key frame immediately followed by an index with
   `first` equal to its ordinal is `unordered_or_repeated`, since that frame is the neighbour pack and cannot be the
   predecessor.
4. `opaque-last-pack-with-first-zero-accepted`: an undecided frame, then an index with `first` `0` is admitted and
   uncertain.
5. `decided-pack-cannot-be-predecessor`: a nonzero `first` equal to the ordinal of the preceding decided pack is
   `unordered_or_repeated`.
6. `lying-first-below-boundary`: with no candidate, a `first` other than `A` is `unordered_or_repeated`.
7. `lying-first-above-window`: a `first` above the candidate's ordinal is `unordered_or_repeated`.
8. `opaque-then-index-then-oversized-two-pack-run`: an opaque candidate, then an index admitted with its unresolved
   past recorded in `Q`, then a fully readable two-pack run above `Nr` on the same key, which is broken at its index,
   and a neighbouring valid run on another key, which is admitted. The broken index does not become the boundary.
9. `two-packs-exactly-at-the-bound`: two packs totalling exactly `Nr` are admitted.
10. `two-packs-above-the-bound`: two packs above `Nr` are broken.
11. `one-oversized-pack-alone`: a single pack above `Nr` is not a break.
12. `other-inner-kind-sets-no-uncounted-bit`: a registered non-pack under `K` does not set `S`, so the cut is decided.
13. `unknown-outer-neighbour-breaks`: an unknown outer frame before an index is a layout break.
14. `unattributed-candidate-applies-to-every-key`: an unattributed frame makes the next index under `K` a candidate
    decision, so the index is admitted and uncertain.
15. `unattributed-candidate-names-opaque-ordinal`: an unattributed frame between packs, then an index naming its
    ordinal, is admitted and uncertain.
16. `locally-broken-index-is-never-a-boundary`: a broken index leaves `A` in place, so a later index with `first`
    `0` is still judged against the older boundary and is broken again.
17. `reason-precedence-counts-before-first`: a count mismatch is reported before an out-of-range `first`.
18. `other-key-opacity-has-no-effect`: an opaque frame under another key does not affect a run under `K`.

## What is not yet verified

The vectors are logical traces of frame kinds and claims. They do not check byte decoding, the claims of `P8-44`, the run
checks of `P8-45`, or the opaque reasons beyond the table. They have not been checked against a reference reader.

Adoption requires physical fixtures: sealed segments, read through a real whole reader and a fragmented forward reader,
verifying the distinctions above and the diagnostic precedence. This proposal names that requirement and does not
yet supply those fixtures. The reader change waits for the adopted semantics, and the P8 text is not merged until the
proposal process accepts it.
