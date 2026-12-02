<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for judging sealed member indexes on partial reads

Decision status: `accepted`. This proposal replaces the layout judgment of a `sealed_members` frame, `P8-62` of
[P8](../v2/P8.md) section 8.3, for the accesses `whole` and `forward`, rewords the clause of `P8-44` on `first`,
and amends the forward memory list of [P7](../v2/P7.md) section 3.8. It adds no finding code and no field of the
result.
`P8-43` and `P8-45` are retained unchanged, and so are the missing-run findings of `P8-62`. The access `sparse`
keeps its own procedure (`P7` section 3.9). Every byte that a conforming writer writes stays accepted: the changes
are decisions of a reader on frames that a conforming writer does not produce.

The paired logical traces are in
[vectors/v2/proposals/sealed-member-partial-reads](../../vectors/v2/proposals/sealed-member-partial-reads/cases.json)
and are checked by `python/tests/test_sealed_member_partial_reads.py`.

## Problem

`P8-62` judges the coverage of a `sealed_members` frame at ordinal `o`, the ordinals from its `first` to `o - 1`.
The frame breaks the layout when that coverage holds more than `Nr` members of more than one pack. A forward
reader runs this layout check (`P7` section 3.7, STEPS BY ACCESS, `R11` LAYOUT) and holds the memory of `P7`
section 3.8: keyed stores, counters and a range stack, and no member count per pack. For an arbitrary `first` the
coverage depends on the sizes of the packs from `first` upward, so the unamended rule needs a prefix summary of
pack sizes that the stated memory does not hold.

A conforming writer writes `first` equal to the ordinal of the previous member index under the same key index, or
`0` (`P8-45`). The judgment below is a function of a fixed amount of state per key index, and it gives every
`sealed_members` frame a decision.

## Terms

- The NEIGHBOUR of a frame is the nearest ORDINARY frame before it in its segment (`P8` section 0). A transparent
  frame is passed over, whatever its type, a type the reader does not hold included, since the envelope field
  `transparent` decides it. A frame of a type the reader does not hold that is not transparent is a neighbour, and
  is not a sealed frame.
- A sealed frame is UNDER the key index that its `key_index` gives, judged on the envelope alone as `P8` section
  4.3 states, whatever its link, payload or outcome, and whether or not that index names an entry. A sealed frame
  whose `content` gives no `key_index` is UNATTRIBUTED. Such a frame breaks the typing of `sealed_content` (`P8-19`);
  a frame is attributed whenever its `key_index` is readable.
- A sealed frame is RESOLVED when it was opened to an inner frame: its opening passed steps 8 and 9 of `P8` section
  7.2 (`P8` section 6.7), whether or not a rule of step 10 then leaves the inner frame unfolded. Every other sealed
  frame is UNRESOLVED, whatever step ended its opening: not opened at step 1, 2, 3 or 4, ended at steps 6 to 9, or
  `stopped`. What the reader may have decoded of an unresolved frame before its opening ended is not used.
- A nontransparent frame with no effective identifier (`P1` section 3.4) has no ordinal (`P8` section 0) and is an
  ordinary frame for every rule that is not a count. It is the NEIGHBOUR of the frame after it. It is no pack, no
  unresolved sealed frame and no unattributed sealed frame, so as a neighbour it breaks the layout. No `first` names
  it, since a `first` is an ordinal, and it is no candidate and changes no value of the state, the run counters
  included: the coverage of an index is a range of ordinals, so a frame with no ordinal lies in no coverage and hides
  no pack. A transparent frame is passed over whether or not it has an effective identifier. The unamended `P8-62`
  judges such a frame on its envelope alone: a sealed frame whose `content` is well typed is under its key index and
  counts as a pack, so the unamended rule admits an index after it (visible change 7).
- A resolved sealed frame whose inner type is `pack` is a PACK. Its members are COUNTED when its inner frame passes
  the rules of step 10, so that its directory is known.

## State

For each key index `K` that has an entry in the key table of the segment, a reader holds:

- `A`: the ordinal of the last `sealed_members` frame under `K` that the layout judgment admitted, `0` when there
  is none.
- `U`: the ordinal of the last unresolved sealed frame under `K` after `A`, or none.
- `n`: the number of packs under `K` whose members are counted, after the COUNTING START, capped at `2`.
- `s`: the sum of the `chunk` and `blob` members of those packs, capped at `Nr + 1`.
- `S`: the UNCOUNTED-PACK bit, set when a pack under `K` after `A` has members that are not counted.

For the segment, a reader holds `L`, the ordinal of the last unattributed sealed frame of the segment, or none, and
the kind, key index and ordinal of the last ordinary frame.

The CANDIDATE `C` of `K` is the later of `U` and `L`, where `L` counts only when it is above `A`; `C` is none when
neither is present. The CANDIDATE WINDOW of `K` is the range of ordinals from `A` to `C`, both included, and it exists
only when `C` is present. A `first` is placed when it lies in the window; with no candidate the only place is `A`, and
with a candidate a `first` below `A` or above `C` is refused. The counting start of `K` is `C`, or `A` when `C` is
none. A reader applies a new `L` to the counters of `K` when it next meets a frame under `K`: when `L` is above the
counting start it holds for `K`, it sets the counting start to `L` and sets `n` and `s` to `0`. The counting start is
therefore one more value per key index.

Every value is cleared at each opener, as the other per-segment stores of `P7` section 3.8 are: the state belongs
to the current segment, and ordinals are counted per segment.

## What each frame does to the state

| Frame as the reader holds it | Effect on the state of `K` |
|---|---|
| Sealed, under `K`, unresolved | `U` and the counting start become its ordinal; `n` and `s` become `0` |
| Sealed, under `K`, a pack whose members are counted | `n` and `s` advance |
| Sealed, under `K`, a pack whose members are not counted | `S` is set |
| Sealed, under `K`, resolved, inner type neither `pack` nor `sealed_members`, a type the reader does not hold included | none |
| Sealed, under `K`, resolved, inner type `sealed_members` | judged by the next section |
| Sealed, unattributed | `L` becomes its ordinal, a candidate for every key index |
| Sealed, under another key index | none |
| Not sealed | none |

Every frame that is ordinary becomes the last ordinary frame of the segment. Whether a frame is resolved is the
condition of `P8` section 6.7, and no list of opaque reasons replaces it. The opaque reason `missing_key` and the
findings `segment_key_not_held` and `key_conflict` that come with it (step 3), and the opaque reasons `damaged`,
`exceeds_capacity`, `unknown_codec` and `malformed` that steps 1, 4, 6, 7, 8 and 9 give, all leave a frame
unresolved. The same reasons, and `unsupported_critical`, given by a rule of step 10, leave it resolved with a known
inner type. A frame of a known type that is not `pack` and that fails step 9 is therefore unresolved, and the
neighbour rule counts it as a pack, exactly as the unamended `P8-62` does for a frame not opened to an inner frame.

## Judgment of a `sealed_members` frame

A resolved `sealed_members` frame `F` at ordinal `o`, under key index `K`, with `first` `p`, is judged after the
rules of `P8-43` and before the claims of `P8-44`. Steps 1 to 4 are conditions on the state as it stands when `F`
is met; each breaks the layout, and every break is `malformed_value` with the reason `unordered_or_repeated`.

1. COLLISION. `p` is above `0` and is the ordinal of the neighbour of `F`. The neighbour is then both the last pack
   of the run that `F` covers and the previous member index, which no frame can be. This holds whatever the kind
   of the neighbour: a pack under `K`, an unresolved frame under `K`, an unattributed frame or any other frame.
2. PLACE. `C` is none and `p` differs from `A`; or `C` is present and `p` is below `A` or above `C`.
3. NEIGHBOUR. The neighbour of `F` is not a pack under `K`, not an unresolved sealed frame under `K` and not an
   unattributed sealed frame. A clear frame, a frame of a type the reader does not hold that is not transparent, a
   resolved sealed frame under `K` of another inner type, and a sealed frame under another key index all break.
4. CUT. `n` is at least `2` and `s` is at least `Nr + 1`; or `C` is none, `S` is clear and `n` is `0`. Every
   admissible `p` lies at or below `C`, so every pack counted after the counting start lies in the coverage of
   `F`, and the first condition is a certain break, whatever the unresolved frames before the counting start. A
   single pack that holds more than `Nr` members is no break, since `P8-45` gives it a run of its own.

A frame that breaks the layout is opaque with `malformed`, lists no entry, is no member index for `P8-44`, and
changes no value of the state. The packs it covers stay counted.

A frame that breaks no condition is ADMITTED. Then `A` and the counting start become `o`, `U` becomes none, `n`
and `s` become `0`, and `S` is cleared. A frame that breaks the layout never becomes `A`.

When `C` is present or `S` is set, the place or the cut of an admitted frame was not decided from the frames the
reader holds; it is UNRESOLVED. An unresolved layout judgment is no claim: it gives no layout finding, adds nothing to
the result, makes no claim that the layout of the frame was checked, and is discarded when the judgment of that frame
ends. It does not suspend `P8-44` or the missing-run rule: a whole reader that opens every sealed frame under `K`
still compares the claims of the admitted frame and still reports missing runs, even while `L` is present. When the
neighbour is unresolved under `K` or unattributed, it stands after `A`, so `C` is present. When `C` is none and `S` is
clear, the coverage is exactly the packs under `K` after `A`, all counted, and the cut is decided exactly as the
unamended `P8-62` decides it. The second condition of CUT then restates the unamended condition that the coverage
holds no pack; after NEIGHBOUR has passed, the neighbour is a counted pack after `A`, so that condition does not
arise, and it is kept so that the rule states every condition.

## Conforming writers

A conforming `first` is the ordinal of the previous `sealed_members` frame under `K`, or `0`. When the reader
admitted that frame, `p` equals `A` and the cut is decided. When that frame is unresolved, it is `U` or lies before
a later candidate, so `A <= p <= C` holds, and the index is admitted, unresolved. The last pack
of a conforming run stands between the previous index and the new one, so it is never the frame that `first`
names, and COLLISION never rejects a conforming index. A conforming run is at most `Nr` members or a single pack,
so CUT never rejects it. A transparent frame that `P5` places between the last pack and the index is passed over.
An unresolved last pack with `first` `0` is admitted by the same steps.

## Resource argument

The judgment uses, per key index, `A`, `U`, the counting start, `n`, `s` and `S`, each one number or one bit, and,
for the segment, `L` and the kind, key index and ordinal of the last ordinary frame. An unattributed frame costs one
assignment, because `L` is applied to a key index only when a frame under it is met. Whether a judgment was
unresolved is not held after the judgment. An arbitrary `first` is never
summed over: a `first` other than `A` is refused by PLACE, or lies in a window `[A, C]` where every pack counted
after `C` is in the coverage.

## Visible changes

The changes are stated against `P8-43`, `P8-44` and `P8-62` as written at main. The accesses `whole` and `forward`
both run the layout of `P8-62` (`P7` section 3.7, `R11` LAYOUT); the forward access does not compare the claims of
`P8-44` and makes no missing-run finding (`P7` section 3.7, `R19`). A whole read that opens every sealed frame of a
key index runs both.

1. A `first` above `0` that names no member index and lies outside the placement of `P8-62`: the neighbour pack
   (COLLISION); with no candidate, a pack between `A` and `F`; with a candidate `C`, a frame above `C`. A `first`
   that names a pack other than the neighbour, between `A` and `C`, is placed in the candidate window, is admitted
   unresolved and is not part of this change. A `first` that names the neighbour of `F` when that neighbour is an
   unresolved frame under `K` inside the window is refused by COLLISION in both accesses; the unamended rules admit
   it with no finding. Under the unamended rules the layout passes when the
   coverage, the neighbour and the size do; a whole read then reports `index_claim_failed` with reason
   `sealed_members` at the position of `F`, the member index whose claim fails (`P8-44`), and compares the entries
   of `F`; a forward read reports nothing. Under this proposal both report `malformed_value` with reason
   `unordered_or_repeated` at `F`, and `F` is no member index. The position is unchanged; the code changes for a
   whole read, and the finding is new for a forward read.
2. A `first` that names an earlier member index other than `A`, or a `first` of `0` when `A` is above `0`, with no
   candidate; with a candidate, a `first` below `A`. Under the unamended rules neither the layout nor the `first`
   clause of `P8-44` reports it. Under this
   proposal both accesses report `malformed_value` with reason `unordered_or_repeated` at `F`.
3. The cascade. A frame that breaks the layout leaves `A` in place. A later index whose `first` names the broken
   frame is therefore refused by PLACE, and so is each index after it whose `first` names a refused index, until a
   candidate under `K` opens a window. After a break by the size condition, a later index whose `first` is `A` is
   refused as well, since `n` and `s` still count the packs of the broken run. Under the unamended rules the index
   that names the broken frame passes the layout and gets `index_claim_failed` at its position in a whole read, and
   the indexes chained after it are member indexes with no finding.
4. A certain size break with an unresolved frame. Under the unamended `P8-62` the size condition is judged only
   when every pack that the coverage counts was opened, and an unopened frame under `K` counts as a pack, so it
   blocks the size test in both accesses. Under this proposal the packs counted after the candidate decide a break
   whatever the frames before it.
5. An unattributed frame. Under the unamended rules it is under no key index on its envelope, so the size test
   runs over the packs under `K` in the coverage and can break the frame, and an unattributed neighbour is not a
   pack under `K`, so the frame breaks. Under this proposal an unattributed frame is a candidate for every key index:
   a size break that needs packs before it is no longer found, and an unattributed neighbour passes; the index is
   admitted. Of the size cases, this is the one finding that a whole read loses.
6. Claims of `P8-44`. A frame that this proposal newly refuses loses the comparison of its entries and the
   finding for each member of its coverage that no entry lists, and its own `first` is not judged by `P8-44`. A
   whole read therefore changes in `P8-44` findings as well as in layout findings. A refused frame still follows
   its run for the missing-run findings of `P8-62` ("one that breaks the layout included"), so no missing-run
   finding is added.

7. A nontransparent frame with no effective identifier directly before an index. Under the unamended rules a sealed
   frame of that kind whose `content` is well typed is judged on its envelope as a sealed frame under its key index,
   and a frame that was not opened counts as a pack, so the index passes the neighbour condition. Under this proposal
   such a frame is no pack and breaks it, with `malformed_value` and the reason `unordered_or_repeated` at the index
   in both accesses. A frame of another type, or a sealed frame whose content is ill typed, broke the unamended
   condition and breaks this one.

Unchanged, against the unamended text:

- A frame of a type the reader does not hold, not transparent, between a pack and an index already breaks the
  layout under the unamended `P8-62`, which judges it on the envelope as an ordinary frame that is not a sealed
  pack. A forward read runs the same layout check, since `P7` excludes only the claims, and breaks it too.
- A transparent frame between a pack and an index is passed over, since the unamended `P8-62` names the ordinary
  frame before the index.
- In a whole read an unopened frame under `K` in the coverage already blocked the size test; the unattributed frame
  of item 5 is the one real loss.

The results of the two accesses are equal in these findings (`P7` section 3.7, FIELDS BY ACCESS), except where the
total decoded length refuses a frame under one access and admits it under the other.

## Adoption

Adoption replaces the following passages of `P8` and `P7` as written at main, and adds the rows stated. The `P8`
change lands with its vectors and with the matching updates of the standards-review entry in `ietf/`, the
translations under `docs/i18n/` and `docs/documentation-roster.json`.

### P8-43: retained

`P8-43` is retained unchanged. Its checks run first, in its own order, and the judgment of `P8-62` follows them.

### P8-44: the clause on `first` is replaced

Replaced: "and for each `first` above `0` that names no previous member index, a frame that breaks the layout being
none."

Replacement:

> and for each `first` above `0` that names no previous member index, a member index being a `sealed_members`
> frame that `P8-62` admits.

The rest of `P8-44` is retained.

### P8-45: retained

`P8-45` is retained unchanged.

### P8-62: replaced

Replaced: the whole of item 4 of section 8.3, `P8-62`. Its last two sentences, on the runs of `P8-45`, are retained
word for word as the last paragraph of the replacement.

Replacement:

> 4\. `P8-62` A reader that opens a `sealed_members` frame MUST judge its layout by this rule, after the rules of
> `P8-43` and before it compares the claims of the frame (`P8-44`), and MUST report a frame that breaks the layout
> as `malformed_value` with the reason `unordered_or_repeated`.
>
> The NEIGHBOUR of a frame is the nearest ordinary frame before it in its segment; a transparent frame, of any
> type, is passed over. A sealed frame is under the key index that its `key_index` gives, judged on the envelope
> alone as 4.3 states, whether or not that index names an entry; a sealed frame whose `content` gives no
> `key_index` (`P8-19`) is UNATTRIBUTED. A sealed frame is RESOLVED when it was opened to an inner frame (6.7) and
> UNRESOLVED otherwise, whatever step ended its opening. A resolved sealed frame of inner type `pack` is a PACK,
> and its members are COUNTED when its inner frame passes the rules of step 10 of 7.2. A nontransparent frame with no
> effective identifier (`P1`, 3.4) has no ordinal; it is an ordinary frame for the neighbour rule, being the neighbour
> of the frame after it, and it is no pack, no unresolved sealed frame and no unattributed sealed frame, so that as a
> neighbour it breaks the layout. No `first` names it, and it changes none of the values held below, the run
> counters included. A transparent frame is passed over whether or not it has an effective identifier.
>
> For each key index `K` of the segment the reader holds: `A`, the ordinal of the last `sealed_members` frame
> under `K` that this rule admitted, `0` when there is none; `U`, the ordinal of the last unresolved sealed frame
> under `K` after `A`, or none; and the bit `S`, set when a pack under `K` after `A` has members that are not
> counted. For the segment it holds `L`, the ordinal of the last unattributed sealed frame, or none. The
> CANDIDATE `C` of `K` is the later of `U` and of `L` when `L` is above `A`, or none. `n` is the number of packs
> under `K` whose members are counted and whose ordinal is above `C`, or above `A` when `C` is none, capped at
> `2`, and `s` is the sum of their `chunk` and `blob` members, capped at `Nr + 1`. Every value is cleared at
> each opener.
>
> A `sealed_members` frame at ordinal `o` under key index `K` whose `first` is `p` BREAKS THE LAYOUT when `p` is
> above `0` and is the ordinal of its neighbour; or when `C` is none and `p` differs from `A`, or `C` is present
> and `p` is below `A` or above `C`; or when its neighbour is not a pack under `K`, an unresolved sealed frame
> under `K` or an unattributed sealed frame; or when `n` is at least `2` and `s` is at least `Nr + 1`; or when `C`
> is none, `S` is clear and `n` is `0`. The frame is then opaque with `malformed`, lists no entry, is no member
> index for `P8-44` and changes no run state of `K` that this rule defines (`A`, `U`, `n`, `s` and `S`). It still
> becomes the neighbour of the next frame, as every ordinary frame does. A frame that does not break the layout is
> ADMITTED: `A` becomes `o`, `U` becomes none and `S` is cleared, so that `n` and `s` count from `o`. An
> admission while `C` is present or `S` is set gives no layout finding and makes no claim that the layout of the
> frame was checked; the claims of `P8-44` and the missing-run rule still apply to a reader that opens every sealed
> frame under `K`.
>
> A reader that opens every sealed frame of a key index MUST also form the runs of `P8-45` from the packs it
> opened, and MUST report, for each run whose last pack is not directly followed by an ordinary frame that is a
> `sealed_members` frame under the same key index (one that breaks the layout included), one
> `index_claim_failed` with the reason `sealed_members`, at the position of that last pack: an absent claim is a
> failed claim.

The finding codes of `P8` section 3.4 and the step LAYOUT of `P7` section 3.7 are unchanged.

### P7 section 3.8: the memory list names the state

Replaced, in THE MEMORY OF A FORWARD READER: "under registry version `2`, the KEY TABLE of the current segment
(`P8`, "The key table of a segment"), with, under each of its entries, the position of the first sealed frame and
the number of sealed frames of the segment (`P8`, "Resolving the segment key of a key entry", NONE), and the KEY
INDEX SET,"

Replacement:

> under registry version `2`, the KEY TABLE of the current segment (`P8`, "The key table of a segment"), with,
> under each of its entries, the position of the first sealed frame and the number of sealed frames of the segment
> (`P8`, "Resolving the segment key of a key entry", NONE) and the values `A`, `U`, `n`, `s` and `S` of `P8-62`
> with the ordinal from which `n` and `s` count, one number or bit each; the SEALED MEMBER STATE of the segment, the
> ordinal `L` of `P8-62` and the kind, key index and ordinal of the last ordinary frame, emptied at the next opener;
> and the KEY INDEX SET,

The tail of the item is reworded to read "the key table and the key index set both emptied at the next opener", so the
key table, with the values under its entries, is emptied at the next opener, and that wording is the whole text
of the tail. Whether a judgment was unresolved is not held.

## Neighbouring cases

The traces in the vectors pin these outcomes. Each is one trace in `cases.json`, and gives the findings and the
admitted ordinals; an unresolved admission gives no output, so a trace that names one checks only that the index
is admitted. The test also runs named departures from the
rules and checks that the traces marked below detect them.

1. `conforming-two-runs`: a conforming writer's two runs are admitted, with no finding.
2. `unopened-predecessor-accepted`: an unresolved frame under `K`, then a pack, then an index whose `first` is
   the unresolved frame's ordinal, is admitted, unresolved.
3. `collision-unopened-predecessor-rejected`: an unresolved frame under `K` directly followed by an index whose
   `first` is its ordinal is refused by COLLISION.
4. `collision-unattributed-neighbour-rejected`: an unattributed neighbour named by `first` is refused by COLLISION.
5. `opaque-last-pack-with-first-zero-accepted`: an unresolved frame, then an index with `first` `0`, is admitted,
   unresolved.
6. `decided-pack-cannot-be-predecessor`: a nonzero `first` naming the neighbour pack is refused.
7. `lying-first-below-boundary`: with no candidate, a `first` other than `A` is refused.
8. `lying-first-above-window`: a `first` above the candidate is refused.
9. `opaque-then-index-then-oversized-two-pack-run`: an index admitted after an unresolved frame, then a two-pack run
   above `Nr` under the same key index, refused, and a valid run under another key index, admitted.
10. `two-packs-exactly-at-the-bound`: two packs totalling exactly `Nr` are admitted.
11. `two-packs-above-the-bound`: two packs above `Nr` are refused.
12. `one-oversized-pack-alone`: a single pack above `Nr` is admitted.
13. `other-inner-kind-sets-no-uncounted-bit`: a resolved frame of another inner type leaves the cut decided.
14. `unknown-outer-neighbour-breaks`: a frame of a type the reader does not hold, not transparent, before an index
    breaks the layout, as under the unamended rule.
15. `transparent-frames-are-skipped-by-the-neighbour-rule`: a pack, a transparent clear frame, a transparent frame
    of a type the reader does not hold, then an index, is admitted. Detects a reader that takes a transparent frame
    as the neighbour.
16. `transparent-frame-does-not-hide-neighbour-mismatch`: a pack under another key index, then a transparent
    frame, then an index, is refused. Detects a reader that lets a transparent frame pass the neighbour rule.
17. `known-non-pack-failing-step-9-counts-as-pack`: a frame of a known inner type other than `pack` whose opening
    ends at step 9 is unresolved, so the neighbour passes and the index is admitted, unresolved.
18. `unattributed-candidate-applies-to-every-key`: an unattributed frame is a candidate for `K`, so the index is
    admitted, unresolved.
19. `unattributed-candidate-names-opaque-ordinal`: an index whose `first` names an unattributed frame between
    packs is admitted, unresolved.
20. `unattributed-frame-loses-size-finding`: a pack of `Nr` members, an unattributed frame, a pack of one member and
    an index with `first` `0` is admitted, unresolved: the size finding that needs the pack before the candidate is
    lost (visible change 5). Detects a reader that does not restart the counters at `L`.
21. `counters-reset-at-candidate`: the same with an unresolved frame under `K` in place of the unattributed frame.
    Detects a reader that does not restart the counters at a candidate.
22. `certain-break-from-counted-packs-after-unattributed`: an unattributed frame, then a pack of `Nr` members and a
    pack of one member, then an index with `first` `0`, is refused: the counted packs alone break the bound.
23. `certain-break-with-unresolved-frame-before-candidate`: an uncounted pack, an unresolved frame, then two counted
    packs above `Nr` and an index, is refused, whatever the frames before the candidate.
24. `uncounted-pack-leaves-cut-unresolved`: a pack whose members are not counted, then an index, is admitted,
    unresolved, with no candidate.
25. `unresolved-admission-resets-state-for-next-run`: an index admitted, unresolved, after an unresolved frame and an
    uncounted pack, then a pack and an index whose `first` is the admitted index, which is admitted and decided.
    Detects a reader that resets no state at an admission.
26. `broken-index-leaves-boundary-first-zero-admitted`: an index refused by COLLISION, then a pack and an index with
    `first` `0`, which is admitted. Detects a reader that makes a refused index the boundary.
27. `locally-broken-index-is-never-a-boundary`: an index refused by the size condition, then an index with `first`
    `0`, refused again because the counters still hold the broken run.
28. `broken-index-cascades-to-later-indexes`: an index refused by the size condition, then two indexes, each naming
    the one before as `first`, both refused (visible change 3).
29. `reason-precedence-counts-before-first`: a count mismatch is reported before an out-of-range `first`.
30. `other-key-opacity-has-no-effect`: an unresolved frame under another key index does not affect a run under `K`.

## Physical qualification

The traces above are logical. `vectors/v2/proposals/sealed-member-partial-reads/physical/cases.json` holds seventeen
sealed segments under one segment key, written by `python/scripts/gen_sealed_member_vectors.py` and read by
`python/tests/test_sealed_member_physical.py`. The input of a case of more than 1 MiB is not stored; its length and
SHA-256 are recorded and the test regenerates it. Each case lists the findings of the opening of the sealed frames,
those of `P8-43` and `P8-62`, and, for a whole read only, those of `P8-44` and the missing-run rule.

A segment is read with the wire reader of `gts.v2.reader` and then judged: whole in one pass, and forward in pieces
cut at every item boundary, at three places inside every frame (one byte after its start, its middle and one byte
before its end), and, for an input of fewer than 4096 bytes, every 7 bytes. A forward reader delivers a frame when the
item after it has arrived, and the delivered frames of every prefix are equal to those of the whole read. The two
accesses share one judgment, so their agreement on the opening findings, the index findings and the admissions holds
by construction once the delivered frames are shown identical to those of the whole read; the physical check is that
identity, which is the wire classification that the transitions rely on. Only the whole read gives claims.

The cases cover: a conforming two-run layout at `Nr`; an unattributed frame named by `first`; an unattributed
frame with a bogus entry in an admitted index, which a whole read fails and a forward read does not; transparent
frames before an index; a broken index that stays a non-boundary; an unresolved admission followed by a valid run; a
collision with an unattributed predecessor; a count mismatch before a collision; a collision with the neighbour pack;
a nontransparent frame with no effective identifier before an index and directly after the last pack, and a
transparent one before an index; a frame with no effective identifier between two packs that together exceed `Nr`,
which changes no counter; a keys
frame followed by an unattributed frame, which `P8-61` refuses before anything is opened; and the certain
cut by counted packs after an unattributed frame, whose pack of `Nr` members is compressed inside the seal; the
certain cut after an unresolved frame under the key whose `first` lies inside the candidate window; and an index
that names an index the size bound refused, with a pack between them, which place and the size cut refuse in turn
and the replaced rule admits (visible change 3).

The stored member-index vectors of `P8` give their recorded layout and claim findings under the adopted rule, and
the two entries `p8-members-first-names-neighbour` and `p8-members-first-below-boundary` are also read forward under
the three cut schedules, where they give the recorded layout findings.

## What is not verified

The physical test reads every segment with a held credential for each key entry, so it does not exercise the
missing-key outcome of `P8` section 7.2, step 3. Its opening gives the reason `wrong_length` to any list `content`
that is not a typed three-element array, so it does not tell a wrong-typed field from a wrong length (`P8-19`); no
case holds either distinction.

The wire reader of the repository does not open sealed frames and has no forward mode. The physical test therefore
holds its own opening of a sealed frame, written from `P8` section 7.2, and drives the repository wire reader with
growing prefixes for the forward access. No engine implements the adopted judgment, and the traces and the physical
cases have not been checked against a second reader. The reset of every value at each opener is not verified: every
case is one segment, and the test reader looks at the first segment only. A clear transparent frame (a parity frame)
before an index is not written by any case.
