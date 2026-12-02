<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Complete work budget for generation 2 reads

**Decision status** — `proposed`. Change class: core (reader requirements of L1 and P7, the converter of P9, the cryptographic
processing of P8, the verification of P6 and their conformance corpus).

## Summary

A generation 2 read has one complete work budget, made of two credits. Every operation whose attacker-controlled cost can
dominate the read is charged to one of them before the operation starts, and a reader whose credit cannot cover the next
charge returns the typed refusal `budget`. Exhaustion and caller cancellation are results of the read, distinct from success
and from a partial success.

## Motivation

`labelling_units` is not a bound on total labelling work. L1 exempts the `guaranteed` class from limit refusal, leaves
comparison units unlimited and charges neither key sorting, entry sorting nor bookkeeping. An engine that stops for time,
memory or a caller signal produces no L1 outcome. P7 has no capacity for the number or the weighted cost of signature
verifications, sealed-frame openings or recipient unwrap attempts.

A service can therefore admit an input under its declared capacities and still perform far more CPU, allocation or
cryptographic work than the caller's limit appears to permit. The minimum-capacity claim includes 64 GiB of decoded
bytes per read and 128 GiB of rebuilt, formed or labelled weight, so the exposure is largest at that claim.

## Non-goals

- Changing the deterministic label of an input. The label must not depend on engine scheduling or on the implementation.
- Changing the grammar of any frame or item, or the outcome of any P6 or P8 operation on an input the reader can perform.
- Converting existing files. Existing files need no conversion.
- Charging time, memory or the machine's instructions. Charges are abstract units defined by this text, so that no
  measurement of an engine enters a result.
- Limiting which keys a caller may hold. The budget does limit the work required to canonicalize and validate the
  supplied key sets; otherwise an arbitrarily large caller input could consume unbounded work before the file is read.

## Normative change

**Credits.** A generation 2 read has two credits, both declared in its capacity record (P7, "The capacity"), each an unsigned
64-bit integer:

- the LABELLING credit, `labelling_units`, which bounds the labelling charges below;
- the CRYPTOGRAPHIC credit, `cryptographic_units`, a new field of the capacity record, which bounds the cryptographic charges
  below.

A unit is an abstract count fixed by this section and by L1 (8.1). No time, byte count or instruction count of an engine is a
unit. Every charge is a non-negative integer. A charge of one class is debited only from the credit of that class.

**Stage tags.** Every debit names the stage in which it is made by a stage tag. A tag is a stable label: it is assigned here,
never renumbered, and it carries no order. The order of the debits of a read is the event sequence of its access (below), not the
order of the tags. P7 and P9 refer to these tags at adoption and assign no numbers of their own.

| tag | name | stage of the read | resource |
|---|---|---|---|
| 1 | `sealed_key_resolution` | the resolution of a key entry's segment key (P8 9.4, step 1) | cryptographic |
| 2 | `sealed_opening` | the decryption and the commitment check of a sealed frame (P8 7.2, steps 6 and 7) | cryptographic |
| 3 | `own_fold_labelling` | the L1 run of the segment's own fold | labelling |
| 4 | `fold_labelling` | the L1 run of the labelled set of the file | labelling |
| 5 | `signature_verification` | the check of one signature (P6 6.2, step 6) | cryptographic |
| 6 | `canonical_check` | the L1 run of the canonical check | labelling |
| 7 | `converter_labelling` | each L1 run that the converter of P9 performs outside compaction | labelling |
| 8 | `converter_compaction` | the L1 run of P7 4.3 step 1 inside the converter's compaction | labelling |
| 9 | `key_input_validation` | canonicalization and validation of the P6 and P8 caller key inputs | cryptographic |

A later stage receives the next unused tag, appended at the end of the table. The table is the one place where tags are defined.

**Cryptographic constants.** A primitive cryptographic charge has the form `base(tag, suite) + per_block(tag, suite) · ceil(n / 8)`,
with `n` the length in bytes named for the operation. The constants are fixed by this table. The reader performs only the
suites listed here; the rule of "Eligibility" below governs every other suite.

| tag | suite | operation | `n` | `base` | `per_block` |
|---|---|---|---|---|---|
| 1 | `hpke_base_xwing` | unwrap of one recipient entry (P8 9.4) | the length of `wrapped`, which is `48` for every admitted entry (P8 9.3) | `32` | `1` |
| 2 | `aes256_gcm_siv` | opening of one sealed frame (P8 7.2) | the length of the ciphertext `C` of the frame, tag included | `8` | `1` |
| 5 | `ed25519` | verification of one signature (P6 4.1) | the length of the `message` (P6 2), which is `32` | `16` | `1` |
| 5 | `mldsa65_ed25519` | verification of one signature (P6 4.2) | the length of the `message` (P6 2), which is `32` | `64` | `1` |
| 9 | `ed25519` | compute the identifier of one held verification key | the actual length of `public_key` | `8` | `1` |
| 9 | `mldsa65_ed25519` | compute the identifier of one held verification key | the actual length of `public_key` | `64` | `1` |
| 9 | `hpke_base_xwing` | derive and identify one caller-supplied recipient public key | the seed length, `32` | `64` | `1` |

A suite that a later revision adds receives its row in this table at its registration. Until then the reader does not perform
it, and the rule of "Eligibility" applies.

**Caller key-input schedule.** Before it reads a file, a reader canonicalizes the caller's typed inputs of P6 section 3.3 and
validates the sealing input of P8 section 4.4. Let the logical size `k_i` of an input entry be the length of its deterministic
encoding. The reader processes `trusted_keys`, `held_keys`, `segment_keys` and `recipient_keys` in that order, subject to the
early P8 refusals below. For each list, in caller order, it debits `1 + ceil(k_i / 8)` immediately before it inspects, copies or
indexes entry `i`. After every entry of that list has passed its scan debit and before the list is ordered, it debits
`R(m) · Σ (1 + ceil(k_i / 8))`. The sizes retained by the paid scan supply this sum; calculating the charge does not rescan the
entries. An implementation may use a hash table or reuse a cached canonical form, but it debits the same entry-by-entry scan and
the same ordering charge.

After the ordering debit for `held_keys`, and before it hashes a held key, the reader debits the applicable tag-9 primitive row
for each canonical held key. It caches the resulting identifier for the consistency test of P6 section 3.3; that test performs
no uncharged public-key hash. After the ordering debit for `segment_keys`, it determines the first repeated entry in caller
order. When one exists it returns P8's `sealing_input_refused` immediately, without scanning `recipient_keys`.

After the ordering debit for `recipient_keys`, the reader traverses that list in caller order. At each entry it first applies
P8's duplicate rule using the paid ordering result. A duplicate returns `sealing_input_refused` without a key derivation. For a
non-duplicate entry, and before deriving its public key or identifier, it debits the applicable tag-9 primitive row. It then
performs P8-56 and returns `sealing_input_refused` on the first mismatch. Thus the first invalid entry and the rule precedence
remain those of P8 section 4.4. The paid scan and ordering prepass has already inspected the structure and sizes of the complete
list; entries after the first invalid one undergo no validation or derivation and incur no primitive charge. Direct segment keys
and trusted key identifiers need no primitive charge. A failed tag-9 debit returns `budget` before the corresponding scan,
ordering, hash or key derivation. A zero or finite cryptographic credit therefore cannot be made to perform an unbounded
caller-input prefix, even when the file holds no signature or sealed frame.

**Logical sizes.** Every size in a charge is a logical size, computed from the structure of its value alone. Counts and integer
slots are fixed-width, eight bytes each, so every logical size is an integer fixed by the structure:

- a label `L` that is a list of `m` integers has `λ(L) = 8 + 8m`;
- a key `KEY(x, W)` of `t` labels, the `i`-th with `m_i` integers, has `λ(KEY) = 8 + 8t + 8(m_1 + .. + m_t)`: one count for the
  list of labels, one count for each label, and one slot for each integer;
- an entry `(m, line)` has `λ(entry) = 8 + |line|`, with `|line|` the encoded length of the masked line (L1 3.7);
- a certificate `c = (s, E, C)` has `λ(c) = 24 + Σ_{e in E} λ(e) + Σ_{c' in C} λ(c')`: the slot of `s`, the count of `E` and the
  count of `C`, each eight bytes, plus the sizes of the entries and of the nested certificates.

No size of this text is the length of an encoding of a key or a certificate. Keys and certificates are compared by the structural
order of L1 (5.2, 6.3), never by their encodings (L1 6.3(8)).

**Labelling schedule.** Each labelling debit is made before the operation that it measures, at the point of the L1 walk (L1 8.3)
or of the read that names it, and the debits of one operation are made before the operation starts. Every size is a logical
size (Logical sizes) or a count that is known at the point of its debit. The walk makes its charges in its own order; the
schedule below fixes when each is debited and from which sizes.

0. SOURCE-ID-RANK. Before the first source-identifier comparison, debit
   `R(n) · Σ_b (1 + ceil(|b| / 8))`, where `b` ranges over the `n` blank nodes' source identifiers. Then sort the identifiers
   bytewise and assign each its zero-based rank. Every later M1 or M2 comparison uses only these integer ranks. The operations
   that obtain a component minimum already charge each candidate node in SPLIT-INPUT, FIX-SUM or SPLIT-REMAINDER; the M1 choice
   is included in the paid FIX-SUM of each candidate child. SORT-CHILDREN and COMPONENT-ORDER below include the rank in their
   ordering keys. The source identifiers themselves remain the keys of the canonical map; a rank is only a comparison aid.
1. SPLIT-INPUT. Debited once for the input, before the top components are discovered: the total of the nodes and of the lines that hold a blank node
   of the input. This is the split of L1 8.1(c) with every component's size added and no subtraction of the largest one. The
   largest component is not known before discovery, and this total is at least the L1 figure, so the L1 bounds still hold for it.
2. START. Debited once for each top component, before it starts (L1 8.3, step 2): `c(l)` for every line of `K`. `c(l) = 1 + ceil(b(l) / 8)` (L1 8.1(a)).
3. REFINE. Before a cell is popped (L1 5.4), debit, for each incidence of a member of the cell, the number of elements of its label
   (L1 8.1(b)). The debit precedes the reading of those incidences. An incidence is charged when either of its endpoint cells is popped (L1 8.1(b)), so a fresh REFINE pops the node cell and the line cell of each component, and an incidence whose opposite cell is already a singleton is still charged by the pop of its own cell.
4. SPLIT OF A CELL. Debited for every actual SPLIT call of L1 5.3 that REFINE (L1 5.5) makes, even when the call yields one group, and in each pass that makes it. For a split of a cell `X` by a splitter `W`, the items are the nonempty keys `KEY(x, W)` of the vertices of `X` that
   have an incidence to `W`, and one bucket for the untouched vertices of `X` (those with no incidence to `W`), whose key is empty and whose logical size is `8`. The bucket is present only when at least one vertex of `X` is untouched. The bucket
   is one item however many vertices it holds, so a split is charged by its incidences and not by its cell size.
   (a) LABEL-SORT: for each nonempty key, its `t` labels are sorted ascending (L1 5.2) and debited `R(t) · Σ_i (1 + ceil(λ(L_i) / 8))`.
   (b) ALLOCATION-KEYS: each key is debited `1 + ceil(λ(KEY) / 8)` before it is formed; the bucket is debited `2`.
   (c) KEY-SORT: the items of the split are sorted, debited `R(k) · Σ_x (1 + ceil(λ(x) / 8))`, with `k` the number of items.
   The debits of a split are aggregated: no order among the vertices of a cell is used, since the sums are order-independent.
5. FIX-SUM AND ENTRIES OF A CHILD. Before a child is fixed (L1 8.3, step 3(b)(iii); for a rule 1 or 2 call, step 3(a)), debit its
   FIX-SUM: the units (c) of L1 8.1 for the fixing without the split of the remainder, plus the units (d) of its entries. Both are
   functions of the refined partition. Then debit the sort of its list `E`, `R(|E|) · Σ_e (1 + ceil(λ(e) / 8))` (SORT-ENTRIES), and only
   then form the entries. Every fixed child pays this, whether it is later stopped or survives; a stopped child pays nothing further.
6. SPLIT-REMAINDER. A rule 1 or 2 call, and a surviving rule 3 child (L1 8.3, step 3(b)(vi)), pays, whenever it discovers nested
   components, the total of the nodes and lines of its free remainder, computed from the counts of the fixed partition before the
   discovery. A call that discovers no nested component pays nothing for the remainder.
7. TWIN TEST (L1 8.3, step 4). Before each test of a pair `(u, w)` that the walk makes, debit the start charges `c(l)` of every line
   of the top component that holds `u` or `w`, whether the test passes or fails. The tests of one rule 3 call are sequential: each one
   is made only if `w` is not in the class of `u` in `TW` when its turn comes, and a passing test updates `TW` before the next. So the
   debit of each test is made at the point where the walk decides to make it, from the `TW` that the earlier tests left.
8. CERTIFICATE. At the completion of a call or a child (L1 6.3, item 5), debit `1 + ceil(λ(c) / 8)` before any comparison of certificates.
9. SORT-CHILDREN. Debited whenever a completed fixing has at least two nested components, before they are ordered (L1 6.4, 6.3 item 4). The list is the nested components of the completed child, not of a selected branch; a fixing with one nested component pays no sort. Its ordering key is the certificate followed by the integer rank of the component's smallest source identifier, as M2 requires. The debit is `R(k) · Σ_c (1 + ceil((λ(c) + 8) / 8))`.
10. SEARCH-WITNESSES (L1 8.3, step 5, relation (K2)). Before the certificate of a completed child is tested against the kept witnesses,
   debit `w · (1 + ceil(λ(c) / 8))`, with `w` the number of kept witnesses at that moment, at most `M`.
11. MAP-CHECK (L1 8.3, step 5, relations (K2) and (K3)). Each map is checked once, when it is formed, and its check is debited before it
   runs: `Σ_{l} (1 + ceil(b(l) / 8))` over the lines `l` of the call `X` whose lines the map carries. A map is formed either as a K2 map
   at the completion of a child, at most one per child, or as an EXCHANGE map of a pair of consecutive nested calls with equal
   certificates. A carried map is not checked again when it is inherited. The number of maps is therefore at most the number of
   completed children plus the number of nested calls of the call, so the checks of a call are bounded by these counts and by the
   line sizes of that call.
12. SEARCH-FREE PASS (L1 7.10). The one-child traversal of L1 7.10 is a labelling pass of its own, run before the walk, and it is
   debited by the events that name the same operations in the walk, wherever the pass performs them: its REFINE (item 3); each SPLIT that it makes (item 4); its FIX-SUM and entry sort (item 5); its remainder split (item 6); its CERTIFICATE (item 8); its SORT-CHILDREN (item 9) at each completed fixing with at least two nested components; and its MAP-CHECK (item 11). It keeps no witnesses, so it performs no SEARCH-WITNESSES (item 10). Its twin tests are only the pairs that L1 7.10 tests,
   in the order it tests them, each debited by item 7 with the `TW` of that pass. Its allowance `A` is not debited: `A` saturates
   on large inputs, and L1 Lemma A bounds only the units (a) to (d) and (f), so `A` is not a charge of this schedule.
   PASSES. The search-free pass is debited completely before the walk starts, and the walk's debits follow in walk order. SPLIT-INPUT (item 1) is debited once for the input. START (item 2) is debited once for each top component, in the first pass that discovers that component, which is the search-free pass; the walk does not debit SPLIT-INPUT or START again. Items 3 to 11 are debited in each pass that performs them, by the same formula.
13. COMPONENT-ORDER. After every top-component identity has been formed and before the top components are ordered, debit
   `R(k) · 6k`, where `k` is the number of top components. Its ordering key is the 32-byte identity followed by the 8-byte rank
   of the component's smallest source identifier, so its comparison term is `1 + ceil(40 / 8) = 6`. This is the M2 tie-breaker
   of L1 7.3 and preserves the canonical map and copy indexes even when equal identities produce equal canonical line bytes.
14. CANONICAL-LINE-SEQUENCE. After the final positions are known and before any final line encoding is formed, ordered or
   hashed, debit `(1 + R(q)) · Σ_l (1 + ceil(b_c(l) / 8))` over all `q` input lines, where `b_c(l)` is the encoded length after
   its blank leaves are fixed. The leading `1` covers forming and emitting each final encoding and its BLAKE3 input; the `R(q)`
   term covers the one global bytewise merge sort of L1 7.6. Ground lines and relabelled component lines take part in this same
   sort. No ground-only sort is performed or charged. The lengths are known from the completed result before the debit; an
   engine that streams or uses a radix sort still makes the same debit.

SOURCE-ID-RANK is made once before the two passes. COMPONENT-ORDER and CANONICAL-LINE-SEQUENCE are made once after the successful
walk, not once per pass. The walk makes no other labelling charge. Its units (e) outside the sort bounds above are not debited.

**Sort bound.** `R(k)` is the number of rounds of a merge sort of `k` items, which is `ceil(log2 k)` for `k ≥ 2` and `0` for `k ≤ 1`.
A top-down merge sort of `k` items has exactly `R(k)` rounds, and each round outputs every item once. A comparison of two values
visits, in lockstep from the start of each, the nodes of both values up to their first difference, or up to the end of both. The
visited part of each value is a part of that value, so the visited size is at most `min(λ(a), λ(b)) ≤ λ(x)` for the item `x` that
the comparison outputs. The charge of a comparison is one unit plus one unit for each 8 bytes or part of the visited size, at most
`1 + ceil(λ(x) / 8)`. The comparison work of the sort is therefore at most `R(k) · Σ_x (1 + ceil(λ(x) / 8))`, which is the charge.
It is a function of the logical sizes, which are fixed before the sort starts.

**Search bound.** The only lookup of the walk is the witness test of item 10, whose charge is a formula of the count `w` and of the
logical size of the certificate. No comparison count of an engine enters a charge.

**Key inputs and access mode.** The charges of a read are a function of exactly these inputs: the file bytes; the capacity,
with both credits and its `access` (P7); the caller's typed `sealing_input` of P8 4.4, every entry with its key bytes, because the
resolution of 9.4 (candidates and conflicts) and the first use decide which operations are performed; the caller's typed verifier inputs of P6 3.3. The count and encoded sizes of `trusted_keys` affect only their tag-9 scan and ordering debits; their values affect no file-stage charge, since P6-37 forbids trust to affect a signature status. They do affect the `authenticated` and authenticity results and the encoded inputs (P6-14), so two reads with different trusted sets of the same size have the same debits and may differ in their results;
the registry version and the profiles that the read declares; the access request and any observation supplied by the caller;
and, for a converter, the inputs of P9. A secret key never enters a result: a charge or a refusal carries the tag, the resource
and the counts, and nothing of the key material. The access mode does not change any charge. It determines when a charge is debited, because a charge waits for the bytes it measures to be present.

The word `validated` above names the value that remains after the tag-9 schedule. The caller's original typed lists are inputs to
that schedule and are not assumed bounded, sorted, deduplicated or prevalidated. A cache may avoid repeating the physical work,
but it does not remove the deterministic debit from this invocation.

**Raw invocation and canonical sets.** The tag-9 scan and ordering debits are functions of the lists exactly as the caller offers
them, including repetitions and caller order. P6 forms its canonical sets only after those debits. This proposal therefore
narrows P6-13's result-invariance rule: `budget` or `cancelled` during tag 9 is an outcome of the raw invocation, and a list with
duplicates can require more credit than another list that forms the same set. Once tag 9 succeeds, the verifier inputs stored in
the result, the eligible file-stage operations, their charges and their semantic judgments depend only on the canonical P6 sets.
P6-13 and P6-14 retain their order and repetition invariance for a complete result when both invocations have sufficient total
credit, or for the file-stage trace when they enter it with equal remaining credits and matching cancellation observations. Equal
initial credits do not imply equal remaining credits: an offered duplicate can consume enough tag-9 credit to cause a later
file-stage `budget` refusal. Reordering one multiset does not change its total charge or the stage of a budget refusal, although
it can change the caller-controlled cancellation observation point. P8's duplicate inputs remain invalid and retain their
first-invalid-entry result.

**Event sequence.** The debits of a read are made in the order of its events. The access determines which operations are eligible and the sequence in which they run (P7, "Access: the steps by access"); the formula of a given operation is fixed and does not depend on the access:

- Every access first makes the tag-9 caller key-input debits, before it reads a byte of the file. A failed debit returns `budget`.
  When the debits succeed but P8 rejects the sealing input, the read returns `sealing_input_refused` and makes no later debit.
- Access `whole`: the phases of P7 in their order. Within each phase, the segments in file order and, within a segment, the frames
  in ascending position. Within a segment, the key resolution of each key entry (tag 1, the entries in the order of P8 9.3) comes
  before the first opening under that key (tag 2); openings run in ascending position. The verifications (tag 5) run at the
  SIGNATURES step, in the order of the signatures of each segment. The L1 runs (tags 3, 4, 6) run at the steps that P7 gives them,
  and the events inside each run follow the walk of L1 8.3.
- Access `forward`: a debit is made when the stage that decides a frame runs, at the item boundary at which P7 3.8 decides it, in the
  order in which P7 3.8 delivers the items. The debits of an observation point are complete before its items are delivered.
- Access `sparse`: the operations that the query requests, in the order in which the query needs them (P7 3.9). An operation that the
  query does not request is not debited.
- The converter of P9: every L1 call outside compaction uses tag 7; the L1 call of P7 4.3 step 1 inside P9's compaction uses tag
  8. They are debited in the order in which P9 makes them. The remaining mapping, construction, framing and encoding work is
  linear work bounded by P7's existing byte, item, formed-weight and labelled-weight capacities.

Chunking invariance: for the same input and the same observation points, a forward read gives the same debits and the same
results whatever the chunk boundaries of its delivery. An observation point is an item boundary of P7 3.8.

**Eligibility and the canonical entry.** Each debit is made at the canonical entry of its operation, after the operation is
known to be eligible and before the operation starts. The eligibility of each operation is the test that the stage below
makes before it:

- a sealed frame is opened (tag 2) only after its steps 1 to 5 of P8 7.2 pass; its opening is debited at step 6, before the
  decryption;
- an unwrap (tag 1) is debited for each recipient entry that P8 9.3 admits and for which the reader holds a recipient key, in the
  order of entries of P8 9.3, and not for an entry that is not admitted;
- a signature verification (tag 5) is debited at step 6 of P6 6.2, after the algorithm, key-held, key-consistent and length
  steps pass. The key-consistency step uses the identifiers computed and charged at tag 9; it performs no public-key hash.
  A signature whose algorithm the reader does not perform, or whose key it does not hold, is not verified and debits nothing;
- a segment key that the reader holds directly (P8 4.4, `segment_keys`) is a candidate of P8 9.4 without any unwrap, so it debits
  no tag-1 charge; the tag-1 charges of the recipient entries of that key are unchanged by it.

Outcomes of an algorithm, suite or cipher that the reader cannot perform keep their outcomes of P2 (the unknown-suite, unknown
algorithm and unknown cipher outcomes). Such an operation is not performed, so it debits nothing and it is not an input refusal.

**Debit order and refusal.** The read holds one remaining value for each credit, initially the credit. Debits are made in this
order:

1. The event sequence of the access (above). Within one event, a labelling run debits its events in the order of the walk of L1 8.3.
2. Tag 9 precedes every file event. Within one operation, its debits are made in the order the entry list of that operation gives: the unwraps of P8 9.4, then
   the opening of P8 7.2, then the verification of P6 6.2.
3. A debit of `c` units against a remaining value `r` succeeds when `c ≤ r`, and then `r` becomes `r − c`. The arithmetic is
   checked: a charge, or a running sum of charges of one credit, above `2^64 − 1` is a failed debit, because no credit can hold
   it.
4. A failed debit stops the read before its operation starts. No part of that operation runs. The read reports the refusal
   `budget` (P7, "Refusals of the read") with the resource of the failed credit (`labelling` or `cryptographic`) and the tag of
   the stage of the operation.
5. The exact credit succeeds. A read whose total charge of a class equals that class's credit completes, and a total one unit
   above it fails at the debit whose charge first carries the running sum above the credit. Charges of zero never fail.

An engine MAY compute the same first failing debit without executing every operation, from the charge totals of each stage and
the canonical prefix sums, provided the refusal, its resource and its tag are the ones that the debit order gives.

**Caller cancellation.** The caller's signal is an external event, and the read observes it at two kinds of observation points:
immediately before each debit, and at each stage boundary of the event sequence. A read that observes the signal stops at that
point with the typed result `cancelled`, and no debit at or after that point is made. A refusal `budget` is reported only when no
signal was observed at or before the observation point of its failed debit. A signal observed at the point of a failed debit
therefore gives `cancelled`. The determinism statement below excludes cancellation: for a given observation point the result is
the same for every engine, but the point at which a caller's signal is observed depends on the caller's timing. This result is
distinct from `budget` and from every successful or partial outcome.

**Guaranteed inputs.** A `guaranteed` input remains free of search and is subject to both credits. The guarantee removes the
need for search. It does not exempt the input from the budget. The refusal `budget` is a result of the read. It is not a
labelling outcome of L1, so it may stop a guaranteed input, and L1-3 is read accordingly. A reader runs the labelling walk of L1
with a limit `L` of `2^64 − 1` and enforces its credits through this section. L1's refusal `limit` is therefore never produced
by a read. That refusal keeps its meaning and its requirement of a non-empty `broken_by` for an engine that declares its own `L`.

**Refusal `budget` and partial information.** The refusal `budget` carries exactly two fields: `resource` (`labelling` `0`,
`cryptographic` `1`) and `stage` (the tag of the table above). It carries no labelling result, no digest, no canonical map, no
guarantee and no `broken_by`, and it does not wait for the search-free run of L1 (8.3). For a read with access `whole` it is the
only result of the read after the capacity check. For a read with access `forward` or `sparse`, the observations the read has
already reported stay as they were reported, when each of their charges was debited before the stop; a sparse answer already
returned is one of them. Every final claim is unavailable: the labelling result, the content digest, the canonical map, the
guarantee, the fold, the compaction and any read success. The read reports none of them, and it reports no partial labelling as
complete.

**Converter.** The converter of P9 applies the labelling schedule to every L1 run. A run outside compaction uses tag 7 and the
run of P7 4.3 step 1 inside compaction uses tag 8. It refuses with `budget` in place of the converter's `limit` and
`refusal_limit`; it does not use an effectively unlimited L1 limit as its budget. P9 supplies no caller key input and performs no
key operation, so conversion makes no cryptographic debit.

**Determinism.** Given the inputs listed under "Key inputs and access mode", the event sequence and the observation points of the access, and with no caller signal observed, every engine
computes the same debits in the same order and the same first failing debit, and so reports the same result. The result does not
depend on the algorithm, data structures, allocator, parallelism or memory layout of the engine. An engine that stops at a
different operation under a different schedule still reports the same `budget` refusal with the same resource and tag for the
same invocation.

## Worked examples

**Cryptographic exact fit and one unit short.** A whole read has empty `trusted_keys` and `segment_keys`; one held Ed25519 key,
used by both signatures; and one held X-Wing recipient key. The deterministic encoding of each input entry is 70 bytes:
`[digest32, ed25519, public_key32]` and `[hpke_base_xwing, digest32, seed32]`. Each entry's scan costs
`1 + ceil(70 / 8) = 10`, and each singleton ordering charge is zero. The file has one admitted recipient entry, one sealed frame
whose ciphertext `C` is 112 bytes, and two ordinary frames each carrying one `ed25519` signature over the 32-byte `message`. The
112-byte ciphertext is the length that the padding rule gives the published P8 example: a 96-byte padded plaintext with its
16-byte tag. The debits, in the event order of the whole access, are:

| debit | tag | `n` | charge | running sum |
|---|---|---|---|---|
| scan of the held-key entry | 9 | 70 | 10 | 10 |
| identifier of the held Ed25519 key | 9 | 32 | 8 + 4 = 12 | 22 |
| scan of the recipient-key entry | 9 | 70 | 10 | 32 |
| derivation and identifier of the X-Wing recipient key | 9 | 32 | 64 + 4 = 68 | 100 |
| unwrap of the entry | 1 | 48 | 32 + 6 = 38 | 138 |
| opening of the frame | 2 | 112 | 8 + 14 = 22 | 160 |
| verification of the first signature | 5 | 32 | 16 + 4 = 20 | 180 |
| verification of the second signature | 5 | 32 | 16 + 4 = 20 | 200 |

The tag-9 total is `100`, the file-stage total is `100`, and the complete cryptographic total is `200`. With the credit `200`
every debit succeeds and the remaining value is `0`. With the credit `199`, every debit through the first signature succeeds
(remaining `19`), and the second-signature debit, whose running sum is `200`, fails. The read reports `budget` with resource
`cryptographic` and tag `5`, and the second signature is not verified.

**Cross-pass exact fit.** An empty L1 input has no source identifier, line, component or output debit, so a labelling credit of
`0` completes. A nonempty ground input pays CANONICAL-LINE-SEQUENCE even though it has no blank vertex; zero credit therefore does not
admit its output bytes. With one blank node in one quad, `quad(blank(a), iri('urn:p'), iri('urn:o'), absent)`, whose encoding is 31 bytes under L1 3.7: the quad tag `0x40` (1 byte), the `free` tag `0x04` (1 byte), the subject; the predicate and the object, each an `iri` with tag `0x01` and `bytes(value)`, which is `1 + 8 + 5 = 14` bytes for `urn:p` and for `urn:o` (the value is five bytes); and the absent graph `0x20` (1 byte). The sum is `1 + 1 + 14 + 14 + 1 = 31`. The line with its leaf fixed has `31 + 8 = 39` bytes, since `fixed(q)` adds `u64(q)`. The case is in the segment's own fold (tag 3), and the debits are:

| debit | item | charge |
|---|---|---|
| SOURCE-ID-RANK, one source identifier | 0 | `R(1) · (1 + ceil(1 / 8)) = 0` |
| SPLIT-INPUT, once for the input (one node and one line) | 1 | `2` |
| START, once for the component, `c = 1 + ceil(31 / 8) = 5` | 2 | `5` |
| pass 1 REFINE: the node cell and the line cell are each popped, and each pop charges the one label element | 3 | `2` |
| pass 1 FIX-SUM: (c) three units (the node, the line in `E`, their pair); (d) the entry of `1 + ceil(39 / 8) = 6` | 5 | `9` |
| pass 1 SORT-ENTRIES, `R(1) = 0` | 5 | `0` |
| pass 1 CERTIFICATE, `λ(c) = 24 + λ(entry) = 24 + (8 + 39) = 71`, so `1 + 9` | 8 | `10` |
| pass 2 REFINE | 3 | `2` |
| pass 2 FIX-SUM | 5 | `9` |
| pass 2 CERTIFICATE | 8 | `10` |
| COMPONENT-ORDER, one component | 13 | `0` |
| CANONICAL-LINE-SEQUENCE, one 39-byte line | 14 | `(1 + R(1)) · (1 + ceil(39 / 8)) = 6` |

The labelling total is `2 + 5 + (2 + 9 + 10) + (2 + 9 + 10) + 6 = 55`. With the credit `55` every debit succeeds and the remaining value is `0`.
With the credit `54` the walk completes with `5` units left, and the CANONICAL-LINE-SEQUENCE debit of `6` fails before the sequence is
formed, ordered or hashed. The read reports `budget` with resource `labelling` and tag `3`. The walk has no rule 3 call and no twin test
here, and no nested component, so the remainder and component-order charges are `0`.

**Labelling sort.** One sort of `k = 5` keys whose logical sizes are `8, 24, 40, 40, 88` is charged `R(5) · Σ (1 + ceil(λ / 8))`:
`R(5) = 3`, and the per-key terms are `2, 4, 6, 6, 12`, summing to `30`. The charge is `3 · 30 = 90`. The largest-size figure
`k · R(k) · (1 + ceil(88 / 8)) = 5 · 3 · 12 = 180` is not used. L1 4.1 makes every label a nonempty list, so each `m_i` is at least `1`.
The keys are shapes that L1 admits, with `λ = 8 + 8t + 8Σm`:

| key | `t` | `m_1 .. m_t` | `λ` |
|---|---|---|---|
| a | 0 (the empty key of L1 5.2) | none | `8` |
| b | 1 | `1` | `8 + 8 + 8 = 24` |
| c | 1 | `3` | `8 + 8 + 24 = 40` |
| d | 2 | `1, 1` | `8 + 16 + 16 = 40` |
| e | 3 | `2, 1, 4` | `8 + 24 + 56 = 88` |

Key e has three labels of logical sizes `24, 16, 40`. Its LABEL-SORT debit is `R(3) · (4 + 3 + 6) = 2 · 13 = 26`, made before the key is
formed, and its ALLOCATION-KEYS debit is `1 + ceil(88 / 8) = 12`. The KEY-SORT debit of the five keys is `90`. With a labelling credit of
`90` that debit succeeds, and with `89` it fails; the read then reports `budget` with resource `labelling` and the tag of the stage that
makes the sort. The LABEL-SORT and ALLOCATION-KEYS debits are separate debits of the same split.

## Compatibility

- Existing files need no conversion. Files are unchanged.
- The capacity record gains `cryptographic_units`. The capacity record is part of the result of a read, not part of a file, so
  its grammar changes with this GIP and the file grammar does not.
- `labelling_units` keeps its name, and its meaning becomes the complete labelling charge of this section. P7's statement that a
  read keeps no total of limited units is replaced: a read keeps the remaining value of each credit.
- Some reads that could previously complete under an unlimited labelling cost may acquire the refusal `budget`. Those reads are
  the ones whose charges exceed a credit.
- L1 (L1-3 and the walk's limit), P7 (capacity, refusals and the reader's limit), P9 (the converter) and their conformance
  vectors change together. The cryptographic constants are those of this text; P8 and P6 refer to them and add no table.
- P6-13's order and repetition invariance applies after the tag-9 raw-input schedule. A tag-9 `budget` or `cancelled` outcome can
  differ between offered lists that normalize to the same P6 set, and their different remaining credits can cause different
  later `budget` outcomes. A complete read with sufficient total credit, and file-stage judgments compared at equal remaining
  credit, remain canonical-set invariant.

## Conformance vectors

Every vector states the credits it is run under, the total charge of each class that its input requires, and, for a credit one
unit short, the tag and resource of the refusal. The vectors are defined by the changes that adopt this GIP; this text states
what they must establish.

- Zero credit: a guaranteed graph and a non-guaranteed graph each yield `budget` with resource `labelling` at the first debit
  that carries a non-zero charge, and neither yields a partial labelling.
- Exact fit and one unit short: for each graph, the labelling credit equal to its total labelling charge succeeds with the
  labelled result, and the credit one unit less yields `budget`, resource `labelling`, at the stage of the first debit that
  exceeds it. The same holds for the cryptographic credit. The worked example above is one such vector.
- Two paths: every exact-fit and one-unit-short vector is computed on a reference path that performs every debit and on an
  optimized path that may use any faster algorithm. Both paths MUST report the same totals and the same refused tag. The
  optimized path is valid only when it reproduces the figures of the schedule, not when it reproduces the result alone.
- Algorithm invariance: a comparison sort and a radix sort of the same keys, and an arena and an individually allocated
  representation of the same entries, debit identical totals and give identical results.
- Sort bound: a set with one large key and many small ones is charged `R(k) · Σ (1 + ceil(λ / 8))` over its logical sizes; the sort
  rounds are `R(k) = ceil(log2 k)` for `k ≥ 2` and `0` for `k ≤ 1`.
- Pre-debit: a run whose credit is one unit below the total of its pre-debits fails at the first pre-debit that exceeds it, before the
  operation that it measures starts. A failed twin test that is pre-debited is still charged.
- Twin tests: a passing test changes `TW`, and the debits of the later tests follow the changed `TW`.
- Sparse split: a split of a cell with many vertices that have no incidence to the splitter is charged one bucket, not one item per
  vertex.
- For each L1 invocation, SOURCE-ID-RANK is charged once, the search-free pass pays the item 12 schedule before the walk,
  SPLIT-INPUT is charged once, and START once for each top component. COMPONENT-ORDER and CANONICAL-LINE-SEQUENCE are charged
  once after the successful walk. Equal-identity components exercise the M2 rank tie-breaker. A mix of ground and relabelled
  lines exercises one global order with no ground-only debit. In the worked one-quad invocation 55 succeeds. With 54 the read
  refuses the 6-unit CANONICAL-LINE-SEQUENCE debit at stage 3 before forming, ordering or hashing the sequence.
- Key formation: the LABEL-SORT and ALLOCATION-KEYS debits of a key are made before the key is formed.
- Repeated signatures: a segment with many signatures reaches the cryptographic credit before the labelling credit when the
  verification charges are the dominant cost.
- Sealed frames: a segment with many sealed-frame openings reaches the cryptographic credit.
- Held keys: the same file read with two different validated `sealing_input` values gives the totals that the schedule gives for
  each, including the candidates that a conflict or an unwrap failure produces. A direct segment key that is held turns zero
  openings into one, and the tag-2 charges show it.
- Caller inputs: empty key lists debit zero. Exact-fit and one-unit-short inputs cover the entry-by-entry scan and ordering of
  each P6 and P8 list, an Ed25519 and a composite held-key identifier, and X-Wing recipient-key derivation. A zero-credit
  nonempty list refuses before inspecting its first entry. An invalid sealing input is refused only after the tag-9 prefix needed
  to reach its first invalid entry; a one-unit-short prefix yields `budget` first and performs no key derivation whose debit
  failed. A duplicate segment key refuses before `recipient_keys` is scanned, and a duplicate recipient entry performs no key
  derivation at that entry.
- P6 raw forms: permutations of one offered multiset have the same tag-9 total and the same `budget` stage; adding duplicate
  entries increases the raw-input charge and can produce tag-9 `budget`. One offered Ed25519 held key costs `10 + 12 = 22`;
  offering it twice costs `20 + 20 + 12 = 52` after set normalization. With one tag-5 verification and initial credit `52`, the
  singleton completes and the duplicate reaches tag 5 with zero remaining credit and refuses there. With sufficient total credit
  both forms give equal verifier inputs, file-stage charge schedules and semantic results; with equal remaining credit at file
  entry their file-stage traces are equal.
- Converter: every L1 run outside compaction debits at tag 7 and the L1 run inside compaction debits at tag 8; exact-fit and
  one-unit-short vectors cover both tags.
- Trusted keys: a read with the same `held_keys` and different `trusted_keys` of the same count gives the same debits. Different
  counts change only the tag-9 input debits. The result may differ in the `authenticated` and authenticity fields, and in the
  encoded inputs (P6-14).
- Event order: a forward read whose verification of a signature is decided at the first forward frame debits that verification
  before the key resolution of a later frame. Two keys whose first uses interleave debit their resolutions in that interleaved order.
- Chunking invariance: the same input read forward with the same observation points, delivered in one chunk and in single-byte
  chunks, gives the same debits and the same results.
- Unknown suites: an unknown wrap suite, sealing cipher or signature algorithm debits nothing and keeps its P2 outcome.
- Cancellation: a caller signal at each observation point yields `cancelled` with no labelling result; a signal observed at the
  point of a failed debit yields `cancelled`; a failed debit with no signal observed at or before its point yields `budget`.
- Forward and sparse reads: an early `budget` refusal keeps the observations whose charges were debited before the stop and
  reports every final claim as unavailable.
- Minimum-capacity claim: the claim is reviewed against the worst-case charge that its credits permit, by the schedule of this
  section and not by a measurement of an engine. The claim is bounded by the charged costs; the decoded-byte and labelled-weight
  figures are those of P7's capacity, which this GIP cites and does not change.

## Affected engines and implementation plan

All six reference engines implement the charge schedule, the debit order and the refusal `budget`, and exercise the vectors above.
The engines agree on every result, on every debit total and on every refused tag, and no engine reports a partial labelling as
complete. The implementation lands as a normal pull request after acceptance of this GIP, and that pull request links this
document.

## Security and privacy considerations

The budget bounds the metered work: the labelling and cryptographic operations that this text debits, with the charges defined in units rather than measured. Caller key canonicalization and validation, source-identifier ranking, top-component ordering, global canonical-line ordering, sequence formation and its hash input are metered. Work outside the meter is linear parsing and framing bounded by the existing finite P7 capacities of bytes, items and formed weight, which this text cites and does not change. The zero-credit vector refuses at the first non-zero debit. The refusal records the exhausted resource class and the stage tag only, not input content and not key material.
A caller's cancellation is not a property of the input, and the result it produces carries no content either.

## Migration and milestone

A reader that predates this GIP keeps its previous behaviour until it adopts the revision. Files are unchanged.

## Alternatives considered

- **Bounding only labelling units.** Rejected. The exempt classes, comparisons and sorting still allow unbounded work.
- **Per-engine limits.** Rejected. Different engines would give different results for the same input, which breaks
  conformance.
- **Measured costs (time, instructions or allocator calls).** Rejected. Their values depend on the engine and the machine, so
  two engines cannot compute the same refusal.
- **Charging the comparisons of each engine's own sort.** Rejected. A comparison sort and a radix sort of the same keys would
  debit different totals for the same input.
- **Charging a sort by its largest item.** Rejected. One large encoded value would multiply the charge of every item in the set
  by an arbitrarily large factor relative to the total encoded bytes.
