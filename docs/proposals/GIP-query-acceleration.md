<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Qualifying substring, fold and snapshot query accelerators

**Decision status** — `draft` evaluation plan for generation 2. The
[substring proposal](GIP-string-index.md) calls for the filter comparison
below before registry 3 closes. The other experiments are independent of
publication. This plan changes no grammar, assignment, fold, reader claim,
package interface, profile or corpus expectation. No migration is needed.

## Query and evidence

Start with a query that selects attachments by metadata, checks an annotation
on a reified statement and searches the selected bytes. Measure each step
alone and the complete query. A selective graph pattern may leave only one
body to search. A rare byte sequence may instead narrow a large collection.

1. Select a source and audience. For a named state require the run and commit
   of [P3 §7.2](../v2/P3.md#72-graph-states). An unavailable state has no
   partial fold. For a file fold record the immutable extent, coverage and
   visibility result. Keep the source, its bytewise projection and any strict
   RDF conversion distinct under [P10 §6](../v2/P10.md#6-projection-fidelity).
2. Join projected terms to source terms only through a verified correspondence
   for that selection. Include blank nodes inside triple terms and every
   preimage of a coalesced row. Without that correspondence evaluate the
   selection at the source. A projection digest cannot recover a binding,
   annotation count or suppression. Compose scans only for one P10 §7.1
   binding and verify each layout under its own manifest. Never infer a
   binding from an IRI spelling.
3. Resolve bindings by [P3 §7](../v2/P3.md) and declarations by
   [P4](../v2/P4.md). Check visibility and authorization independently.
   Keep every eligible occurrence and its logical offsets in recipe order.
   Missing, inaccessible or unresolved data cannot prove absence.
4. Compare plans against exhaustive evaluation on the same input. Return
   verified matches to their original solution mappings. Sharing a physical
   read must preserve duplicate solutions, independent evidence and repeated
   occurrences. A candidate is never a witness.

## Filter comparison before publication

Vary the key rule and the membership structure independently. Keep unit
boundaries, storage, trust inputs and query order fixed for paired runs.

### Key selection

- Compare omission, all overlapping trigrams, and the
  [P5 §4.6](../v2/P5.md#46-unit-substring-indexes) union of trigrams and
  minimum-ranked six-byte grams. Compare windows of 16, 12 and 8 bytes
  (11, 7 and 3 choices respectively) using the same rank and tie rule.
  Probe only complete windows. A match copies each such window exactly.
- Compare [sparse grams](https://github.blog/engineering/architecture-optimization/the-technology-behind-githubs-new-code-search/).
  Specify the selection rule and its context bounds. Probe a key only if
  its selection is guaranteed for every embedding of the literal, including
  at either end of a unit. Test ties, runs and adversarial surrounding bytes.
- For short hexadecimal searches try two bitmaps of 65,536 bits per unit.
  Insert every lowercase ASCII hexadecimal four-gram into the bitmap for
  its start offset modulo two, using its unsigned hexadecimal value as the
  bit number. For each possible start phase of the literal, test all eligible
  four-grams at their relative offsets plus that phase modulo two. Reject
  only if **each** phase has a missing bit. A real match supplies one
  consistent phase. Other bytes still occupy offsets. No eligible gram
  gives no exclusion. The two maps cost 16 KiB before framing.
- Evaluate a writer choosing by measured key density, encoded size and
  expected query mix, including omission. Train on separate units and
  freeze the rule before testing. Charge the work of discarded builds.
  Registry 3's proposed scheme permits only its specified key rule. Never
  encode an alternative under `binary_fuse16_w11`.

For every alternative prove that a match wholly inside a unit survives.
Include arbitrary octets, NUL, invalid UTF-8, repeated keys and every
length on both sides of each threshold. Keep exact decoded-byte checks for
survivors. Exact compressed full-text search is outside this plan.

### Reproducible short-query control

For integer `i`, encode its unsigned value in eight big-endian bytes, take
SHA-256 and render the digest as 64 lowercase ASCII hexadecimal bytes.
Concatenate the results for `0 <= i < 1024` without separators. For each
length take that many leading bytes of each digest for `1024 <= i < 2024`.
All 1,000 queries per length are absent by exhaustive byte comparison.

| Rule | Distinct keys or set bits | Candidates at 8 bytes | At 12 bytes | At 16 bytes |
| --- | ---: | ---: | ---: | ---: |
| Trigrams | 4,096 | 1,000 | 1,000 | 1,000 |
| Trigrams and 16-byte windows | 14,938 | 1,000 | 1,000 | 2 |
| Trigrams and 12-byte windows | 20,440 | 1,000 | 4 | 0 |
| Trigrams and 8-byte windows | 36,674 | 5 | 0 | 0 |
| Two four-gram bitmaps alone | 51,538 | 29 | 0 | 0 |

These are exact key-set tests before fingerprint collisions. Every possible
hexadecimal trigram occurs, so increasing the fingerprint width cannot
help the first row. The table measures neither speed nor encoded filter
size. Include a high-entropy control using the first 65,536 output bytes of
SHAKE-256 on ASCII `gts`. Its 16-byte window rule yields 76,322 keys.
Even two bytes per key exceed the size of that unit.

### Ribbon decision

Compare [Binary Fuse](https://arxiv.org/abs/2201.01174),
[Ribbon](https://arxiv.org/abs/2103.02515) and
[bumped Ribbon](https://arxiv.org/abs/2109.01892) on identical distinct
keys at a common target of one false positive per 65,536 absent keys.
Also compare at equal total encoded bytes. Measure absent-key errors
separately from absent literals that pass because their grams all occur.
Include small tail units, skewed populations, failed seeds and bounded
retries. Check every inserted key after construction. Omit failed builds
and include their scans and wasted work in the totals.

Advance a Ribbon variant only if it improves storage or end-to-end latency
on a declared held-out workload beyond measurement uncertainty, stays
within the declared build, verification, memory and tail-latency limits,
and earns back its cost against omission at the expected reuse count.
Report regressions on every workload. A smaller table alone cannot justify
another mandatory reader. A qualifying variant needs its own reviewed
scheme, bounded probe law and cross-engine vectors under
[registry governance](../GTS-GOVERNANCE.md#3-registry-governance).

## Searching many occurrences

Compare probing each selected unit with a transposed membership matrix
as in [COBS](https://arxiv.org/abs/1905.09624) and sorted gram postings
encoded as delta lists or [Roaring bitmaps](https://roaringbitmap.github.io/RoaringFormatSpec/).
Partition by key rule. Intersect the rarest applicable lists first with
the authorized occurrence set. Compare metadata-first and gram-first
plans within that set. Restore uncovered occurrences before scanning,
including omitted filters and partitions without a usable query key.

Start with a private cache. Check the complete mapping of columns or
posting ordinals to immutable occurrences and validate the derived lists.
A missing posting can remove work only with the same exclusion evidence
as the individual [P7 §3.9b](../v2/P7.md#39b-unit-substring-selection)
decision. Preserve its limits, comparison, signature, signer and findings.
Use unverified lists only to order work. A projected snapshot catalog alone
cannot certify the source inventory.

### Exact joins between units

Compare streaming with a private cache of up to 31 verified leading and
31 trailing bytes per occurrence. This costs at most 62 payload bytes per
64 KiB unit, about 0.095%, before metadata. Bind the cache to the ordered
recipe, selected occurrences, immutable bytes, audience and read evidence.
Limit it to clear units under [P8](../v2/P8.md). Edge bytes reveal literal
content. Keep gram lists, hit counts and access patterns within their
authorized scope as well.

For a literal of length 2 through 32, test each start in the last
`length - 1` bytes of its starting unit that crosses its end. Continue
through as many following prefixes as needed, even across tiny units.
Report each logical start once. Test overlapping matches, repeated units,
two individually excluded neighbours and joins spanning three or more
units. Never join physical neighbours from unrelated recipes. For longer
literals or missing cache coverage use [P4 §1.1](../v2/P4.md#11-unit-occurrences-for-substring-search)
streaming over the necessary bytes. Unchecked joins leave coverage
incomplete. Keep P7's unit decisions unchanged even for short literals.

## Candidate frames for queries over the fold

Evaluate one optional, ordinary, noncritical `source_index` frame with a
family and revision per instance. These names are experimental. No code
is reserved. Compare separate instances with a private index built on the
first full read. The first question is how many *source frames* a reader
can avoid fetching again. A row ordinal in a compressed delta column does
not by itself allow a byte seek.

The [P5 graph directory](../v2/P5.md#41-the-index-frame) locates graph runs.
The [segment summary](GIP-segment-summary-frame.md) tests whole top-level
terms and a restricted range of inline values. Neither distinguishes the
role of a term in a triple target, locates a typed binding or determines
which suppression entries to inspect. Test these families in priority order.

| Family | Index keys and targets | Work a verified negative can save |
| --- | --- | --- |
| Binding | Term to binding entries and tagged blob, frame or state referent back to entries. Separately map a qualified blob name to declaration positions and pack members. | Skip unrelated bindings and declarations for a selected subject or a reverse lookup from a byte hit. |
| Statement | Graph and reifier, target triple, or target component and role to reifier rows. Annotation predicate and object to annotation rows. | Skip frames that cannot contain the requested statement or annotation. Intersect components on the same row before joining by reifier. |
| Suppression | Kind and exact selector to suppression entries. Include keys for graph, reifier, blob, binding, line and term selectors. | Skip unrelated suppression entries when checking a candidate. Probe every applicable kind and every nested term occurrence under P3 §9.2. |
| Role and adjacency | Graph, predicate and subject to outgoing rows, and graph, predicate and object to incoming rows. Distinguish physical line kinds and the default graph. | Skip unrelated frames for star joins, reverse lookups and single path steps. Include every source kind that can produce the requested projected predicate. |
| Term dictionary | Term identity to **all** matching definitions, including aliases. For triple definitions also map component and role to parent definitions. | Avoid repeated dictionary searches and find nested targets by walking parent links. A dictionary hit alone says nothing about row use. |
| Typed value | Typed kind and ordered value to P3 VALUES pairs and their source definitions. Link terms to row occurrences separately. | Narrow exact typed probes beyond the inline quad summary. Keep lexical-only literals eligible for SPARQL filters even when there is no VALUES pair. |

Use a shared coverage and verification rule for the comparison.

- Bind one family and key rule to a half-open interval of earlier ordinary
  positions in the same segment. Record source frame position and, where
  applicable, zero-based row, entry or member ordinal. Compare frame
  bitmaps with sorted, delta-coded ordinal lists. Test tight and sparse
  intervals. Do not alter either closing index.
- Derive postings from clear source occurrences before fold reduction.
  Compare exact postings with every covered occurrence. For probabilistic
  block filters test every required key. Preserve term aliases, graph
  scope and blank identity. Bound nested work by visiting shared term
  definitions once. Reject cycles, out-of-range targets and oversized
  postings before following them. Limit total postings, decoded bytes,
  nesting and work across all families. Use disjoint intervals per family.
- Keep cross-segment references as source locators. Where resolution can
  depend on another segment or an append, retain an explicit list of
  entries for separate checking or leave the interval unverified. Always
  include that list in candidate work. A missing key with incomplete
  coverage cannot exclude anything outside the verified subset.
- For exclusion require a successful comparison and the authenticated
  prefix, trust, immutable extent and retained read conditions of
  [P7 §3.9a](../v2/P7.md#39a-sparse-selection-by-attested-summary).
  A signature alone cannot validate a posting. Scan uncovered intervals
  and recheck candidates against original rows. No index can bypass the
  original fold, certify a visible row, or turn withheld data into absence.
  Preserve P3 §9.4 visibility and unauthenticated suppression counts.
  Never derive public entries from sealed data.
- Test older readers with the index before and after a naming commit.
  [P2-58](../v2/P2.md) allows folding to continue past an unknown
  noncritical frame, but an opaque ordinary frame in a run can make a
  later named state unavailable under P3 §7.2. Measure placing the index
  after the selected commit and check subsequent commits too. Include
  the frame in ordinary chain and signature costs. Compare with a private
  cache when preserving existing named states is essential.

For example, split a subject's `:p` and `:q` statements across two segments.
Neither segment contains the whole star. Intersecting the **frame IDs**
of the two postings would lose the answer. Translate subject keys to a common identity,
union them across the selected run per predicate, then intersect the
two domains and verify the rows. Repeat with a later
suppression of one row. Such a query tests both the acceleration and
the limit of an interval claim. Keep whole-star statistics, visibility
masks and transitive closure bound to a complete selected view.

## SPARQL over data and the fold

Measure the following in order. First reuse existing sorted families and
local indexes built from an admitted source. Consider portable descriptors
only where repeated construction or transfer dominates. Execution choices
such as a merge join stay with the evaluator. Fold queries use explicitly
declared host relations for source facts outside RDF. This plan defines
no vocabulary and adds no quads.

### 1. Find statements and attachments in both directions

Build postings from the selected fold to original typed rows. Compare
direct lookup with scanning all statements for each of these probes.

| Starting key | Retrieve | Check |
| --- | --- | --- |
| Term or typed referent | Matching bindings in either direction, then blob declarations and recipe offsets | Preserve unresolved bindings. Resolve referents against the file under P3 §7.1. |
| Reifier or triple target | Reifier bindings by exact target or bound subject, predicate and object components | Include graph scope and nested terms. Quotation alone asserts nothing. |
| Annotation predicate or object | Matching reifiers and their annotation lines | Preserve the folded count and the P3 width outcome. A projected quad carries no count. |
| Suppression entry or affected term | Affected lines, bindings and declarations, including nested occurrences | Apply each P3 §9.2 rule to its own kind. Keep unmatched entries. |

Compare the [source index families](#candidate-frames-for-queries-over-the-fold)
with local postings. Test every bound component mask against fewer orders
plus residual tests.
Measure an annotation-first join back to a triple target and then a blob,
and the reverse search from a matching blob. Compare full recomputation
with immutable posting runs plus a visibility mask after each append.
Recheck dependencies before reusing any run. A new entry can hide old
rows and an unmatched entry can hide new rows. Recompute affected counts,
graph inventory, blank mappings and referent resolution. Rebuild when
equivalence is unproved. Never carry P7 exclusion evidence to a new object.

Use paired source controls. Give two states the same projection but
different annotation counts and blob bindings. In another pair, suppress
an annotation while an identical ordinary quad survives. Check the fold,
visible dataset, projection and query answers separately. Test a graph
losing its last carrier and an explicitly empty graph.

### 2. Batch probes and skip disjoint joins

For `GRAPH ?g { ?s :p ?o . ?s :q ?v }` vary fixed and variable graphs,
predicate skew, shared subjects and fan-out. Compare the four required
[P10 §8.3](../v2/P10.md#83-graphs-and-quad-orders) orders with the same
families plus GPOS and GOSP. For a fixed graph and predicate compare
GPOS prefix selection with scanning PSOG in subject order and testing
the graph on each row. Measure storage and read cost for each order.

- Group repeated `VALUES` and correlated probes by identical substitutions
  and scope. Sort distinct probes by bound prefix and share page reads.
  Restore each outer mapping, including duplicates, and its own evidence.
  An `UNDEF` cell leaves a variable unbound. With two identical drivers
  and three compatible rows expect six join solutions.
- Compare indexed probes with ordered merge and forward seeks over page
  fences. For stars and chains intersect exact subject or object domains
  by graph and predicate before reading payloads. Verify coverage of both
  domains before using disjointness to skip a join. Retain all matching
  rows per key. For cyclic patterns compare [Leapfrog Triejoin](https://arxiv.org/abs/1210.0481)
  where the available orders support the variable order.
- Translate local ranks through verified global terms across shards,
  including nested blanks. Compare the [inverse blank map](GIP-snapshot-descriptors.md)
  with forward traversal. Include a missing member that could add a match.
- Compare the existing kind 3 estimates with distinct counts, frequent
  objects and characteristic sets (predicates occurring together on a
  subject within a graph). Measure estimation error and the resulting
  physical reads on correlated stars. An estimate of zero cannot prune.
  Keep kind 4 quad bounds separate from join multiplicities.

### 3. Reduce value, label and path reads

| Workload | Candidate | Required control |
| --- | --- | --- |
| Numeric and temporal filters, ordered slices and calendar groups | Per-page value bounds and sorted value postings scoped by graph, predicate, datatype and comparison law | Compare with full expression evaluation. Test lexical aliases, promotion, invalid or unbound values, missing timezones, ties and residual filters before a limit. |
| Label prefixes and RDF literal tokens | Paged dictionaries with fenced posting runs and continuations for frequent keys | Reproduce P10 §8.6 kinds 1 and 2 exactly within their current limits. Test a single key exceeding one block. Check graph, predicate and literal on source rows. |
| Repeated `:p+`, `:p*` and inverse paths | Compare forward and reverse adjacency with strongly connected components and reachability on the condensed graph | Scope by active graph and predicate. Test cycles, self loops, isolated bound endpoints, zero length, separate named graphs and a withheld edge. |

[P5 §4.5](../v2/P5.md#45-segment-summaries) covers clear row occurrences
before folding. Its range kinds alone cannot decide a SPARQL comparison.
Keep RDF term identity separate from value ordering. Retain every case
outside a proven comparison domain for the original evaluator. A paged
posting format needs its own revision. A path shortcut for one predicate
does not decide an arbitrary path expression. Preserve the distinct
endpoint semantics of reachability and the bag semantics of sequence
and alternative evaluation.

## Qualification and adoption

Use paired runs with accelerators disabled and enabled. Publish input
digests, query lists, seeds, versions, hardware, cache state, capacity,
storage and transport configuration, repetitions and uncertainty. Include
source text, prose, logs, hexadecimal identifiers, repetitive and random
bytes. Cover P4 minimum, nominal, maximum and tail sizes, packed and
compressed storage, local and remote reads, common and rare hits, misses
and boundary hits. Vary metadata selectivity and queries per immutable
object. Include a full scan with no index at every reuse count.

Record build and verification time separately, peak live bytes, index
and directory bytes, cold and warm median and 95th percentile latency,
requests, physical bytes, candidate and decoded bytes, rows visited,
intermediate solutions and output size. Charge initial reads, validation,
rebuilds and eviction. Report the first reuse count where total cost beats
the control, or that none did. For joins report time to first row and
completion separately. Include exhaustion at each resource boundary.

Check result bags, ordered pages where specified, match offsets, findings,
witnesses and completeness against the reference. Withhold a deciding page,
forge a posting omission, change audience and replay a stale binding.
Apply [P10 §§4.7 and 7](../v2/P10.md#47-snapshot-descriptors) to snapshot
claims. Preserve core-only, accelerator and required invocation outcomes.
A verified witness can settle existence. An undecided correlated scan
cannot justify `NOT EXISTS`, and a partial count remains a lower bound.
Compare resource outcomes at the work actually charged to each plan.

Keep a candidate local unless independent readers benefit from sharing it.
For any proposed wire change specify the exact encoding, limits, disclosure,
failure and older-reader outcomes in a GIP. Use P10-local revisions for
projected descriptors. Require separate source evidence for fold facts.
Add positive, adversarial and withheld cases to the affected parts and
compare the same bytes and typed outcomes in Rust, Python, Go, TypeScript,
Kotlin and Smalltalk before claiming interoperability.
