<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Bounded discovery and range transport for native snapshot publications

Decision status is proposed. This amendment extends the [queryable snapshot GIP](GIP-queryable-snapshots.md).
The [registry proposal](GIP-snapshot-registry.md) specifies the assigned shapes and behavior at earlier registry versions.

## Inputs and identity

**QD-1.** The caller supplies an immutable public object extent, an exact range operation, and limits on requests,
physical bytes per request and per operation, encoded bytes per frame, decoded bytes per frame and per operation,
and newly fetched role-2 blocks per query. A reader MUST
account for every physical source used. A selector names a state, projected dataset or explicit layout manifest
and a projection variant. An omitted selector chooses the publication's default. A trusted publication pin names
the P5 commit of the final publication segment. An externally authenticated prefix length permits historical lookup.

A publication binds a source name to a located native layout manifest. Certification reconstructs the advertised
families against the P3-resolved source, projection law and variant, public audience, counts and projected digest.
A holder can publish bytes without authority. An unpinned bootstrap reports a candidate. A trusted publication pin
authenticates its inventory under that pin. Certification or a matching granted attestation gives derivation evidence.
Only the caller's trusted checkpoint or separately authorized release assertion establishes freshness.
Withholding the latest suffix cannot authenticate the latest state. An absence is scoped to a particular inventory.

## Native frames and relocation

**QD-2.** A standalone artifact consists of ordinary GTS segments. Appending the complete artifact verbatim at an
item boundary publishes the same snapshot in a larger GTS file. The `snapshot` envelope has empty P1 content
and a decoded payload `E([role, body])`. Role 1 holds the small publication root, role 2 a block, and role 3 an
authority record. Each role participates in the P1 decoded payload digest. A native block pin is
`H_ctx(payload, E([role, body]))`. A P4 unit digest uses a distinct domain. P1 identifiers also bind the predecessor.

A parent encodes a child as `[payload_digest: bytes32, back: uint, encoded_length: uint, decoded_length: uint]`.
The origin of `back` is the first byte of the **parent frame**. The child starts at `origin − back` and extends for
exactly `encoded_length` bytes. Require `0 < encoded_length ≤ back ≤ origin` in the selected representation.
All lengths are unsigned 64-bit integers. Compute each extent without wrapping and require it within the object.
The encoded extent includes all envelope fields. The decoded count includes the role and body. A lookup MUST
admit both amounts before fetching a referenced frame, then check the full extent, envelope, lengths, storage
check when present, decoded payload digest and expected role before interpreting the body. A role-2 payload pin
authenticates the bytes needed for the query. Chain position, P6 signatures and authority remain separate checks.

Emit children before parents. A writer records positions while writing to a non-seekable sink. It receives the
certified offers and positions of their first eligible P3 occurrence from the producer or an authenticated inventory.
It MUST exclude source names that no longer resolve in the publication's scope. A complete source fold may establish
those facts during certification. Appending the publication requires no reread of the source, full offsets list,
backpatch or seek. Copying an entire self-contained artifact preserves every relative distance, frame identifier,
manifest pin and publication pin. Reordering frames, compression that moves a child, or redistributing rows across pages
can change authenticated parent payloads and hence the layout pin. The projected dataset digest survives equal content.

## Publication structure and selectors

**QD-3.** The final segment has the minimal public registry-3 header (absent profile, canonical claim and lineage),
one plain unsigned native role-1 root, one plain unsigned P5 commit and one snapshot locator. There are no other
items in this segment. Its root body is `[1, default: option(binding), directory: located]`. A binding is
`[state: bytes32, variant: uint, manifest: located, authority: option(located)]`. Variants 1 and 2 denote the
visible and whole public projection. The optional authority names a role-3 frame. The manifest is a role-2 layout
manifest. The root is an ordinary frame. Its P1 predecessor is the header identifier. Its P5 commit covers the
header and root, with ordinary frame count 1. Neither the earlier source state nor earlier pages reference this commit.

The snapshot locator is exactly `82 06 1b` followed by eight big-endian bytes giving the distance from the locator's
first byte back to this segment's opener. The greatest four-field location occupies 62 bytes. With both options
present, the two directory lengths and the manifest decoded length are each at most 4096 and occupy at most three
bytes. Even allowing every other integer its full nine-byte encoding gives at most 212 decoded root payload bytes.
The 293-byte root envelope, 11-byte opener and 114-byte commit give a conservative pre-marker bound of **418 bytes**
and a **429-byte** read window. Fixed grammar gives this bound for every permitted publication. Larger inventories,
optional indexes, policies and signatures go in earlier located frames.

**QD-4.** A selector key consists of a one-byte kind (1 state, 2 projected dataset, 3 manifest), its one-byte
variant and a 32-byte name. At a fixed key choose the least manifest digest, then source name in unsigned byte order.
Break ties by the least manifest position, encoded length and decoded length, in that order. For the same occurrence
prefer a present authority, then compare its digest, position, encoded length and decoded length in that order. For the default, take the latest offered state's first eligible P3 position, prefer visible over whole,
then apply the same tie-break. The direct default is absent exactly for an empty inventory. A compactor can offer
a newly certified binding of the same dataset at a different actual source commit. Looking up the removed name
in that replacement inventory gives absence.

Construct a tree of role-2 pages with body `["catalog", level, [[minimum_key, target], ...]]`. At level zero
the target is a binding. Otherwise it locates a page one level lower. Sort unique keys in unsigned byte order,
group in consecutive runs of at most 16, then repeat over minima until one root remains. An empty inventory uses
one empty leaf. An encoded or decoded page occupies at most 4096 bytes. A producer can append a separate page segment
after an existing native layout. Manifest, page, root and authority locations all use the same parent-relative grammar.

## Bounded discovery

**QD-5.** For an extent shorter than 11 bytes return `not_published` without a request. Otherwise choose either
the exact terminal 11 bytes or a single suffix of `min(length,429)` bytes. If the latter would exceed a byte limit,
the reader can select exact reads. Require the dedicated marker at that extent. An ordinary appended tail gives
`not_published` at EOF. Do not seek backwards through arbitrary earlier segments. A recognized marker with
a distance outside `1..min(418,locator_position)` fails `extent` before another request. In exact mode, fetch
the single bounded pre-marker range. In coalesced mode, take those bytes from the admitted suffix. Verify the
header, root shape, link and payload, P5 count, range root, predecessor, commit identifier, marker and exact item
boundaries. Compare the caller's pin when supplied. Return an appropriate failure for damaged recognized evidence.

A forward reader at known top-level item boundaries can apply the same checks as each closing item arrives,
including at an intermediate publication followed by another segment. The opener it observed must equal the marker
target. A bounded EOF lookup cannot establish top-level placement in arbitrary octets. HTTP range hosts must establish
the immutable total length and exact returned extent, e.g. from a bound object descriptor or validator and visible
range metadata. A transport that cannot establish these may withhold the range. An unsliced full HTTP response does
not satisfy an exact range. Admission must precede transferring or retaining an unexpectedly large response.

**QD-6.** For a default, read the root's selected manifest directly. For an explicit selector, visit at most one
page per level. Validate shape, key alphabet, strictly increasing boundaries, every child extent, inherited lower and
exclusive upper fences, exact child minimum and descending level. A non-root empty page, empty interior page or
level above 64 fails `structure`. Choose the greatest minimum at or below the target. A missing key in the authenticated
leaf or below a verified first minimum establishes `selector_absent` in this inventory. For a hit, read the manifest,
match its projected digest, selected source, variant or manifest pin to the requested selector, and require the intended
layout before query. The native query and authority rules establish which rows or absence the caller can accept.

All requested lengths, including coalesced gaps and withheld reads, count before physical I/O. Successful physical reads,
logical ranges, attempted bytes, verified frames and decoded work are distinct quantities. An absence cannot follow
a refused request (`capacity`), a withheld extent (`withheld`), a short, stale or substituted identity (`identity`),
an invalid relative address (`extent`), malformed authenticated structure (`structure`) or a wrong binding (`selector`).
A conforming host may group or cache reads while preserving these evidence and capacity rules.

**QD-7.** Admit every newly fetched role-2 block against `blocks_per_query` before issuing its first request.
This includes selector pages, the manifest itself and each located family or shard block. Count each attempted
fetch, including a withheld response. An inline family is already in its manifest. Reusing a previously verified
block under its matching role, pin and lengths consumes no new block allowance. Record the origin of reused
evidence. Admission of a referenced frame checks its encoded extent and declared decoded length even when a
transport assembles it from smaller physical requests. Apply the physical and decode limits to each enclosing
transport unit as well. No refused direct read consumes a request, block slot or decode work.

The locator and closing segment consume physical requests and bytes when fetched. The closing root consumes
decoded capacity when checked. Once the item boundaries inside the bounded close are known, admit the actual
encoded sizes of both its snapshot root and its P5 commit before verifying the root identity or decoding its
payload. Those bootstrap items carry no role-2 blocks. A previously checked close supplies
the same manifest reference without further I/O. At a block allowance of zero a cold default lookup may establish
the publication but cannot fetch its manifest. At one it may establish the manifest but cannot fetch a located
deciding child. Report `incomplete/capacity`, the expected identity when known and previously verified evidence.
A physical request limit of zero also precludes a cold suffix request. The [budget cases](../../vectors/v2/proposals/snapshot-budget/INDEX.md)
give the exact traces and equality boundaries for fresh and reused evidence.

## Declared P4 objects

**QT-1.** Native blocks and the publication require no P4 envelope. A caller can separately locate a P4 declaration of
a complete native GTS object. It supplies the qualified object name and length, an immutable source binding and a
certified occurrence map (or an authenticated paged map under a supplied pin). For each resolved occurrence the map
supplies segment identity and ordinal, physical frame position, start, encoded and decoded length, expected predecessor
and frame identifier, and a pack member ordinal when applicable. The producer records first verified occurrences
during its normal P4 pass. A range holder MUST NOT invent a URL, discover a map by scanning the entire file, or treat
an untrusted offsets list as evidence that an occurrence is first or in the declaring segment. A caller may transport
this mapping out of band. No RDF predicate or external endpoint is prescribed.

**QT-2.** Resolve the declared interval as a checked half-open range. Before each physical frame request admit its
entire encoded and decoded sizes. Check P1 envelope, link against its expected predecessor, frame identifier, storage
check, decoded payload digest and P4 content, including the selected member's kind, digest and length. For an inline
blob verify the whole unit and then slice it. For a recipe verify its complete entry list, count and total length.
Use checked prefix sums and fetch only units whose intervals intersect the request. An exact boundary excludes the next
unit. A zero-length slice transfers no bytes and certifies no object. A loose unit or selected pack member must be
the first verified unit at or before the recipe in the same segment, including a member of the same pack.
A missing internal unit yields `missing_unit`. An external declaration cannot fill that gap.

A pack, even for a one-byte member slice, is one complete decoded unit. Validate its directory, all declared boundaries
and selected member's P4 digest. An over-budget compressed unit fails before the payload read or decompression.
Bound the recipe list or pack itself by the admitted frame size. An inline or rebuilt whole-object claim also requires
the digest of the complete object. A partially rebuilt interval is provisional until its enclosing native object
operation verifies the requested role, payload pin and path.

**QT-3.** For P4 `external`, verify the declaration then resolve the exact algorithm, digest and extent through an
authorized caller mapping. Without a retrievable location return `no_location`. A qualified name does not imply
reachability, a byte validator or an interval proof. If relying on native range checks, the caller supplies the
expected publication or equivalent trusted native pin. If the caller pins an HTTP representation or validator, its change fails identity. With independently verified
native payloads, a changed validator alone neither proves nor disproves that the pinned bytes were obtained. Verify
all required bytes under their native pins and bind the extent and lookup to the immutable object the caller selected. P1 section 7 governs HTTP validators.

Shared caches must bind physical bytes to the immutable representation, extent and validator or independently check
the complete authenticated decode unit. Bind verified native payload reuse to its role, expected digest and length.
Never transfer authority, source state, coverage or freshness with cached payload bytes. Charge all requested
and actually decoded units, retained allocations and coalesced gaps against the caller's resource policy.
Transport failure for a deciding block gives incomplete or failed query evidence, never a certified negative.

## Measured cases

The [frozen observations](../../vectors/v2/proposals/snapshot-publication/discovery.json) give the actual physical ranges,
pins, decoded charges and results. The complete 1811-byte standalone publication and the same bytes appended after
a source both select the same pinned manifest. Adding over one MiB of prefix leaves the cold bootstrap unchanged.
Exact bootstrap costs two reads and 349 bytes. Coalescing costs one read and 429 bytes. The ordinary P1 closing
index, offsets and locator alternative for the same root requires three exact reads and 560 bytes; one bounded
prefetch is also possible with its larger upper bound. For an ordinary later tail, the exact probe costs 11 bytes and
the coalesced probe 429. An extent under 11 costs zero. The root, offset and ordering checks are invariant under both
methods. No elapsed-time result is implied by those byte and request counts.

For 3, 19 and 259 keys the explicit successful lookup including manifest makes respectively 4, 5 and 6 exact
requests. Default lookup skips the selector tree. The fixtures include append, compaction, independent physical page
orderings, and the same verified SPOG leaf delivered through loose inline, recipe, compressed pack and external
sources. The [fixture oracle](../../python/scripts/_snapshot_publication.py) and
[transport oracle](../../python/scripts/_snapshot_transport.py) run only on proposal inputs.

## Adoption

The dedicated publication segment keeps the earlier graph commit independent of derived data. P7 graph/unit range
results retain their own semantics. These rules describe public data; P8 governs recipient-specific publication.
Until adoption and corresponding registry closure these are proposal vectors. The baseline GIP, registry change,
registrations, translations and qualifying conformance claims advance together under GTS governance.
