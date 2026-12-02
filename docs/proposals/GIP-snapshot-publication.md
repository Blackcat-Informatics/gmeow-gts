<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP amendment for discovery of a public snapshot publication

Decision status is proposed. This amendment extends public snapshot discovery in sections 4 and 11 of the
[queryable snapshot GIP](GIP-queryable-snapshots.md). Its requirements apply to implementations
claiming this publication layout. Existing GTS readers process its segments under registry version 1.

## Inputs and trust

The cold input is the length of one public GTS file and an exact byte-range callback for that file.
The optional selector chooses a source commit, projected dataset, or particular manifest. Without a selector,
the reader discovers the publication's default state and manifest. The caller supplies maximum requests,
maximum aggregate requested bytes and maximum bytes per request. The holder may supply the bytes over any transport.

The optional **publication pin** is a P5 commit identifier that the caller trusts for this inventory.
Without this input, a successful lookup yields a candidate for independent certification or trust.
A suffix read alone cannot establish top-level placement in an arbitrary byte string, completeness of a
publisher's inventory, authority to certify a dataset or currentness. A caller can pin an earlier
publication at a known immutable prefix length. Judging that it is the current publication requires
an independently trusted checkpoint for the history and audience.

## Stored bytes

**QD-1.** A publisher MUST finalize and resolve each offered source-state name by P3 section 7.2 in
the file prefix preceding publication. The input manifests MUST be QS-6 certified for those states,
law 1, their visible or whole variant and the public audience. A publication lists the representations
its publisher offers. A state selector keeps the exact effective commit identifier. A compactor MUST
remove entries for states that no longer resolve. An equal projected-dataset digest may select a newly
certified representation bearing its actual replacement state.

A publication ends in a 314-byte segment called the **publication suffix**. The segment has the registry-1
header with BLAKE3 and absent profile, canonical form and lineage. It holds one unsigned plain
`blob` frame with absent media type and a 72-byte payload, followed by one unsigned plain valid `commit`.
There are no other items. The payload is the following binary record, in order.

| Field | Encoding |
|---|---|
| Tag | Eight ASCII bytes `GTS2QSC1` |
| Arena start, arena length | Two unsigned 64-bit integers, big-endian |
| Root offset, root length | Two unsigned 64-bit integers, big-endian |
| Root identity | 32 bytes of `H_ctx(unit, root_bytes)` |

The arena start is file-relative. Every located record inside the arena uses an arena-relative offset.
The arena lies wholly before the suffix. The root ends at the end of the arena. The arena's bytes can
be carried as the payload of a plain P4 blob in a preceding segment. The publication commit covers the
descriptor and authenticates the root transitively. The manifest names an already existing source commit.
The source contains no reference to the publication that names it. No RDF term, URL template or external
descriptor vocabulary is required. The permitted suffix adds no P1 item kind, P2 assignment or core locator.

An application appending to a published file can append a replacement publication after its new data.
If it leaves an ordinary GTS tail instead, the file's new extent has no recognized publication suffix.
A reader with only that extent returns `not_published` after its one suffix probe. This bounded result
makes no assertion about publications at older extents. Locating arbitrary older content without an
extent, a renewed suffix or an external directory would require searching the unbounded middle of the file.

## Selector directory

**QD-2.** The publisher MUST encode each page under P1's deterministic encoding as
`[level, [[first_key, located], ...]]`. A `located` is `[unit_digest, byte_offset, byte_length]`.
A page holds at most 16 entries and occupies at most 4096 bytes. At level zero each key names
a manifest. Higher levels name child pages of the level immediately below. An entry's key is the
first key of the named subtree. Keys strictly increase in unsigned byte order. A manifest or child
ends at or before the first byte of its parent. The empty inventory has one empty leaf as its root.

Every key is 34 bytes. The default key is all zero bytes. Other keys consist of a one-byte kind,
the one-byte projection variant, and the 32-byte name. Kind 1 selects a source-state name, kind 2
a projected-dataset digest, and kind 3 a manifest unit digest. For kind 1 or 2, choose the
lexicographically least offered manifest identity that matches. Kind 3 exposes each competing
representation. The default is the latest offered state by its first P3-resolved commit's segment
and position, visible before whole when both variants exist, with the same least-identity choice.

Write the distinct manifests in ascending identity order. Construct the leaf pages from the sorted
mapping in consecutive groups of 16, then group their minima and locations the same way until one
page remains. A single leaf is itself the root. Include the default only for a nonempty inventory.
An inventory can be reconstructed and compared against its publication when certifying the publisher's
selection policy. An incomplete walk of the source file cannot certify that a state resolves.

**QD-3.** Read exactly the last 314 bytes. For a shorter extent return `not_published` without a
request. Recognize the stated header, blob and descriptor tag. Verify that the entire suffix is the
canonical segment constructed from those descriptor bytes, including its P5 commit count, range root
and links. Compare the publication pin when supplied. A recognized descriptor with invalid integrity
or a mismatched pin fails `identity`. Check extents using mathematical addition before issuing a read.

Descend from the authenticated root, checking the returned length and unit digest before interpreting
each page. Check its level, deterministic grammar, fanout, ordering, inherited lower and upper fences,
and backward extents. Select the greatest minimum at or below the key. A key below the first minimum,
or missing at the selected leaf, yields `selector_absent` in this inventory. Each selected child must
begin with the minimum in its parent. Reject levels above 64. For a hit, read the located manifest,
check its identity, and compare its source, dataset, variant and audience with the selector to the
extent specified. An empty directory has no default. Apply the snapshot procedure before reporting
a query answer.

**QD-4.** Charge a request's length and count before issuing it. A refused request yields `capacity`
without transport I/O. A withheld response gives `withheld`; a short or changed response fails
`identity`. A malformed directory gives `structure`, a bad extent gives `extent`, and a mismatched
authenticated manifest binding gives `selector`. None proves selector absence. Source membership,
selection, freshness and query coverage each require their own evidence.

## Costs, compatibility and verification

For a nonempty inventory with `K` keys, its canonical tree has
`max(1, ceil(log_16(K)))` levels. A successful lookup reads the suffix, one page per level and the
manifest. The maximum is 314 bytes plus 4096 per level plus the admitted manifest length. An absent
selector omits the manifest. Directory construction and source certification belong to publication.
The reader never walks the GTS source, decodes the carrier as a whole or reads an offsets list.
The P7 section 3.9 graph/unit procedure and its result remain unchanged.

The [frozen observations](../../vectors/v2/proposals/snapshot-publication/discovery.json) record measured
requests and physical bytes for increasing source sizes and directory sizes, two competing layouts,
an appended publication, and a compacted dataset. The [fixture verifier](../../python/scripts/_snapshot_publication.py)
uses the existing P3 state resolver and P4/P5 writer. Other engines can use these files and match the
selection, request bounds and failure classes without importing the Python implementation.
This amendment proposes no change to existing conformance claims or signatures. Adoption and translations
follow section 9 of the parent GIP. A sealed publication requires its own P8 rules.
