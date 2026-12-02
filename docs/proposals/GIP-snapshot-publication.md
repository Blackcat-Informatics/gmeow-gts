<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Bounded discovery and range transport for native snapshot publications

**Decision status** — `accepted`. The dedicated closing segment gives a forward-only publisher and a bounded range reader a common publication pin. A relative reference binds each separately fetched block to its expected role, lengths and content. [P10 §5](../v2/P10.md#5-publication-and-transport)

## Measured cases

The [frozen observations](../../vectors/v2/P10/snapshot-publication/discovery.json) give the actual physical ranges,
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
[transport oracle](../../python/scripts/_snapshot_transport.py) exercise the P10 publication and object transport cases.
