<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Publishing and querying a snapshot

A catalogue service wants to answer “Does this release contain any matching rows?”
without downloading the archive. The answer has two parts. Which dataset does the
service mean, and what evidence rules out another matching row?

## Pick the right operation

| Need | Choose | Boundary |
|---|---|---|
| Replay all available content and inspect omissions | [P7 whole read](../v2/P7.md) | Check the fold, keys and release policy before claiming completeness. |
| Preview one graph or locate one unit in a segment | [P7 §3.9](../v2/P7.md#39-reading-by-range) | Local observations. An empty answer alone cannot prove absence in the file. |
| Eliminate candidate segments | P7 §3.9a | Require the applicable checked claim and authenticated coverage for exclusion. |
| Verify an answer over a selected projection | [P10 §§3–10](../v2/P10.md) | Decide binding, commitment, derivation, query completeness and freshness independently. |

## Publish an immutable object

Select the source state, projection variant and audience. Record any projection losses
and the dataset digest. Construct the native dictionary, graph inventory and quad
orders under P10 §8. Emit children before parents. Bind the manifest and publish the
catalogue and close. Keep the exact object version and a separately admitted release
selector. For private publication apply [P8 §§6.8–6.10](../v2/P8.md) to the discovery
path too. A public selector that reveals a private graph can defeat the intended boundary.

For a concrete offset check, [the publication suite](../../vectors/v2/P10/INDEX.md)
contains a 998-byte layout and a close comprising 11, 453 and 349 bytes.
The standalone publication becomes observable at exclusive byte 1,811.
Prepending the 346-byte source moves that boundary to 2,157. Interrupt a forward read
one byte earlier. A successful catalogue page read alone cannot announce a complete close.

## Read through an HTTP cache

1. Pin the object version. Use a strong entity tag with `If-Match` on every request,
   or use immutable versioned objects. Treat changed validators as a new acquisition.
2. Check each backward reference, extent, encoded and decoded limits before I/O.
   Validate the response range and length. If the host returns the entire file,
   apply a separately admitted whole-download budget or decline it.
3. Verify the block digest, family, level, order, bounds, counts and fences as applicable.
   Isolate cached blocks by immutable representation and authorized view. Record logical
   charges separately from network requests.
4. Select one binding for all scans. Check publication closure and establish derivation
   locally or under a matching grant. A supplied manifest pin identifies the offered
   object. It cannot establish that the publisher included the correct source rows.
5. Check the independently selected history, audience and current release when freshness
   matters. A signature on a historical release remains useful historical evidence.

## Decide what a result establishes

In a query for objects with a matching catalogue entry, a verified witness can establish
existence even when other ranges are missing. A missing deciding leaf prevents a complete
count. Keep observed counts as lower bounds only where the query semantics permit them.
An empty partial scan cannot justify `NOT EXISTS`. For joins keep multiplicity and
the derivation of each solution. For shards check partition coverage, gaps, overlaps
and blank node translation before combining results.

Try [missing leaves](../../vectors/v2/P10/snapshot-native-layout/cases.json),
[compound queries](../../vectors/v2/P10/snapshot-query-evidence/INDEX.md),
[shards](../../vectors/v2/P10/snapshot-shards/cases.json) and
[conflicting checkpoints](../../vectors/v2/P10/snapshot-authority/INDEX.md).
Record the binding, witness or completeness proof, decision, freshness and unresolved ranges
in the response. Keep an estimate from a descriptor distinct from a proved count.
