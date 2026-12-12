<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Same-segment payload references

**Decision status** — `accepted` for the generation 2 specification. This core change adds
a storage alternative in [P2 §9b](../v2/P2.md) under the allocation rules of §9a.

Repeated nonempty records can share one direct payload. Removing duplicate frames would change
the sequence committed by a prefix. Copying compressed bytes would still store every copy.
[P1 §3.1a](../v2/P1.md) keeps the ordinary occurrences and defines the election, coordinate,
eligible clear frames, validation order and refusal outcomes. Identity preservation requires
an unchanged opener. No migration or new package interface is required for existing direct files.
Canonical construction uses direct storage.

A hostile coordinate can attempt to redirect a lookup, amplify a decode or reveal reuse.
The decoder checks a single backward target and charges every occurrence. No trust in a
physical address follows from a signature. [P5 §7](../v2/P5.md) separates repair from the
original read. [P7 §3](../v2/P7.md) bounds forward retention and sparse dependency reads.
Earlier readers retain the unknown-storage outcome and cannot deliver complete decoded content.

The [reference cases](../../vectors/v2/P1/payload-reference.json) compare direct and referenced
segments, damaged and unavailable targets, limits, parity and a fresh read of a repair.
Each independent engine implements the reader before enabling opt-in writing. Qualify paired
output with another reader and the older-registry cases before claiming support. No profile
can authorize references inside sealed storage.
