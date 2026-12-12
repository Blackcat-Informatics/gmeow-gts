<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Running an exchange

Use an immutable delivery area, a private staging area and a published name with
separate access controls. Record the exact identity of each. A useful recovery
record survives loss of the process that initiated the operation.

## Receive a file or stream

| Event | Preserve | Next action |
|---|---|---|
| Clean close at an expected version | Raw extent, commit identity, verified coverage and policy decision | Publish only the admitted view. |
| Transport stops mid-item | Original bytes, object version and last complete boundary | Resume against the same version. Signal final end only when the source really ended. |
| Source changes during a range read | Both validators and affected requests | Discard mixed ranges. Start again with a pinned version. |
| Damage near a parity span | Read-only source, item offsets and P5 recovery report | Repair into a new file. Reread, compare recovered coverage and retain the source. |
| Unknown registry assignment | Generation, registry, position and criticality | Apply P7 §3.6. Do not guess a payload grammar from a later implementation. |
| Key unavailable | Opaque status, allowed envelope details and release | Request authorized material independently. Preserve the unopened bytes. |
| Work credit exhausted | Resource and stage, plus child diagnostic where applicable | End the attempt. Admit any new limits explicitly before starting another. |

Keep the [recovery rules](../v2/P5.md) and [application transport guidance](../v2/GUIDE-applications.md#6-transport)
beside the service runbook. A repaired file can have different bytes. Check exact-byte
certifications against their original extents. A canonical rewrite is a new artifact.

## Extract without losing either tree

First decide whether the [file tree](../v2/PF-files.md) is well formed. Then check whether
the destination can represent the names, links and permissions safely. Preflight the complete
mapping, including collisions after filesystem normalization. Construct privately using
pinned directory handles. Refuse unsafe links or incapable platforms before publication.

For a replacement retain the pinned parent, both names, handles, identities, tree digests
and digest algorithm. Check authority, exchange atomically and verify both orientations.
If the check fails, attempt at most one safe reversal after establishing the identities.
A successful system call alone cannot establish restoration.

| Observed destination | Observed staging name | Decision with matching evidence |
|---|---|---|
| Original tree | New tree | Report refusal with verified restoration. |
| New tree | Displaced original | Accept verified publication with replacement authority. Retain the displaced tree. |
| Unknown, missing or changed | Any uncertain counterpart | Return `indeterminate`. Preserve evidence and both trees. Block cleanup. |

Following an uncertain exchange, require independent recovery authority before acting.
Recheck both names against the original observations. Avoid a blind second exchange,
which could undo a successful replacement. Exercise [all eight outcomes](../../vectors/v2/PF-files/publication.json).

## Plan storage and performance

Choose a workload before setting a service limit. A file with many tiny frames stresses
item handling. A file with few large compressed frames stresses decoded bytes. A small,
symmetric blank-node graph can spend significant labelling work. Profile both cold
and warm caches and include a deliberate refusal near each boundary.

| Workload | Record alongside the input and machine | Compare |
|---|---|---|
| Whole import | Peak resident memory, spill bytes, expanded bytes, lines and labelling work | Accepted throughput and first refusal at two capacities |
| Live stream | Kept prefix, replay bytes, commit interval, time to first verified boundary | Clean end and interruption during each phase |
| Snapshot | Logical block visits, transmitted bytes, physical requests, result count | Cold, warm, missing leaf and changed validator |
| Private bundle | Distinct files by depth, key scans, opens and signature charges | Exact credit and one unit short |
| State publication | Reserved, written, read and hashed bytes, barriers and latency | Same logical edit under append, page update and direct storage |

Use the [measurement protocol](../v2/GUIDE-adoption.md#2-measurements). Include hardware,
software versions, workload shape, policy and failed runs. A P7 capacity is a bound on a
named resource. It is insufficient for estimating resident memory, latency or filesystem
write amplification. Set host process limits independently and report any host termination honestly.

## Before restoring a backup

Keep the trusted head, usage counters and grants in a separate failure domain.
Test restoration on an isolated copy. Verify the selected epoch and generation against
the witness before resuming writes. If the counter store has rolled back, follow
[private recovery](state.md) even when every local digest matches.
