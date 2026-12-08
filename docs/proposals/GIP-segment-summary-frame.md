<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — A non-critical summary frame for value ranges and term membership

**Decision status** — `accepted`, with the use limited as stated below: a summary may exclude frames only under a signature that covers it. Change class: core (registry version `3` assignment of `P2`, frame grammar of `P5`, reader requirements of `P5-19` and `P7`). The header, the fold, the labelled set and every registry version `1` and `2` value are not changed.

## Summary

A segment that holds large append-written data can skip frames that cannot match a query: frames outside a time window, or frames that do not contain a term. The closing index answers by graph and by unit digest only, and a graph read still decodes every `terms` frame. This GIP adds `summary`, a non-critical frame type of registry version `3`. A summary covers a stated range of ordinary frames of its own segment and carries:

- the minimum and maximum of a typed value under a named predicate (kind `value_range`);
- an optional membership filter over term identities, with its parameters declared (kind `membership`).

A summary is an accelerator. It never changes an answer under the access `whole` or `forward`.

## Why it is a new frame, and why it is generic

`P2-6` fixes the record of an existing frame type, and `P1-6` fixes a record as an array of exactly its declared field count. An extra member of the `index` payload would be `malformed_value`. A profile adds no frame (`P2-75`, `P7-32`). The additive route is a new frame type under the open registry version, which earlier readers hold as an opaque non-critical frame.

The frame names no application vocabulary. A predicate is named by its term identity in the segment, and a value range states its datatype. Time-ordered and large append-written files of any domain use the same frame.

## Coverage laws and the use of an unsigned summary

Each summary states one kind and one coverage law, following the descriptor kinds of `P10`, section 4.7:

- `exclusion_attested`: the summary may exclude a frame from a read only when the reader has verified a signature whose subject covers the summary's bytes (`P6`). The signature proves that the signer made the claim. It does not prove the claim is true, so the claim is the signer's.
- `candidate`: the summary may only order or steer a read. It excludes nothing, and every frame it names is read.

An unsigned summary is always a `candidate`. Under the access `sparse`, the reader excludes a frame only by an `exclusion_attested` claim, and it states each claim it took from a summary as a claim of that summary. Under `whole` or `forward`, the reader decodes every frame, so a summary can change no answer. It can change only the findings of section 4.3 of `P5`.

A summary that its body contradicts is a false claim. A reader that reads the covered frames under `whole` or `forward` reports the false claim with the existing finding `index_claim_failed` (`P2`), as for any claim a later registry version adds. No new finding is added.

## The frame

- Content: `[ first_frame: uint, frame_count: uint ]`, the covered ordinary frames of the segment, from the ordinary position `first_frame`, in order.
- Payload: a list of entries, one for each kind, in the order of the kind codes. Each entry states its kind, its coverage law and its claim.
  - Kind `1`, `value_range`: `[predicate: term_id, datatype: iri-term, min: typed-value, max: typed-value]`, with `min` and `max` of that datatype and `min` at most `max` in its value order. The claim is that every value of `predicate` in the covered frames lies in the closed interval.
  - Kind `2`, `membership`: `[filter: bloom-filter]` over the term identities of the covered frames, where the filter's parameters are declared in the entry: `bits` (uint), `hashes` (uint) and `seed` (bytes of length 8). The claim is that every term identity of the covered frames is in the filter. A negative answer is exclusion only under `exclusion_attested`.
- Bounds, stated so a decoder's memory is known before it decodes: `bits` MUST be at most `524288` and a multiple of 8; `hashes` MUST be from `1` to `8`; the encoded payload MUST be at most `65536` bytes. A summary that exceeds a bound is `malformed_value`.
- The filter's hash function is SHA-256 over the 32-byte digest of each term identity, with the hash index and `seed` as prefix. The function is fixed by kind `2`, so a reader computes the same bits from the same terms.

## Compatibility

- Readers of registry version `2` meet the frame as an opaque non-critical frame (`P2-58`). The fold continues and no answer changes.
- Registry: one value in the frame-type table, assigned in version `3` by section 9a, provisional while version `3` is open.
- `P5-19`: under `whole` or `forward`, a summary changes no result except the findings of section 4.3.
- The closing index and this frame are independent. A segment may carry either, both or neither.

## Vectors

- A segment with a correct `value_range` and a correct `membership` summary, read under `whole`, `forward` and `sparse`, with equal answers under the first two and with the sparse answer stating its claims.
- A false `value_range` (a covered value outside `[min, max]`) and a false `membership` (a covered term absent from the filter), each read under `whole`, each reporting `index_claim_failed`.
- An unsigned correct summary under `sparse`: every frame is read, because the summary is a `candidate`.
- The same summary under a verified signature covering it: frames outside the range are excluded and the reader states the claim.
- Hostile parameters: `bits` above `524288`, `bits` not a multiple of 8, `hashes` of `0` or `9`, and a payload above `65536` bytes, each `malformed_value`.
- A version-`2` reader that meets the frame reads it as opaque and reports the same answers as without it.

## Resource budget

The decoder admits the payload length and the `bits` bound before it decodes the filter, so the filter uses at most `65536` bytes of memory per summary. A membership test costs `hashes` hash computations per term. A reader that decodes one segment's summaries holds at most one filter at a time for each kind it is evaluating.

## Security and privacy

- Threat model: a hostile writer makes claims that are false, out of bounds or malformed; a stale signer's claim outlives its data.
- A false claim under `whole` or `forward` changes no answer; under `sparse` it changes an answer only under a signature the reader trusts, and the reader states the claim it used.
- The filter is probabilistic. Its false positives make a candidate read, never a wrong answer. Its false negatives are impossible when it is built as the writer's fold specifies, and a reader that finds one reports `index_claim_failed` under `whole`.
- Disclosure: a summary reveals the minimum and maximum of a predicate's values and a membership test over term identities. A summary is an ordinary frame, so it is sealed exactly as the frames it covers are sealed; it discloses nothing about a sealed segment beyond what the sealing of those frames already allows.

## Alternatives considered

- **An extra member in the closing index.** Rejected: `P1-6` makes the closed record malformed for any reader that holds the older field count.
- **A profile.** Rejected: `P2-75` and `P7-32` forbid a profile from adding a frame.
- **A summary that always excludes.** Rejected: an unsigned claim would change an answer.
