<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP addendum for snapshot derivation and release checkpoints

Decision status: `proposed`. This addendum specifies two optional assertions about a public snapshot.
It uses the public construction and the query's deciding-block rule from the
[queryable snapshot proposal](GIP-queryable-snapshots.md). A snapshot query returns its usual result.
Applications can accompany that result with evidence about who checked its construction and which release selected its state.

## 1. The signed object

The registry 3 `snapshot` frame has empty content. For an authority assertion the decoded payload is
`E([3, statement])`. The first element is its authority role. The statement's first field identifies its purpose.
Use plain storage and exactly one P6 signature directly on this frame.

**QSA-1.** Bound the encoded authority frame to 8,192 bytes before framing it. Verify the frame type,
flags, empty content, plain storage, payload length and P1 payload digest. Require the complete deterministic
role and statement, the expected revision and field types, and exactly one signature. Check the P1 identifier
against the frame's predecessor and verify the signature under the actual segment opener with the caller's held keys.
The key identifier in the statement MUST equal the one in that signature. A broken link, unavailable opener
or predecessor, unsupported role, altered statement or failed signature supplies no authority.

The P6 subject is `[algorithm, key_id, header_identifier, authority_frame_identifier]`. The signer's algorithm receives
`H_ctx(signature_subject, E(subject))`. P6 defines both registered algorithms, their lengths and their verification
order. It also defines how each key identifier derives from the algorithm and public key. Held keys permit checking
the signature. Trust and a grant for the purpose permit relying on the claim. The verifier obtains both from the caller.

An independently distributed assertion can use a complete segment. Write the registry 3 header
`[1,2,3,1,[1],[1],[1]]`, a signed authority frame with that opener as its predecessor, and a valid unsigned
P5 commit with count one. Copying this complete segment preserves its signature. Embedding an authority frame
under another opener or predecessor requires a new signature. A range reader that knows the actual opener
and predecessor can validate the authority frame in one fetch. A claim that the publication committed or
included that frame requires its own P5 evidence. The assertion alone establishes neither membership nor recency.

The frame limit admits both registered P6 algorithms for the base capabilities of this revision.
Lists of extension codes count toward that limit. Each statement has fixed nesting and field count.
Integers are unsigned 64-bit values. An identifier or digest in the
following records is a byte string of exactly 32 octets.

## 2. Derivation

```text
derivation = ["gts2 snapshot derivation", 1, signer: key_id, history: bytes32,
              source: [1, state: digest], projection: [1, variant: uint], audience: [1],
              coverage: [1], capabilities: [layout_revision: uint, families: list(uint), required: list(uint)],
              dataset: [quad_count: uint, dataset_digest: digest],
              representation: digest]
```

Revision `1` names the native manifest construction and QS-6 certification, including their equality law.
A change to the meaning of certification requires a new revision. The source is the P3 state name under BLAKE3-256.
Projection law `1` is P3 10a with variant `1` visible or `2` whole. The audience is public. Coverage `[1]` claims
the whole projected quad set and explicit empty named graphs. The capabilities field repeats the native manifest's
layout revision and all its family codes in manifest order. Its third element MUST be the empty list.
The revision-one publication binding carries no extension-code field. The verifier derives the empty list
from the revision's grammar. A later revision assigning a required capability must define where its
expected codes are recovered from the selected publication.
Certification covers the dictionary, graph inventory and every advertised order, including GPOS or GOSP
when present. Omitting either optional graph-led order changes the required grant. Advisory extensions acquire no new
authority from their presence. An unknown required capability prevents certification.
The representation is the P1 payload digest of the deterministic native manifest payload,
including its role. It binds the directory roots, layout, graph inventory and located child extents and survives
copying the payload under a different predecessor.

The caller assigns an opaque identity to each history in its trust configuration. It binds that identity to the source
and to the grants it accepts for that history. An authenticated transport address, key identifier or state name alone
does not establish this association. A derivation grant authorizes one trusted P6 key for the exact history, projection
law, variant, audience, coverage, capabilities and rules revision. An application can grant one key several such scopes
explicitly. A grant authorizes certification of all states within its specified history and scope.

**QSA-2.** An honest certifier MUST obtain the caller-selected source history, resolve the named state using an empty
sealing input, reconstruct the declared projection by QS-6, and check the identity and contents of the
offered manifest before signing. Expand every reachable directory and page under its actual layout,
including inline leaves. Verify child identities, extents, counts, levels, first keys and ordinals.
Compare the dictionary, graph inventory and every advertised order with the independent source entries.
The certifier MUST withhold its assertion whenever it cannot establish any of these facts.
The verifier MUST compare the complete statement with its independently selected publication, including the source,
projection, audience, layout revision, family codes and required empty list. It MUST verify the manifest pin and compare the manifest's
projected dataset digest, quad count, layout revision and families with the assertion. It MUST require a valid P6
signature from a caller-trusted key with a matching derivation grant to report `attested`.
An unsupported scope, including a recipient audience, cannot yield certification under this revision.

For a supplied manifest, bound the decoded role-tagged payload by 4,096 bytes and by the caller's manifest byte budget before hashing or decoding it.
A delegated check requires the supplied manifest, accepted signed statement and grant. It reads no data
pages to establish that authority. Apply snapshot capacity and structural checks to subsequently fetched blocks. Checking the manifest
establishes integrity for that block only. The evidence of the query identifies each additional verified block.
No attestation replaces a deciding block or makes an incomplete scan exact.

**QSA-3.** Report manifest block integrity (`verified`, `mismatch` or `unavailable`) independently of derivation.
When the manifest and requested binding agree, report `rebuilt` after a completed local QS-6 check of
the offered layout against the named source. Report `contradicted` when such a check proves a discrepancy
in that representation. A separately built manifest with different page cuts, inline choices, fanout or
optional orders is inconclusive. If required source or blocks are unavailable, report `attested` for an
accepted assertion and `unestablished` otherwise. A signer who lies can endorse
an internally consistent tree with a false fence, count or omitted row. Delegation transfers responsibility for
checking the projection to that signer. A known local contradiction takes precedence over its endorsement.
Keep lower-level P6 outcomes and distinguish a signature check from authorization.

## 3. Freshness

```text
checkpoint = ["gts2 snapshot checkpoint", 1, signer: key_id, history: bytes32,
              release: uint, audience: [1], source: [1, state: digest]]
```

A release authority selects one state for each published release of a history and audience. Release numbers increase
when the authority publishes a new selection, and it must never reuse a release for a different state. The caller
supplies a history and audience, its own grants authorizing specific trusted P6 keys for checkpoints of that scope,
and a release number obtained independently as current. A release selector can come from a local operator or an
authenticated release channel. The source of the selector must prevent rollback to an earlier release if the consumer
requires currentness. There is no ambient clock, default channel, or uniform claim about wall-clock freshness.

**QSA-4.** A verifier MUST consider only valid checkpoint carriers for the requested history and audience, from
caller-trusted P6 keys expressly granted checkpoint authority for that scope. A signature over a derivation has
a different statement tag. A derivation grant and a checkpoint grant are independent even when the same key has both.
Treat duplicate checkpoints selecting the same state at a release as one selection. Establish the outcome in this order:

1. A missing external selector, unsupported audience or supplied list above the caller's checkpoint count limit gives
   `unavailable`. Enforce the limit before reading any carrier.
2. A valid authorized checkpoint above the selected release contradicts the selector. Report `conflict`.
3. With no authorized selection for the selected release, report `unavailable`. Two different states selected
   for that release give `conflict`. Ignore carriers with unusable evidence; none can authorize a state by itself.
4. If the selected state equals the requested state, report `current` for that release.
5. Otherwise, if an unambiguous authorized selection for an earlier release names the requested state, report
   `historical`. Otherwise report `different_state`: the current release selects another state and the available
   evidence establishes no earlier selection for this one.

A historical result establishes that the release authority selected the named state earlier. Additional history or
ancestry claims require their own evidence. A valid older signature replayed alone against a newer selector cannot
supply the missing current selection. A change of release preserves a valid derivation for its named state. Conversely
a current state can have an unavailable or contradicted representation.

## 4. Security, interoperability and adoption

The threat model includes untrusted publishers, blob stores and distributors, mixed representations, rehashed
false trees, missing blocks, compromised certifiers and stale release feeds. Check each key's role and scope.
When an authorized issuer equivocates, observing incompatible checkpoints for the selected release exposes the
conflict. Withholding one of those records or withholding a newer release may hide equivocation. Trust in the source
of the current release and in the authorized issuer is necessary. No clear statement of this revision grants access
to encrypted content. Both records reveal their public state and history; the derivation record also reveals
representation identity and projected quad count.

Checking one authority frame requires one bounded envelope check, one P1 payload hash, one link check and
at most one P6 signature verification. For a batch of
at most `N` checkpoints, the verifier checks at most `N` carriers and retains at most `N` pairs of release and
state or conflict. A caller may index its trusted grants by exact scope. No signature requires reading the
source or scanning all snapshot pages. Local reconstruction incurs the existing QS-6 and P7 limits.

The assertions use one role of the native snapshot frame and the existing P6 preimage. They are optional evidence pending governance review
and independent implementation. The [portable cases](../../vectors/v2/proposals/snapshot-authority/INDEX.md)
supply Ed25519 public keys, exact statement bytes, P6 subject messages and complete signed segments.
They exercise local construction on the public visible fixture and identify the appended segment.
Independent engines can implement the same record checks using their P1 and P6 procedures and their own QS-6
construction. Recipient assertions require the P8 extension and the audience's source visibility.
