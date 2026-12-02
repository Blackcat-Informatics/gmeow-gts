<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP for recipient-confined snapshot queries

Decision status: `proposed`. This amendment extends [P8](../v2/P8.md) §3.2, §6.6, §10.2 and §11
with one encrypted inner type under registry 3. It uses the existing P8 key table, key input, cipher,
padding and commitment. It specifies how the [snapshot proposal](GIP-queryable-snapshots.md) can answer
a query against a state whose complete projection requires sealed content.

## Source admission and disclosure authority

**QR-1.** Select a history, source commit, projection law and variant, and an audience from the caller's
private configuration. Read the source under [P3 §7.2](../v2/P3.md#72-graph-states), including every
ordinary frame required by the selected run through that commit. Resolve every relevant suppression before
projecting. If a sealed frame in that run fails to open, the selected state is unavailable. Never publish
or answer for that state using the union of the rows the reader could open. A later sealed frame has
no effect on the state named by an earlier commit.

The disclosure policy assigns a private 32-octet audience identifier and grants the complete selected
view to a set of recipients. The publisher MUST establish that **every holder of the output key** may
receive the information derived from **every contributing source**. This includes holders of directly
provisioned segment keys and recipients of wrapped keys. The recipient list on a file alone cannot
establish this fact. For overlapping source grants, each recipient of the complete view must satisfy
all applicable grants. A publisher that cannot establish this inclusion MUST withhold the publication.
An unintended holder of the output key can decrypt previously issued bytes, even without source keys.
The source-key check on an honest reader cannot repair misprovisioning. Grant changes require a new
private authorization context and an appropriately distributed key.
A reader may establish complete source visibility from its own authenticated read of the selected run or
from evidence supplied by an authority the caller trusts to verify complete source visibility for that
principal. The evidence binds the history, immutable source state, projection, audience, principal or
equivalence class, disclosure-policy generation and source-key access generation. Its issuer verifies
that the principal has access to every contributing source through the selected commit, including hidden
suppressions. The caller must authenticate the evidence and validate the scope and current access generations.
Neither the output key nor a derivation assertion establishes source visibility. With no admitted evidence,
perform the local source read under the principal's access or report the state unavailable.

A reader must hold current authorization for the audience before disclosing a result. Opening a seal
proves possession of a key and authenticates the sealed bytes. Certification and authority remain separate.

## Sealed carriage and discovery

**QR-2.** Add code `11`, `snapshot`, to the `sealed_inner_type` table in registry 3. Apply P8-1 to
sealed segments using the registry that defines their inner types. Version 2 retains its existing
table and the later-registry procedure of P8-32 and P8-33. The new inner type has empty content. Its
plain decoded payload is `E([role, body])`. Its P1 identity is `H_ctx(payload, E([role, body]))`.
Its outer frame is always `sealed`, critical, nontransparent and stored plain, exactly as in P8 §6.1.
Use plain inner storage in this revision. An opened and valid snapshot inner gives the RDF fold nothing.

One private publication uses one segment and one target key index for all its snapshot frames. Independently
authorized views get separate roots, directories, evidence and access grants. The publisher emits role-2
blocks before their parents and emits the role-1 root last among the snapshot frames of this publication.
A P5 commit covers these frames. Source frames may stand in another file or segment. The public native
bootstrap marker and clear snapshot frames MUST NOT identify this publication. P8-28 still forbids
a clear index in its segment. Existing P8 sealed-pack member indexes keep their own meaning.

All integers below are unsigned 64-bit values. Digests, key identifiers, audience identifiers and history
identifiers are 32-octet byte strings. A recipient receives the following bootstrap over a confidential,
authenticated channel under the caller's policy. The immutable representation identifier is supplied by
the transport. It binds every range response of this read.

```text
bootstrap = [1, representation: bytes, opener: digest, key_id: bytes32, context: bytes,
             audience: bytes32, publication_commit: digest,
             root: absolute, setup: [keys: setup_ref, first_use: setup_ref]]
absolute = [pin: digest, start: uint, encoded: uint, decoded: uint,
            ordinal: uint, predecessor: digest]
setup_ref = [outer_identifier: digest, start: uint, encoded: uint, decoded: uint,
             ordinal: uint, predecessor: digest]
root_body = [1, audience: bytes32, history: bytes32, [1, source_state: digest],
             [1, variant: uint], [quad_count: uint, dataset_digest: digest],
             capabilities, manifest: located, authority: option(located)]
located = [pin: digest, back: uint, encoded: uint, decoded: uint,
           ordinal: uint, predecessor: digest]
```

The representation identifier is nonempty and bounded by caller policy. The private snapshot segment is dedicated
to one key context. Its clear `keys` frame (type 17) holds exactly one entry, at index zero, and that entry's key
identifier and context match the bootstrap, and the key index is zero by construction, so the bootstrap carries no key
index. The clear `keys` frame is the segment's first ordinary frame. Its first use is the sealed frame immediately
after it, with no intervening item. That adjacency is required for this dedicated publication setup. `setup.keys` locates
the clear `keys` frame and `setup.first_use` locates the first sealed frame.

`setup_ref` fields are outer P1 evidence: `outer_identifier` is the P1 identifier of the outer frame, `encoded` is its
outer encoded length and `decoded` is its declared outer decoded length, which for a sealed frame is the stored ciphertext length. They are distinct from the root's inner payload pin
and must not be read with the root's meaning. The opener is verified from an exact pinned location or from explicitly
admitted opener evidence. The first sealed envelope's index and ordinal are checked as P8 layout evidence without
decrypting its body. A cold reader fetches only these two ranges, then the root and the deciding blocks. It verifies the
pins, the opener, the single key entry, the key context and the first-use layout before any sealed block is opened,
using the caller's P8 key input. If the first-use bytes are also the requested block, the reader fetches them once.
Every ref is admitted against the immutable representation length with checked integer arithmetic before its request,
and each response must have exactly the requested length. The chain is opener, then keys at ordinal zero, then first
use at ordinal one, each predecessor checked. The root and the role-3 authority are checked against the caller's
independently selected scope: audience, history, source state, variant, quad count, dataset, capabilities, certifier key and
statement. The caller addresses the source state by its pinned digest, requires the visible rows of its complete authenticated read to equal the pinned projection, and takes the quad count from those rows; the dataset digest is the pinned P10 digest of that projection, not the fold's content digest, which covers hidden lines. The keys frame must hold exactly the clear pair [1, 0]. Setup reuse is keyed by representation, keys identifier, opener, key context, audience, principal, policy
and key generations, and authorization is checked before any hit. A delegated derivation adds one ranged read for the role-3 authority, whose ordinal is strictly below the root's and whose type and layout are checked as for the manifest. A cold query makes no P5 membership claim. Verify the
commit and its covering P5 evidence before making that claim.

A previously authenticated and admitted setup for the same representation, keys frame pin, opener, key context,
principal and current key and policy generations may be reused with zero table I/O. A raw key identifier and context
tuple, or a single recipient wrap, does not prove the effective table. In-file recipient wraps obey P8 §9.4, including
all held candidates and conflicts. Their bytes are charged and may grow with recipient count. A deployment with many
recipients can provision the key through its existing confidential authenticated channel with no in-file recipient
list. Neither option adds a cipher or a second root grammar. P5 membership is evaluated separately from setup.

The bootstrap is a private per-key index entry. Several entries may be delivered privately for a key
context. Position, hash, count, hint and default selection from one context confer no access to another.
Querying without an admitted bootstrap can use a bounded local P8 read when the caller permits it.

**QR-3.** Validate every extent within the immutable representation using checked arithmetic. The root
starts at its absolute offset. A child starts `back` bytes before the start of its parent sealed frame,
with `0 < encoded ≤ back ≤ parent_start`. Admit the entire outer encoded extent and declared inner decoded
length before I/O, then apply P8 ciphertext, padding, cumulative and failed-opening limits. Verify the
actual outer P1 chain identifier against the authenticated predecessor, its key index and ordinal against
the reference, and the P8 opening under the named opener, key and context. Check the synthetic value, inner
type, role, inner length, pin and deterministic body. A root or child under another key context fails.
The authenticated ordinals decrease strictly towards children. For an absolute root, the bootstrap supplies
the P8 location and predecessor witnesses. A claim about original ordinal position in the complete segment
requires verification of the P5 prefix or of an equivalent caller-authenticated position map.

The manifest, directory and page bodies use the native dictionary, graph inventory, inline leaves and scan
orders. Substitute the six-field sealed `located` for every physical four-field native reference. The
manifest ceiling applies to the actual encoded inner role-tagged payload with those references. The
`capabilities` tuple contains the layout revision, exact family codes and the required literal empty list.
Revision one assigns no extension codes.
Reconstruct and check every advertised family against the complete selected source before local certification.
Require every deciding block for exact rows or absence. An unavailable deciding block yields an incomplete
private observation. Report a damaged or incompatible supplied block through the private failure channel.

## Proof, certification and freshness

Structural P1 and P5 proofs over outer ciphertext can travel with the public file. They establish only
the named ciphertext and its membership. A source selector, inner block identity, proof path interpreted
as a query, success or absence receipt, or association between an outer commit and a private assertion is
confined to the audience. This also applies to negative lookup evidence and to derived counts.

A private authority block has role 3. Its body is a byte string holding one complete ordinary registry 3
authority segment: minimal header, one directly P6-signed role-3 snapshot frame and its unsigned
one-frame P5 commit. Its inner statement follows the public derivation or checkpoint grammar with two
changes. The purpose is `gts2 recipient snapshot derivation` or `gts2 recipient snapshot checkpoint`
respectively. The audience field is `[2, audience: bytes32]`. Keep both the nested authority frame ceiling
of 8,192 bytes and caller budgets for its complete segment. Verify its own header, predecessor, frame,
P6 signature and commit. The signer in the statement equals its one P6 key identifier. This encoding
keeps the issuer and statement inside the P8 seal and avoids a signature depending on its own ciphertext.

**QR-4.** A derivation grant must cover this history, recipient audience, variant, exact capabilities
and revision. Compare the entire statement with the independently chosen private binding, including
the pinned manifest and projected dataset. Apply known local contradiction before delegation.
A checkpoint grant is independent and confined to this history and recipient audience. Apply the caller's
independent release selector and the public checkpoint conflict rules within that scope. A public authority
record, a private record in another audience or possession of an output key never grants either authority.
Recipient mode requires the caller's authorization and complete source visibility for the selected run as established by QR-1.
An authorized cold reader with matching authenticated visibility evidence may verify the private bootstrap,
manifest, delegated statement and deciding query blocks by range. One visibility decision covers queries
against the same selected run under the same principal, audience and current policy and key generations.

## Leakage and cache boundaries

**QR-5.** Keep everything derived from inner plaintext inside the authorized context. This includes
dictionary terms and ranks, blank labels, graph names, term and row counts, order or family summaries,
fences, membership and absence, source-to-output links, manifests, proof paths, signatures, grants,
checkpoints, physical lookup transcripts, error details and cache keys derived from these values.
The clear stream, bootstrap service responses visible to a mirror, shared diagnostics, metrics and
public caches MUST expose only P8 §10.2 metadata and the pre-existing clear container evidence of §10.1.
A mirror may verify and serve the outer bytes. Its private-query outcome is unavailable. Its response
must carry neither private rows nor an exact empty answer, counts, inner digests or diagnostic distinctions
that depend on hidden data.

The caller partitions decrypted buffers, positive and negative cache entries, transcripts and diagnostics
by authorized principal or equivalence class, policy generation, audience, opener, key identifier, key
context and immutable representation. Bind query results additionally to the selected history, state,
variant and representation pin. Check current authorization and the scope and generations of admitted visibility evidence before a hit;
a matching decision remains reusable without rereading the source frames. Loss of source access,
revocation or a change of policy or applicable key generation invalidates the prior admission immediately.
Isolate old entries and require fresh admission for any subsequent authorized use. Only opaque ciphertext caches may be
shared by immutable outer byte identity. A process handling plaintext needs appropriate memory, logging,
persistence and error-channel isolation.

An observer still sees P8's frame positions, key indexes, recipient entries, padded lengths and ciphertext
equality where P8 permits it. Range access additionally reveals requested outer offsets and request timing
to the serving party. A client MUST use a trusted private range service, a complete locally held copy or
a query-independent retrieval schedule when its disclosure policy forbids revealing those observations.
An untrusted mirror serving adaptive requests cannot promise access-pattern privacy. Opening and private
comparison do not remove earlier disclosures or recall plaintext already delivered.

## Conformance and adoption

Cold-path cases for the setup locator: a positive cold trace that reads only setup, root and deciding blocks; a wrong
pinned keys frame, which fails before any sealed block is opened; a withheld setup range, which yields an incomplete
private observation; capacity refusal before any callback; and an authorized reuse control with zero table I/O.

The [proposal cases](../../vectors/v2/proposals/snapshot-recipient/INDEX.md) cover an earlier public
state, two partially overlapping source grants, a later hidden suppression, a complete recipient,
and a keyless mirror. Check the authorized range and clear observations separately. The existing
[P8 corpus](../../vectors/v2/P8/INDEX.md) qualifies the underlying cipher, wraps and damage outcomes.
Registry adoption requires independent review of recipient disclosure, bootstrap authentication, key
provisioning and cache isolation, followed by an implementation exercising these cases. Existing
public snapshots and registry 2 files retain their existing encodings. No new cipher or KDF is assigned.
