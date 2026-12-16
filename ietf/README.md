<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# GTS v2 standards review

[P2 §3](../docs/v2/P2.md#3-registry-versions) fixes every new opener and the
implementation claim at registry 3. Historical segment headers retain their original
interpretation. First-generation signature verification follows the
[COSE protected header grammar](../archive/v1/docs/GTS-SPEC.md#92-signatures-optional-algorithm-agile)
and registered parameter types. P9 carries no COSE signature into generation 2.

For a non-normative [standards crosswalk](../docs/companion/standards.md), implementation
evidence and conformance examples, see the [adoption companion](../docs/companion/README.md).

The [GTS v2 specification](../docs/GTS-SPEC.md) is the project's normative review text.
[P1](../docs/v2/P1.md) defines the CBOR wire format, [P2](../docs/v2/P2.md) assigns its codes,
and [P7](../docs/v2/P7.md) defines reader results and conformance claims. [P3](../docs/v2/P3.md)
defines the RDF dataset projection. [P10](../docs/v2/P10.md) defines native publication, bounded range access
and the evidence for answers about a selected state. Publication of generation 2 closes registry version 3 under P2 §§9–9b.
A P7 claim of version 3 includes every earlier assignment. The X-Wing specification remains
an Internet-Draft, so the version 2 record retains revision 11 without a final-standard comparison.
[P8](../docs/v2/P8.md) §6.8 to §6.10 and §10.3 define, under registry version 3, the sealed snapshot inner type: a private
publication answers range queries for one audience with disclosure authority, authenticated setup and cache confinement stated
by the part. They add no cipher, key derivation or wrap suite.

For the same registry 3 publication, a reader without a key leaves the sealed frames
opaque. After opening and checking the inner payload, a registry 2 reader encounters
an unknown critical inner type and stops the segment fold. A registry 3 reader
admits the snapshot grammar and folds the outer frame. P10 separately verifies
the requested assertion. The [comparison cases](../vectors/v2/P7/admission.json)
isolate the key and version inputs. P6 authenticates ordinary frames under the supplied
trust rules. P11 checks exact prefix bytes, including any transparent frames within them.

[P1](../docs/v2/P1.md) §6.3a bounds CBOR nesting at `1024` for a reader of registry version 3 or later. The first item at depth
`1025` is refused with the `exceeds_capacity` reason `nesting_depth` (P2 §9b). A refusal in the wire framing ends the read at the
first byte of that item, so the state a forward reader keeps is bounded independently of the input, and a refusal in a decoded
payload refuses only its frame.

[P2](../docs/v2/P2.md) §9b assigns registry version `3` the frame type `structural_index` (`21`), a non-critical closing index. It states the type runs, graph directory, range root and pack members of a segment, and it states no `statistics` and no `content_digest`, so writing it needs neither a fold nor a labelling run. [P5](../docs/v2/P5.md) §4.1a states its payload and its rules. A reader that declares registry version `2` meets the frame as an opaque non-critical frame.

Registry version 3 defines direct backward payload references in [P1 §3.1a](../docs/v2/P1.md)
and disjoint clear-row summaries in [P5 §4.5](../docs/v2/P5.md). A reference preserves the
identifier chain only with the same opener. A summary can exclude a range only after comparison
and authentication under [P7 §3.9a](../docs/v2/P7.md). Graph and unit requests remain the only
core range targets. [P2](../docs/v2/P2.md) assigns no dictionary codec.

Registry 3 assigns `string_index` (frame 25), `binary_fuse16_w11` (scheme 1)
and `string_index` (reason 104). [P5 §4.6](../docs/v2/P5.md#46-unit-substring-indexes)
defines the portable filter. Writers may omit it. Readers verify all source keys and
implement [P7 §3.9b](../docs/v2/P7.md#39b-unit-substring-selection). Exclusion needs a
negative probe, verified coverage and an authenticated prefix on the same object.
A filter discloses guesses about clear bytes. P8 forbids deriving it from sealed data.

Registry 3 assigns `source_index` (frame 26 and reason 105), families
1 through 6 and posting revision 1. [P5 §4.7](../docs/v2/P5.md#47-source-indexes)
defines deterministic source occurrence lists. Writers may omit them.
Readers implement all six and [P7 §§3.9c–d](../docs/v2/P7.md#39c-source-occurrence-selection).
Prefix signatures and comparison are both necessary for exclusion.
P8 restricts disclosure of selectors, frequencies and positions.
[P10 §8.7](../docs/v2/P10.md#87-paged-query-descriptors) and §9 assign
paged descriptors and inverse maps locally to the snapshot format.

[P12](../docs/v2/P12.md) defines the transparent `state_page` (23) and ordinary
`executable` (24) in registry version 3. Both are noncritical. Fixed-size
updates alternate decision slots and select a copy per logical page.
A recovery-only retry requires durable verification. Private slots
reserve padding and use fresh per-write key material independent of P8 seals.
Reading a descriptor never runs code. Explicit Wasm and Lua invocations and
standalone verification of frozen images have separate conformance evidence.
Direct P6 signatures bind the purpose and audience of revision 2 statements. Currency requires a
separately trusted head.
The [P12 evidence proposal](../docs/proposals/GIP-working-state-evidence.md)
uses BLAKE3 subtree chaining values to verify a selected identifier
against an admitted revision 2 decision. It keeps the full P4 image name,
bounds reuse of verified pages and identifies transactions through
directly signed receipt blobs. No new wire code or signature input is required.

The [multi-site example](../docs/v2/GUIDE-applications.md#511-two-sites-and-two-isolated-browser-applications)
keeps route authorization outside PF-files. The [handoff procedure](../docs/v2/P12.md#10-checkpoint-and-handoff)
composes existing P12 checks across two files. Neither example assigns a code or adds a conformance claim.

Sealed segments prohibit clear closing indexes. Structural indexes emit
only the three structural forward claims left unchecked. Bundle traversal
shares the two work credits and five cumulative totals. Generic certification
admission excludes trust evaluation. Failed exchange recovery with uncertain
tree identities preserves both trees and reports an indeterminate result.

A forward reader skips the recovery scan when deciding a complete lost item requires more than one kept-prefix length
of subsequent input. This bounds the bytes needed for replay. A whole reader can reread the file. [P1 §6.7](../docs/v2/P1.md) · [P7 §3.8](../docs/v2/P7.md)

P10 defines scoped planner estimates and progressive count bounds for predicates and object kinds. A count claim binds its graph scope and sampled prefix to the selected snapshot and audience. [P10 §8.6](../docs/v2/P10.md#86-descriptor-catalog)

The ordinary frame signature is the ML-DSA-65 and Ed25519 composite. The optional certification frame attests to an exact byte prefix with ML-DSA-87. Its archival policy requires a second hash-based signature, both SHA-512 and SHA3-512, and a trusted timestamp over both signatures and their revocation evidence. Each renewal checks updated issuer status for its predecessor's signers and timestamp authority. An independently held checkpoint anchors the verified chain. [P11](../docs/v2/P11.md)

The project publishes [Implementer Draft 1](https://github.com/Blackcat-Informatics/gmeow-gts/releases/tag/spec-v2-draft-1)
for public review. Cite the part, requirement or section and commit in feedback.
[P6](../docs/v2/P6.md) uses hedged ML-DSA as the default composite signing mode, following the default of FIPS 204. It keeps an
explicit deterministic mode for reproducible vectors and controlled deployments. The modes have the same signature format and
verification procedure; a writer never falls back to deterministic signing after a random-source failure. A writer whose
randomness is an approved platform CSPRNG that terminates the process on failure may end at that failure, and the process-fatal
outcome is not reported to the caller; the file then keeps its last completely emitted frame (P6-30).

[P2](../docs/v2/P2.md) and [P8](../docs/v2/P8.md) label registry version `2` as an intentional forward-looking suite. Its
X-Wing meaning is pinned to the exact pre-standard revision `draft-connolly-cfrg-xwing-kem-11`; the stable GTS assignment does
not claim completion of the external standards process. A final X-Wing publication triggers an exact operation-and-parameter
comparison. Equivalence can be recorded without changing existing files; any difference belongs in a new registry version.

[PF-rollset](../docs/v2/PF-rollset.md) defines the profile value `7` of the profile table of [P2](../docs/v2/P2.md): a catalogue of rolled segment files. A catalogue lists its member files in order, with the identity each member binds. Its six checks range over the catalogue's own rows; no check opens another file, and agreement with a member is a holder procedure that no reader runs.

[PF-files](../docs/v2/PF-files.md) section 7 defines safe host-extraction version `1` without narrowing the archived component
model. It fixes portable exact and reversible name mappings, collision and link preflight, handle-relative no-follow
construction, conservative metadata defaults and atomic publication or replacement.

[P7](../docs/v2/P7.md) defines a strict application acceptance algorithm for an exact object issued at an external checkpoint.
It combines, without conflating, intact committed history, named-signer coverage, deployment trust, complete visibility, opened
sealed content and exact-byte checkpoint equality. The file does not claim that its checkpoint is current; that authority and
custody remain external. A whole or forward observation binds its result to a digest produced by the same reader session, not
to length alone. Empty input and incomplete visibility retain independent values for every acceptance dimension.

[P7](../docs/v2/P7.md) defines a complete work budget of two credits for every read, `labelling_units` and
`cryptographic_units`, both fields of the capacity record. Each charge is an abstract count that the text fixes from the
input alone, so no measurement of an engine enters a result and every engine computes the same first failing debit. A debit that
a credit cannot cover ends the read with the typed refusal `budget`, which names the credit and the stage and carries no
content; the caller's signal ends it with `cancelled`. [L1](../docs/v2/L1.md) fixes the labelling charges and
[P9](../docs/v2/P9.md) applies them to the converter, which makes no cryptographic debit. P11 applies its own limits to certification and renewal.
A forward reader pays for each signature subject that a pending frame requires. Repeated observations reuse the
verification result. Healing that changes the signed subject requires a second verification.
A complete prefix can expose a recovered segment before its arrivals are released. The reader charges eligible key resolution
and opening before signature verification at that boundary and retains those charges if the segment later disappears.

The [application examples](../vectors/v2/examples/INDEX.md) exercise release admission, sealed
credentials, historical access after key loss and the boundary between P10 answers and
external proofs. The [handoff pair](../vectors/v2/P12/working-state-handoff/INDEX.md)
compares two separate P12 working files. These cases add no wire assignment or reader claim.
