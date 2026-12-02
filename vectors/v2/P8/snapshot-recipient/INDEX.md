# Recipient-confined snapshot vectors

[P8-65 through P8-82](../../../../docs/v2/P8.md#68-the-sealed-snapshot-inner-type) define the sealed snapshot inner type,
the private publication and its disclosure, authority and confinement rules. The inputs exercise registry version 3.

| Entry | Status | What to check |
| --- | --- | --- |
| [snapshot-recipient/hidden-suppression](cases.json) | derived from the text | Named source availability, complete visible rows, audience grants and cache isolation |
| [Source](source.bin) | built and matches | Public source commit, sealed analysis and a later sealed suppression of a public row |
| [Publication](publication.bin) | built and matches | Private inline native manifest, directly signed enclosed authority, private bootstrap root and ciphertext commit |
| [Fixture inputs](materials.json) | built and matches | Three test segment keys, source selectors, private bootstrap and delegated certifier |

Read [the checker](../../../../python/tests/test_snapshot_recipient.py) against the frozen inputs.
The source rows have absolute IRI terms under `https://example.org/`. A source case names the principal,
source selector, sorted visible subjects and sorted explicitly empty graphs. Each row has one distinct subject.
Two JSON nulls record an unavailable state. The public and authorized earlier selectors retain their original
meaning after the suppression. The output-key candidates measure the intersection of source disclosure grants.
The deliberately misprovisioned reader holds the output key and lacks the suppression key.

The publisher uses P8 directly provisioned segment keys as defined in §4.4. The existing P8 key-wrap corpus
exercises the alternative wrapped entry. Fixture credentials and private bootstrap bytes are conformance
inputs. An actual mirror receives only the outer source and publication bytes. The publication packet uses
the SHA-256 of those immutable bytes as its transport identifier. A query case names the requesting principal,
subject, outcome and row count. A public unavailable outcome carries no count. A cache case names the
old and new principal and policy generation and whether the former private entry can serve the new request.
The visibility cases reuse an authenticated source admission across a membership and an absence query.
They change the selected state, history, audience, policy, source keys and current access independently.

Run [the generator](../../../../python/scripts/gen_snapshot_recipient_vectors.py) to reproduce the fixture bytes.
The native layout generator supplies the canonical tiny projected dataset.

The checker also fixes the cost of a delegated query ([P8-73](../../../../docs/v2/P8.md#69-the-private-snapshot-publication)): the cold
read issues four ranges and the read with an admitted setup issues three, and their byte totals differ by the `keys` frame.
