# Snapshot authority proposal vectors

[QSA-1 through QSA-4](../../../../docs/proposals/GIP-snapshot-authority.md) define the signed records
and their verification. Decision status is `proposed`.

| Entry | Status | What to check |
| --- | --- | --- |
| [snapshot-authority/derivation-and-freshness](cases.json) | built and matches | Signed P5 commits over statement blobs, QS-6 reconstruction, authorized derivation, and freshness under an external release selector |

`python/scripts/gen_snapshot_authority_vectors.py` reproduces the case file and checksums. The generator
uses three deterministic Ed25519 fixture keys. The case file provides the public keys as raw hex.
Treat all three public keys as held and trusted. Apply the derivation and release grants separately.
The caller associates the recorded history with `source_file` and its appended segment. All cases request
the public audience, visible projection, coverage of all projected quads and empty graphs, and the full SPOG order.
The derivation grants apply to this scope under revision 1. The release grants apply to this history and public audience.

Paths are relative to this directory, except the snapshot files relative to the recorded `snapshot_directory`.
Use the supplied pin even when the object is withheld or substituted. Rebuilding uses the named source and
the layout of the held manifest. A delegated reader uses the claimed dataset fields of that manifest.
A release selector in a case is independent input. A missing selector or missing carrier is JSON `null`.

`derivation_fields` and `checkpoint_fields` name the columns of the corresponding case rows. The final columns
give the expected outcome and its explanation. A combined row names a derivation and checkpoint case,
then gives the three expected results for the same requested state, in the order manifest integrity,
derivation and freshness. Each envelope supplies the deterministic CBOR statement, the P6 message and
the complete three-item segment as hex. The companion [case check](../../../../python/tests/test_snapshot_authority.py)
uses the ordinary P3, P5 and P6 readers and rebuilds the public visible fixture under QS-6.
