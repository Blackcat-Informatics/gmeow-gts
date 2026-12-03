# Snapshot authority vectors

[QSA-1 through QSA-4](../../../../docs/v2/P10.md#10-derivation-and-release-checkpoints) define the signed records
and their verification.

| Entry | Status | What to check |
| --- | --- | --- |
| [snapshot-authority/derivation-and-freshness](cases.json) | derived from the text | QS-6 reconstruction, authorized derivation, and freshness under an external release selector |
| [Signed inputs](materials.json) | built and matches | Direct P6 signatures on native authority frames, complete segments and public keys |

`python/scripts/gen_snapshot_authority_vectors.py` reproduces the signed inputs and checksums. The generator
uses three deterministic ML-DSA-65 + Ed25519 fixture keys and OpenSSL 3.5 or newer. The signed-input file provides the public keys as raw hex.
Treat all three public keys as held and trusted. Apply the derivation and release grants separately.
The caller associates the recorded history with `source_file` and its appended segment. All cases request
the public audience, visible projection and coverage of all projected quads, empty graphs and advertised scan orders.
The derivation grants apply to this scope under revision 1. The release grants apply to this history and public audience.

Resolve the source and snapshot paths relative to this directory.
Use the supplied pin even when the object is withheld or substituted. Rebuilding uses the named source and
the layout of the held manifest. The repaginated fixture has the same nine families and source state
with a single SPOG leaf. Both pins certify independently. The all-order layout includes both additional graph-led orders. The graph-scoped layout carries
GPOS and GOSP alongside the four mandatory orders. Each has its own exact grant. The manifest-only file holds just the indicated
range of the original artifact. Its deciding pages are unavailable. Its signed statement and grant permit
delegated verification from the manifest alone.
A release selector in a case is independent input. A missing selector or missing carrier is JSON `null`.

`derivation_fields` and `checkpoint_fields` name the columns of the corresponding case rows. The final columns
give the expected outcome and its explanation. A combined row names a derivation and checkpoint case,
then gives the three expected results for the same requested state, in the order manifest integrity,
derivation and freshness. Each envelope supplies the deterministic role-tagged payload, the native signed frame's
range, the P6 message and the complete three-item segment as hex. Its first frame has the segment opener as
predecessor. The companion [case check](../../../../python/tests/test_snapshot_authority.py) checks the fetched
authority range, signature and whole-segment commit separately and rebuilds the visible fixture under QS-6.
