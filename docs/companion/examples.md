<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Twelve worked examples

Use the linked cases with [the reading instructions](../../vectors/v2/README.md).
The scenarios explain how to use a fixture. A fixture with synthetic names tests
only the stated behavior. A host action or guest execution needs its own observations.

## 1. A first delivery

Open [read/minimal](../../vectors/v2/P7/read__minimal.json). Count one committed frame,
zero content lines and zero signatures. Reject a policy requiring a trusted signature.
[Trace all 125 bytes](wire.md).

## 2. A museum catalogue

Resolve the binding in [the three-line dataset](../../vectors/v2/P7/canonical__construction.json).
Rebuild the attachment as `abc`. Retain the graph of the third row. Exporting only
the rows leaves the recipient unable to reconstruct the binding from that export.

## 3. A scientific deposit

Use [the projection suite](../../vectors/v2/P10/snapshot-projection-fidelity/INDEX.md).
Select the first committed state of the appended input. Record what annotations and
VALUES lose in projection. The later file fold is a different comparison target.
Retain both the research source and its projected identity.

## 4. A signed correction

Inspect the revision history in [the artwork case](../../vectors/v2/P3/artwork-revisions-sealed-notes.json).
The earlier occurrences are hidden and their audit links remain visible. Independently
use [the signed control](../../vectors/v2/P7/read__authenticity__index-excluded.json)
to check five authenticated frames. These exercises test different properties.
For a real correction require the new commit's coverage and the signer's correction grant.

## 5. A confidential dossier

Read [the sealed blob case](../../vectors/v2/P8/p8-state-sealed-blob.json) without keys.
Compare the recorded keyless, opening and conflicting-key outcomes. The fixture
describes the extra inputs for the latter observations without supplying them.
Report those as recorded observations unless the actual keys are available.
Do not treat an inaccessible 17-byte object as a missing declaration.

## 6. A live sensor feed

Compare [commit boundaries](../../vectors/v2/PF-stream/stream-prefix-commit-boundary.json)
with [an interrupted suffix](../../vectors/v2/P7/read__torn-tail.json).
A valid committed prefix can coexist with more arriving data. Record the last verified
boundary separately from the transport cursor. Reconnect only against a matching source.

## 7. A static RDF database

Inspect [a published layout](../../vectors/v2/P10/snapshot-publication/discovery.json).
Verify the publication and selected manifest. Withhold a deciding leaf in the
[native cases](../../vectors/v2/P10/snapshot-native-layout/cases.json). Keep any
proved witness and decline an unsupported exact count. [Follow the query](snapshots.md).

## 8. A software distribution

Apply [safe extraction](../../vectors/v2/PF-files/safe-extraction.json) to names
before writing any file. Replay [an uncertain directory exchange](../../vectors/v2/PF-files/publication.json).
If restoration cannot be verified, keep both trees. PF-dist checks distribution form.
Host path safety needs the separate extraction policy.

## 9. A cold-chain shipment

Follow [the two encrypted files](../../vectors/v2/P12/INDEX.md) through the 44-to-46-minute
update. Check 800 mutable bytes written, one unchanged page and an unchanged ordinary
commit. The earlier passing observation remains historical. [Work the example](state.md).

## 10. A portable calculation

Use [the arithmetic cases](../../vectors/v2/P12/publication.json) with separately supplied
Wasm and Lua programs. Compare the common output, image and intents. Then shift 1 left by
64 in the specified 64-bit operations. Wasm returns 1 and Lua returns 0. A portable algorithm
must account for these language semantics.

## 11. An archival deposit

Follow the three archival carriers in [the certification suite](../../vectors/v2/P11/INDEX.md).
Use the supplied independent grants and revocation evidence. The former signer's revocation
after the second timestamp leaves the earlier certification valid at that time.
Compare with [a failed renewal](../../vectors/v2/P11/negative.json) before advancing the checkpoint.

## 12. A handoff between agents

Select both historical states of [the release card](../../vectors/v2/P10/snapshot-release-card/INDEX.md).
Complete discovery for both before fetching either module. Verify the module bytes
against the binding in the selected state. The two descriptions use the same operation
name with different capabilities. Neither discovery nor successful verification authorizes execution.
