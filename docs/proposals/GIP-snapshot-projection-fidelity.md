<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Snapshot projection fidelity

**Decision status** — `accepted`. The named fold, bytewise projection and strict RDF dataset have distinct identities. The source-loss record and RDF conversion outcome identify the information available in each view. [P10 §6](../v2/P10.md#6-projection-fidelity)

## Conformance and implementation

The [fidelity cases](../../vectors/v2/P10/snapshot-projection-fidelity/cases.json) use committed GTS inputs. Each case names the selected commit and records a separate file-fold digest and projected dataset digest. The historical case appends a second segment and selects the original commit. The shared-blank and nested-term cases also use the existing snapshot and P3 inputs. An implementation records the selected view with its outcome. Cross-engine verification checks the labelled import of the named state against the dataset digest. Compare the file-fold digest only with a whole read covering the recorded file's complete content. The strict conversion cases additionally check normalization, refusal and named graph inventory. Rebuilding an import uses the caller's P3 labelling capacity. A refusal produces no certified digest.
