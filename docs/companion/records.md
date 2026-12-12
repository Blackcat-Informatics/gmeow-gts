<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Reusable evidence records

Copy [the blank YAML records](forms.yaml) into an evidence directory outside the frozen
corpus. These are documentation forms. They do not define a serialization for GTS claims.
An empty field means no value has been recorded. Distinguish unavailable, unsupported,
not applicable and unrun in the completed report.

## What to collect

| Record | Complete it when | Example of a precise entry |
|---|---|---|
| Release manifest | Distributing a review kit | Document version 2.0, full source commit, SHA-256 of the matching manifest and file list with lengths and hashes |
| Capability | Publishing a build | One artifact and target, complete six-field P7 declaration, profile check numbers, and separately qualified operations |
| Comparison | Comparing two programs | Whole read of P7 read/minimal, no keys, same marks, 256 expected result bytes, separately compared fold |
| Measurement | Making a performance claim | Single-page private edit, 800 logical bytes written, physical bytes measured separately |
| Discrepancy | Investigating a mismatch | First different nested field, child name and depth, supplied credits, expected and observed values |

Use an immutable input and record every declared limit, even a limit the run never
approached. Reference authorized key sets by public test identifiers. Store secrets
and restricted evidence separately. Identify wrappers and shared providers before
counting independent results. An unexecuted example has an expected outcome only.

## Trace a rule to a test

Use [the companion data](catalogue.yaml) for structured lookup. It contains frame
assignments, selected grammar excerpts, reading dependencies, terminology, the example
catalogue and these starting points. The [fixture catalogue](../v2/FIXTURES.md)
and [suite indexes](../../vectors/v2/README.md) govern case selection.
A row supplies a first diagnostic, never proof of coverage of an entire part.

| Rule | Positive check | Counterexample |
|---|---|---|
| P1 §4 and P5 §1 | [Count zero and one leaf](../../vectors/v2/P7/read__minimal.json) | [Count three without prior frames](../../vectors/v2/P1/frame-commit-minimal.json) |
| P5-18c and P7 §3.8 | [Both closing forms](../../vectors/v2/P7/idx-structural-index.json) | [Late key envelope](../../vectors/v2/P7/admission.json) invalidates use of earlier claims under P8-28 |
| P7-136 and PF-bundle §4 | [1,914 units](../../vectors/v2/PF-bundle/work.json) | One unit short stops the entire traversal |
| P10 §7 | [Existence witness](../../vectors/v2/P10/snapshot-query-evidence/INDEX.md) | A missing deciding leaf prevents exact absence |
| P11 §1.1 | [Admit valid carrier](../../vectors/v2/P11/admission.json) | A signature-only defect can fail explicit verification after successful admission |
| P12-7 and P12-8 | [Successful recovery](../../vectors/v2/P12/publication.json) | A lost decision leaves an uncertain invocation indeterminate |
| P12-15 and P12-16 | [Direct signed observation](../../vectors/v2/P12/INDEX.md) | A different requested purpose fails scope |
| PF-files §7.5 | [Verified restoration](../../vectors/v2/PF-files/publication.json) | An unverified reversal preserves both trees |

## Release checklist

- Pin the text, matching manifest, review status, registry versions and operation revisions.
- Verify the expanded fixtures actually used. List any external archive dependencies and skipped cases.
- Identify the compared builds, access modes and test inputs. Include both successes and failures.
- Check links and localized entry points. Keep the original Markdown alongside any rendered copy.
- Preserve applicable licenses and notices. Inspect reports for restricted identifiers and key material.
- Publish immutable digests and state where the recipient obtains an independent trusted copy.
