<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 adoption companion

A collection can arrive intact, carry a genuine signature and still be the wrong release.
This guide follows the evidence from the first byte to the decision a receiving application makes.

**Start with [GTS in 15 minutes](start.md).** You need a hex viewer and the supplied examples.
You can check the answers before choosing an implementation.

| Your job | Reading path | What you can decide |
|---|---|---|
| Choose a format | [Fit and alternatives](evaluate.md) · [Concepts and glossary](concepts.md) | Which information needs to travel together? |
| Build a reader or writer | [Wire walkthrough](wire.md) · [Implementation handbook](../GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md) · [RDF interchange](rdf.md) | Where can two implementations first disagree? |
| Integrate a service | [Twelve examples](examples.md) · [Snapshot queries](snapshots.md) · [Mutable state](state.md) | Which evidence makes an application decision safe? |
| Run a deployment | [Security and trust](../GTS-SECURITY-POLICY.md) · [Operations and recovery](operations.md) | What can be retried, disclosed or recovered? |
| Assess a claim | [Conformance handbook](../GTS-CONFORMANCE.md) · [Implementation evidence](support.md) · [Standards and preservation](standards.md) | Which behavior has actually been demonstrated? |

## At the bench

- [Visual atlas](atlas.md) follows a file through twelve diagrams. Each diagram has a text explanation.
- [Quick reference](reference.md) locates registry assignments, profile checks and common findings.
- [Claim and test records](records.md) supply reusable forms, a fixture map and a release checklist.
- [Migration](../v2/GUIDE-migration.md) covers generation 1. [Applications](../v2/GUIDE-applications.md)
  covers acceptance policies. [Adoption](../v2/GUIDE-adoption.md) covers measurements and independent review.
- [Français canadien](../i18n/fr-CA/docs/companion.md) · [简体中文](../i18n/zh-Hans/docs/companion.md)

## Which edition am I reading?

Use the [specification](../GTS-SPEC.md), [corpus](../../vectors/v2/README.md) and this companion
from one checkout. The document version is 2.0. Publication of generation 2 closes registry version 3.
Record the exact commit and the digest of the corpus manifest for reproducible comparisons.
A released library may predate the features described here.

The companion is informative. The twenty English normative parts govern the format.
A worked example explains one choice of inputs. It grants no permissions and creates no conformance tier.
