<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Taking RDF through a round trip

Suppose a database exports 40,000 quads and imports exactly 40,000 quads.
The graph names, blank node joins and attachment relationships can still be wrong.
Set the comparison boundary before choosing the transport syntax.

## Choose the state and view

Select the committed state or file fold and record its identity. Decide between the
`visible` and `whole` projection variants in [P3 §10a](../v2/P3.md#10a-the-rdf-projection-of-a-fold).
This choice is independent of the P7 access called `whole`. A whole read can supply a
visible projection. A recipient with incomplete access cannot infer that hidden data is absent.

Keep two outputs, the set of quads and the set of names of empty named graphs.
Count distinct graph names across both. Retain the original source if later users
may need evidence, history, attachment bindings or a different projection.

## Map values without changing them

| Source feature | On the RDF side | Check before declaring success |
|---|---|---|
| Default graph | Use the store's default graph slot | A named graph called “default” would add an IRI. |
| Blank nodes | Allocate by scoped source identity across graph boundaries | Equal local labels from different segments stay distinct. One shared node inside a segment stays shared. |
| Literals | Preserve lexical form, datatype and language semantics | A numeric library may silently collapse distinct lexical forms. Check the original spelling. |
| Triple terms | Keep their structure and nesting | Quoting a triple does not assert it. Refuse a target syntax that cannot express the requested data. |
| Reifier bindings | Project the reifier, `rdf:reifies` and triple term in the given graph | The original line kind can disappear. |
| Counted annotations | Project the corresponding quad | Counts 1 and 3 can yield the same projected set. |
| Empty named graph | Create the graph explicitly | An N-Quads stream has no row for it. Preserve the graph inventory separately or refuse a lossless export. |
| Blob bindings and VALUES | Keep an application mapping to the original records | An RDF-only round trip loses these records. |
| Suppression | Apply the selected view | A fully hidden graph need not be an empty named graph. Never export the whole variant as a privacy filter. |

## Run three checks

1. **Projection equality.** Compare quads modulo the applicable blank node mapping and the empty graph names
   under the same mapping. Check representability before serializing. For strict conversion use [P10 §6](../v2/P10.md#6-projection-fidelity).
2. **Content equality.** Reopen both sides at adequate capacity. Compare complete folds, canonical labelling and content digests.
   Record losses by category even when projected datasets agree.
3. **Attachment availability.** Follow every required binding, resolve external objects under policy and compare the qualified
   name and byte length of each rebuilt object. Record missing and inaccessible objects separately.

Try [the projection cases](../../vectors/v2/P10/snapshot-projection-fidelity/INDEX.md).
The two [dictionary orders](../../vectors/v2/P10/snapshot-projection-fidelity/twins.json)
produce one projected digest. In the appended case a selector still names the earlier state
while the final file fold covers both segments. Using the last dictionary order or the newest
file digest as the state selector fails these checks.

For a generation 1 source also follow [P9](../v2/P9.md) and the
[migration guide](../v2/GUIDE-migration.md). Retain the source, conversion inputs,
conversion proof and independently checked destination until the preservation policy permits disposal.
