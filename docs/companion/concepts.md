<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Architecture and glossary

Imagine two deposits of the same photograph. One stores its bytes in a single frame.
The other divides them into chunks. A third adds a signed correction to the caption.
Which two are equal depends on what you compare.

## Four views of one file

| View | Question | Evidence |
|---|---|---|
| Bytes | Did the exact object arrive? | Length and independently obtained digest of that extent, or verified P11 coverage. |
| History | Which frames were committed and in which order? | Opener, links, range roots, commits and separately checked signatures. |
| Content | Do the same graph and attachment records survive replay? | Complete comparable P3 folds and their content digests. Resolve the bytes of required assets separately. |
| Application | Is this release usable here and now? | Authorized view, completeness, purpose, evidence, freshness and local policy. |

The two photograph encodings can have the same blob name. If all fold records agree,
their content digests agree too. A changed caption alters the fold while the photograph
retains its name. Adding a signature can change the exact file without changing either.
A P12 update can change the working image while the release commit remains fixed.

## Names to put in a database

Choose the identifier that describes the object you want to find again. Include its
algorithm, scope and owning release where applicable. Avoid a single generic hash column.

| Object | Lookup key | Why a neighboring key fails |
|---|---|---|
| Original delivery | Exact extent and digest, or pinned object version in its namespace | A content digest survives some repacking. |
| Attachment | P4 qualified name and expected length | A filename is an assertion. A storage offset can move. |
| Frame in a history | P1 identifier and the selected file context | An identical payload can follow two different predecessors. |
| Committed graph state | P3 state referent resolved against the admitted history | The final file fold can include later segments. |
| Published snapshot | P10 binding including the manifest pin, variant and audience | A dataset digest can describe several physical layouts. |
| Mutable value | Instance, epoch, generation, definition, field and index plus a trusted head when currency matters | A generation can recur after migration. A copied file can be rolled back. |
| Observation | Exact manifest and statement pins, signer, scope and independent grant | The same image can support opposite decisions under different policies. |

## Glossary

### Wire and history

- **Generation** in P1 identifies the format family. A generation 2 reader implements **registry version** 3. A foreign declaration changes the treatment of unknown values under P2 §7. A **document revision** identifies the text used to interpret them.
- **CBOR** is the binary representation. **E** denotes the one encoding of a typed value defined by [P1](../v2/P1.md). A **preimage** is the exact message given to a hash.
- An **item** is a top-level encoded value. A **segment** begins at an **opener**, normally a header. A recovery resynchronization item has its own rules.
- A **frame** is an item with a typed envelope and payload. An **ordinary** frame advances the main chain. A **transparent** frame has its own checks without advancing that chain.
- **Critical** controls the consequence of an unrecognized frame type. **Opaque** means the reader cannot interpret the relevant content. Retain the reason.
- A **commit** records a count and a **range root**, a hash over a sequence of leaves. A **head** identifies the end of a segment's ordinary chain. **Lineage** links an appended segment to the previous head.
- A **locator** points back from a known boundary. An **index** makes claims about a segment. A **structural index** omits fold statistics and content digest. A **summary** can narrow candidate work under separate selection rules.

### Content and projection

- A **term** represents an RDF value. A **row** supplies a typed line. A **fold** combines lines, value records, bindings, suppression entries and blob declarations under [P3](../v2/P3.md).
- A **binding** associates a term with a typed referent. **Suppression** hides matching content in the visible view. It leaves historical bytes available.
- A **projection** selects the RDF quads and empty named graphs. **Labelling** gives blank nodes reproducible canonical positions under [L1](../v2/L1.md).
- A **unit** is content addressed by its bytes. A **qualified name** pairs an algorithm and digest. A **pin** adds an expected length in the contracts that call for it.
- A **blob** is a binary object. A **recipe** lists units needed to rebuild it. A **pack** groups members. An **external declaration** can name an object whose bytes have to be obtained elsewhere.

### Reading and trust

- **Whole** reads evaluate the file. **Forward** reads report observations at successive prefixes. **Sparse** reads address one graph or unit in a segment. A **snapshot** is a separately bound queryable projection.
- A **finding** describes an observation in a result. A **stop** ends the read under specified conditions. A **capacity** records limits and access. A **debit** consumes an allowance.
- A **profile** adds checks to core behavior. A **claim** identifies behavior an implementation supports. A **fixture** pairs test material with an expected judgment or result.
- A **held key** is available for verification. **Trust** admits an identity for the relevant check. A **grant** permits a particular action. An **audience** identifies the intended receiving context.
- **Sealing** protects selected content for key holders. **Certification** binds an exact prefix. A **checkpoint** is independently retained evidence against which a delivery can be checked.

### Mutable and frozen state

- An **instance** identifies a working lineage. An **epoch** identifies a definition and protection period within it. A P12 **generation** counts publications within that epoch.
- A **page** is one logical region. A **slot** holds one physical copy. A **bank** supplies one copy per coordinate. A **decision** selects the committed image.
- A **descriptor** declares a possible operation. An **invocation** requests it. A **meter** defines resource charges. An **intent** requests an external effect whose delivery needs separate evidence.
- A **frozen image** is the immutable logical content of one selection. A **manifest** binds it to its context. A **validation statement** signs a scoped judgment about that manifest.

See the [visual atlas](atlas.md) and the [localization glossary](../i18n/GLOSSARY.md).
