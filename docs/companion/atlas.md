<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Visual atlas

Read each figure from left to right and then down. The drawings show selected paths.
The linked parts define complete legal layouts and failure paths.

## 01 · File anatomy

```text
FILE       ┌───────── segment A ─────────┐ ┌──── segment B ────┐
           header → frames → commit → index  header → frames → commit
position      0                               0
            A's head ───── previous head ────►B's lineage
```

Each opener starts its own item positions. A checked continuation binds the preceding
head. Dedicated fresh runs have their own rule in [P1 §2.1a](../v2/P1.md).

## 02 · Frame envelope

```text
on wire   kind  type  flags  content  length  digest  storage  bytes  id  sigs
                  └─────┴────────┴───────┴───────┘       └───────┘
                            │                       decode and check
predecessor ───────► identity record ──► frame hash ───────────────► id
```

Two Boolean fields appear together as flags in the drawing. Storage choices and
the signature list lie outside the identity record. [Walk the envelope](wire.md).

## 03 · From rows to RDF

```text
dictionary + rows ──► scoped lines ─┐
bindings + blob declarations ───────┤
VALUES + suppression entries ──────┴─► fold ──► L1 ──► content digest
                                        │
                                 choose projection
                                        ▼
                              quads + empty graph names
```

Changing a binding can change the content digest while leaving the RDF projection
unchanged. [Projection losses](rdf.md).

## 04 · Identity scopes

```text
original                change                     compare again
blob name        ──►    rechunk same bytes    ──►   same blob name
frame identity   ──►    new predecessor       ──►   new frame identity
complete fold    ──►    add signature only    ──►   same content digest
file bytes       ──►    add signature         ──►   different bytes
working image    ──►    change one field      ──►   new image digest
release commit   ──►    same page update      ──►   same release commit
```

Compare one dimension at a time. A change to another fold record can alter the
outcome of a content comparison. [Identity table](concepts.md).

## 05 · Commit coverage

```text
opener H        frame A        frame B
   │               │              │
 leaf 0          leaf 1         leaf 2
   └──── node ─────┘              │
           └──── two peaks ───────┘
                     ▼
            root for 3 leaves ──► commit count 2 ──► later index
                                         ▲
                                signed commit subject
```

The commit records two earlier ordinary frames. Its root includes the opener.
The signature cannot cover a later index through this commit.
[Ranges](../v2/P5.md) · [Signatures](../v2/P6.md).

## 06 · Reader decisions

```text
declaration + bytes + capacity
             ├── whole   ──► file report + fold and required records
             ├── forward ──► prefix observations ──► next input point
             └── sparse  ──► target ranges ──► answer + items

failed work debit or observed cancellation ──► stop
```

A stop precludes a normal result. An earlier forward observation can remain an
observation without conferring authority. [Compare accesses](../GTS-CONFORMANCE.md).

## 07 · Damage and repair

```text
source      A ───── damaged bytes ───── C ───── parity
            │             │                        │
            │       delimit span ◄──── verify shard evidence
            │             ▼
            └──► recover candidate ──► verify links and payloads
                            ├─ verified ──► check a separate copy
                            └─ unresolved ► preserve damage report
```

Keep the source. Recovery of a link alone does not establish all intervening
content. [P5 recovery](../v2/P5.md).

## 08 · Recipient boundaries

```text
outside     opener ──► keys ──► sealed frame ──► commit
                         │           │
                   recipient key     │
                         └─► unwrap ─┘
                                     ▼
inside                  authenticate → open → validate inner
                                     ▼
                         protected members and bindings
```

A public directory could reveal membership. Neither clear closing index is
available here. [Disclosure checklist](../GTS-SECURITY-POLICY.md).

## 09 · Query evidence

```text
admitted state + variant + audience
                 │
     manifest ◄──┴──► derivation evidence
         │
   checked ranges ──► one witness ─────────► existence
         └──────────► complete coverage ───► exact count or absence

independent current release ───────────────► freshness decision
```

A witness can decide existence before the rest of the scan finishes.
An empty partial scan cannot decide absence. [Query recipe](snapshots.md).

## 10 · One mutable update

```text
                  page 0            page 1           decision
bank 0         old, gen 0       selected, gen 0     old, gen 0
bank 1      selected, gen 1       spare copy        new, gen 1
                  ▲                   ▲                 │
                  └── bit 0 = 1 ──────┴── bit 1 = 0 ───┘

write page → flush → verify → write decision → flush → recover
```

The selection byte is hexadecimal `01`. A decision can select pages from both
banks. [Reproduce the edit](state.md).

## 11 · Executable descriptions

```text
discover descriptor ──► inspect pins and requested rights ──► stop here
                                      │
                    explicit request + independent grant
                                      ▼
                   admit meter → initialize → invoke guest
                                      ▼
               stage changes → recheck authority → publish
                                      ▼
                       confirmed commit → release intents
```

Inspection has no guest effects. Publication and delivery are separate decisions.
An uncertain invocation takes the recovery-only path without redispatch.
[Invocation rules](../v2/P12.md#6-invocation-abi).

## 12 · Historical validation

```text
selected pages → frozen image → manifest ──► statement → covering commit
                                                ▲
                                      direct P6 signature
                                                │
caller purpose + audience + policy ──────► scope and grants
independent head ────────────────────────► freshness
independent time evidence ───────────────► existence bound
```

A historical signature can verify while current acceptance fails. A covering
commit alone cannot replace the direct signature.
[Validation](../v2/P12.md#7-frozen-generations-and-validation).
