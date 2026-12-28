<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Profile PF-files: File tree

Title of this document, as the profile table of `P2` names it: `Profile PF-files: File tree`.

## 0. Scope and dependencies

This profile defines a FILE TREE carried as RDF statements and blobs: one entry for each file, directory, link or special file;
a path that is a list of components, never a string that is split; the bytes of a regular file reached by a binding of the core;
and the kinds and metadata that a portable archive of a POSIX tree records (permissions, times, owners, device numbers, link
targets, extended attributes and the extended header records of the POSIX archive format). It is the value `5` `files` of the
profile table, has eleven checks of its own and an RDF vocabulary; it adds no value to any enumeration of the core and uses no
frame type of its own.

It depends on these parts, cited by part and section title:

- `P1` (Model and wire): "The typed model and its one serialization";
- `P2` (Registry): "Identity, labelling, geometry, severity and profile enumerations" (the profile table), "The finding table"
  and "The fields of a finding that are present" (the findings `profile_violation` and `profile_not_checked`), "Allocation, the
  record, withdrawal and retirement";
- `P3` (RDF content): "The term model", "Typed lines", "Typed values", "The fold", "Typed references: the `bindings` frame",
  "Suppression hides", "The hiding rule", "The visible dataset and
  visibility", "Metadata is RDF";
- `P4` (Blobs): "The blob set";
- `P7` (Canonical form and reading): "The typed result of reading", "The reader procedure", "The fold of the whole file", "The
  closing phase of a segment, and visibility", "The canonical form", "Where each finding stands, and in what order".

External documents cited, by identifier, title and date:

- W3C XML Schema Definition Language (XSD) 1.1 Part 2: Datatypes; W3C Recommendation, 5 April 2012; for the names of the
  datatypes `string`, `hexBinary`, `nonNegativeInteger` and `dateTime`; no lexical space of them is judged;
- RDF 1.2 Schema (W3C Working Draft, 12 November 2026), "RDF Collections", for the collection vocabulary `rdf:first`,
  `rdf:rest`, `rdf:nil`;
- RDF 1.2 Concepts and Abstract Data Model (W3C Candidate Recommendation Draft, 15 November 2026), for the names of the term
  kinds that the ranges of section 2.4 name; it defines no rule of this profile;
- RFC 2119 and RFC 8174 (BCP 14), March 1997 and May 2017.

Notation. Enumeration values are written by label; codes are those of `P2` and of section 1. `E(x)` is the deterministic CBOR
encoding of `x` (`P1`, "The typed model and its one serialization"). A byte string is written in hexadecimal, two digits a byte, a
space between bytes. `rdf:` stands for
`http://www.w3.org/1999/02/22-rdf-syntax-ns#` and `xsd:` for `http://www.w3.org/2001/XMLSchema#` in this text only; no rule
reads a prefix, and every IRI is compared whole. `f:` stands for `https://w3id.org/gts/pf/files#` in the same way. A requirement
has an identifier `PF-files-n`.

REQUIREMENT LANGUAGE. The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here. This document uses the key words MUST and
MUST NOT, and no other.

## 1. The profile value and its checks

The value of this profile in the profile table of `P2` is `5` `files`. A profile is not a registry version: a header that
declares this profile follows P2-15. The profile does not change the registry. A reader states the profiles it implements. A reader that does not implement this profile reads a segment that
declares it in full, runs none of its checks and reports the one information finding `profile_not_checked` with subject
`[4, 5, absent]` (`P2`, "The finding table").

The checks of this profile, numbered by this document from `1`:

| check | label |
|---|---|
| 1 | `files_entry_path` |
| 2 | `files_component` |
| 3 | `files_duplicate_path` |
| 4 | `files_missing_parent` |
| 5 | `files_kind` |
| 6 | `files_content_binding` |
| 7 | `files_property_cardinality` |
| 8 | `files_property_domain` |
| 9 | `files_value` |
| 10 | `files_hard_link` |
| 11 | `files_record` |

A failed check is the finding `profile_violation` with `reason` `absent` and `subject` `[4, 5, present(c)]`, `c` the number of
the check. The profile adds no value to `reason` or to any other enumeration of the core.

**PF-files-1.** A reader MUST report the checks of this profile by the numbers and labels of the table above; a check is never
renumbered, and a
later revision of this document appends a check with the next number.

**PF-files-2.** A writer MUST set `registry_version` to `3` under P2-15, independently of the profile.

## 2. The vocabulary

Every IRI of the vocabulary begins with `https://w3id.org/gts/pf/files#`; the IRIs are listed whole in this section, and the
vocabulary holds no other.

THE STATEMENTS JUDGED. The profile reads only `quad` lines of the DEFAULT GRAPH of the VISIBLE DATASET of the fold of the file
(`P3`, "The visible dataset and visibility"), called STATEMENTS below, and the visible bindings. A statement in a named graph, a
hidden statement and an `annotation` or `reifier_binding` line are not read. An ENTRY is a term `T` for which the statement
`(T, rdf:type, f:Entry)` exists; `T` is an IRI or a blank node. An entry that a statement of another segment names (a hard link
appended later) is an IRI, because a blank node is scoped to its segment (`P3`, "The term model").

### 2.1 Classes and individuals

- `https://w3id.org/gts/pf/files#Entry`: the class of entries; one entry for each file, directory, link or special file.
- The KINDS, each an IRI of the vocabulary: `https://w3id.org/gts/pf/files#RegularFile`,
  `https://w3id.org/gts/pf/files#Directory`, `https://w3id.org/gts/pf/files#SymbolicLink`,
  `https://w3id.org/gts/pf/files#HardLink`, `https://w3id.org/gts/pf/files#Fifo`,
  `https://w3id.org/gts/pf/files#CharacterDevice`, `https://w3id.org/gts/pf/files#BlockDevice`,
  `https://w3id.org/gts/pf/files#Socket`.
- The PERMISSIONS, each an IRI of the vocabulary, one for each permission of a POSIX file mode:
  `https://w3id.org/gts/pf/files#OwnerRead`, `https://w3id.org/gts/pf/files#OwnerWrite`,
  `https://w3id.org/gts/pf/files#OwnerExecute`, `https://w3id.org/gts/pf/files#GroupRead`,
  `https://w3id.org/gts/pf/files#GroupWrite`, `https://w3id.org/gts/pf/files#GroupExecute`,
  `https://w3id.org/gts/pf/files#OtherRead`, `https://w3id.org/gts/pf/files#OtherWrite`,
  `https://w3id.org/gts/pf/files#OtherExecute`, `https://w3id.org/gts/pf/files#SetUserId`,
  `https://w3id.org/gts/pf/files#SetGroupId`, `https://w3id.org/gts/pf/files#Sticky`.

The mode of an entry is the SET of its `f:permission` statements: an entry with none has a mode with no permission. No number
holds a mode and no bit of a number carries a permission.

### 2.2 Literal forms

- A TEXT LITERAL is a typed literal (`P3`, "The term model") of datatype `xsd:string`, the datatype compared whole.
- An OCTETS LITERAL of a byte string `b` is the typed literal that VALUES of the fold (`P3`, "The fold") holds with the typed
  value of kind `octets` whose bytes are `b`, for every byte string `b`, whether or not it is text. Its datatype is
  `xsd:hexBinary` and its lexical form is generated by `P3`, "Typed values": two upper-case hexadecimal digits for each byte,
  so that the octets `ff 41` give `FF41`. The octets of an octets literal are `b`. A text literal is not an octets literal, and
  neither is a literal of datatype `xsd:hexBinary` that VALUES does not hold. No test of the bytes chooses between two forms of a
  value: a property of this vocabulary that takes a byte string takes the octets literal of it, for every byte string, and the
  property alone decides that.
- A COUNT LITERAL is a typed literal that VALUES holds with a typed value of kind `uint`.
- A TIME LITERAL is a typed literal that VALUES holds with a typed value of kind `time`.

Each form is a fact of the presence and the kind of a pair of VALUES, or of the whole equality of a datatype with `xsd:string`;
no form is judged on a lexical form. A count or a time written as text with its datatype, with no pair of VALUES, is of no form.
The forms are one encoding for each value: a byte string has one octets literal, a count one count literal and an instant one
time literal, because the lexical form of a typed value is generated (`P3`, "Typed values"). A consumer that reads an octets
literal receives its octets; the text that the literal generates is upper-case hexadecimal and is not the bytes of a name.

### 2.3 Paths

A PATH is an RDF collection: the object of `f:path` is the head of a WELL-FORMED LIST, or `rdf:nil`, the EMPTY PATH. A list whose
head is `h` is well formed
when

1. `h` is a blank node, and has exactly one statement with predicate `rdf:first` and exactly one with predicate `rdf:rest`;
2. the object of its `rdf:rest` is `rdf:nil` or a node that meets 1 and 2 in turn, and no node occurs twice in the chain;
3. every node of the chain is the object of exactly one statement: the head of the `f:path` statement, each other node of the
   `rdf:rest` statement of the node before it.

The MEMBERS of the list are the objects of the `rdf:first` statements of its nodes, in chain order; a well-formed list has at
least one member, and the empty path has none. A path is well formed when it is the empty path or a well-formed list. An entry
whose path is the empty path is a ROOT ENTRY: it states the permissions, the owner, the time of last modification, the attributes
and the records of
the root of the tree, its kind is `Directory`, and a tree need not have one. Each member is a COMPONENT: the name of one directory
level, or of the entry itself for the last member.

A component is VALID when it is an octets literal whose octets are not empty, are not `2e` (one dot) and are not `2e 2e` (two
dots). These are the names that name the directory itself or its parent, or nothing. Nothing else of a name is judged: the format
does not judge the inside of a name, which is one value compared whole and bytewise, a name is never split, and no separator
exists
in a path. Which bytes a name can hold on a system that extracts the tree is that system's matter.

Two paths are EQUAL when they have the same number of members and their members are equal terms in order (`P3`, "The term
model"); since the text of an octets literal is generated from its octets, this is equality of the octets. A path `p` is a PROPER
PREFIX of a path `q` when
`p` has fewer members than `q` and they are equal member by member.

THE ENTRY ORDER. The entries that have a VALID PATH (the empty path, or a well-formed list every component of which is valid) are
ordered by their paths:
compare the members in turn by their octets, bytewise, the bytes as unsigned integers from the first byte, a shorter octet
string that is a prefix of a longer one first; a path that is a proper prefix of another comes first. Every directory therefore
precedes what it holds. Entries with equal paths (check `3` reports them) are ordered among themselves by the place of the entry
term (`P7`, THE PLACE OF A TERM), ascending. An entry without a valid path has no
place in this order and is not listed. The order is a function of the paths and of the terms; no field or statement stores an
order, so no check judges one, and every listing of entries is in this order (PF-files-12).

THE ORDER OF THE SETS OF AN ENTRY. A listing that gives the parts of an entry that the vocabulary holds as sets gives them in
one order each. The permissions of an entry are listed in the order in which 2.1 lists them (`OwnerRead` first, `Sticky` last).
The attribute records are listed in ascending bytewise order of the octets of their `f:attributeName`, and the archive records
in ascending bytewise order of the UTF-8 of their `f:recordKey`, the bytes as unsigned integers from the first byte, a shorter
string that is a prefix of a longer one first; two records of one entry with equal names or keys (check `11` reports them) are
ordered by the place of the record term (`P7`, THE PLACE OF A TERM), ascending. A record that has no name that is an octets
literal, or no key that is a text literal,
stands before every record that has one, and a record with several is ordered by the smallest of them;
ties are broken by the place of the record term.

### 2.4 Properties

For each property: its full IRI, its subject (the domain), its object (the range, with the term kinds of the term model that it
allows), and
how many statements of it one subject has. "Functional" means at most one.

- `https://w3id.org/gts/pf/files#path`; subject: an entry; object: a blank node, the head of a well-formed list, or the IRI
  `rdf:nil`, the empty path; exactly one.
- `https://w3id.org/gts/pf/files#kind`; subject: an entry; object: one of the eight kind IRIs; exactly one.
- `https://w3id.org/gts/pf/files#permission`; subject: an entry; object: one of the twelve permission IRIs; any number.
- `https://w3id.org/gts/pf/files#modified`; subject: an entry; object: a time literal, the last modification; functional.
- `https://w3id.org/gts/pf/files#ownerId`; subject: an entry; object: a count literal, the numeric user id; functional.
- `https://w3id.org/gts/pf/files#groupId`; subject: an entry; object: a count literal, the numeric group id; functional.
- `https://w3id.org/gts/pf/files#ownerName`; subject: an entry; object: an octets literal, not empty; functional.
- `https://w3id.org/gts/pf/files#groupName`; subject: an entry; object: an octets literal, not empty; functional.
- `https://w3id.org/gts/pf/files#deviceMajor`; subject: an entry of kind `CharacterDevice` or `BlockDevice`; object: a count
  literal; exactly one on such an entry.
- `https://w3id.org/gts/pf/files#deviceMinor`; subject and count as `deviceMajor`; object: a count literal.
- `https://w3id.org/gts/pf/files#linkTarget`; subject: an entry of kind `SymbolicLink`; object: an octets literal, not empty, the
  link's content exactly as the link holds it; exactly one on such an entry. It is carried and never split or resolved.
- `https://w3id.org/gts/pf/files#hardLinkOf`; subject: an entry of kind `HardLink`; object: an IRI or a blank node that is an
  entry of kind `RegularFile`; exactly one on such an entry.
- `https://w3id.org/gts/pf/files#extendedAttribute`; subject: an entry; object: an IRI or a blank node, an ATTRIBUTE RECORD; any
  number.
- `https://w3id.org/gts/pf/files#attributeName`; subject: an attribute record; object: an octets literal, not empty; exactly one.
- `https://w3id.org/gts/pf/files#attributeValue`; subject: an attribute record; object: an octets literal; exactly one.
- `https://w3id.org/gts/pf/files#archiveRecord`; subject: an entry; object: an IRI or a blank node, an ARCHIVE RECORD, one
  extended header record of the POSIX archive format; any number.
- `https://w3id.org/gts/pf/files#recordKey`; subject: an archive record; object: a text literal, not empty; exactly one.
- `https://w3id.org/gts/pf/files#recordValue`; subject: an archive record; object: an octets literal; exactly one.

THE INSIDE OF A VALUE IS NOT JUDGED. The format does not judge the inside of the object of `f:linkTarget`, `f:attributeName`,
`f:attributeValue`, `f:recordKey`, `f:recordValue`, `f:ownerName` or `f:groupName`. Each is one value, compared whole and
bytewise: no path, separator, namespace prefix, keyword, number or time in it is read. A path that is a list of components is
`f:path` alone.

An attribute record is the object of exactly one `f:extendedAttribute` statement, and an archive record of exactly one
`f:archiveRecord` statement. The attribute records of one entry have pairwise different `f:attributeName` objects, and its
archive records pairwise different `f:recordKey` objects: a name or a key holds one value for an entry.

THE BYTES OF A REGULAR FILE. An entry of kind `RegularFile` has exactly one visible BINDING (`P3`, "Typed references: the
`bindings` frame") whose term value is the entry and whose referent is a `blob` referent; the named blob holds the file's bytes.
Its length and its media types are those of the blob set (`P4`, "The blob set"); the vocabulary states neither. An entry of any
other kind has no binding. No literal spells a digest.

An access control list is carried, where a source has one,
as the extended attribute or the archive record that holds it.

## 3. Writer rules

**PF-files-3.** A writer MUST write each entry with exactly one `f:path`, whose object is a well-formed list of valid components
or, for the root entry, `rdf:nil`, and exactly one `f:kind`; MUST write at most one root entry; and MUST write the root entry with
the kind `Directory`.

**PF-files-4.** A writer MUST write a component, and every other octets value of the vocabulary, as the octets literal of its
bytes (2.2), a typed value of kind `octets`, for every byte string whether or not it is valid UTF-8.

**PF-files-14.** A writer MUST write every count of the vocabulary as a typed value of kind `uint` and every time as a typed value
of kind `time` (`P3`, "Typed values").

**PF-files-5.** A writer MUST write an entry of kind `Directory` for every proper prefix, other than the empty path, of the path
of every entry, and MUST
NOT write two entries with equal paths.

**PF-files-6.** A writer MUST bind every entry of kind `RegularFile`, and only such an entry, to the blob of its bytes by
exactly one binding with a `blob` referent.

**PF-files-7.** A writer MUST write the properties of 2.4 only on the subjects, with the objects and in the numbers that 2.4
states.

**PF-files-12.** An implementation that lists the entries of a fold under this profile MUST list the entries that have a valid
path in the entry order of 2.3, and MUST NOT list an entry
without one.

**PF-files-13.** An implementation that lists the permissions, the attribute records or the archive records of an entry MUST
list them in the order of 2.3, THE ORDER OF THE SETS OF AN ENTRY.

Removal and change. An archive is the set of its visible entries. A later segment that removes an entry hides it by a `term`
suppression entry of the core (`P3`, "Suppression hides"), and one that changes an entry hides the old entry and writes a new
one; the history stays content. Hiding a term hides every line in which it occurs (`P3`, "The hiding rule"): the entry's own
statements, its binding, and every statement that names it as an object, the `f:hardLinkOf` statement of a hard link to it
included. The statements of its attribute and archive records and of its path list name the record and list nodes, not the
entry, and stay visible unless those nodes are hidden too. A hard link does not survive the hiding of its target: a hard link
without a visible target fails `files_property_cardinality`.

**PF-files-15.** A writer that removes or changes an entry MUST also hide its record nodes, MUST hide or rewrite every hard link
that names it, and MUST give an entry that replaces a hidden one a term that no suppression entry of the file hides.

Canonical file. A profile places no frame. The canonical file of a fold has the same frames in the same order, other than its
parity frames, whose number and place follow the length of the stream (`P5`, "The stream and the spans"), whatever profile its
header declares; the `profile` value changes the header and what is computed from it (`P7`, "The canonical form").

**PF-files-8.** A writer of the canonical file of a fold under this profile MUST write the canonical file of the fold with the
header's
`profile` `present(files)`: the profile changes no step of its construction.

The archive and an extraction of it are separate contracts. Section 7 defines the safe host-extraction contract version `1`.
An extractor that does not claim that contract states its own behaviour; conformance with the archive profile alone makes no
claim that host extraction is safe.

A COMPONENT IS A NAME, NOT A PATH. A file that passes every check of this profile can hold a component whose octets hold the
byte `2f`, the byte `00`, or the bytes `2e 2e 2f`: the profile judges a component whole (2.3) and refuses only the empty name,
`2e` and `2e 2e`. A tool that writes a component into a path of its system by joining bytes therefore can name a place that the
tree does not hold, outside its destination included. The tree itself is unambiguous: its structure is the list of `f:path`, and
each member is one name of one level.

## 4. What the profile adds, and what it never changes

The profile consists of its checks (section 1), the vocabulary of section 2 and the conditions of section 5. It changes none of
these: the header grammar, the frame envelope and every content record, framing, identifiers, every hash and signature preimage,
the codec rules, the fold, the labelled set, the content digest, suppression, the canonical form, and the registry and the
meaning of any of its values. No rule of the core reads the vocabulary (`P3` "Metadata is RDF"); only the checks of this profile
do.

**PF-files-9.** A reader or writer that implements this profile MUST give, for every input, the result that the parts it depends
on give, with the findings of this document added and nothing else changed. Every rule of this
document is a check of section 5 or a numbered requirement on a writer, reader, listing implementation
or extractor.

## 5. Checks

THE REPORTING SEGMENT. The checks judge the visible dataset of the fold of the whole file (`P7`, "The fold of the whole file"),
so they run once for a file: once, after the closing phase of every segment of the file, and reported as a finding of the step
`PROFILE CHECKS` of `P7` "The closing phase of a segment, and visibility", the step that runs the checks of a declared profile,
of the last segment of the file whose header outcome is `readable` and whose header `profile` is `present(files)`. Each failing
check is ONE finding `profile_violation` with `reason` `absent`, `subject` `[4, 5, present(c)]` (`c` the number of the check,
section 1), `position`, `offset` and `length` absent, and `count` the number of subjects that fail it; it stands in the findings
of the reporting segment, in the order of `P7` "Where each finding stands, and in what order". A reader that does not implement
the profile reports `profile_not_checked` instead (section 1).

The conditions. Each names the subjects it counts. An entry has a VALID KIND when it passes check `5`. A check that needs a valid
path or a valid kind does not judge an entry that
lacks one; that entry is counted by `files_entry_path`, `files_component` or `files_kind`.

1. `files_entry_path`: an entry that has not exactly one `f:path` statement, or whose path object is neither `rdf:nil` nor the
   head of a well-formed list (2.3). Counts entries.
2. `files_component`: an entry with a well-formed path one of whose members is not a valid component. Counts entries.
3. `files_duplicate_path`: an entry with a valid path (well formed, every component valid) that equals the path of another
   entry. Counts entries.
4. `files_missing_parent`: an entry with a valid path some proper prefix of which, other than the empty path, is the path of no
   entry of kind `Directory`.
   Counts entries.
5. `files_kind`: an entry that has not exactly one `f:kind` statement, or whose `f:kind` object is not one of the eight kind IRIs,
   or a root entry whose kind is not `Directory`. Counts entries.
6. `files_content_binding`: an entry of kind `RegularFile` that has not exactly one visible binding, or whose binding's referent
   is not a `blob` referent; or an entry of another kind that has a visible binding. Counts entries.
7. `files_property_cardinality`: a subject, of the property's domain or not, with more than one statement of a functional
   property or of a property of which 2.4 allows exactly one, `f:path` and `f:kind` excepted (checks `1` and `5` judge their
   number); or an entry with a valid kind that lacks a property 2.4 requires of that kind; or an attribute record or
   an archive record that lacks its name or key or its value. Counts subjects.
8. `files_property_domain`: a statement whose predicate is a property of 2.4 and whose subject is not of the property's domain:
   an entry property on a term that is not an entry; `deviceMajor`, `deviceMinor`, `linkTarget` or `hardLinkOf` on an entry that
   has no valid kind or another kind; a record property on a term that is not a record of its kind; or a term that is the object
   of more than one `f:extendedAttribute` statement or of more than one `f:archiveRecord` statement. Counts subjects.
9. `files_value`: a statement whose predicate is a property of 2.4 and whose object is not of its range: a term of another kind,
   a literal of another datatype or form (2.2), an empty value where 2.4 forbids one, or an IRI outside the set the property
   names. For `f:path` the check judges the kind of the object alone, a blank node or the IRI `rdf:nil`; whether the list is well
   formed is check `1`. For `f:hardLinkOf` it judges the kind of the object alone, an IRI
   or a blank node; whether that term is an entry of kind `RegularFile` is check `10`. Counts subjects.
10. `files_hard_link`: an entry of kind `HardLink` whose `f:hardLinkOf` object is not an entry of kind `RegularFile`. Counts
    entries.
11. `files_record`: an entry two of whose attribute records have equal `f:attributeName` objects, or two of whose archive
    records have equal `f:recordKey` objects. Counts entries.

**PF-files-10.** A reader that implements this profile MUST run the checks `1` to the number it states in `profiles` (`P2`,
"Allocation, the record, withdrawal and retirement") on the visible dataset of the fold of the file, and MUST report each check
that fails for at least one subject as one `profile_violation` with `subject`
`[4, 5, present(c)]` and the `count` its condition names, in the reporting segment, once for the file, after the closing phase of
every segment.

**PF-files-11.** A reader MUST judge a component, a path and every value by the typed value of its term (`P3`, "The term model")
and by the forms of 2.2, that is by the pairs of VALUES of the fold and the whole equality of a datatype, and MUST NOT read,
split, trim, normalise or resolve the lexical form of any literal, but for the length and the whole bytewise comparison of the
lexical form of a text literal.

Overlaps. Each check reports its own finding. An entry whose only path is a literal gives `files_entry_path` and `files_value`
(the range of `f:path`). An entry bound to a blob that the file does not declare gives `missing_dependency` with `blob` from the
core and no finding of this profile; a `RegularFile` bound twice gives `files_content_binding`. A `HardLink` whose target is not
an entry gives `files_hard_link`, and `files_value` as well when the target is a literal.

## 6. Worked example

A tree of one directory `docs` and one regular file `docs/a.txt` with mode `rw-r--r--`, as statements of the default graph
(written as triples of typed terms; `_:` marks blank nodes):

```text
_:d  rdf:type f:Entry .   _:d f:kind f:Directory .   _:d f:path _:l1 .
_:l1 rdf:first [5, h'64 6f 63 73'] .   _:l1 rdf:rest rdf:nil .
_:a  rdf:type f:Entry .   _:a f:kind f:RegularFile .  _:a f:path _:l2 .
_:l2 rdf:first [5, h'64 6f 63 73'] .   _:l2 rdf:rest _:l3 .
_:l3 rdf:first [5, h'61 2e 74 78 74'] .  _:l3 rdf:rest rdf:nil .
_:a  f:permission f:OwnerRead .  _:a f:permission f:OwnerWrite .
_:a  f:permission f:GroupRead .  _:a f:permission f:OtherRead .
_:a  f:modified "2026-06-10T20:00:00Z"^^xsd:dateTime .
```

with one binding of `_:a` to the blob `[blake3_256, D]` that holds the file's bytes. The
literal of `f:modified` is written as the typed value `[4, 1781121600, 0]`, which VALUES of the fold holds; its lexical form
`2026-06-10T20:00:00Z` is generated. Every component is an octets literal, a typed value
of kind `octets` (`[5, h'...']` above): `docs` is the bytes `64 6f 63 73` with the generated lexical form `646F6373`, and `a.txt`
is the bytes `61 2e 74 78 74` with `612E747874`. The entry order puts `_:d` (path `["docs"]`) before `_:a` (path `["docs",
"a.txt"]`).

If the directory entry `_:d` is removed, `_:a` fails check `4` `files_missing_parent`, and the finding is the typed value
`[profile_violation, absent, present([4, 5, present(4)]), absent, absent, absent, present(1)]`. Its bytes, from the finding
record and the subject form `[4, profile, check: option(uint)]` of `P2`:
`87 18 2e 81 01 82 02 83 04 05 82 02 04 81 01 81 01 81 01 82 02 01` (22 bytes). The fields: `87` (array of seven),
code `46` as `18 2e`, `reason` absent `81 01`, subject `82 02` then `83 04`, the profile, `82 02` and the check (eight bytes for
a profile and a check below `24`), then `position`, `offset`, `length` and `count`, each `81 01` when absent or `82 02` and the
value.

A file name of the two bytes `ff 41` is the component written as the typed value `[5, h'ff 41']`, whose generated literal is
`"FF41"^^xsd:hexBinary`; the name `A1` is the component `[5, h'41 31']`, whose generated literal is `"4131"^^xsd:hexBinary`. Both
are valid components, and the form of the second does not depend on its bytes being text. The text literal `"A1"` is not an
octets literal, and neither is the literal `"FF41"^^xsd:hexBinary` written as text, which VALUES does not hold: each fails
`files_component`.

## 7. Safe host extraction

This section defines SAFE HOST EXTRACTION version `1`, an application contract over a fold under this profile. It changes no
stored component, vocabulary term, check, hash or signature. Listing a tree requires no extraction.

**PF-files-16.** An extractor claiming safe host extraction version `1` MUST follow every step
of this section and MUST refuse extraction if a required condition fails, subject to the
reversal and recovery rules of §7.5. Where the outcome of an exchange or reversal cannot be
established, the extractor MUST report `indeterminate` and preserve both trees under §7.5.

The INPUT TREE is the visible tree of a completed whole read for which every implemented `files`
check passes. Preflight accepts a regular file only when its binding and blob are present and
verified. Authentication, deployment trust, freshness
and authority to use the tree are application decisions separate from this extraction contract; `P7`, "Secure acceptance of an
authenticated checkpoint", gives one strict decision. Safe extraction confines an untrusted tree but does not make it trusted.

### 7.1 Portable component mapping

An extractor selects exactly one of these modes for the whole tree and reports it.

- EXACT maps a component to its UTF-8 text unchanged. It refuses a component that is not UTF-8; contains an octet from `00`
  through `1f` or any of `2f`, `5c`, `3c`, `3e`, `3a`, `22`, `7c`, `3f`, `2a`; ends in space or dot; exceeds 255 UTF-8 bytes; or has,
  before its first dot and without trailing spaces or dots, an ASCII-case-insensitive spelling `CON`, `PRN`, `AUX`, `NUL`,
  `COM1` through `COM9`, or `LPT1` through `LPT9`.
- REVERSIBLE maps every component, including an otherwise portable component, to the ASCII string `gts2~` followed by the
  upper-case hexadecimal of every component byte in order. It refuses a result over 255 bytes. The inverse removes the prefix
  and decodes the hexadecimal. Because every component is mapped, a stored name beginning `gts2~` cannot alias an encoded name.

The 255-byte bound and the exclusions above apply on every host. A host adapter refuses every
name excluded by this baseline and every mapped name its actual interface cannot represent.
It never truncates, replaces or normalises a name.

For each directory, preflight computes these keys of every mapped child name: the name unchanged; Unicode full case-folding;
NFC; NFD; case-folded NFC; case-folded NFD; and the name after removing trailing spaces and dots and case-folding. Preflight refuses two
different stored child names that have an equal key of any one kind. Preflight also refuses an equal mapped name, a reserved name and
a name reserved by the adapter for its own control data. The contract reserves `.gts2-control` in every directory for exclusive
temporary-file construction. The adapter supplies every additional mapped control name before preflight; each is compared under
all seven keys. These comparisons run in REVERSIBLE mode too.

Any other documented mapping requires a different extraction-contract version. Such a mapping is injective
after every escape, has a deterministic inverse for every accepted component, maps every component rather than only exceptional
ones, and passes the same portable keys.

### 7.2 Preflight

Preflight reads the whole input tree and produces one immutable PLAN before it opens or writes
a destination. The extractor performs these steps in preflight.

1. It maps each component independently by §7.1 and retains the relation between every stored path
   and mapped host path.
2. It runs every collision check of §7.1 among siblings, checks every proper parent against the
   visible `Directory` entry and refuses duplicate stored paths.
3. It verifies every regular-file blob and its binding and checks that each hard link names a
   regular file in the plan.
4. It decides every link, special-file and metadata policy below.
5. It fixes the complete operation order and every expected parent, target and source identity.
6. It fixes the identifier and rules of a collision-resistant tree-digest algorithm, one canonical
   byte encoding of the complete staged tree and the expected digest of that encoding from the
   ordered plan, verified file bytes, entry types, link content and every metadata value that
   the construction applies.

No preflight refusal writes a member, creates the destination or changes an existing object. The contract never merges members
into an existing directory. An existing destination is either refused or replaced as one tree by 7.5, so its children do not
participate in component mapping.

### 7.3 Private construction

The extractor opens the destination parent first and pins its host identity. It creates a new staging name in that parent from
at least 128 bits of operating-system cryptographic randomness by an exclusive handle-relative operation, with permissions that
admit only the extracting principal, and pins the staging directory's identity. Random-source failure refuses the extraction.
An existing staging name is a failure; it is never opened or reused.

Every later operation is relative to an already-open directory handle. For each component the adapter uses the host equivalent
of `openat` or `mkdirat` with no-follow semantics; where present it also uses constraints equivalent to `RESOLVE_BENEATH` and
`RESOLVE_NO_SYMLINKS`. It verifies the expected type and identity of every directory before the operation. It never resolves a
plan entry by an ambient path, string concatenation, a current working directory or a path-based fallback. A platform that
cannot supply these properties is refused as unsupported.

The extractor orders construction as follows:

1. directories, shallowest first, initially with restrictive permissions;
2. regular files, each by exclusive temporary creation in its opened parent, complete verified bytes, flush and an atomic
   no-replace rename;
3. hard links, then explicitly authorized special files, then explicitly authorized symbolic links; and
4. metadata only after all entries exist, with directory metadata deepest first and the extraction root last.

A failed construction is not published. It can leave only the private staging tree. Cleanup is handle-relative and never
traverses a link; failure to clean up is reported, not hidden as success.

For a hard link, the named regular file is already created by this plan. The extractor opens its source without following a
link, creates the link without replacement, and checks that source and destination have the expected shared identity and link
count. A directory, symbolic link, pre-existing object or object from another plan is never a hard-link source. Metadata that
belongs to the shared inode agrees between the regular-file and hard-link entries. The extractor
refuses any discrepancy and applies the metadata once, through the regular file, after every link exists.

Symbolic links are refused by default. When explicitly enabled, EXACT mode alone admits one: its content is nonempty UTF-8,
contains neither NUL nor backslash, and is a relative host path without a drive or UNC prefix. Preflight interprets `/`, `.` and
`..` as path syntax, starting at the link's mapped parent. Every remaining target component exactly equals a mapped component;
host case or normalization equivalence never chooses a target. The result names an existing non-symbolic-link entry in the plan,
every intermediate entry is a planned directory, no step passes through a symbolic link, and the target is not the root or an
ancestor of the link. A symbolic-link chain is refused. Links are created last and never traversed during extraction.
REVERSIBLE mode refuses symbolic links because opaque `f:linkTarget` bytes do not unambiguously name mapped components.

FIFOs, sockets, character devices and block devices are refused by default. Creating one requires separate explicit authority
and an adapter that fixes its safe operation; device creation is never implied by accepting the archive. Privileged ownership,
set-user-ID, set-group-ID, security or capability extended-attribute namespaces, and ACLs are refused by default and each
requires separate explicit authority. Unknown attributes are refused, not silently dropped. Ordinary mode and time metadata is
applied without following a link. Metadata of a symbolic link is either refused or applied through a link handle with explicit
no-follow semantics. Directory metadata comes last because creating children changes directory times.

### 7.4 Concurrent change

Immediately before every filesystem operation, the adapter checks the opened parent identity against the plan and refuses a
different identity, an unexpected type or a symbolic link. It checks the staging root identity before every publication step.
A swap between preflight and an operation, including a destination component changed to a link, therefore cannot redirect an
operation. No check authorizes a retry through a path name.

### 7.5 Publication and replacement

A fresh extraction requires the destination to be absent at preflight and publication. The extractor publishes only with an
atomic no-replace operation relative to the pinned parent, equivalent to `RENAME_NOREPLACE`. After construction and immediately
before publication it encodes the staged tree through the pinned staging handle with the exact canonical encoding fixed by the
plan, recomputes its digest and requires equality with the independently computed expected digest in the plan. If the destination
appears, the operation refuses and leaves it unchanged. The extractor never emulates no-replace with a check
followed by an ordinary rename.

Replacement is disabled by default. Replacement authority binds the exact destination identity and a digest of its complete
tree as observed before construction, together with the identifier and rules of the collision-resistant tree-digest algorithm.
The digest walk is handle-relative, does not follow links and includes every name, type, byte content, link content and metadata
that the algorithm covers. Publication rechecks the identity and digest through the pinned parent, then atomically exchanges the
staging and destination trees, equivalent to `RENAME_EXCHANGE`. It verifies that the displaced tree has the authorized identity
and digest after the exchange. The pre-exchange authority decision and
the post-exchange verification are distinct operations. Only the latter can report replacement
success or require reversal. After construction and immediately before the exchange, the extractor
encodes and digests the staged tree through its pinned handle by the same algorithm and canonical
byte encoding as the plan. It requires the pinned staging identity and the plan's independently
computed expected digest. After exchange it verifies that the destination has that staging identity
and that complete tree digest under the same encoding. It also verifies that the staging name holds
the authorized old destination identity and tree digest. Missing
post-exchange evidence or any identity or digest mismatch requires reversal
before reporting refusal. Neither condition permits success. The displaced tree is retained for rollback until the caller
explicitly commits the replacement; it is never traversed or reused as a staging name. A platform without atomic exchange
refuses replacement.

On failed verification the extractor reverses the exchange only through the pinned parent,
after verifying both names still identify the exchanged trees. It attempts at most one atomic
reversal and reports refusal with restoration only after observing the authorized original
identity and digest at the destination and the planned staging identity and digest at the
staging name. A failed, unsafe or unverifiable reversal gives `indeterminate`. This is also
the result if the adapter cannot establish whether the exchange completed.

On `indeterminate` the extractor retains both trees and all available handles. It reports
the parent, names, expected and observed identity and digest pairs, digest algorithm and rules,
failed operation and unavailable observations. It makes no further replacements, deletions
or cleanup. Recovery requires separate authority binding those identities, digests and the
intended disposition. The extractor reopens through the verified parent without following
links, rechecks both complete trees and applies §7.4. A proved restoration gives refusal.
The extractor completes a pending replacement only with the original success checks and
explicit replacement authority. Otherwise the result stays `indeterminate`. The displaced
tree remains until explicit commit. Recovery never changes the fold.

Success reports the mapping mode, every mapped path, every refused optional property, the pinned identities and the publication
operation. Refusal reports its reason and whether a private staging tree remains. No publication outcome changes the PF-files fold.
