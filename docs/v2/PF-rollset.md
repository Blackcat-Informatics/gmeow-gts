<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Profile PF-rollset: Catalogue of rolled segment files

Title of this document, as the profile table of `P2` names it: `Profile PF-rollset: Catalogue of rolled segment files`.

## 0. Scope and dependencies

This profile defines a CATALOGUE: a file that lists the member files of one rolled set, in order, with the identities that
bind each member. An application that rolls a new file every N entries holds a set of files; the core format has no object
for that set, because the header carries no catalogue and the first segment of a file carries no lineage. The catalogue is
that object. It is the value `7` `rollset` of the profile table, has six checks of its own and an RDF vocabulary. It adds no
value to any enumeration of the core, uses no frame type of its own and follows P2-15 for every new segment.

It depends on these parts, cited by part and section title:

- `P1` (Model and wire): "Scope, dependencies and notation", "The header";
- `P2` (Registry): "Identity, labelling, geometry, severity and profile enumerations" (the profile table), "The finding table",
  "The fields of a finding that are present" and "Allocation, the record, withdrawal and retirement";
- `P3` (RDF content): "The term model", "Typed values", "The fold", "The visible dataset and visibility", "The content digest",
  "Metadata is RDF";
- `P6` ("Coverage and authentication"), for the protection that the catalogue's own commits and signatures give;
- `P7` (Canonical form and reading): section 6, "The profile mechanism", "The fold of the whole file", "The closing phase of a
  segment, and visibility", and "Where each finding stands, and in what order".

External documents cited, by identifier, title and date:

- W3C XML Schema Definition Language (XSD) 1.1 Part 2: Datatypes; W3C Recommendation, 5 April 2012; for the names of the
  datatypes used by `orderDatatype`; no lexical space of them is judged;
- RFC 2119 and RFC 8174 (BCP 14), March 1997 and May 2017.

The key word MUST has the meaning given in RFC 2119 and RFC 8174 when it appears in capitals.

**PF-rollset-1.** For every input, a reader implementing this profile MUST give the result
defined by the parts above, with the findings of its checks (§3) added and nothing else changed.

## 1. The profile value and its checks

The profile is the value `7`, label `rollset`, of the profile table of `P2`. The six checks run
under `whole` through the count declared by the reader (P2-94). Apply [P7 §6](P7.md#6-the-profile-mechanism)
for an unsupported profile and for other accesses.

A check is one of a rule of presence, a rule of type, a rule of count, or a rule of equality of whole values (`P7-42`). No
check opens another file, reads a blob of the fold as a file, or compares two ordering values. A catalogue therefore cannot
direct a reader to a path, and no filename is part of the vocabulary.

Agreement between an entry and the member file it names is not a profile check. It is an application procedure with named
outcomes, stated in section 4 of this document.

## 2. The vocabulary

The namespace is `https://w3id.org/gts/pf/rollset#`, written `rs:` below; each term of the vocabulary is the IRI of the
namespace followed by its name. `rdf:type` is the IRI `http://www.w3.org/1999/02/22-rdf-syntax-ns#type`. A catalogue states
these terms as `quad` lines of the default graph of the visible dataset of its fold (`P3`, "The visible dataset and
visibility"). A statement in a named graph, or one that a `suppress` frame hides, is not judged. A
node is an IRI or a blank node; the type of a node is stated by `(node, rdf:type, class)`.

- `rs:Catalogue`: exactly one node of this type. It states `rs:orderPredicate`, whose object is the IRI of the predicate
  whose value orders the entries (for example a time), and `rs:orderDatatype`, whose object is the IRI of the datatype of
  that value.
- `rs:Member`: one node of this type for each member file, attached by the statement `(catalogue, rs:member, member)`.
- On each member:
  - `rs:ordinal`: a `uint`, the position of the member in the set, from `1`;
  - `rs:predecessor`: the member node of ordinal one less than its own, absent on the member of ordinal `1`;
  - `rs:head`: an `octets`, the head digest of the member's last segment;
  - `rs:fileDigest`: an `octets`, the digest of the whole bytes of the member file;
  - `rs:entryCount`: a `uint`, the number of entries of the member as the application counts them; no check and no step of
    the procedure of section 4 judges its value;
  - `rs:orderMin` and `rs:orderMax`: literals, the least and the greatest value of `rs:orderPredicate` in the member, each of
    the datatype that `rs:orderDatatype` names (check `6` judges the datatype; check `2` asks only for a literal);
  - `rs:binds`: the identity that the entry binds, one of the IRIs `rs:content`, `rs:head` or `rs:bytes`;
  - `rs:contentDigest`: an `octets`, the content digest of the member's fold, stated when `rs:binds` is `rs:content`.

A `uint` or an `octets` here is a literal that has a pair in the VALUES of the fold (`P3`, "Typed values" and "The fold")
whose typed value is of that kind. A literal that the fold holds only as text has no such pair, and no check takes a value
from a text (`P3-85`).

THE DIGEST ALGORITHM. Every digest of an entry is made with the `hash_algorithm` of the header of the catalogue's first
segment, so the catalogue alone fixes it: `rs:head` and `rs:contentDigest` are the member's head and content digest under that
algorithm, and `rs:fileDigest` is the unkeyed hash function of that algorithm, with no key and no context (for `blake3_256`, the
default hash mode of BLAKE3), applied to the whole bytes of the member file. A member file whose segments declare another
`hash_algorithm` has no identity under the catalogue's algorithm.

`binds` names the identity that an entry is held to. An entry that binds `content` states `contentDigest`. An entry whose member
has been rewritten to canonical form keeps its `contentDigest` and changes its `fileDigest`, so an entry states which identity it
holds, and a rewrite of such a member is reported as a rewrite and never read as a gap.

## 3. The checks

THE REPORTING SEGMENT. The checks judge the fold of the whole file (`P7`, "The fold of the whole file"), so they run once for a
file, after the closing phase of every segment. They are reported at the step `PROFILE CHECKS` of `P7`, "The closing phase of a
segment, and visibility", of the last segment of the file whose header outcome is `readable` and whose header `profile` is
`present(rollset)`. Each failing check is one finding `profile_violation` with `reason` `absent`, `subject`
`[4, 7, present(c)]` (`c` the number of the check), `position`, `offset` and `length` absent, and `count` the number of judged
nodes for which it is the first failing check. It stands in the findings of the reporting segment, in the order of `P7`, "Where
each finding stands, and in what order".

THE JUDGED NODES. Check `1` judges the file as one node: when it fails, its `count` is `1` and no other check is judged.
Otherwise checks `2` to `6` judge each node of type `rs:Member`, each member alone and in the order of the checks; the first
check that fails is the one finding for that member, and the later ones do not judge it. Let `n` be the number of nodes of
type `rs:Member`.

1. The file has exactly one node of type `rs:Catalogue`, and that node states exactly one `rs:orderPredicate` and exactly one
   `rs:orderDatatype`, each an IRI.
2. The member is the object of `(catalogue, rs:member, member)`, and states exactly one value of each of `rs:ordinal`,
   `rs:head`, `rs:fileDigest`, `rs:entryCount`, `rs:orderMin`, `rs:orderMax` and `rs:binds`, each of the kind or the form
   section 2 gives it.
3. The member's ordinal is from `1` to `n`, and no other member that passes check `2` states the same ordinal. Since every
   ordinal is then distinct and at most `n`, a gap in the ordinals makes this check or check `2` fail for some member; a
   catalogue never omits a member silently.
4. A member of ordinal `1` states no `rs:predecessor`. A member of ordinal `k` above `1` states exactly one `rs:predecessor`,
   and that node is a node of type `rs:Member` that states exactly one `rs:ordinal`, of the value `k - 1`.
5. A member whose `rs:binds` is `rs:content` states exactly one `rs:contentDigest`, an `octets`; a member whose `rs:binds` is
   another IRI states none.
6. The datatype of each of `rs:orderMin` and `rs:orderMax` is the IRI that `rs:orderDatatype` states. The datatype is compared
   as a whole IRI; no lexical form is judged.

Each check is linear in the number of rows of the catalogue. No check depends on the content of any other file. A reader that
implements the profile runs the checks `1` to the number it states in `profiles` (`P2`, "Allocation, the record, withdrawal and
retirement").

The ordering of ranges across members is not one of these checks. A holder judges it by the procedure of section 4.

## 4. Application procedure: member agreement

This section is a holder procedure. It adds no finding, no reason and no enumeration value to the core, and no reader runs it.

A holder that verifies a member against its entry reads the member file with the access `whole` and compares the identity
that the entry binds, computed under the catalogue's digest algorithm (section 2). The bound identity of a file is the digest
of its whole bytes for `rs:bytes`, the head of its last segment for `rs:head`, and the content digest of its fold for
`rs:content`. A file has no bound identity when it is not a file of generation `2` with at least one segment, or when its
segments declare another `hash_algorithm`.

Some reads end for the holder's own resources, which are its capacity, its work budget and its keys. Such a read gives no
outcome, and the holder reads the file again with more resources: it is not a judgement of the file. It is a read that ends with
`budget` or `cancelled` (`P7`, section 2.2), or one in which a count of the capacity refuses or holds a part of the read. For an
entry that binds `content`, it is also a read whose fold has the content digest `absent` (`P3`, "The content digest"), which
the holder cannot tell from a labelling that its capacity refused or an item that it lacked the key to open. The exception is
a read that refuses a part of the file for a limit that more resources never lift, such as the nesting limit (`P1`, section
6.3a). That read judges the file: the member had a present content digest when it was catalogued, so the file is not the
member, and the entry gives `replaced`.

Every other read gives one outcome for the entry:

| outcome | condition |
|---|---|
| `complete` | a file stands for the entry, its bound identity equals the entry's, and, when the entry binds `content`, `fileDigest` equals the digest of the whole bytes |
| `missing` | no file stands for the entry; the other entries are judged as they are |
| `replaced` | a file stands for the entry and it has no bound identity or its bound identity differs from the entry's |
| `rewritten` | the entry binds `content`, the content digest of the file equals `contentDigest`, and `fileDigest` differs from the digest of the whole bytes |

`missing` and `replaced` are different outcomes and call for different actions: a missing member is restored, and a replaced
member is investigated. `rewritten` is not an error: the content is the same and the bytes are not. An entry that binds
`bytes` or `head` cannot give `rewritten`; a rewrite of such a member gives `replaced`, because the bound identity changed.

For consecutive members of ordinals `k` and `k + 1`, the holder checks that `orderMax` of `k` is at most `orderMin` of `k + 1`
in the order of `orderDatatype`. A set that breaks this is reported as out of order, and no member is dropped for it.

## 5. What the profile adds, and what it never changes

The profile adds the vocabulary, the six checks and the holder procedure of section 4. It has no frame, no registry version and
no value of a core enumeration (`P7-32`). It never changes the header or frame grammar, framing, identifiers, signature or hash
preimages, the fold, the content digest or the meaning of `authenticated`.

A catalogue is judged by the same rules as any file. Its own commits and signatures protect it under `P6`, as for any file.

## 6. Privacy and resources

A catalogue states digests, counts and ordering values of its members, so it discloses the existence and the size of those
members. A catalogue is as private as the files it lists. The checks read only the catalogue's own rows, so the resource cost is
linear in them and no budget of `P7` changes.
