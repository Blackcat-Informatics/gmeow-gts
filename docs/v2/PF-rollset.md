<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Profile PF-rollset: Catalogue of rolled segment files

Title of this document, as the profile table of `P2` names it: `Profile PF-rollset: Catalogue of rolled segment files`.

## 0. Scope and dependencies

This profile defines a CATALOGUE: a file that lists the member files of one rolled set, in order, with the identities that
bind each member. An application that rolls a new file every N entries holds a set of files; the core format has no object
for that set, because the header carries no catalogue and the first segment of a file carries no lineage. The catalogue is
that object. It is the value `7` `rollset` of the profile table, has six checks of its own and an RDF vocabulary. It adds no
value to any enumeration of the core, uses no frame type of its own and changes no registry version.

It depends on these parts, cited by part and section title:

- `P1` (Model and wire): "Scope, dependencies and notation", "The header";
- `P2` (Registry): "Identity, labelling, geometry, severity and profile enumerations" (the profile table), "The finding table"
  and "The fields of a finding that are present";
- `P3` (RDF content): "The term model", "Typed values", "The fold", "Metadata is RDF";
- `P6` ("Coverage and authentication"), for the protection that the catalogue's own commits and signatures give;
- `P7` (Canonical form and reading): section 6, "The profile mechanism", and "Where each finding stands, and in what order".

External documents cited, by identifier, title and date:

- W3C XML Schema Definition Language (XSD) 1.1 Part 2: Datatypes; W3C Recommendation, 5 April 2012; for the names of the
  datatypes used by `orderDatatype`; no lexical space of them is judged;
- RFC 2119 and RFC 8174 (BCP 14), March 1997 and May 2017.

The keywords MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174 when they appear in capitals.

## 1. The profile value and its checks

The profile is the value `7`, label `rollset`, of the profile table of `P2`. A reader that implements it runs the checks `1` to
`6` of this document at PROFILE CHECKS (`P7`, section 6, item 2). A reader that does not implement it reads the file in full
and reports the single finding `profile_not_checked` (`P7`, section 6, item 3).

A check is one of a rule of presence, a rule of type, a rule of count, or a rule of equality of whole values (`P7-42`). No
check opens another file, reads a blob of the fold as a file, or compares two ordering values. A catalogue therefore cannot
direct a reader to a path, and no filename is part of the vocabulary.

Agreement between an entry and the member file it names is not a profile check. It is an application procedure with named
outcomes, stated in section 4 of this document and in the application guide (`GUIDE-applications`, "Replication: three
identities, inventory and resume").

## 2. The vocabulary

The namespace is `https://w3id.org/gts/pf/rollset#`. A catalogue states these terms.

- `Catalogue`: exactly one node of this type. It states `orderPredicate`, the IRI of the predicate whose value orders the
  entries (for example a time), and `orderDatatype`, the datatype of that value.
- `Member`: one node for each member file, attached to the catalogue by `member`.
- On each member:
  - `ordinal`: an unsigned integer, the position of the member in the set, from `1`;
  - `predecessor`: the member node of ordinal one less than its own, absent on the member of ordinal `1`;
  - `head`: the head digest of the member's last segment;
  - `fileDigest`: the digest of the whole bytes of the member file;
  - `entryCount`: an unsigned integer, the number of entries of the member;
  - `orderMin` and `orderMax`: values of `orderDatatype`, the least and the greatest value of `orderPredicate` in the member;
  - `binds`: the identity that the entry binds, one of `content`, `head` or `bytes`;
  - `contentDigest`: the content digest of the member's fold, stated when `binds` is `content`.

`binds` names the identity that an entry is held to. An entry that binds `content` states `contentDigest`. An entry whose member
has been rewritten to canonical form keeps its `contentDigest` and changes its `fileDigest`, so an entry states which identity it
holds, and a rewrite of such a member is reported as a rewrite and never read as a gap.

## 3. The checks

Each check reports the finding `profile_violation`, with the subject `[4, profile, present(check)]` in the profile's own
enumeration and the `reason` `absent` (`P7`, section 6, item 4). The location fields of each finding are those the checks
state here.

1. The file has exactly one `Catalogue` node, and that node states `orderPredicate` and `orderDatatype`.
2. Every `Member` is attached to the catalogue by `member`, and states exactly one value of each of `ordinal`, `head`,
   `fileDigest`, `entryCount`, `orderMin`, `orderMax` and `binds`.
3. The ordinals of the members are exactly `1` to the number of members, each occurring once. A gap in the ordinals is a
   violation of this check; a catalogue never omits a member silently.
4. The `predecessor` of the member of ordinal `k`, for `k` above `1`, is the member of ordinal `k - 1`, and the member of
   ordinal `1` states no `predecessor`.
5. A member whose `binds` is `content` states `contentDigest`; a member whose `binds` is not `content` states none.
6. `orderMin` and `orderMax` are values of the type that `orderDatatype` states.

Each check is linear in the number of rows of the catalogue. No check depends on the content of any other file.

The ordering of ranges across members is not one of these checks. A holder judges it by the procedure of section 4.

## 4. Application procedure: member agreement

This section is a holder procedure. It adds no finding, no reason and no enumeration value to the core, and no reader runs it.

A holder that verifies a member against its entry reads the member file and compares the identity that the entry binds. The
procedure gives one outcome for each entry:

| outcome | condition |
|---|---|
| `complete` | the member file exists and the bound identity equals the entry's |
| `missing` | no file stands for the entry; the other entries are judged as they are |
| `replaced` | a file stands for the entry and the bound identity differs |
| `rewritten` | the entry binds `content`, the content digest equals `contentDigest`, and `fileDigest` differs from the digest of the whole bytes |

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
