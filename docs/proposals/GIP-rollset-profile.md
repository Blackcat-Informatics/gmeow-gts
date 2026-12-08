<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Profile PF-rollset: a catalogue of rolled segment files

**Decision status** — `accepted`, amended: the profile carries the vocabulary and the checks that range over one catalogue file. The agreement of an entry with the member file it names is an application procedure with named outcomes, not a profile check. Change class: core-maintained profile (`docs/GTS-GOVERNANCE.md`, section 4). The header grammar, the frame grammar, the registry versions and the fold are not changed.

## Summary

An application that rolls a new file every N entries holds a set of files. The core format has no object for that set: the header carries no catalogue, and the first segment of a file carries no lineage, so one file cannot chain to the previous one. This GIP defines the profile `rollset`, value `7` of the profile table of `P2`. A file that declares it is a CATALOGUE: it lists the member files of one rolled set, in order, with the identities that bind each member.

## Why the proposal is amended

`P7`, section 6, item 5 and `P7-42` bound what a profile may contain. A check is one of a rule of presence, of type, of count, of equality of whole values, or a rule on the result of reading a blob of the fold as a file. A check runs over the fold of the file that declares the profile. A member of a rolled set is another file on disk, not a blob of the catalogue's fold. A check that opens it, and a check that compares an ordering value (`orderMin` at most `orderMax`), are outside what a profile can state.

So the profile checks the catalogue as data, and the agreement of an entry with its member file moves to the application procedure below. That procedure is application guidance (`GUIDE-applications`, "Replication: three identities, inventory and resume"). It adds no finding, no reason and no enumeration value, so `P7-32` and `P2-23` hold.

## Normative change

### The profile value

`P2` appends row `7`, label `rollset`, document `Profile PF-rollset: Catalogue of rolled segment files`. The table grows by appending and is independent of registry versions (`P2-22`). A reader that does not implement the profile reads the file in full and reports `profile_not_checked` (`P2-21`).

### The vocabulary

The namespace is `https://w3id.org/gts/pf/rollset#`. A catalogue states these terms:

- `Catalogue`: exactly one node of this type. It states `orderPredicate`, the IRI of the predicate whose value orders the entries (for example a time), and `orderDatatype`, the datatype of that value.
- `Member`: one node for each member file, attached to the catalogue by `member`.
- On each member: `ordinal` (an unsigned integer), `predecessor` (the member node of ordinal minus one, absent on the first member), `head` (the head digest of the member's last segment), `fileDigest` (the digest of the whole bytes), `entryCount` (an unsigned integer), `orderMin` and `orderMax` (values of `orderDatatype`), and `binds`.
- `binds` names the identity that the entry binds: `content` (the content digest of the member's fold, stated in `contentDigest`), `head`, or `bytes`. An entry that binds `content` MUST state `contentDigest`. An entry whose member is rewritten to canonical form keeps `contentDigest` and changes `fileDigest`, so the entry states which identity it holds. A rewrite is then reported as a rewrite, and is never read as a gap.

### The checks

The profile has the checks below. Each is a rule of presence, of type, of count or of equality, and each reports `profile_violation` with the subject of `P7`, section 6, item 4.

1. The file has exactly one `Catalogue` node, and it states `orderPredicate` and `orderDatatype`.
2. Every `Member` is attached to the catalogue, and states exactly one `ordinal`, `head`, `fileDigest`, `entryCount`, `orderMin`, `orderMax` and `binds`.
3. The ordinals of the members are exactly `1` to the count of members, each once.
4. The `predecessor` of the member of ordinal `k`, for `k` above `1`, is the member of ordinal `k - 1`, and the member of ordinal `1` has none.
5. A member whose `binds` is `content` states `contentDigest`; a member whose `binds` is not `content` states none.
6. `orderMin` and `orderMax` have the type that `orderDatatype` states.

No check compares two ordering values. The ordering of ranges across members is stated by the application procedure.

## Application procedure: member agreement

A holder that verifies a member against its entry reads the member file and compares the identity that the entry binds. The procedure gives one outcome for each entry:

| outcome | condition |
|---|---|
| `complete` | the member file exists and the bound identity equals the entry's |
| `missing` | no file stands for the entry; the other entries are judged as they are |
| `replaced` | a file stands for the entry and the bound identity differs |
| `rewritten` | the entry binds `content`, the content digest equals `contentDigest`, and `fileDigest` differs from the whole bytes |

`missing` and `replaced` are different outcomes and report different actions: a missing member is restored, and a replaced member is investigated. `rewritten` is not an error: the content is the same and its bytes are not. An entry that binds `bytes` or `head` cannot give `rewritten`. A rewrite of such a member gives `replaced`, since the bound identity changed. A consumer that rewrites members to canonical form writes `binds` `content`.

The holder judges the ordering of ranges across members: for consecutive members of ordinals `k` and `k + 1`, `orderMax` of `k` is at most `orderMin` of `k + 1` in the order of `orderDatatype`. A set that breaks this is reported by the holder as out of order, and no member is dropped for it.

A gap in the ordinals is a catalogue violation (check 3). A catalogue never states a member that is not in the set, and never silently omits one.

## Compatibility and conformance

- Wire format: unchanged. Existing readers report `profile_not_checked` for a catalogue file.
- Registry: one appended row in the profile table of `P2`. No registry version changes.
- Corpus: the vectors are added under a new `PF-rollset` directory. Existing expected results are unchanged.
- Vectors to add:
  - a complete catalogue of three members, with the six checks passing;
  - a catalogue with a gap in the ordinals, a wrong predecessor, a missing `contentDigest` for a `content` entry, and a mistyped `orderMin`, each failing its check;
  - a member set with one member absent from disk, one replaced by another file, and one rewritten to canonical form, with the three outcomes of the procedure.
- Specification change together with the vectors: the profile document, the `P2` row, the `ietf/` standards-review entry, the translations under `docs/i18n/` and `docs/documentation-roster.json`.
- Engines: the Python engine implements profile `7` and is the executable validator of its six checks. Kotlin runs the checks of profiles `1` to `6` and refuses a claim of profile `7` checks. Go runs the checks of profile `2` only and refuses a claim of any other profile's checks. Rust, TypeScript and Smalltalk have no profile reader. A reader that does not run profile `7` checks reads the file in full and reports `profile_not_checked`. No open issue holds a profile `7` reader for these engines.

## Security and privacy

A catalogue is a claim about other files. A reader never opens a member for a profile check, so a catalogue cannot direct a reader to a path, and no filename is part of the vocabulary. A holder that opens members does so by the identities it holds, not by a name the catalogue gives. The catalogue states digests, counts and ordering values of its members and so discloses their existence and size. A catalogue is as private as the files it lists. The catalogue's own signatures and commits protect it under `P6`, as for any file. No resource budget changes, since each check is linear in the catalogue's rows.

## Alternatives considered

- **Cross-file chaining in the core (a lineage across files).** Rejected: it changes the header and the first segment, and the proposal needs no core change.
- **A profile check that opens the member.** Rejected: outside `P7-42`, and it would make a reader open files by names that a hostile catalogue states.
- **Identity fixed to the content digest.** Rejected: an application that holds bytes, or one that holds the head, would have no way to state it.
