<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
-->

# GTS — Blood engine

The Blood package `gts` reads and writes part of the
[GTS v2 format](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md).
It implements the format directly in Blood. It has no C interface, native library dependency or
foreign function. The engine is experimental and has no release tag.

## Use

Use Blood 0.0.23. Replace `REVISION` with a full commit hash that contains the package.

```bash
blood pkg add github:Blackcat-Informatics/gmeow-gts@REVISION --path blood
```

The library declares `caps: []`. Give its dependency the same empty grant. The caller supplies
the input and stores the output. This example needs no host access.

```blood
namespace app

pub fn main() fails { gts.Refused, gts.ReadStopped } {
    let writer = gts.Writer.new()
    let pack = gts.Pack.new()
    let digest = pack.blob(b"payload", .Some("application/octet-stream"))
    let _ = writer.pack(move pack)?
    let _ = writer.commit()
    let bytes = writer.finish()
    let report = gts.read_sound(bytes, gts.ReadOptions {})?
    assert report.blobs is .Some(blobs) && blobs[0].digest == digest
    assert report.segments[0].frames[0].verified[0].bytes == b"payload"
}
```

### Write one segment

`Writer.new()` starts a registry 3 segment with no profile, canonical claim or lineage.
`Writer.with_references()` permits direct storage references to earlier equal nonempty
payloads of the same eligible type. This discloses equality and distance within the segment.

- `iri_graph` writes an IRI dictionary, quads, annotations and empty named graphs.
  Each call numbers its own names from zero. The writer checks all ids and
  annotation counts before writing. It rejects duplicate annotation keys
  within a call, including keys that use different ids for the same text.
  The dictionary uses arrival order and restarts every 64 names.
- `blob` writes one unit. `content_defined_blob` cuts the bytes with the P4 fingerprint.
  `chunked_blob` takes a positive maximum chunk size. A single unit uses a blob frame.
- `external` computes the name and length from the supplied bytes and stores the declaration alone.
- `value` writes nonempty octets for a value declaration. Values and chunks add no blob names.
- `literal_values` writes typed literals in arrival order. It writes octets of
  at least 524288 bytes by reference to preceding value declarations. A time
  outside the P3 interval or an exhausted id range fails before writing.
- `Pack.new()` collects chunks, blobs and values. `Pack.chunk` takes a
  nonempty unit without declaring a blob or value. `pack` writes the complete directory and bodies as
  one frame. An empty directory fails with `Refused`.
- `commit` covers the prefix up to that point. `finish` consumes the writer and returns the
  encoded bytes. It adds no implicit commit, index or signature.
- `finish_with_parity` writes the same ordinary bytes with P5 parity. Each item
  that reaches a full span is followed by its parity frames in span order.
  The final frame protects any remaining bytes, including the opener.
  Transparent frames keep their places. The parity does not cover them.
- `finish_indexed(parity)` adds a structural index, then writes parity if requested.
  It closes the segment with item lengths and a locator. The lengths include
  transparent frames. The index counts ordinary frames and records the position
  of each pack occurrence, including a pack stored by reference. Its graph
  directory counts rows as written, before the reader combines them.

### Write summaries and source indexes

Call `writer.index_interval(plan, capacity)` before committing the
indexed prefix. The writer checks the clear segment once per call and
prepares all the requested frames before writing any of them. Each
call adds at most one summary, then the source indexes in the order
of `plan.families`. The default law is `Candidate`. These frames disclose
bounds and allow tests of guessed terms. Restrict access accordingly.

`IndexPlan.first` and `count` select a nonempty interval of ordinary
frames. Use `writer.ordinary_count()` for the current end. Keep intervals
ascending and disjoint for summaries and for each source family separately.
A rejected plan, an unavailable source or a capacity refusal raises
`IndexRefusal` and leaves the segment unchanged.

- Set `predicate` to a segment term id to summarize inline boolean,
  integer or time objects. Every matching quad must use one common kind.
  Use `writer.value_quads(iris, values, rows)` for typed quads. The
  object indexes `values` and the other ids index `iris`. Add the returned
  base to the local predicate id for the summary.
- Set `membership` to `MembershipOptions` with an eight-byte seed,
  one through eight hashes and a positive multiple of eight bits.
  The entire summary must fit in 65536 bytes. Indirect definitions
  prevent the writer from forming a membership claim.
- Set `families` to a list of P5 source family codes. Choose 1 for
  bindings and declarations, 2 for statements, 3 for suppression,
  4 for adjacency, 5 for definitions and 6 for typed values.
  The writer uses a bitmap only when it encodes fewer bytes than
  the difference list.

### Write searchable units

Use `writer.searchable_blob(bytes, media, law)` or
`writer.searchable_pack(move pack, law)` to write clear units followed
by P5 substring filters. The calls return one `UnitTarget` or a list in
pack directory order. Each target identifies the exact unit by ordinary
position, optional member, digest and byte length. Only chunks and blobs
get filters. Filters disclose information about the bytes. Use them only
where the audience can test guessed substrings.

Use `IndexLaw.Candidate` for hints. `IndexLaw.ExclusionAttested` allows
exclusion only after a trusted signature covers the prefix through
the filter. Sign the filter or a later commit explicitly. The writer verifies every source key
before writing. An empty pack, an unrepresentable filter or failure to
assign the slots after 16 seeds raises `FilterRefusal` and leaves the
writer unchanged. `gts.substring_keys(bytes)` returns the distinct
three-byte and selected six-byte keys in unsigned order.

### Write a canonical IRI graph

`graph.canonical(capacity)` returns a complete registry 3 segment for
an `IriGraph`, including the empty graph. It accepts the same rows as
`Writer.iri_graph`. It drops unused names, collapses equal IRIs and
duplicate quads, and retains an empty graph only if it carries no rows.
The dictionary and row frames follow P7 order and cuts. A commit, a
full index with statistics and content digest, parity, offsets and a
locator close the segment.

`graph.canonical_with_blobs(sources, capacity)` includes blob declarations.
Use `BlobSource.Present` for bytes and `BlobSource.External` for a digest
and length. Each declaration has an optional media type. Declarations
of one name share their bytes and media types. Conflicting lengths fail
with `ConflictingDeclaration`. The writer emits each distinct unit once,
even when a recipe uses it before its own blob declaration. Packs split
when the next body would bring the total above 16 MiB.

The writer uses plain storage and claims the canonical head. It emits
no profile, lineage or signatures. The labelled line, byte and work
limits apply to the folded graph. Invalid input and a refused labelling
return `Refused`. Exhausted work credit returns `OwnFoldLabelling`.

### Compact a whole read

`gts.compact(bytes, options, request)` reads the input once. Pass
`gts.CompactOptions {}` for the whole file or select a zero-based
`CompactScope.Segment(i)` for that segment's own fold. Set `profile`
to include a nonzero profile in the new header. The writer uses the
positions and digest from the selected labelling run. It writes the
full fold, including hidden lines, bindings and suppression entries.
It drops the source signatures, lineage and resync items.

`Compaction.source` is the original read report. Check `source.left_out`
and `source.end` even when compaction succeeds. A written file can omit
content that the source read could not fold. Preserve the original input.

`Compaction.result` is `Written(bytes)` or `Stopped { code, reason }`.
Its `encode` method appends the P7 compaction result to a byte buffer.
The checks run in order of formed length, held content, labelling refusal
and missing or damaged present blobs. A single verified declaration with
the fold's length suffices for each present blob. A stopped result holds
no file bytes. An invalid profile, missing source fold, unsupported fold
or encoding failure raises `CompactError`. A work budget stop raises
`ReadStopped` as it does for a whole read.

`gts.compact_with_sealing(bytes, options, verification, input, request)`
also accepts verification and opening keys. A refused key input raises
`SealingInputRefused`. **The output contains opened content in clear.**
Protect the output accordingly. Without the opening keys, the read leaves
sealed frames out and reports them in the source report.

### Seal a content segment

Use `writer.prepare_sealed()` before writing a commit or an index.
It consumes the writer and returns a `SealPlan` for all its content
under one key. It keeps the opener, lineage and any append filler.
It expands direct references, puts each standalone unit, recipe or
value into a one-member pack and keeps existing packs intact.
The writer inserts an encrypted member index after the last pack
of each P8 run. Terms, rows and external declarations stay in order.

Reserve `plan.count()` seals under the shared key before writing.
This count includes every member index. Follow the key and context
rules below. Call `plan.finish(segment_key, key_id, context, prior_seals)`
for direct access or `plan.finish_for_recipients` with the additional
recipient list. Both return the opener and any filler, one key frame,
the sealed frames and a final commit. For an append, write this entire
suffix in one call. Use the new frame identifiers from the sealed file.
The plan holds plaintext until consumed. Call `plan.discard()` to wipe
the pending records when abandoning a plan.

An empty writer gives `SealRefusal.EmptySegment`. A commit, summary,
filter or other ineligible frame gives `IneligibleFrame`. Oversized
plaintext, an oversized context or an insufficient seal allowance
refuses the entire output.

### Write a sealed pack

`pack.finish_sealed(segment_key, key_id, context, prior_seals)` returns
one committed segment with a direct key entry, the encrypted pack and
its encrypted member index. It emits no recipient entry, clear index or
locator. The member index orders chunk and blob locations by digest and
directory position. The inner records use plain storage and Padmé padding.

Supply a 32-byte key generated with at least 256 bits of entropy and an
independent 32-byte identifier. Give each file a distinct context of at most
64 bytes under that key. Use a name or counter independent of content.
Reserve two seals in the count shared by every holder of the key before
calling. Pass the number of seals used before the reservation. Include
repeated renderings and lost output in that count. If the count or context
uniqueness cannot be established, use a new key.

An empty pack, an oversized context, a plaintext over 134217728 bytes
after padding or fewer than two seals left in the allowance of 4294967296
fails with `SealRefusal`. No bytes are returned on failure.

### Wrap a pack key for recipients

Build a `WrapRecipient` with `WrapRecipient.new(public_key)` for each
1216-byte X-Wing public key. Supply the nonempty list as the last argument
of `pack.finish_for_recipients(segment_key, key_id, context, prior_seals, recipients)`.
The same context and reservation rules apply. The writer orders entries
by recipient identifier, checks the public keys and refuses duplicates.
It returns no file on failure.

Provide a cryptographic `std.sys.Random` service for this call. Each wrap
draws 64 independent bytes. The host service uses operating system entropy.
A random source failure propagates as `std.os.Errno`. Never supply a
deterministic service outside tests.

### Write IRI rows

`Quad` indexes the `iris` list. An absent graph selects the default graph.
An `Annotation` uses the subject slot for its reifier and has a positive count.
`empty_graphs` lists the ids of named graphs.

```blood
let writer = gts.Writer.new()
let row = gts.Quad { subject: 0, predicate: 1, object: 2, graph: .None }
writer.iri_graph(gts.IriGraph { iris: ["s", "p", "o", "g"], quads: [row], empty_graphs: [3] })?
let _ = writer.commit()
let file = writer.finish_indexed(true)?
let report = gts.read_sound(file, gts.ReadOptions {})?
assert report.iri_graph is .Some(g) && g.quads.len() == 1 && g.empty_graphs.len() == 1
```

### Append a segment

`gts.check_append(bytes, failure)` reports the P1-87 outcome from the walk without
recovery. `Writer.for_append(mut file, options)` checks the file and prepares a
new segment. It refuses another generation, a read failure or an ordinal that
cannot be incremented. It borrows the file buffer to read any completed tear
and leaves its bytes and length unchanged on return.

Keep exclusive access from the check through the write. Append the entire output
of `finish` or `finish_with_parity` in one call at the original length. The output
contains only the suffix. When a filler is required, it precedes the resync item.
A labelling budget stop during append preparation returns `ReadStopped`
and restores the original buffer. The writer computes the new lineage and the digest of the preceding bytes after
padding. It records the original tear and the filler in separate marks. The
filler belongs to the preceding bytes and contributes nothing to the new parity
stream. A terminal wire depth refusal can still prevent discovery of a restart.

### Close a finished file later

A writer can leave its last segment open. `gts.closing_suffix(bytes, options)`
returns the closing index and the locator that close it. Append the result
at the original length. The call reads the whole file and writes only claims
that this read verified. It returns a full index, or a structural index when
labelling is refused. It adds no commit and no parity. `CloseRefusal` names
the reason when the file has an incomplete read, another registry version or
a closing form already.

Use `Writer.for_marked_append(mut file, options, marks)` to add hostile
marks. A nonempty list starts a resync item even at byte zero. Each
`HostileMark` names the upcoming scope or a nonempty byte range within
the original file. Supply the P2 capacity field code in `strains` and
optional pairs of field code and measured value in increasing field
order. Supply only advice supported by the read or the content to write.
Invalid codes, ranges or measures give `AppendError.InvalidMark`.
The writer sorts and deduplicates the records. To fit the P1 limits it
drops measurements first, then byte targets, preserving the exact filler
and tear records.

### Write an evidence or stream segment

`EvidenceWriter` writes a PF-evidence segment and `StreamWriter` a PF-stream
segment. Pass a closure to `write` to add content through the borrowed
`Writer`. A commit precedes any frame that would exceed 1024 or 200 open
frames, and `finish` adds a closing commit where one is missing.

```blood
let seeds: [u8; 64] = [7; 64]
let key = gts.SigningKey.from_seeds(mut seeds)
defer key.wipe()
let log = gts.EvidenceWriter.new(key)
log.write({ w => let _ = w.blob(b"entry", .None) })
let file = log.finish_deterministic(key, .Index)?
let next = gts.EvidenceWriter.for_append(mut file, gts.ReadOptions {}, [], key)?
let suffix = next.finish_deterministic(key, .Commit)?
```

`EvidenceWriter.finish(key, close)` signs every commit in the default hedged
mode and needs a cryptographic `Random` service. `finish_deterministic`
selects the deterministic mode. A key other than the one given at the start
fails with `WrongKey`, and no failure releases bytes. Each commit reserves
its signature when it is written, so a further signer can use `sign_last`
inside `write`. `SegmentClose` selects a closing commit alone, a structural
index, or an index with parity.

`StreamWriter.finish(indexed)` always writes parity, including the short
final span. `for_append` on both writers has the conditions, marks and
refusals of `Writer.for_marked_append`. It names the previous segment in the
lineage, and after a filler it records the torn item and the filler.

### Write a bundle

`BundleWriter.nested_file(name, file, media)` writes a blob, the
`NestedFile` statement about the IRI `name` and its one binding. It returns
the blob digest. It accepts bytes of this generation that end at an item
boundary and does not judge their segments. `NotAFile`, `TooLarge` and
`RepeatedName` refuse before the segment changes. Use `write` for other
content and `finish(close)` to commit and close the segment.

```blood
let child = gts.Writer.new()
let _ = child.commit()
let outer = gts.BundleWriter.new()
let _ = outer.nested_file("urn:child", child.finish(), .None)?
let file = outer.finish(.Commit)?
```

### Write a file tree

`FilesWriter.entry(entry)` writes one `TreeEntry` of a PF-files tree. A path
is a list of names as bytes, and the empty path is the root. No name is
split or joined. Write each directory before what it holds and each regular
file before its hard links. `EntryKind` carries what its kind requires: the
bytes of a regular file, a link target or two device numbers. An
`EntryRefusal` names the rule that an entry breaks and leaves the segment
unchanged. An entry is a blank node unless `name` gives it an IRI.

```blood
let tree = gts.FilesWriter.new()
tree.entry(gts.TreeEntry { path: [b"docs".to_vec()], kind: .Directory })?
tree.entry(gts.TreeEntry {
    path: [b"docs".to_vec(), b"a.txt".to_vec()],
    kind: .RegularFile { bytes: b"text".to_vec(), media: .None },
    permissions: [.OwnerRead, .OwnerWrite],
})?
let file = tree.finish(.Commit)?
```

`FilesWriter.for_append(file, options, marks)` continues the visible tree of
an existing file in a new segment. It refuses a tree that fails a check or
that the read does not give in full. `remove(path)` hides an entry with its
records. `replace(entry)` also writes a new entry at the same path. Remove
the hard links of a file before it, and give the new entry another IRI or
none. The earlier entries stay in the file as history.

Use `Writer.term_quads(terms, rows)` for statements over IRIs, blank nodes,
typed values and text literals. Each id of a row indexes `terms`. A blank
node belongs to its segment, and equal labels in one segment are one node.

### Extract a file tree

The separate package `blood/extract` performs safe host extraction version `1` on Linux. It calls
the host through handles, so it uses foreign functions. The library `gts` uses none. Read the
whole file first. `Report.file_tree` gives its `gts.TreeEntry` values when every check of the
profile passes and the file holds the verified bytes of every regular file.

`plan` checks the whole tree without the host. It returns every refusal, or a plan with the digest
of the finished tree. `extract` then builds a private tree beside the destination, reads it back,
compares its digest with that of the plan and publishes it in one operation. `Posix` is the service
of host calls.

```blood
let principal = extract.current_principal((1700000000, 0))
let planned = extract.plan(report.file_tree()?, gts.ExtractionPolicy {}, principal, Map.new())
if planned is .Ok(p) {
    let pair = extract.extract(move p, "/srv/archive", "out", .None)?
    // pair.0 is Published, Refused or Indeterminate.
    (move pair.1).close()
}
```

An entry without a time gets the time of the principal. To replace a tree, pass the identity and
digest that `observe` returned for it. The extractor exchanges the two trees, checks both names and
keeps the old tree until `commit`. It reverses a failed exchange once. When it cannot prove the
result, it reports `Indeterminate`, keeps both trees and leaves the decision to `recover`.

The package has these limits:

- It refuses extended attributes, access control lists, sockets and devices, with or without permission.
- It refuses a file or directory whose mode stops its owner from reading it, because it could not check the result.
- It has no Unicode data. In exact mode it refuses a name outside ASCII unless the caller gives its seven
  collision keys in the last argument of `plan`.
- The tree digest covers names, types, modes, owners, modification times, links and content. It does not cover
  extended attributes or access times.
- It reports owner names, group names, archive records and the permissions of symbolic links as not applied.

### Write a container archive

`ContainerWriter.export(node, observations)` writes one export of a
PF-container archive in one call: the observations by resource, each with
its graph or blob, a commit, the export node with its state binding, and a
second commit. It returns the name of the state. `Observed` carries what
each kind holds. A resource that is gone is `Absent`, and nothing is
suppressed. Blank nodes of a `ResourceGraph` belong to that graph alone. An
`ExportRefusal` leaves the segment unchanged.

```blood
let archive = gts.ContainerWriter.new()
let state = archive.export(gts.ExportNode {
    name: "https://agent.example/x/1", root: "https://pod.example/",
    retrieved_by: "https://agent.example/a", exported_at: (1794736802, 0), complete: true,
}, [gts.Observation {
    resource: "https://pod.example/", retrieved_at: (1794736800, 0),
    content: .ContainerResource { contains: [], graph: .None },
}])?
let file = archive.finish(.Commit)?
```

`ContainerWriter.for_append(file, options, marks)` starts a segment after an
archive that passes every check, and its next export names the latest one.
Each later export has to keep the media types that the file already gives a
blob.

`content.exports()` lists the exports of a file that was read, each with its
observations and the resources they contain. The exports follow the chain when
it is valid. The observations follow the bytes of their resource IRIs. Each
member is a term id of `content.terms`.

### Frame a byte stream

Use `gts.ForwardWire.new(capacity)` to delimit items incrementally.
For each input slice start `at` at zero and call `wire.next(slice, mut at)`
until the slice is consumed. The cursor advances through at most one
item. A partial item gives `.None` and resumes in the next slice.
`wire.received()` includes partial bytes. `wire.boundary()` is the
end of the last complete item. `wire.greatest_depth()` reports the
maximum CBOR depth reached across all items, including the initial
byte of a depth refusal. String chunks and breaks add no level.

A `WireItem` supplies its offsets and at most
`stored_bytes_per_frame + 4096` bytes of prefix. Use `kept_whole()`
to test whether the entire item fits. For a complete item,
`opens_readable()` identifies a segment opener and `frame()` applies
the P1 envelope test.

A `WireStop` identifies the first framing loss or refusal. Without
resumption or a failed read, use `end_finding(length)` to project the
framing finding for a declared end. Use `finish()` to take the
retained suffix. `item_count()` counts every completed item even
when a later scan changes the result.

### Check forward links

Start `ForwardLinks.new(0, capacity)` at byte zero. Pass every complete
item in order to `step(item, at_limit)`. Set `at_limit` when the item
count reaches the limit. A frame whose stored identifier differs from
its computed one can have a pending broken link. The next step reports
the decision in `prior`. A transparent frame can witness a healing.
Keep the broken judgement if a scan removes that witness. At end of
input a pending link stays broken.

When the scan prefix ends inside a definite stored payload that
exceeds the frame limit, Blood skips its body and checks the following
identifier and signatures. A long string in place of a frame type,
critical flag or transparency flag fails the field check. Blood can
skip that string and still read the later fields. The scan prefix
stays the same size. If the remaining fields exceed the retained
space or a required head is unavailable, the step fails with
`LinkError.NotKept`.

### Check forward payloads and commits

Use `ForwardFrames.new(0, capacity)` for links, stored checks, payloads
and commits together. Keep one `ForwardRecovery.new(capacity)` for
the entire read. Pass each complete item in wire order to
`frames.step(item, at_limit, mut recovery)`. This call charges the
payload against the same total as recovery candidates.

For a read with opening keys, start with
`ForwardFrames.with_sealing(capacity, move keys)`. The reader validates
the keys before consuming input. Call `frames.wipe()` on every exit.
It erases the caller keys, expanded recipient keys and resolved secrets.
Opening and unwrap work spend cryptographic credit across segments.
A `ReadStopped` ends the walk without a batch for that step. The caller
owns the plaintext returned in earlier batches.

- `step.links` reports the current and preceding link decisions.
  `step.payload` gives the position, stored check, payload state and
  first payload finding for a frame. Blood hashes compressed bytes
  as they pass, even when the stored size rules out a decode.
- Call `frames.with_verified` with a visitor for the current payload
  before advancing. It returns false for a non-frame, a refusal or
  damaged bytes. The visitor receives a verified empty payload too.
  A payload can verify on a broken link. Check the link separately.
- A direct reference pays the full decoded length before lookup.
  It uses only the verified bytes of an eligible earlier direct frame
  in this segment. The reader decides a pending source link before
  checking a reference that witnesses it. A new opener clears the
  store and leaves the read total intact.
- `step.commit` gives the observed root and both comparisons when
  the commit is eligible for checking. `frames.last_commit()` gives
  the last valid root in this segment. Its count includes the opener
  in the range and equals the committed frame count. A pending
  commit enters the committed prefix only if its witness heals it.
  `frames.uncommitted_tail()` reports the current tail finding.
- `step.arrivals.items` gives records and values in P7 delivery order.
  Each record carries the P2 kind, segment, position, index, status
  and open kinds. An empty list of open kinds means settled.
  An ordinary frame gives its identifier first. A pending link waits for
  its witness. Eligible keys wait for a layout decision across transparent
  frames, including a parity frame that heals the keys. A declared end
  adds no arrival for a frame still waiting.
- Terms carry their original ids and storage tags. The reader reserves
  the ids of a well-formed run even if its payload is refused. A value
  reference needs a preceding declaration with the same digest and
  length. Declarations survive an opener and the term dictionary resets.
  A later declaration leaves earlier unreadable terms unchanged.
- Rows retain their column ids and annotation counts, including held
  and dropped rows. Bindings and suppression entries use leaf preorder.
  Forward references take precedence over unreadable ids. A commit
  leaves earlier rows held after a broken link. The open kinds identify
  the effects that later items can change.
- Declarations carry the frame type or pack member kind. A pack
  contributes nothing until its entire directory and all bodies pass
  their grammar checks. A blob keeps its declaration when the unit
  digest fails. A verified unit carries its digest and bytes. An opened
  sealed pack uses the position of the outer frame. A depth refusal in
  the authenticated record or payload suppresses even the frame item.
- `step.arrivals.indexes` gives the R19 comparisons for each checked
  closing index. The head comparison covers both frame count and head.
  The root comparison uses the range before the index itself. A witness
  can release two comparisons, in item order. Remove the comparison
  from the prefix result if a later prohibition names its position.
- A checked closing index supplies each uncompared claim in P2 code order
  with status unverified. Structural indexes omit statistics and content
  digest. A later keys or sealed frame cannot retract a delivered claim.
- `step.arrivals.prohibitions` gives each new P8-28 finding once. The
  first keys or sealed frame identifies the canonical header and any
  earlier indexes. Each later index gets its finding at its own boundary.
  No claims arrive for an index whose link heals at the same boundary
  that prohibits it.
- If `step.arrivals.scan` names an offset, hold the batch and later
  arrivals until recovery decides that run. Release them in order if
  the scan accepts no opener. If it accepts one, discard the batch
  and later arrivals. Deliver `step.arrivals.displaced` when present.
  It gives the stored identifier of the frame whose witness the scan
  removed. Call `frames.resume(offset, ordinal)` at the accepted opener
  with the number of surviving earlier segments. This keeps the key
  and work state. Use `ForwardFrames.at_segment(offset, ordinal, capacity)`
  to start a separate walk at a known segment.

The caller still directs recovery and holds items until their scan
decides the order. These calls supply individual fields of the forward
result. They do not apply hostile marks or produce a full stream point.

### Collect a forward result

Use `ForwardRead.new(capacity)` for a walk without keys. Use
`ForwardRead.with_keys(capacity, keys)` to verify signatures and
`ForwardRead.with_sealing(capacity, keys, move input)` to supply opening
keys as well. Validation, opening and verification spend one cryptographic
budget. Call `walk.wipe()` before abandoning a walk with keys. Both
terminal calls erase opening material.

For cancellation, provide a `ReadSignal` and call `ForwardRead.start_cancellable`,
`walk.next_cancellable` and `walk.finish_cancellable`. The reader checks
the signal at logical boundaries and before debits, including verification
during recovery. A stop closes the walk and erases opening material.
Earlier deliveries stand. A partial chunk alone does not create an
observation point.

Use `walk.honour(limits)` before the first byte to apply hostile scope
marks after global admission. Forward access has no labelling or rebuild
step for a byte target to limit.

Call `walk.next(bytes, mut at)` until
`at` reaches the end of the supplied slice. Each call consumes through
one boundary and returns the new `FrameBatch`. A held boundary, an
unfinished item or a count refusal returns `None`. A depth refusal stops at the deciding byte. Keep any
arrival records and values the application needs.

Use `walk.visit` to inspect the current `ForwardResult`. A partial
item leaves the last boundary in force. Call `walk.finish()` to
declare the end and obtain the terminal result. If a request for
the next bytes fails, call `walk.fail_read(length)` with the
requested length. A failed read records the requested range and
preserves earlier framing findings. It rejects candidates in a pending
scan and performs no end scan. Use `walk.fail_read_cancellable(length)`
to keep the caller signal active while judging the received items.
The empty live prefix has no finding. Declaring the end of empty input
gives `empty_input`. Use `result.encode(mut bytes)` for the P7 record
with forward access. The digest fields stay absent. The caller owns
the accumulated frame and segment reports.

Call `select_profiles(profiles)` before the first byte to select stream
commit intervals or both interval and parity checks. The walk reports
`profile_not_checked` for other declared profiles.
It reads P3 and P4 frames, commits, closing indexes, offsets and
locators. It checks
declared order, references, unit digests and the changing commit tail.
A recipe or value declaration gives a `NotRun` rebuild state.
Each opener starts a new dictionary and checks lineage. Earlier
value declarations remain available.

A pending ordinary frame has a broken link and contributes no
arrivals. When its successor heals it, the reader updates the
identifier, integrity, fold and commit prefix before delivering
both frames in order. A torn or undelimitable successor leaves the
stored identifier in the result. A live resync decision delivers that
identifier once. Declaring the end adds no arrival. The original
payload charge stands. A change of
signed identifier costs another eligible verification. Repeated visits
reuse the result. Use `ForwardRead.traced` and `verification_work` to
observe the successful signature and input debits of a verification walk,
including those before a stop.

The reader checks the past digest of a placed resync item from a running
hash of the original prefix. The past limit spends no payload credit.
Parity checks compare the data and parity shards at arrival, report the
unprotected tail and perform no repair. The next ordinary item decides
a pending key layout. At the item limit a single key has no following
sealed frame and the reader reports its layout failure immediately.
A missing segment key gives one finding whose count
grows with each use. An earlier index prohibited by sealing loses its
claims in the result and keeps its earlier arrivals.

An undelimitable suffix grows with each input point until the
reader accepts a resync opener. A partial item can give a torn
tail only at a declared end. The reader scans its kept bytes
then and includes any recovered frames in the terminal result.
These frames add no arrivals to the last live listing. A refused
candidate charge ends the search and leaves the suffix visible.

A wire or link error, a work stop or `ForwardUnavailable` ends this
walk. Discard the failed walk. Earlier handovers remain valid.
The reader holds a failed item through the recovery decision.
A complete recovered prefix spends opening credit before signature
credit. Visits reuse that result while the successor is incomplete.
Discarding the recovered segment preserves its spent credit. A work
stop during replay or at declared end returns `ReadStopped`. An accepted opener replaces the failed
item and releases the recovered arrivals at the decision boundary.
A signature on a later ordinary frame keeps its ordinary position
across a broken link. Its coverage starts after the break.

Nested scans, held keys without a complete recovered opener,
a parity span that continues after an omitted payload,
some malformed key layouts and signatures outside the retained prefix
still require separate handling. Sealed member index checks and private
snapshot publication remain outside the typed collector.

### Resume a forward walk

For a links-only walk, charge each frame's `debit`, when present, to
`ForwardRecovery` before scanning its run. With `ForwardFrames` this
charge has already been made. Defer the charges of later held items
until the scan decides their order. Include
the preceding item in the scan unless it healed or the failing item
witnesses its healing. Use the next position for a damaged region or
an incomplete item.

- For a complete item that fails the framing test, call
  `start(previous, item, count, position)`. Feed the following bytes
  through `run.feed(slice, mut at)` until `run.ready()` or the declared
  end. Call `decide(move run, end)`. Discard an undecided scan on input
  failure.
- At a declared end, pass an incomplete suffix to
  `torn(previous, suffix, count, position)`. The suffix consumes no item.
- When framing becomes impossible, start
  `damaged(previous, suffix, count, position)` with the count before
  the region. Call `search(mut state, slice, mut at, end)` as bytes arrive.
  A refused charge ends the search. The region continues to the end.

A decision reports the accepted opener, any gap before it and the
first refused scan charge. On acceptance start
`ForwardWire.resume(capacity, decision)` and a fresh link check at the
opener offset. Feed `decision.replay` first, then the remaining input.
The opener counts once. Items held during the scan count again when
delimited on replay. These interfaces leave delivery and construction
of the complete P7 stream point to the caller.

### Read by range

Use `gts.read_by_range(length, move query, move capacity)` for a P7
sparse read. Supply a `gts.RangeSource` that returns the requested
bytes of one stable file or `.None` on failure. The reader observes
`gts.ReadSignal` once before LOCATE. Cancellation gives
`ReadStopped.Cancelled` without an answer. For a series of queries,
create `SparseRead.new(length, move capacity)` and call
`next(move query)` for each one. Cancellation ends that series.
Earlier answers remain usable.

```blood
let query = gts.RangeQuery {
    segment_end: bytes.len(), target: .Graph(.None), suppression: true,
}
let answer = provide { gts.RangeSource.Bytes(bytes) } {
    provide { gts.ReadSignal.Clear } {
        gts.read_by_range(bytes.len(), move query, gts.Capacity {})?
    }
}
```

Select the default graph with `.Graph(.None)`, an IRI graph with
`.Graph(.Some(text))` or a unit with `.Unit(digest)`. The digest is a
byte vector. Each item gives the position in the segment and either
a row whose ids index `answer.terms` or the unit bytes. A pack member
also gives its directory index. A term by reference carries its
digest and length. No value is rebuilt. Suppression gives each row a
visibility when the query requests it.

The reader checks the locator, index and offsets, requires an opener with a
registry version from 1 to 3 and verifies each fetched frame against its local
predecessor. A structural index needs version 3.
It checks direct dependencies of stored references once and follows
no second hop. A present `answer.reason` means unknown. The reader
withholds all items and terms on failure. After the opener passes,
`answer.scope` gives the header offset to use as the end of the
preceding segment. An empty answer establishes no absence. Use a
whole read to check the chain, signatures or sealed content.

Call `answer.encode(mut out)` for the seven fields of the P7 answer.
The values, ordered half-open byte ranges in `answer.ranges` and total
charge in `answer.charged` stay outside that encoding.

### Read a file

When the work budget permits, `gts.read` returns a `Report` even for damaged input. `gts.read_sound` fails with `Refused`
on the first finding above information in the implemented checks. A successful call cannot
establish authenticity, a complete graph fold or full conformance.

`ReadOptions` sets per-frame stored and decoded limits, read-wide item, decoded, formed,
rebuilt and labelled byte limits, a line limit for each fold and an optional input failure. Each read covers the whole supplied input.
The reader implements registry version 3 and reads segments of versions 1 and 2 with the values
that those versions assign. A value from a later version than its segment declares is malformed.
A segment that declares a version above 3 gives `UnsupportedRegistryVersion`, and P1 section 3.3
decides what happens to its unknown values. The writer declares version 3 only.

By default the reader ignores advisory marks. Set `ReadOptions.marks`
to `.Some(MarkLimits { ... })` to apply the eight P7 limits to applicable
hostile marks. Omitted limits allow the largest unsigned 64-bit value.
A scope mark can further restrict each frame, the scope totals for
decoding, forming and rebuilding, and the segment and file folds. The
read charges decoded bytes before applying the mark, so recovery sees
the same remaining capacity. A byte target moves by the displacement of
its resync item. It judges the file fold and the folds of segments with
overlapping frames. The frames keep their payload and fold states.

Whole reads default to no profile checks. Use `ProfileChecks.new()` and
`select(profile, n)` to request checks 1 through `n`. Set
`ReadOptions.profiles` to that selection. Distribution (1) supports
checks 1 through 5, evidence (2) supports checks 1 through 8 and
stream (3) supports checks 1 and 2. Bundle (4) supports checks 1 through 5.
Whole bundle reads process distinct verified blobs in breadth-first name
order through depth four. The seven shared allowances apply across the
entire tree. Use `report.encode_nested(mut out)` for the separate P7 list.
Use `bundle_read` with `BundleProgress` to identify a stopping child.
The cancellation provider receives the optional work stage and an entry
flag for each key schedule. A stop discards all pending reports.

Container (6) supports checks 1 through 17 on whole reads. Checks 15
through 17 use the resolved commit's run, including hidden content.
Blank nodes retain their source segment and label across the two folds.
The reader compares blob declarations separately from rebuild status.
An unresolved export leaves its history unchecked.

Evidence checks reuse the
signature results. The last readable evidence segment reports the
file-wide count of unauthenticated folded suppressions. An invalid
selection returns false and preserves the previous selection. A declared
profile without a selection gives `profile_not_checked`.
Use `profile_check_label(profile, n)` for the name of a check. Rollset
checks have numbers only.

Use `report.distribution()` before accepting a file as a distribution.
It returns `Verified`, `Inconclusive` or `Refuted` under PF-dist section 6
and changes nothing in the report. Select all five distribution checks
and read the whole file. The absence of a violation is `Inconclusive` until
every condition holds. The verdict covers neither the author nor the
bytes of an external blob. `compact` with profile 1 fails with
`NoDistribution` when a canonical frame exceeds 67108864 bytes.

Call `report.encode(mut out)` to append a P7 `read_result` for a whole
read. It records `second_only`, registry 3, the selected profile checks, the
caller's capacity including both initial credits, the original mark limits and the
canonical verification inputs. It omits opening inputs, delivered content
and repaired bytes. An unavailable canonical level or an unsupported
digest returns `ResultUnavailable` and leaves the buffer
unchanged. The encoded findings can still reveal sealed content.

### Inspect working pages and edit numeric images

Whole and forward reads check linked, verified state pages under P12-4. They check
the revision, release and definition pin, bank, coordinate and slot length.
They leave the slot opaque and exclude the page from the ordinary chain.
A transparent page produces no forward arrival. An executable with an
effective identifier produces only its frame arrival. Both readers check
the revision before checking the descriptor.

Use `inspect_executable` on the decoded descriptor payload. Pass `false`
for registry 3. The result gives the operation, asset names and pins,
entry point, runtime, ABI, parameters, field ranges, imports, effects and limits. The check accepts
unfamiliar runtime and import names. It checks parameter widths, list
sizes, set order and disjoint grants without resolving assets or running
guest code.

Use `GuestWord.eval` to evaluate one Wasm or Lua integer operation on
bit patterns. A missing result denotes a trap. Evaluate the remainder
separately even when the quotient traps. This interface does not load
a guest program or dispatch its instructions.

For the numeric guest interface, check authority and resolve the release
before calling `check_contract`. Supply independently required pins and
the digest and size of the available code. Check retries and the expected
generation before dispatch. Use `admit_numeric` to check an external
range against the declaration. Reads and writes require separate grants.
Use `numeric_read` and `numeric_write` on a staging copy. Each call checks
the whole numeric image. A bulk write checks every record before editing.

The Wasm interpreter supports one straight-line i32 function with one
handle, a bounded exported memory and direct calls to the four imports
used by the crate example. It accepts one two-byte input and requires one
two-byte output. Other program shapes can return `Unsupported`. Keep the
program and its grants within the admitted invocation. Call `compile_wasm`
or check a cached entry with `reuse_wasm` before `invoke_wasm`. Only the
successful result carries staged bytes. Publication is a separate step.

The Lua interpreter accepts one returned table with a single function,
local bindings, decimal integers, addition, floor division, remainder,
`byte`, `char` and the same four host calls. Use `numeric_program` to
select either interpreter by its descriptor and `NumericProgram.invoke`
to run it. Each Lua call has a fresh handle and string pool. Its meter
charges three instructions to form and return the entry table, then one
per compiled operation. It reserves 32 bytes for initialization, 16 for
the handle and 64 per operation for stack, local and string slots.

The two published crate programs return the same bytes and image for
44 plus 2 and for 44 plus 65491. Their common successful range ends there.
For 44 plus 65492 the Wasm store writes the low 16 bits, zero. The Lua
program passes 256 to `char` and traps before staging a write. Compare
their results only on the stated inputs.

Use a fresh `guest_meter` for each invocation. Revision 1 counts the
program length twice for work, once per pass. It reserves 512 bytes
plus 64 bytes per program byte for compiler storage. A cache hit costs the same. The runtime charges cumulative
logical allocations, instructions before dispatch, host calls before
service, output before copying and each distinct dirty byte once.
`charges` reports the five descriptor counters in order, followed by
compilation work and compiler storage. Each dirty byte costs eight bytes of storage for
its offset. Use `refusal` for the first refused resource and requested total. These logical charges do not
measure physical process memory.

Use `resolve_state(definition, assets)` to decode a P12 state definition
with the schema, layout and dictionaries that it pins. The assets are the
files of the release, each once. It checks every record, resolves the
fields in ID order and validates the initial image. Each object in that
image must name exactly one of the assets. A pin or an object without an
asset gives `Incomplete`. The caller binds the assets to an admitted
release first.

```blood
let state = gts.resolve_state(definition, assets)?
let pages = state.definition.pages
let digest = gts.read_state_bytes(image, pages, state.fields, 5, 0)?
gts.edit_state_number(mut image, pages, state.fields, 2, 0, .Some(46))?
gts.check_state_objects(image, state.fields, pins)?
```

`StateDefinition.decode` reads a definition alone. For an epoch after
zero, call `check_state_migration` with the migration record, the
preceding definition and the pins of that epoch from independent
evidence. It never follows an earlier migration.

Each `StateField` has a `StateKind`. Use `read_state_number` and
`edit_state_number` for numbers and enums. Use `read_state_bytes` and
`edit_state_bytes` for byte strings and for the digests of objects.
Supply the page lengths and the complete list of fields in ID order.
Use the low bits of a two's complement value at the field width for
signed values and bounds. Supply the sorted codes of an admitted enum
dictionary. An absent value clears its bits and its presence bit.
Every call validates the whole image. A refused edit leaves it unchanged.
An edit of an object does not resolve it. Call `check_state_objects` with
the pins that the release admits before you publish the image. A guest can
transfer numeric fields only.

An edit changes the supplied image in memory. It does not publish a
generation or establish the currency of a working file.

Use `publication_example` only with the two public P12 publication
requests. It returns the initial and updated working segments in order.
The observer checks the immutable prefix separately and compares the
complete files byte for byte. It checks both page banks, the selected
directory, the decision and the mutable byte counts. The private example
uses fixed public keys and salts and opens each protected slot to check
the plaintext. Never use those inputs to protect application data.

For a stable snapshot of a clear numeric segment, supply the independently
admitted release, definition, initial digest, page lengths and fields in
`ClearLayout`. Use `initialize_clear` to encode both banks or `recover_clear`
to check a revision 1 or 2 segment. Recovery verifies both decisions,
then checks the selected pages and the complete image. A damaged selected
page fails recovery even when the older decision verifies.

Use `submit_clear` for an authorized ordinary request. It routes a matching
retry through the recovery barrier. The lower-level `prepare_clear` returns
`RetryRequired` for that case. A fresh request produces a separate
revision 2 candidate. It reports mutable bytes and verifies the selection
by reading the candidate again. The host manages the immutable prefix,
request digest, authorization, locks, durability barriers, ordered writes
and recovery after an uncertain outcome. The in-memory candidate alone
cannot acknowledge a commit.

For a fresh request use `publish_clear` with `ClearStorage` under the
exclusive lock. Persist each listed payload, digest and identifier
range in order. Flush and return a fresh read of the locked segment.
The publisher compares the page readback before issuing the decision
write. A decision needs a second flush and verified recovery, even for
an unchanged image. A failed write, flush or verification returns
`Indeterminate` without an image. Withhold all outputs and effects.

For recovery after an uncertain clear publication, call `retry_clear`
under the exclusive lock with the original expected generation, invocation
ID and request digest. Provide `RetryStorage` to recheck authorization,
flush pending writes and reread the segment from storage in that order.
The result gives the committed generation, a conflict or an indeterminate
outcome with its diagnostic. A retry has no write or guest interface.

Before trusting a release, list each asset of the admitted view with its
pins in `StateAsset` and call `check_state_references` from the root
asset. It returns the number of references followed. A cycle fails with
`Invalid` and an absent asset with `Incomplete`. A path of more than 32
references, a record with more than 1024 references, more than 1024
observations or a record type over 1 MiB fails with `Capacity`. A page
layout over 4096 pages or 65536 bytes per page also fails with `Capacity`.

`FrozenSource.manifest` encodes a frozen image without a graph or projection.
Use `StateHead.freshness` with an independently admitted head. The observer
rebuilds the signed crate example with public test material and checks
the image, scope, direct signature, grant and freshness separately.

### Check a wire position

Use `gts.cbor.Walker.new().reaches(bytes, hint)` to test an offset
against the walk from byte zero without recovery. A complete item
embedded in a byte string cannot establish a boundary. The walk stops
at a torn item, bad framing or a depth refusal.

`gts.cbor.read_integer(bytes, mut at)` reads a shortest-form integer
and returns the major type and unsigned argument in a `Head`.
For a negative integer the value is minus one minus the argument.
`gts.cbor.read_enum(bytes, mut at, last)` accepts consecutive unsigned
codes from one through `last`. Both calls report a `Violation` on error.

### Use the delivered fold

`Report.content` holds the ordered file fold. A failed read, an item
or depth stop, or an unsupported fold leaves it absent. A labelling
refusal still delivers the fold. This content stays outside the
encoded report.

- `terms` gives each term its zero-based place. A typed literal names its
  datatype by place. A language literal carries its language and optional
  direction. A `Value` indexes `Report.values`. A triple refers to three
  earlier terms, so a caller can traverse nested triples by id.
- A blank node carries its source identifier `E([ordinal, label])` and
  its final position when labelling succeeds. The order uses the final
  positions even when a held row leaves the digest absent. After a
  labelling refusal it uses the source identifiers bytewise.
- `lines` lists quads, reifier bindings, counted annotations and empty
  graphs in that order. `visible_lines` indexes the surviving lines.
  `visible_named_graphs` starts with the default graph, then lists
  the places of the visible graph names.
- `bindings` and `suppression` contain the ordered records, including
  unnamed pairs. Each record carries its kind, leaf slots in preorder,
  optional target and deterministic encoding with the delivered term
  ids. `visible_bindings` indexes the bindings that survive suppression.

`Report.iri_graph` gives the accepted IRI rows in P3 order. The list of names
contains only used IRIs, sorted by text. Equal quads collapse, annotation
counts add and a graph with statements loses its empty declaration. If the
count overflows, the reader reports a width refusal after weight admission
and delivers the largest unsigned 64-bit count. A held row leaves the other
rows available and withholds the digest. A stopped read or a contribution
outside the supported fold leaves the graph absent. A fold using blank nodes, literals,
triples, bindings or suppression records also leaves this IRI result absent, even
when the reader computes its digest.

`Report.visible_content` gives the visible RDF line count, binding count and
blob names after applying the suppression record to the file fold. Its
`iri_graph` lists the visible rows when every visible line uses only IRIs.
An entry can match a hidden item. Hiding the last line of a named graph
never recreates an empty graph. The reader keeps hidden declarations in
`Report.blobs` and all records in the digest.

`Report.values` lists each readable VALUES pair once, including literals that
no row uses. Each pair contains the typed value, generated lexical form and
datatype. The order follows the canonical dictionary even after a labelling
refusal. A read that stops before the file fold leaves the list absent.
`TypedValue.Int` holds a CBOR sign and argument so both endpoints of the
integer range fit. With the negative flag set, an argument of `0` represents
`-1` and `18446744073709551615` represents `-18446744073709551616`.

`Report.blobs` lists distinct blob names, minimum declared lengths, media types and availability.
`FrameReport.verified` supplies complete bytes by declaration, including the directory index
for pack members. A failed unit or rebuild supplies no bytes. A missing dependency leaves the
declaration in the blob set. `FrameReport.rebuilds` records every charged declaration, including
refusals. An external declaration alone supplies no bytes. When the source fails or the
reader stops at the item or wire depth limit, the blob set is absent and no verified
content is delivered. The frame results retain the outcomes of checks already performed.

### Prove an identifier or a prefix

Pass the opener identifier followed by the effective ordinary identifiers
in order to `gts.proof_root(ids)`. Each `ProofRoot` carries a digest and
a leaf count. `SegmentReport.commit_roots` lists the roots of valid commits
in item order. A commit covers the leaves before itself.

| Produce deterministic bytes | Verify a supplied proof |
|---|---|
| `gts.inclusion_proof(ids, index)` | `gts.verify_inclusion(root, id, proof)` |
| `gts.consistency_proof(ids, old_count)` | `gts.verify_consistency(old_root, root, proof)` |
| `gts.range_proof(ids, first, end)` | `gts.verify_range(root, ids[first..end], proof)` |

The opener has index zero. Use a nonempty sequence, a nonempty prefix
and a nonempty half-open range. The prover refuses invalid bounds with
`ProofRefusal.InvalidInterval`. Verification returns one P2 finding
with its reason. The verifier checks the complete encoding, order,
counts and path length before hashing. A proof alone authenticates
no frame and establishes no payload integrity.

Use `source.file_source()` on a whole observation to save the ordinary
counts and heads for a later extension check. A broken or detached
ordinary frame prevents retention. Call `saved.prove_file(later)` to
produce the file proof or `saved.verify_file(later, proof)` to verify
one. The first valid commit covering each old head supplies its root.
Only the last source segment may grow. Extra target segments are outside
the proof. A stopped read cannot supply evidence.

Use `source.verify_file(later, proof)` directly to check a proof against
a damaged source. This checks the proof shape, ordinals, heads and
commit selection before reporting a broken source. The operation
keeps no reusable source heads.

### Select a graph state

`gts.graph_state(bytes, options, name)` takes the 32-byte effective
identifier of a commit. `graph_state_with_sealing` also takes verification
and opening keys before the name. Both run a whole read and return the
first occurrence that names a state for that read. `Missing` means no
commit has the identifier. `Unavailable` means every such occurrence
failed a P3 state condition. A stopped source read gives `NoFold`.
A contribution the engine cannot resolve gives `UnsupportedFold`.
Neither a failed selection nor a work budget stop gives a partial state.

`Found` contains the fold of the selected run through the commit.
A resync or absent lineage starts a new run. Checked lineage extends
the previous run. Earlier segments retain their file ordinals and
a foreign pair can resolve only within this prefix. The state has
no content digest. Its blank nodes use source order and have no final
positions. The result includes visibility, ordered values, blob entries
and verified declarations with their original segment and item positions.

### Read a native snapshot

Use `gts.discover_close` with an immutable `RangeSource` and a
`SnapshotWork` budget. Select the default manifest or follow the
catalog with `select_manifest`. An independently supplied pin and
absolute extent can also start a read through `gts.pinned_manifest`.

`SnapshotManifest.scan` takes a prefix in the requested permutation
and returns SPOG tuples in that order. Check `missing` before using
an empty result as evidence of absence. `lookup_term` and `resolve_term`
map between encoded snapshot terms and local ranks. `graph_count`
distinguishes an explicitly empty graph from an absent graph.

Use `gts.snapshot_projection` on a selected graph state and pass
the result to `SnapshotManifest.certify` to compare the digest,
dictionary, inventory and every advertised order. This check covers
a single native layout without descriptors. Core scans can read
a manifest with a descriptor catalog without fetching that catalog.
They establish neither authority nor freshness. The caller must
supply a trusted binding and keep the representation fixed.

Descriptors can speed a query without changing its result. Build one
`DescriptorAssertion` from what the catalog located and one from the
claim, and call `attests`. The claim must name the same source state,
variant, audience, dataset, manifest, kind, revision, coverage and payload.
Pass the answer as `trusted` in the `DescriptorOffer`. `decide_descriptors`
then uses the descriptor to prune, or keeps the core rows and reports
`unverified`.

### Verify a certified archive

`gts.verify_archive` checks the P11 carriers of one archive and purpose.
Every trusted input comes from the caller in an `ArchivePolicy`, and none
comes from the file.

- `grants` lists the admitted certificates. An `ArchiveGrant` holds the exact
  leaf, its direct issuer and a role: `1` for ML-DSA, `2` for SLH-DSA and `3`
  for the timestamp authority. Give `sequences`, `times` or both. A grant
  without an interval makes the policy invalid.
- `allowed` lists object identifiers. It must name every issuer key,
  certificate signature, list signature, timestamp key and digest in use.
- `external` holds the revocation lists for policy 1. Policy 2 carries its own.
- `now`, `max_age`, `timestamp_policy` and the work limits complete the policy.
  Set `checkpoint` to the last head that you accepted.

Leaves can have different issuers. Each issuer needs exactly one list that
is current at the evaluation time. A second list from the same issuer makes
its status ambiguous, and the result is `Untrusted`.

| Key | Certificates and revocation lists | Timestamps |
|---|---|---|
| RSA | `RSASSA-PKCS1-v1_5` with SHA-256, SHA-384 or SHA-512 | The same three digests |
| ML-DSA-87 | Pure signature | SHA-512 or `SHAKE256` |
| SLH-DSA-SHA2-256s | Pure signature | SHA-512 |

Accept the file only for `Certified`. For every other status, `chain` still
holds the carriers that passed, unless a later revocation withdrew them.
`hashes` and `signers` give the outcome of each digest and signer of the last
carrier that was read. `algorithms` reports each algorithm that the accepted
chain relied on, by purpose.

RSA keys need 2048 to 8192 bits and the exponent 65537. A timestamp can carry
fractions of a second, an accuracy, an ordering flag, a nonce, the name of the
authority and extensions that are not critical.

### Check local recipient visibility

`gts.recipient_visibility` takes an authorized source selection, its
SHA-256 pin and the keys for that principal. Keep the returned state
inside the authorized context. Pass current authorization and the full
`RecipientScope` to `visit_current` for each use. A mismatch invalidates
the admission, including when the caller later restores the old scope.

`gts.visit_private_snapshot` reads a local publication against its
transport pin with a `ReadSignal` provider. The visitor receives the
segment report and the opened snapshot blocks for layout and authority
checks. The reader clears its copies of the blocks on return. The visitor
must keep any derived values within the authorized context.

The recipient corpus observer checks the inline publication with a
single visible quad and an empty named graph. It rebuilds the projected
digest and six native families, compares the bootstrap and root references,
and verifies the nested composite signature and derivation statement
before returning a count. It repeats the query over ranges and requires
four for the cold read and three for the read with an admitted setup.
This check does not cover arbitrary paged layouts.

`gts.PrivateBootstrap.parse` checks the private bootstrap before any
request. `gts.PrivateRead.cold` verifies the `keys` frame and the first
sealed frame through a `RangeSource`. `delegated` then opens the root, the
authority block and the manifest under the segment key and compares the
root with the caller's `PrivateSelection`. The caller verifies the authority
statement and the layout, and calls `wipe` on the blocks. Retain the result
of `setup` to skip the setup ranges through `reuse`. It accepts only the same
access, representation, key table and references, and it requires current
authorization.

### Inspect a canonical claim

`SegmentReport.canonical_result` gives separate structure, labelling and
storage levels. A source failure takes precedence over a capacity refusal.
A stopped wire read leaves all three levels unchecked on a claimed segment.
A refused rebuild prevents structural verification. Only a refused value
rebuild also prevents labelling. Without the reference encoder, storage
reports `EncoderNotHeld` when no earlier rule applies. With a P7 §4.4
`ReferenceEncoder` layer, call `Report.check_storage` on the same input
to compare the stored forms, parity and closing items. Storage differences
leave the structure and labelling checks unchanged. Call
`CompactionResult.reference_storage` on plain compaction output to encode
its payloads and regenerate the parity frames, offsets and locator.

The labelling level checks whether the stored labels name a permutation
that preserves the entire segment fold. This includes nested triples,
annotation counts, bindings and suppression entries. It also compares the
last usable full index's digest. The reader retains the positions, digest
and exact charge of the segment's own labelling run. It charges the same
amount at stage 6 after signature verification, before checking the labels.

The structure level rebuilds both pack regions, external declarations,
the dictionary, all four row kinds, bindings, suppression and the commit
from the segment's own fold. It uses the stored labels for blank nodes
and verified bytes for present blobs. The dictionary includes nested
triple components and terms used only by records. The fold's typed
values and the P7 thresholds determine each literal's storage form.
The reader compares frame identifiers, checks the full index and
locates parity from the actual stored lengths. A damaged parity payload does not change this
judgement. A missing or misplaced parity frame does. A counted frame
failure limits the comparison to that frame and earlier item kinds.

An incomplete fold or an overflowing annotation count can leave the
comparison `Unavailable`.
This state has no wire encoding. When all levels are available,
`first_difference()` names the first violation. The finding belongs to the frame at that position
or to the segment when the position names no frame. It leaves the fold
unchanged.

### Sign an ordinary frame

Use a dedicated `SigningKey` for the P6 composite. Generate one with
`SigningKey.generate()` or import a 64-byte buffer with
`SigningKey.from_seeds(mut seeds)`. Import clears the buffer.
The first 32 bytes are the ML-DSA-65 seed and the rest are the
Ed25519 seed. Generate both fresh for this key and never reuse
either for any other key. The key has one owner and requires
`defer key.wipe()`. Its `held_key()` returns the public key and id.

```blood
let key = gts.SigningKey.generate()?
defer key.wipe()
let held = key.held_key()
let w = gts.Writer.new()
let _ = w.blob(b"payload", .None)
let _ = w.commit()
w.sign_last(key)?
let bytes = w.finish()
let keys = gts.VerificationKeys { trusted_keys: [held.key_id], held_keys: [held] }
let report = gts.read_with_keys(bytes, gts.ReadOptions {}, keys)?
assert report.end == .AtAuthenticatedCommit
```

Supply a cryptographic `std.sys.Random` service for key generation
and default signing. The default hedged mode draws 32 fresh bytes
for every signature. A failed draw propagates `std.os.Errno`. A short
or oversized draw gives `SignRefusal.IncompleteDraw`. To select
reproducible signing explicitly use `writer.sign_last_deterministic(key)`.

Both methods sign the most recent ordinary frame in the writer.
They verify each new signature with the public key before inserting
it in encoded order. A missing frame, duplicate signer, exhaustion
of the mask counter or failed self-check gives `SignRefusal`.
Failures leave the frame unchanged. Finish with parity or an index
after signing to cover the completed items.

For a separate signature record use `key.sign(header, frame)` or
`key.sign_deterministic(header, frame)`. Supply the opener identifier
and effective identifier of a frame that permits signatures. The
returned `FrameSignature` carries the id and the 3373-byte value.
Neither call changes a file.

### Verify ordinary signatures

`gts.read_with_keys(bytes, options, keys)` takes a `VerificationKeys` value.
For each `HeldKey` supply the claimed `key_id`, `algorithm` and `public_key`.
Use `gts.verification_key_id(2, public_key)` to compute the identifier of a
composite key. The public key consists of the 1952 bytes of the ML-DSA-65
public key followed by the 32 bytes of the Ed25519 public key. Supply the
identifiers trusted by the application separately in `trusted_keys`.
`Report.verification_keys` contains both lists in canonical order without
duplicates. `gts.read` uses empty lists.

`Capacity.cryptographic_units` defaults to the largest unsigned 64-bit
value. The reader charges the raw caller lists before ordering, the
distinct held keys before hashing, and each eligible signature before
verification. A failed debit returns only `ReadStopped.KeyInputValidation`
or `ReadStopped.SignatureVerification`. The stop encodes the resource and
stage of P7 §2.2.

`FrameReport.signatures` preserves record order. Each result gives the
status, the half-open interval of ordinary positions it covers and whether
it authenticates. A held key can give a valid signature without trust.
A trusted key alone cannot verify one. The reader checks the Ed25519
component first, then ML-DSA-65. Its Ed25519 check follows P6 §4.1,
including the reduced challenge for a mixed-order public key.

`FrameReport.authenticated` includes authentication through a later valid
commit's root across a chain break. A broken frame remains unauthenticated.
`SegmentReport.authenticated_frames` counts authenticated ordinary frames
other than the two closing index types. `SegmentReport.authenticity`
summarizes the counted frames. Authentication of an identifier alone
says nothing about damage to the stored payload.

### Read with opening keys

`gts.read_with_sealing(bytes, options, verification, input)` takes the
P6 verifier inputs and a `SealingInput` with two lists in caller order.

- In `segment_keys`, each `SegmentKey` pairs a 32-byte `key_id` with
  a 32-byte `segment_key`.
- In `recipient_keys`, each `RecipientKey` gives suite 1, a
  `recipient_key_id` and a 32-byte X-Wing `seed`. Derive the public key
  with `gts.recipient_public_key(seed)` and the identifier with
  `gts.recipient_key_id(public_key)`.

The reader charges each complete list before checking it. It refuses a
duplicate identifier or a recipient identifier inconsistent with its seed
before reading any bytes. `SealingInputRefused` carries the reason and the
zero-based index of the first invalid entry in its list. Call `input.wipe()`
after use to erase the keys and seeds in those lists.

The first eligible opening under each key entry triggers all applicable
recipient trials in entry order. A failed unwrap leaves the other trials
available. If any successful candidates disagree, including a direct key,
the reader reports `KeyConflict` and opens no frame under that entry.
A failed debit returns `ReadStopped.RecipientUnwrap` or
`ReadStopped.FrameOpening` without a report.

The reader checks the ciphertext, authenticates it and checks the full
synthetic value before interpreting any plaintext. It limits failed
openings to 1024 per key across the read, including uses under different
identifiers. Clear and opened dictionaries reserve ids in item order.
An unopened dictionary reserves none. Opened packs supply units and
declarations to the same rebuild pass as clear packs. A clear declaration
that names a unit held only in an opened pack gets one `SealScopeViolated`
finding on its frame. This leaves the fold unchanged.

Keep the entire report private to parties entitled to the plaintext.
The report omits the opening keys. Rebuilt bytes, graph content and
findings on clear frames can all reveal sealed content.

### Bind a read to its bytes

`gts.observe_forward(input, capacity, profiles, keys, end)` binds a stream
point to its input length and digest. Use `accept(candidate, policy, checkpoint)`
with an independently issued checkpoint. A live point returns
`input_not_complete` with all six dimensions unevaluated. Use
`into_report()` to consume the observation and keep its forward result.

`gts.observe(bytes, capacity)` computes one whole read, its byte count and
the BLAKE3 digest of the exact input. Use `gts.observe_with_keys(bytes, capacity, keys)`
to include signature verification. Use `gts.observe_with_sealing(bytes, capacity, keys, input)`
to include verification and opening keys. With a `ReadSignal` provider,
`gts.observe_with_marks(bytes, capacity, marks, keys, input)` also accepts
the reader's optional mark limits. Use `length()` and `digest()` for
those values. `check_binding(candidate)` checks the length, digest and segment
ranges. A stopped read fails with `InputNotComplete`. A different input of
the same length fails with `ObservationNotBound`. Both refusals encode
every acceptance dimension as unevaluated. A successful binding alone
establishes no trust or policy decision. `into_report()` consumes the
observation and returns the read result.

### Select rows by segment summary

`SegmentReport.summaries` lists the admitted summaries in item order.
The reader checks each range and membership claim independently against
the original rows, before suppression or duplicate removal. It compares
predicates by identity and checks the object's own inline storage form.
A reference to a value, even inside a triple, leaves membership unverified.
A contradiction gives an `IndexClaimFailed` finding and leaves the rows
unchanged.

Call `observation.select_summary(object_digest, segment, position, query)`
with the digest of the current immutable object, the segment ordinal and
the summary's item position. Keep the original trust inputs and limits.
Use `SummaryTest.Range` with a predicate IRI and inclusive endpoints of
one kind, or `SummaryTest.Member` with a top-level `SummaryTerm`. A blank
node needs its segment ordinal. A triple tests only the triple itself.

`SummarySelection.encode` writes the P7 selection record. Scan everything
on `Unknown`. A `Possible` result keeps the entire interval. Only `Exclude`
permits skipping its row frames. It requires a verified negative test,
an attested law and one authenticated signature over the whole prefix
through the summary. Scan uncovered rows independently.

### Select and scan unit occurrences

`SegmentReport.unit_indexes` lists the admitted P5 filters in target order.
A verified comparison uses the named occurrence's decoded bytes. An
unavailable source leaves the claim unverified. A proved contradiction
adds `IndexClaimFailed` with reason `StringIndex`. A different occurrence
of the same name cannot supply the comparison.

Call `observation.unit_evidence(audience)` to retain the filters and
signature results of a whole read. The caller assigns a 32-byte identifier
to the authorized audience under the current trust and capacity settings.
Change it when any of those inputs change. Compute
`gts.selection_scope(bytes, audience)` once for the current immutable
object. Recompute the scope after any change to the bytes, including a
change to storage or signatures.

Use `evidence.with_unit(scope, segment, position, member, visit)`
to visit the verified clear bytes of one occurrence. The position
counts ordinary frames from zero. Supply a member index for a pack.
A missing unit, wrong member or stale scope gives false without
calling the visitor.

`evidence.select(scope, request, literal)` takes a `UnitRequest` with the
segment ordinal, target and probe limit. It reads no unit bodies. The
result is `Unknown`, `Possible` or `Exclude`. Only a negative filter test
with a verified comparison, an attested law and a single authenticated
signature over the entire prefix can exclude an occurrence. A positive
test still needs an exact scan. Short literals, stale evidence and
insufficient probe limits yield `Unknown` without an index identifier.

`evidence.select_collection(scope, requests, literal, output_bytes)`
preserves order and repetition. The byte limit counts the encodings of
the individual results alone. A refusal supplies no partial list.
Both selection types have an `encode` method.

Use `evidence.scan(scope, units, literal)` for an exact search. Supply
`StreamUnit` entries in authorized logical order, including excluded units
when a match can cross a boundary. Pack adjacency alone never implies a
join. The result lists overlapping byte offsets across the concatenation.
Check `complete` before relying on an absence. A gap interrupts matching
and preserves the offsets of later units. Call
`evidence.into_observation()` to recover the whole observation.

### Select source occurrences

`SegmentReport.source_indexes` gives each admitted index, its interval,
family and verification result. The reader compares every posting with
the original source records. A proved omission or extra posting gives
`IndexClaimFailed` with reason `SourceIndex`, even if a different record
is unavailable. A sealed or unknown frame in the prefix leaves the
comparison unverified.

Use the same `UnitEvidence` and `SelectionScope` as for unit filters.
Call `evidence.select_source(scope, request)` with a `SourceRequest`
naming the segment and the index's item position. Set `byte_limit`
for the entire decoded index payload and `location_limit` for the
number of distinct results. Exact fits succeed. Lookup reads no source
bodies and repeats no signature checks.

Choose the `SourceTest` in `query`. For a typed range provide inclusive
endpoints of one kind. Octet endpoints must be equal. For other tests
list `SourceTerm` definitions in dependency order under `terms`.
Use `Local` for a segment id or supply an external IRI, blank, literal
or triple. Each triple component indexes an earlier definition.
List the definition indexes in `slots` in P5 tuple order. For example,
an outgoing edge in the default graph has predicate and subject slots.
Prepend the graph slot for a named graph. For suppression put a named
graph last.

`SourceSelection.encode` writes the P7 record. A missing binding, a
failed comparison or an exceeded limit returns `Scan` without partial
results. `Order` permits prioritization only. `Restrict` requires an
attested law and one authenticated signature over the entire prefix.
Both lists include residual occurrences and use ordinary position
then record ordinal. Check the actual records for every match and
scan all uncovered intervals.

### Judge a whole observation

Call `observation.accept(candidate, policy, checkpoint)` before consuming
the observation. Supply a `SecurePolicy` with a nonempty, strictly increasing
list of `required_key_ids`. The version 1 policy supports algorithm list
`[2]`. Provide the 32-byte checkpoint from an independent authority.

The `SecureAcceptance` result contains the decision, all six dimensions
and every applicable finding. Its `encode` method writes the entire P7 §8
record. A refusal leaves every dimension unevaluated. A rejection retains
the separate results for integrity, cryptographic validity, deployment trust,
visibility, sealed content and checkpoint agreement.

Each required key must cover every committed counted position of every
segment. The reader tests the union of valid intervals and the union of
trusted intervals separately. A signed commit can authenticate identifiers
across a break without extending its own signature interval across that
break. Both closing index types take an ordinary position but add no
required position. The policy judges the observation's exact bytes,
including signatures. A co-signature change requires a new checkpoint.

## Coverage

| Part | Implemented scope |
|---|---|
| P1 and P2 | CBOR, framing, links, storage checks, direct references, decoded depth, scan recovery, marked appends and registry findings |
| P3 | Term blocks, ID reservation, front coding, typed value reading and writing, value references, row checks, IRI graph reading and writing, binding and suppression resolution, hiding, fold size |
| P4 | Gear table, cuts, plain pack and unit writing, unit verification, recipe and value rebuilds, blob set |
| P5 | Commit counts and roots, committed prefixes, inclusion, consistency, range and file proofs, tail findings, parity writing, placement, shard checks, repair, unprotected tails, closing indexes, segment summaries, substring filters and all six source index families |
| P6 | Hedged and deterministic composite signing, co-signing, verification of both components, coverage, trust and frame authentication |
| P7 | Sparse graph and unit queries, whole-input report and ordered content, hostile mark limits, exact-byte binding, whole-observation checkpoint policy, canonical checks and compaction, visibility, omitted items and file end |
| P8 | Direct keys, X-Wing recipient wrapping and unwrapping, single-key segment writing, inner frames, encrypted member indexes and seal scope |
| P9 | Conversion of deterministic first-generation graph sources, metadata, blob declarations, suppression, index checks and sidecar proof verification |
| P10 | Paged snapshot writing and reading, catalogs, descriptors, query evidence, release history and range admission |
| P11 | Certification carriers, both policies, trusted time, revocation and archival renewal |
| P12 | State definitions with numeric, byte string and object fields, working state pages, recovery, publication, retry, handoff, executable descriptors and metered numeric guests |
| Profiles | Bundle, container, dist, files and stream checks, their writers, and safe extraction in a separate package |

The reader checks the size of each segment fold and the file fold before
labelling. It counts rows, entries, blob declarations, typed values and nested
triple candidates before union. This includes components that name a triple
reserved later in the same segment. A size refusal spends no labelled bytes.

The reader computes the L1 digest for empty folds and combinations of quads,
reifier bindings, annotations, empty graphs, blob declarations and records.
The digest supports IRIs, blank nodes, typed literals in all
storage forms and language literals with either direction or none. A rebuilt
lexical form and its inline spelling denote the same literal. Typed values
also contribute one record per distinct pair. A literal stored only as
text contributes no pair. The reader includes accepted bindings and
suppression entries in the digest even when their targets are unresolved.

Use `label_lines` to exercise L1 directly on a sequence of `L1Line`
values. Each term is a preorder list of `L1Atom` values. A triple takes
three children. A direction is absent or carries the L1 tag `0x30` or
`0x31`. Blank identifiers and constants are byte strings. The input
check compares graph names and repeated lines before masking. The
result lists the sources in position order with their component,
local position and copy index. The walk limit and work credit are
independent. This interface accepts in-memory sequences and counts
that fit in unsigned 64-bit fields.

`matches_relabelling` checks a bijection, the sorted lines it produces
and their digest. Use `compare_labelling` to verify canonical order by
recomputation. A limit refusal leaves that comparison undecided. A
failed work debit stops the operation without a verdict.

The reader stores a triple by the ids of its components. When a triple
appears inside another triple, the labelled set gives it one term node and
one record, even if several terms share it. The reader computes node
identifiers after weight admission, starting at the innermost terms. A
triple used directly in a row or record keeps its three components, with
any nested object replaced by its node. The index counts neither term
nodes nor their records.

For a binding or suppression entry that names a blank node by frame and
label, the file fold uses the first other readable segment that holds
the frame. A linked or healed ordinary frame qualifies. When that segment
lacks the label, the pair stays unnamed. In the segment fold every such
pair stays unnamed. A triple leaf whose components all resolve shares
its identity with the same triple in the dictionary. Other triple leaves
keep their unnamed slots and all their named components in the record.

For blank nodes the reader separates connected components and refines each
one independently. It fixes singleton cells in colour order. Each remaining
component inherits the parent partitions restricted to its nodes and lines.
When no singleton remains, the reader branches on the first cell and chooses
the least certificate. If every member is a twin of the first, one child
suffices. The reader uses path positions in certificates and final positions
in the line digest. It orders top components by certificate identity.
Unused ordinary dictionary terms contribute no lines. The byte limit charges
each distinct line and record in the segment folds and then in the file fold.
A refusal leaves the graph and blob set available. `ContentDigest.Unsupported`
marks a fold that still needs graph or value resolution and later folds whose
remaining byte allowance depends on that work.

`Capacity.labelling_units` sets the L1 work credit. It defaults to the
largest unsigned 64-bit value. The segment folds in file order and then
the file fold share that credit. A size or weight refusal skips the
labelling run. An empty fold costs zero. Ground lines pay for the same
final sort as lines with blank nodes. Each nonempty component pays for
the search-free pass and the walk, including refinement, fixing, twin
tests, certificate comparisons and checks of maps between equal children.
Source ranks and component identities break ties.

The `labelling_units` of a mark limits the L1 §8.3 walk separately for
each affected fold. The walk refuses at the first charge above both
the limit and the input's allowance. A guaranteed input always fits
the allowance. A refusal leaves the fold available with an absent digest
and a `RefusalLimit` finding. Read `labelling_limit` on the segment or
file report for the source, node count, charged units and first failures.
On success `LabellingStatistics.limited_units` gives the completed walk's
total. The search-free pass consumes work credit only.

Read `Report.labelling` for the file and `SegmentReport.labelling` for
each segment's own fold. Each successful labelling produces a typed
`LabellingStatistics` record, even when a held row makes the content
digest absent. An empty or ground fold has zero top components and
satisfies the guarantee. A refused or unavailable labelling has no record.
The records stay out of the encoded P7 result and the P5 indexes.

The records count the lowered set, including term nodes and their records.
Components follow L1 identity order. The four unit counts measure start,
refinement, fixing and entry formation on the chosen path. They exclude
discarded branches and comparisons. The allowance and the work credit
have separate meanings. A nonempty `broken_by` lists every first failure
of the search-free pass. The corresponding `diagnostic` entries include
the source identifiers of the component and target cell. A later search
can still complete the labelling.

A failed debit returns `ReadStopped.OwnFoldLabelling` at stage 3 or
`ReadStopped.FileLabelling` at stage 4. It returns no report, delivered
content or observation. A failed canonical debit returns
`ReadStopped.CanonicalLabelling` at stage 6. Search can be expensive
on symmetric graphs.

### Cancel a whole read

Use `read_cancellable`, `observe_cancellable`, `compact_cancellable` or
`graph_state_cancellable` with the arguments of the corresponding
`_with_sealing` call. Pass empty key lists when reading without keys.
Provide a `ReadSignal` that returns promptly. The ordinary entry points
use `ReadSignal.Clear`.

```blood
let flag = Shared.new_atomic(false)
defer flag.release_atomic()
provide { gts.ReadSignal.Flag(flag.share()) } {
    let report = gts.read_cancellable(bytes, gts.ReadOptions {},
        gts.VerificationKeys {}, gts.SealingInput {})?
}
```

Give the controlling task another share of the flag. To cancel, set it with
`flag.with { value => value.store(true, .Release) }` and leave it set for
the rest of the call. Release each share after use. The reader checks
the signal at stage boundaries and before work debits. A signal at a
failed debit takes precedence over the budget stop. The only result is
`ReadStopped.Cancelled`, encoded as `81 02`. No partial content, observation
or output file accompanies it.

### Whole-read findings

Use `FindingCode.label()` and `Reason.label()` for registry spellings.
`FindingCode.severity()` returns the P2 or P8 severity. A sound read
accepts only findings whose severity is `Information`.

An unknown signature algorithm under a foreign declaration takes precedence
over a missing key. The findings follow the order of P7 §1.4. A valid commit
at the end of content gives `AtAuthenticatedCommit` when it carries an
authenticating signature and `AtValidCommit` otherwise. Visibility counts
folded suppression frames that lack authentication, including opened inner frames.
Each sealed frame that fails to fold counts as unopened.
Even under an unreadable opener, the reader counts typed suppression and sealed envelopes
for visibility. A damaged region counts toward `left_out` only when reading resumes.
A torn tail always counts.

The reader checks binding referents across the file. It reports a missing
referent at its first binding. A frame referent can name a broken ordinary
frame. A state referent needs an eligible commit in a readable run. An
absent lineage or a resync starts a new run. An opaque ordinary frame,
a broken link or an unreadable term with a refused value candidate can
make a state unavailable. The reader distinguishes that case from a
missing commit.

Use `convert_graph` for an immutable first-generation source and a whole-read
capacity. Conversion returns the canonical file and proof together, a source
stop or `Interrupted(ReadStopped)`. Use `convert_graph_cancellable`
with a `ReadSignal` to observe cancellation during conversion. The
initial labelling and the final read use stage 7. Compaction uses
stage 8. All five runs spend one labelling credit. Cancellation at
a debit takes precedence over a budget stop. Neither interruption
returns a file or a proof. Use `check_conversion` on the three supplied byte
strings to obtain the first failing P9 §7.2 check, or zero on agreement.
Both operations require definite source items and deterministic text keys
in the envelopes. After reversing a transform chain the converter takes
inline blob data as raw octets. It requires every other decoded payload
to contain one CBOR item and checks that item under the same rules as a
direct payload.
Unsupported shapes can raise `OutsideSourceView`. Conversion does not
establish the full S1 reader contract or independently compare all source
and result visibility decisions. The reader claims `second_only` and
refuses first-generation files with `UnsupportedGeneration` by default.

Call `ForwardRead.include_first()` before supplying input to exercise P9
delegation. After dispatch the reader folds each complete S1 item and
retains the current header for its codec dictionary. It returns the S1
result at the end of input. The item buffer can grow to the largest
individual item and the returned fold and diagnostics grow with their
contents. This path makes no fixed memory guarantee.

`read_first` and forward delegation preserve per-segment metadata and
expose its shallow file merge, including later fields for the same blob.
An unknown codec gives `UnknownCodec`. An encryption stage without an
opening key gives `MissingKey`. The segment's opaque nodes retain the
frame offset, available identifier, type, reason, signature status and
the original CBOR of the public envelope and recipients. Treat fields
of a damaged frame as untrusted. Explicit opaque frames describe their
own nodes. Neither path verifies first-generation signatures.

For a streamable segment, the last intact index must immediately follow
its covered prefix. Each inline blob in that prefix needs an earlier
quad with the `stream:digest` predicate and its decoded digest as a
literal. Appending a blob after the index leaves the claim unchanged
until another index covers it. The reader reports `StreamableLayoutError`
at the segment header when the segment ends. Conversion reports
`source_damaged` at that offset.

The engine lacks multi-key and mixed clear and sealed writing, full forward
access and checks for later parts and profiles. The package has no
general-purpose command-line interface.

Use `ParityField.new()` for P5 field products, geometry 1 coefficients and
erasure recovery. For `field.solve(columns, rows, mut rhs)`, subtract the
known shard contributions from each surviving parity row and concatenate
the residuals in row order. Supply one distinct row per missing column,
up to four. Success replaces the residuals with the shards in column order.
Invalid indices, repetitions and invalid dimensions return false and leave
the buffer unchanged. `parity_payload_length(span)` gives the encoded
payload size for spans of 1 through 4,194,304 bytes.

The reader checks data and parity shards against their stored digest lists. A
damaged payload can still supply the table when its layout and table digest
pass. For each eligible stripe the reader solves up to four unknown shards,
including failed parity rows and unexplained data. It writes only explained
data and failed parity rows. It checks the solved digests and walks the
affected items again without healing. A failed walk disqualifies every
repair that depends on it. Payload checks in these walks consume the same
decoded byte allowance as the original frames, before the next segment.

`Report.repaired_copy` contains a separate file with the accepted repairs.
Read it again to obtain its fold and findings. The original report keeps
the input's damage and records each repair outcome at the parity frame.
A stopped read or a read without an accepted repair supplies no copy.
Recovery uses neither signing keys nor opening keys.

For both closing index types the reader checks the frame count, head, range
root and maximal type runs. It compares the graph directory and pack member
positions independently when the covered frames of the relevant types fold.
A final full index can also claim statistics and a digest. Blood checks these
for supported segment folds when labelling succeeds and no covered frame is
opaque. The line count describes the union. The predicate counts include
every accepted quad row under its original id. A held row requires an absent
digest claim. The file digest never substitutes for the segment digest.
A failed claim adds a finding without changing the fold.

The reader checks repeated annotations within a frame after validating the counts.
It compares the terms as written, including the components of triples, the text in
each language table and the storage form of a literal. It can therefore reject a
duplicate before rebuilding any values.

For each `canonical` frame declaration, the reader checks strict order
within the frame and across the nearest earlier frame of the same type.
An undecoded or unordered frame breaks that comparison. The reader compares
row ids before folding and orders terms by kind and key. It skips terms
whose key cannot be formed. After resolution it also checks whether two
storage kinds in one frame define the same readable literal.
`DeclaredOrderViolated` leaves the frame folded. These declarations are
independent of the segment's canonical claim.

The reader checks the dictionary in term order. It distinguishes a missing
value from a declaration that failed to rebuild. A literal can use a value
from an earlier segment in the file fold. The segment fold can use only
local declarations. For rows, bindings and suppression entries an undefined
id drops the item before an unreadable term can hold it. The reader also
checks the positions inside nested leaves and the dictionary rules after
an opaque item or broken link.

## Design

Typed errors carry findings and CBOR violations. Closed enums distinguish integrity and
rebuild outcomes. The writer moves its buffer to the caller. The reader borrows the file
and retains decoded units while rebuilding declarations. A linear signing key
owns its private seeds. The caller supplies the randomness service for
key generation, hedged signing and recipient wrapping. The chain is sequential.
The separate corpus reader uses environment, file and standard I/O capabilities.

The package implements BLAKE3, including the extended output used for chunking. Tests compare
it with published vectors and `std.hash`. Zstandard decoding uses `std.compress.zstd` with bounded
output after checking the frame header. Signing uses Ed25519, SHA-512
and SHAKE from `std.crypto`. The engine implements ML-DSA-65 and the
P6 strict Ed25519 verifier in Blood. Signing uses variable time.
Use only test keys. Sealing uses HMAC-SHA-256 from the standard library and
implements AES-256-GCM-SIV in Blood. The recipient path implements
ML-KEM-768 from FIPS 203 and X-Wing from draft 11. It uses the standard
library for X25519, SHA-3, SHAKE, HKDF and AES-256-GCM.
The engine has had no security audit. Do not use it for
production security decisions.

## Checks

Tests and builds need Clang 16 or later. Run from the repository root. `SPEC_ROOT` is
the absolute path of the checkout with the specification and corpus. The extraction
tests require its file tree cases and fail without them.

```bash
mkdir -p .stage
cd blood
blood check
GTS_EXTRACTION_CASES="$SPEC_ROOT/vectors/v2/PF-files/safe-extraction.json" blood test
blood lint
blood build conformance.main -o ../.stage/blood-observe
../.stage/blood-observe ../vectors/v2 --chunking
../.stage/blood-observe ../vectors/v2 P1 P2 P3 P4 P5 P6 P7 P8
```

### Evidence made outside Blood

`evidence/p11` holds certificates, revocation lists, statement signatures and
timestamps for the P11 algorithms that the corpus does not use. OpenSSL made
the signatures and the Python reference engine framed the carriers. Some tokens
in `tokens.json` are signed correctly and break one rule each, so a refusal
shows that the rule is checked. `make_evidence.py` makes the whole set again
with new keys. The tests read these files, so run them from the `blood`
directory. The engine package itself declares no capability to read files.

### Check specification lines and shared cryptographic examples

Run these commands from the repository root. `SPEC_ROOT` names the checkout
with the specification, corpus and Rust engine to compare. Set it to
`.` when working in a single checkout.

```bash
python3 blood/check_spec_lines.py "$SPEC_ROOT" --observer .stage/blood-observe --expanded .stage/expanded/vectors/v2 --inventory > .stage/spec-lines.csv
python3 blood/check_crypto.py "$SPEC_ROOT" .stage/blood-observe
```

The line check runs release tests and writes a row for every line of the
specification entry point and each part in the documentation roster.
With `--observer`, Blood checks the heading hierarchy, section numbers,
publication license notices, normative links and core titles. It checks
profile titles against P2 and resolves each quoted dependency heading
in the named part. The `requirement` column gives the identifier on a
declaration line. Blood checks ownership, uniqueness and P8's consecutive
numbering. The checker compares declaration locations and resolves
numbered references in the known namespaces. An identifier alone gives
no evidence of implementation behavior. Rows checked only for document structure
have status `structure`. The `witnessed` count excludes these rows.
Each entry in `line_witnesses.json` binds a part, inclusive line range,
SHA-256 of the joined lines without a final newline and a test name,
shared description or corpus job identifier. A range such as `0..9` after the job sign
requires all ten jobs from the same description. A missing job or a
difference in any scheduled field fails the check. Supply `--expanded` with the
expanded corpus for this revision to include individual jobs. With
`--reader-pairs` the checker then replays every current job of the corpus, cited
or not. Each job must agree on all scheduled fields or have an entry in
`unresolved_jobs.json`. An entry names the job, its class, the fields that must
still agree and the reason for the others. The classes separate a missing input,
a record made with an earlier registry version, a record that disagrees with the
text, a summary that omits part of an exact full result, an input that differs from
its recorded result, a case that the text leaves open, and a record that differs in
display order only. The check fails on a
difference outside the entry. It also fails when a listed job agrees in full, so
the list cannot outlive its reasons. No row can cite a listed job.
Without this option, those jobs contribute no evidence.
With `--observer`, Blood also compares the label of every profile check with
its document. With `--reader-pairs`, it also compares the distribution verdict
of the current PF-dist record that has one.
Review both the passage and the assertion before adding a binding.
A witness means the test exercises behavior in that passage. It gives no
assurance about other conditions on the same line. Changed text or an
absent test fails the check. A test name prefixed with `conflict:` and a space
identifies a counterexample to the pinned text. The inventory prints
the test name on standard error and excludes the line from passing
evidence. Omit `--inventory` to fail on any conflict or unmapped
nonblank line.

Add `--reader-pairs` to an expanded inventory to run both generation
selectors on current whole reads that omit `read.readers` and request
`read_result`. The three P9 cases that start with a first-generation file
have separate checks because delegation changes the result variant.
The observer runs each case with `second_only` and `first_and_second`.
Exactly one invocation must match every scheduled field. The two records
must agree after the generation claim, including any second copy of the
record. The comparison reports matches by selector separately. It assigns
no default. The paired checks witness the claim tags and equality of
the rest of the record for second-generation inputs. A job that differs from
an ordinary call in the reader claim alone is a conditional match. The checker
lists these matches separately, and a row that cites one names the claim.

P7-2 and P9-1 require the reader's own claim. The ordinary Blood reader
claims `second_only` because it implements only part of S1. P7-10 requires
equal declarations for a comparison. An explicit case input or a worked
example can request a different invocation. Where neither the case nor
its construction selects a reader, the ordinary invocation keeps the
Blood claim. The corpus fallback for an omitted `read` lists capacity,
inputs, profiles and marks. It gives no rule to derive `readers` from the
expected answer. A match only under `first_and_second` remains conditional
and supplies no evidence for a claim of S1 conformance.

The expanded run identifies reads that omit a separate operation such as
proof verification, projection or ordered delivery. The log names the
case and the omitted observation. Only the scheduled fields count toward
an exact corpus match. For five compaction stops the checker also requests
`compaction_result` on the same input and compares it to the stopped
record defined by P7 and the P2 registries. These witnesses have names
beginning with `Local P7 compaction stop`. The P9 conversion case schedules
the conversion and its proof. The separate `Local P9 recompaction` check
compacts the converted bytes with the reference encoder and compares every
byte with the published conversion result. The P3 projection tests reproduce
the input bytes by digest and check fold delivery separately from membership
in the unordered set of projected quads.

The cryptographic check runs Blood and Rust against the same P6 and P8
examples. Both compare against the published answers. The line report
counts a shared vector only when `--observer` runs both engines successfully.
Omit that option for a report limited to Blood package tests. For key wrap,
Blood reads the wrapped file and Rust also reproduces the encapsulation.
The comparison covers the selected examples only. It gives no assurance
about timing or key handling in a deployment.

### Supply observations to the repository checker

Run the following commands from the repository root with an expanded
corpus at `.stage/expanded/vectors/v2` and the observer built as above.
Use the same description and scope for both checker commands.

```bash
python3 scripts/check_v2_conformance.py --scope current --entry P7/idx-false-locator.json --list > .stage/jobs.jsonl
.stage/blood-observe .stage/expanded/vectors/v2 --jobs .stage/jobs.jsonl > .stage/observed.jsonl
python3 scripts/check_v2_conformance.py --scope current --entry P7/idx-false-locator.json --compare .stage/observed.jsonl --inputs .stage/expanded
```

For reference storage checks, set `GTS_ZSTD_REFERENCE` to the filter
built by `scripts/zstd-reference.sh` before running `--jobs` or the line
checker. The observer requires x86-64 and version 10507 when the variable
is set. It sends each eligible decoded payload to the local filter on
standard input. Use a trusted filter. An explicit
`holds_reference_encoder` value of false disables the check for that
read. Leave the variable unset for an observer without the encoder.

The observer measures the manifest, description and expanded primary
input. It writes one JSON object per complete observation to standard
output. It supports current whole reads, stops, append decisions and
sparse queries with a single input file. It takes implicit invocation
parameters from the stored record and encodes the actual reader claim.
A fixture that requires both generations differs from a second-only read.
The observer rejects conflicting or out-of-range capacity fields.

For P2 readings the observer binds the primary input to the matching
inline byte string and reads every companion with the same limits.
It emits the complete finding list in file, segment and frame order.
The selected code, reason, severity and encoded finding bytes come
from those reports. The list retains other findings, including those
for a foreign registry.

For compaction jobs the observer encodes the source read and the
compactor's result separately. When requested it hashes the written
bytes and reads those bytes with the output reader's parameters.
A stopped compaction reports its code and reason without a file.
When the job names a separate source, the observer verifies that
file against the manifest, schedule and source digest. It compacts
that source and reads the primary input independently. Writing the
container profile code makes no claim to check the profile.
For P4 blob projections the observer emits the blob set and its
declaration lines from the source fold.

For P1 payload references the observer accepts both whole and forward
jobs. It selects each capacity by its access and measures the reference
bytes and commit on that read. Under whole access it also reports the
payload findings, parity, repairs and the result of reading the repaired
copy when requested. `FrameReport.charged_through_item` gives the running
decoded byte charge at the payload check, including earlier candidate
charges. It stays outside the P7 encoding.

For supported forward reads the observer feeds each requested input
point to one live `ForwardRead`. It writes each listing, segment and
frame projection and the SHA-256 digest of the encoded result at
that point. It writes the final result only after the terminal
projection succeeds. A failed request uses an independent walk to
the failure point. A series of damaged suffix lengths uses a
bytewise walk. A job outside the supported walk gives no
observation, including when an earlier point succeeded.

For the P7 admission cases with input files, the observer reads the
closing indexes one byte at a time and again with the full prefix
available. Both walks run with zero labelling credit. Each checks
the claim values against their fields in the verified payload and
requires the frame arrival first. The snapshot cases use the whole
reader with the specified capacity and any named key from the
verified materials file. The report supplies the fold states,
missing key finding and count of unopened seals.

The whole-read observations include compact file findings, the file
ending, the greatest wire depth and the append filler length where
requested. The observer measures wire depth with a separate forward
walk. The nesting examples for a decoded payload start a fresh CBOR
walk over the verified bytes, including after decompression. Frame
projections report the payload state, the fold and the finding that
decides a typed failure or depth refusal.
For a completed append the observer reconstructs the original cut from
the two marks, runs the writer on that prefix and measures the zero
bytes before the resync marker. The landing offset of the resync item
is the original length plus that measured filler length.

Unsupported operations, recipes and incomplete field sets produce a
diagnostic on standard error and no observation for that job. Exit status
1 means some observations are missing. Invalid invocations, digest
failures or I/O errors give status 2. Status 0 means all requested
observations were produced. Run the comparison to check their values.

### Replay individual parts

The P4 replay checks the gear table, cut boundaries, restarts, end cases,
one-byte step and golden stream. The `--chunking` option runs just these
checks. Both compare the supplied golden stream with its BLAKE3
definition. The golden case states no input for its `stream_insert` and
`text` lists, so neither check compares them.

The P4 replay also checks unit and payload digests for `abc`, the empty
input and the supplied 1 MiB stream. It reproduces every byte of the
stream from its BLAKE3 definition before checking the digests.

To replay one description, give its path relative to the expanded corpus directory in place of a part.
For example, run `../.stage/blood-observe ../vectors/v2 P1/file-first-undelimitable.json`.
The observer accepts inline read results and separate binary result files.
A selection without current reads or standalone operation checks exits with status 2.
A part or description with a difference from a current record exits with status 1. P1, P2 and
P5 do so for the differences that `unresolved_jobs.json` explains. Differences from historical
records are printed and do not change the status. P8 reads four sealed files with about a
million members each and takes several minutes.

For P1 the observer compares integer and length heads, the first
serialization error, hash contexts, frame and storage preimages,
the scan marker and boundary hints. It checks the resync writer
example for a readable opener, matching identifier, mark counts
and lengths, and adjacent tear and filler ranges ending at the opener.

For whole reads of payload references it checks the decoded unit bytes,
ordinary identifiers, commit root, charges and findings where supplied.
It checks the parity span, repaired file digest and a fresh read of the
copy. When a case supplies both capacities, the observer also reads the
forward stream in slices and compares the decoded reference bytes,
payload and stored states, ordinary identifiers, accepted commit root
and committed frame count. It lists the historical reader separately.

For P5 geometry the observer checks the field powers, the digest of all
65,536 products, the Cauchy matrix and the payload lengths of two spans.
It recomputes the toy parity rows and recovers the two erased shards
from the supplied parity and surviving data. The recovery cases compare
the original bytes with the repaired copy and check the supplied list
of positions in the damaged input.

The P5 proof checks compare the supplied roots, generated inclusion and
consistency paths and the complete encoded verification findings.
File proofs use whole observations of both files. The observer reproduces
the bytes of successful file proofs and checks the named finding when
a case supplies only its code and reason.

The part replay skips the P5 source indexes, segment summaries and
substring indexes. The `--jobs` replay compares their complete results.
For ordered collections it checks repeated selections, the exact output
limit and refusal one byte below that limit. It compares offsets across
unit boundaries, preserves independent streams and checks incomplete
coverage when an occurrence is unavailable. It skips index cases for
historical readers and forward access.

The P6 signing examples compare the full public key, key identifier,
subject, message and composite representative. The observer reproduces
all 3373 bytes of the deterministic signature and checks its SHA-256.

The observer compares the append decisions separately from reads. For the P1
filler tables it reconstructs each original cut from the two marks and checks
the complete suffix through the resync identifier byte for byte. The
`append-filler-limits` cases compare the required length in `Report.filler`
directly. Zero means the writer appends no filler.

For forward results without a scanned opener, the observer checks
frame offsets, lengths and types in readable segments and terminal
framing findings. It feeds the input in slices of increasing size.
It checks each link, including those after a refused stored payload,
each payload and stored state, the committed frame count and the
encoded uncommitted tail finding of each segment.
Where the stream point supplies segment details and the walk needs
no resumption, the observer checks ordinals, frame positions and links
against the bytes available so far. A repeated point consumes no input.
A successor can change a pending link only once it arrives.

The observer compares all eight kinds of arrival together in delivery
order, including the index, status and finality of each item. A point
can carry a listing without segment details. The observer holds items
during a scan and feeds the replay bytes of an accepted opener before
consuming further input. It reports a skip if replay would require
undoing earlier content charges, displacing an earlier item, or
resolving another scan inside the replay. Engine tests check the
values that accompany the records, including term ids, row columns,
foreign leaves, declaration fields, verified bytes and claim values.

The P7 resync examples also check the first
scan decision against the stored opener offset, gap and refused
charge. The recovered-segment budget example compares these fields
at the supplied prefix boundaries and at the end, where a long
successor can rule out the earlier recovery. The descriptive checks
cover more recovery cases than the typed result collector. A listing
comparison alone cannot satisfy a job that also requires a result
digest.

For P7 sparse reads the observer uses the query and limits supplied
with each case. It compares the entire encoded answer, each range in
read order and the charge. Where the case supplies values it checks
IRI rows or the lengths and SHA-256 digests of unit bytes.

For a stored whole observation the observer compares its byte count and
digest in addition to the read fields. A case with `observation_result_file`
carries the result of reading that source and tests it against a separate
candidate. For whole observations the observer compares the complete encoded
acceptance record independently of any differences in the read result.

For a whole read under the same reader claim, registry, profiles and
marks, the observer supplies the stored limits and compares the complete encoded result byte
for byte. It reports the first differing byte offset and counts exact matches,
differences, unavailable encodings and incompatible parameters separately.
These counts include fresh reads of supplied repaired files. A stored
storage result of verified or differs requires a reader holding the
reference encoder. The observer counts that difference in reader parameters
separately. It compares the available canonical levels and the first
difference independently of the whole record.

For a stored compaction result the observer checks stopped results byte
for byte. It reads each written file and checks its canonical claim and
source digest. It reports an exact encoding separately from an equivalent
head with different storage, which requires the same header and every
ordinary frame identifier through the index. It also compacts verified
single-segment claims under their original profile and checks the head
and content digest after a fresh read.

The observer checks the stored content-order listings independently.
It compares the full and visible lines, visible graph names, bindings,
suppression entries and the empty blob set in those listings.

The observer also compares selected fields and findings of stored read results.
It compares segment integrity, complete signature lists, visibility, file end and the number of
omitted items even on damaged inputs. It compares supported content digests and their
labelling refusals. It lists digest mismatches and unsupported fields by case,
including when an earlier field already differs. It reads the supplied key lists
in caller order when present. Otherwise it uses the verifier inputs in the
stored read result. It compares the canonical key lists, signature results
and segment authentication, including the count of authenticated frames.
It supplies both lists of opening keys for whole reads and observations.
It checks the refusal of invalid sealing inputs and public key lengths.
The P8 examples compare both directions of AES-256-GCM-SIV, the HMAC
and key schedules, X-Wing key generation, encapsulation, decapsulation
and the recipient identifier. The observer rebuilds the complete
single-pack example through `Writer.prepare_sealed` and compares every
byte with the supplied file. Use `check_aead_vector`,
`check_schedule_vector` and `check_xwing_vector` only with public
known answers.
It compares whole-read labelling budget stops for the segment folds, file
fold and canonical check. It checks cryptographic budget stops for key validation,
recipient unwrapping, frame opening and signature verification. It
checks the whole-read cancellation record separately from those stops.
It prints the first difference per case, counts findings outside its coverage and lists
skips. Each unexpected registry finding fails the comparison. The observer
aligns the remaining findings and reports the first additional difference. It compares binding and suppression findings, index findings and
repair findings independently. It also compares supplied repaired files
byte for byte and checks fresh reads of those files. A difference elsewhere in the
original read leaves these comparisons visible. It counts expectations for historical readers separately. Exit status 1 indicates
a mismatch for a current reader or standalone operation. A missing input
or unreadable case also gives status 2.
Only an exact match covers the entire record. Cases that expect a draft registry to be current
differ from a registry 3 read.

## License

MIT, Apache-2.0 or Mulan PSL v2, at your option. See `LICENSE-MIT`, `LICENSE-APACHE` and
`LICENSE-MULAN`.
