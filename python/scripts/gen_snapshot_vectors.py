# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Regenerate the vectors of the queryable snapshot proposal.

The proposal is docs/proposals/GIP-queryable-snapshots.md. This script writes
public source files, snapshot objects built from them by the construction of the
proposal, and the expected outcomes of certifications and queries. The v2 engine of
this package writes, compacts and reads each source; the snapshot construction and
the query procedure follow the proposal text. The entries are the base entry
`snapshot/spog-public` and the entries `blank-nodes`, `layouts`, `high-degree`,
`hostile` and `outcomes`, each in its own directory.

Every file written here is a proposal vector. The proposal is `proposed`, so no
file is accepted conformance and none is listed in the corpus. Besides the
description of the cases, the script writes three proposal vectors derived from
the proposal text and the block layout, not from the query procedure above:
`snapshot-external.json` (the external packing: the physical bytes of the
object, its logical rows and its projection identity, equal to those of the
embedded packing), `snapshot-evidence.json` (per query, the deciding blocks by
identity and the interval each covers) and `snapshot-ranges.json` (per query,
the byte ranges read, kept apart from the result). The query procedure serves
as a cross-check: the script fails when it disagrees with the derived values.
Reproducible:

    uv run python scripts/gen_snapshot_vectors.py
    git diff --exit-code ../vectors/v2/proposals/queryable-snapshots
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import pairwise, takewhile
from pathlib import Path
from typing import Any

import cbor2

from gts.v2 import read_content
from gts.v2.compaction import Written
from gts.v2.content import ContentFold
from gts.v2.dictionary import Blank, Iri, LanguageLiteral, Term, Triple, TypedLiteral
from gts.v2.frame import Frame
from gts.v2.header import Header
from gts.v2.rebuild import unit_digest
from gts.v2.rows import EmptyGraphRow, QuadRow, encode_rows
from gts.v2.terms import (
    BlankTerm,
    IriTerm,
    LiteralTerm,
    TripleTerm,
    WireTerm,
    encode_terms,
)
from gts.v2.writer import SegmentWriter

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors" / "v2" / "proposals" / "queryable-snapshots"

# Frame types of P2 used by the source.
_TERMS, _COMMIT, _INDEX, _PARITY = 1, 14, 15, 16

# Constants of the proposal.
SNAPSHOT_VERSION = 1
HASH_BLAKE3_256 = 1
LAW_P3_10A = 1
VARIANT_VISIBLE = 1
VARIANT_WHOLE = 2
# The variants of the law that the reader's claim declares: `visible` only.
READER_VARIANTS = frozenset((VARIANT_VISIBLE,))
AUDIENCE_PUBLIC = 1
ORDER_SPOG = 1
BLOCK_MANIFEST, BLOCK_DIRECTORY, BLOCK_PAGE = 1, 2, 3
TERM_IRI, TERM_LITERAL, TERM_BLANK, TERM_TRIPLE = 1, 2, 3, 4
FORM_TYPED = 1
FORMS = {None: 2, "ltr": 3, "rtl": 4}
RESULT_EXACT, RESULT_ABSENT, RESULT_INCOMPLETE = 1, 2, 3
RESULT_UNSUPPORTED, RESULT_FAILED = 4, 5
MISSING_WITHHELD, MISSING_CAPACITY = 1, 2
UNSUPPORTED = {"version": 1, "projection": 2, "audience": 3, "order": 4, "pattern": 5}
FAILED = {"trailer": 1, "identity": 2, "structure": 3, "fence": 4, "count": 5}
TRAILER_TAG = "gts2 snapshot"
TRAILER_LENGTH = 33

# The layout parameters of this snapshot.
PAGE_ROWS = 3
FANOUT = 16

# The source dataset. IRIs are written as local names under _E.
_E = "https://example.org/"
_XSD_STRING = "http://www.w3.org/2001/XMLSchema#string"
_QUADS: list[tuple[str, str, tuple[str, ...], str | None]] = [
    ("a", "p1", ("iri", "b"), None),
    ("a", "p2", ("typed", "x"), None),
    ("b", "p1", ("iri", "c"), None),
    ("b", "p1", ("iri", "d"), "g"),
    ("b", "p2", ("lang", "y", "en"), "g"),
    ("b", "p3", ("iri", "e"), None),
    ("d", "p1", ("iri", "a"), None),
    ("d", "p2", ("typed", "z"), None),
    ("e", "p1", ("iri", "a"), "g"),
]
_EMPTY_GRAPHS = ["h"]

_ENTRY_NOTE = (
    "one public state, one snapshot of its visible projection in the order spog, and "
    "the strongest result of four subject lookups; blocks are named by their unit "
    "digest"
)
_CERTIFY_NOTE = (
    "the construction, applied to the state that the last commit of the source names "
    "with the projection visible, the audience public and the layout [3, 16], gives "
    "this snapshot identity; a snapshot object with another identity is not "
    "certified for these inputs"
)
_HIT_NOTE = (
    "the subject b, whose rows continue from the first page into the second: both "
    "pages decide, every match is returned once, and the result is exact"
)
_ABSENT_NOTE = (
    "the subject c, which no quad holds and which sorts between the subjects b and "
    "d: the second page alone covers the interval of c and holds no match, so the "
    "result is a verified absence"
)
_TRAILER_NOTE = (
    "the holder withholds the trailer: the reader cannot read the last 33 bytes, "
    "so the result is incomplete with no row, names the pin as the one missing block "
    "with the reason withheld, and has no evidence; the transcript records the suffix "
    "request "
    "with served false and no offset"
)
_WITHHELD_NOTE = (
    "the query of absent-neighbour with the second page withheld by the holder: no "
    "other block covers the interval of c, so the result is incomplete and names "
    "the identity of that page; it is never a verified absence"
)

_PROPOSAL_STATUS = (
    "proposal vector; the proposal is `proposed`, so this is not accepted conformance"
)

_INDEX_TEXT = """# Vectors of the queryable snapshot proposal

These vectors belong to the proposal
[queryable snapshots](../../../../docs/proposals/GIP-queryable-snapshots.md), whose
decision status is `proposed`. Every file of this directory is a proposal vector: none
is accepted conformance and none is listed in the corpus.
`python/scripts/gen_snapshot_vectors.py` writes every file of this directory.

| vector | outcome | notes |
|---|---|---|
| `snapshot/spog-public` | built and matches | `source.bin` is a canonical file of one \
segment; `snapshot.bin` is the snapshot of the state that its last commit names, in \
the order `spog`, with pages of three rows. Cases: `certify`, `hit`, \
`absent-neighbour`, `absent-withheld`, `withheld-trailer` |
| `snapshot-embedded.bin` | built and matches | the blocks of `snapshot.bin` as blob \
frames of one GTS segment, in order, then a commit; \
`python/tests/test_queryable_snapshot_embedded.py` checks them |
| `snapshot-external.json` | built and matches | the external packing: `snapshot.bin` \
is the separate immutable object, and the record gives its physical bytes (length, \
SHA-256, trailer), its logical rows and its projection identity, equal to those of \
the embedded packing; `python/tests/test_queryable_snapshot_external.py` checks them |
| `snapshot-evidence.json` | built and matches | per query (`hit`, `absent-neighbour`, \
`absent-withheld`, \
`withheld-trailer`), the deciding blocks by identity with the interval each covers and \
the missing blocks, defined by block identity and independent of request coalescing; \
derived from the deciding-block rule and the block layout |
| `snapshot-ranges.json` | built and matches | per query, the byte ranges read in the \
order of the procedure (the trailer as a suffix range, then one range per block, \
including a range the holder did not serve), kept apart from the result; derived from \
the located ranges of the blocks |
| `blank-nodes/` | built and matches | `source.bin` holds blank nodes (one of them in \
the default graph and in two named graphs, as subject and object), a triple term and \
a triple term nested in a triple term; `snapshot.bin` has the layout `[2, 16]`. \
Cases: `certify`, `hit-iri`, `hit-blank`, `hit-nested-triple`, whose rows carry the \
blank nodes and the triple terms |
| `layouts/` | built and matches | `snapshot-2x3.bin` is the snapshot of the state of \
`source.bin` with the layout `[2, 3]` (a root above two directories). Cases: \
`certify-2x3`, `hit-2x3`, `absent-neighbour-2x3` and `agreement`, which records that \
the dataset digest and the state name equal those of `snapshot.bin`, the snapshot \
identities differ and the answers are equal |
| `high-degree/` | built and matches | `source.bin` holds a subject of ten rows among \
other subjects; `snapshot.bin` has the layout `[2, 3]`, so the rows span six pages \
and three directories of level 1 under a root of level 2. Cases: `certify`, \
`hit-high-degree`, `hit-high-degree-predicate`, `hit-left-neighbour`, \
`absent-between`, `hit-withheld-directory` |
| `hostile/` | built and matches | snapshot objects whose blocks all verify against \
their own identities (`false-fence.bin`, `false-count.bin`, `omitted-row.bin`, \
`non-deterministic.bin`), two objects with a bad trailer (`trailer-tag.bin`, \
`trailer-range.bin`) and holders that replace a block of `snapshot.bin`. Cases: for \
each authentic object a `-certify` case (not certified against `source.bin`) and \
the queries that the reader's checks fail (`failed/fence`, `failed/count`, \
`failed/structure`) or cannot fail (`exact` over a false fence, a false count or an \
omitted row), `replaced-page` and `replaced-manifest` (`failed/identity`), \
`trailer-tag` and `trailer-range` (`failed/trailer`) |
| `outcomes/` | built and matches | `unsupported-version.bin`, \
`unsupported-projection.bin`, `unsupported-variant.bin` and \
`unsupported-audience.bin` are objects with a \
changed manifest, and `snapshot-6x16.bin` is a snapshot with the layout `[6, 16]`. \
Cases: one `unsupported` case for each reason (`version`, `projection`, `audience`, \
`order`, `pattern`), query block limits of zero, one, three and four (the last \
admits the complete hit), `capacity-block`, `capacity-manifest`, \
`capacity-page` (`incomplete` with the missing reason `capacity`), \
`withheld-manifest`, and \
`truncated-block`, `stale-block` and `other-layout-block` (`failed/identity`), \
`failed-float-variant` (`failed/structure`) |

A file name in a case is relative to this directory. Each directory of an entry holds \
a `snapshot.json` in the form of the base entry. The cases of the entries after the \
base entry also record `outcome`, the plain name of the result. A query case records \
the pin, the withheld blocks, whether the trailer is withheld \
(`read.trailer_withheld`), the bytes a holder substitutes (`replaced`) and the \
capacity when they are not the default, the encoded query and `snapshot_result`, the \
rows in plain form, the evidence and the transcript. The evidence lists the blocks \
obtained and verified before the procedure stopped, in its order; a `failed` or \
`unsupported` result carries that list too. A hostile query case also records the rows \
that the source holds for the query.

Notes on the proposal text. They record gaps; none changes the proposal.

- The text of section 6 says that each query case records its HTTP transcript. \
`snapshot.json` keeps that transcript, and `snapshot-ranges.json` repeats it apart \
from the result. Moving the transcript out of `snapshot.json` needs an amendment of \
section 6.
- The proposal names a snapshot identity, a dataset digest and a projection (`law`, \
`variant`) but no single projection identity. `snapshot-external.json` records the \
tuple of the law, the variant, the audience and the dataset digest as that identity.
- The evidence of `unsupported` and `failed` is the blocks obtained and verified \
before the procedure stopped. The manifest counts once it has passed its identity \
and the array check of step 2, so the manifest of `unsupported-version` and of \
`failed-float-variant` is listed, and a block that failed identity or the array \
check is not.
- The label of a blank node is `E(position)` in the labelling of `IMPORT(rdf(S, v))`. \
The generator reads each label from the canonical source, which holds quad and \
empty-graph lines only, so its labelling is that of the import of its projection \
(P3 10a.5).
"""

type Value = tuple[Any, ...]


type Spec = str | tuple[Any, ...]


def norm(spec: Spec) -> tuple[Any, ...]:
    """A term specification: a local name is an IRI under `_E`."""
    if isinstance(spec, str):
        return ("iri", spec)
    if spec[0] == "triple":
        return ("triple", *(norm(part) for part in spec[1:]))
    return tuple(spec)


def spec_depth(spec: tuple[Any, ...]) -> int:
    if spec[0] != "triple":
        return 0
    return 1 + max(spec_depth(part) for part in spec[1:])


def build_source(
    quads: list[tuple[Spec, Spec, Spec, Spec | None]] | None = None,
    empty_graphs: list[str] | None = None,
) -> bytes:
    """Write the dataset as one segment and compact it to its canonical file.

    A term is a local name (an IRI under `_E`), `("iri", name)`, `("typed", lexical)`,
    `("lang", lexical, language)`, `("blank", name)` or `("triple", s, p, o)`.
    """
    given = [
        (norm(s), norm(p), norm(o), None if g is None else norm(g))
        for s, p, o, g in (_QUADS if quads is None else quads)
    ]
    empty = _EMPTY_GRAPHS if empty_graphs is None else empty_graphs
    terms: set[tuple[Any, ...]] = set()

    def collect(spec: tuple[Any, ...]) -> None:
        terms.add(spec)
        if spec[0] == "triple":
            for part in spec[1:]:
                collect(part)

    for row in given:
        for spec in row:
            if spec is not None:
                collect(spec)
    for name in empty:
        collect(norm(name))
    iris = sorted({_E + t[1] for t in terms if t[0] == "iri"} | {_XSD_STRING})
    ids: dict[object, int] = {("iri", text): index for index, text in enumerate(iris)}
    wire: list[WireTerm] = [IriTerm(text.encode()) for text in iris]
    for literal in sorted(t for t in terms if t[0] in ("typed", "lang")):
        ids[literal] = len(wire)
        if literal[0] == "typed":
            wire.append(
                LiteralTerm(literal[1].encode(), datatype=ids[("iri", _XSD_STRING)])
            )
        else:
            wire.append(LiteralTerm(literal[1].encode(), language=literal[2]))
    for blank in sorted(t for t in terms if t[0] == "blank"):
        ids[blank] = len(wire)
        wire.append(BlankTerm(blank[1].encode()))
    for triple in sorted(
        (t for t in terms if t[0] == "triple"), key=lambda t: (spec_depth(t), repr(t))
    ):
        ids[triple] = len(wire)
        wire.append(TripleTerm(*(identify(ids, part) for part in triple[1:])))
    rows = [
        QuadRow(
            identify(ids, s),
            identify(ids, p),
            identify(ids, o),
            None if g is None else identify(ids, g),
        )
        for s, p, o, g in given
    ]
    writer = SegmentWriter(Header())
    writer.append(_TERMS, *encode_terms(wire))
    writer.append(*encode_rows(rows))
    if empty:
        writer.append(
            *encode_rows([EmptyGraphRow(identify(ids, norm(g))) for g in empty])
        )
    writer.commit()
    read = read_content(writer.to_bytes())
    if read.findings:
        raise ValueError(f"the written source has findings: {read.findings}")
    outcome = read.compact().outcome
    if not isinstance(outcome, Written):
        raise ValueError("compaction gave no file", outcome)
    return outcome.file


def identify(ids: dict[object, int], spec: tuple[Any, ...]) -> int:
    return ids[("iri", _E + spec[1])] if spec[0] == "iri" else ids[spec]


@dataclass(frozen=True)
class Source:
    state: bytes
    dataset_digest: bytes
    quads: list[Value]
    empty_graphs: list[Value]


def read_source(data: bytes) -> Source:
    """Read the state that the last commit names and project it (P3 10a)."""
    read = read_content(data)
    if read.findings or read.fold is None or len(read.wire.segments) != 1:
        raise ValueError("the source must be one segment read with no finding")
    if read.visibility is None or not read.visibility.complete:
        raise ValueError("the public state needs complete visibility")
    frames = read.wire.segments[0].frames
    last = read.last_commits.get(0)
    commit = next((f for f in frames if f.position == last), None)
    if commit is None or commit.frame_type != _COMMIT:
        raise ValueError("the source needs a last valid commit")
    if any(
        f.position > commit.position and f.frame_type not in (_INDEX, _PARITY)
        for f in frames
    ):
        raise ValueError("the state must be the whole fold of the file")
    if not isinstance(commit.envelope, Frame):
        raise ValueError("the commit has no envelope")
    fold = read.fold
    if (
        fold.records.bindings
        or fold.records.hidden_lines
        or fold.blob_declarations
        or fold.values
    ):
        raise ValueError("the source must hold visible quad and empty-graph lines only")
    if fold.content_digest is None:
        raise ValueError("the source fold has no content digest")
    quads: list[Value] = []
    empty: list[Value] = []
    for row in fold.visible_dataset.lines:
        if isinstance(row, QuadRow):
            quads.append(
                (
                    term(fold, row.subject),
                    term(fold, row.predicate),
                    term(fold, row.object),
                    (1,) if row.graph is None else (2, term(fold, row.graph)),
                )
            )
        elif isinstance(row, EmptyGraphRow):
            empty.append(term(fold, row.graph))
        else:
            raise ValueError(f"unexpected line {row}")
    return Source(commit.envelope.identifier, fold.content_digest, quads, empty)


def term(fold: ContentFold, term_id: int) -> Value:
    """Write a term of the projection as a snapshot term."""
    value: Term = fold.terms.term(term_id)
    match value:
        case Iri(text):
            return (TERM_IRI, text)
        case TypedLiteral(lexical, datatype):
            return (TERM_LITERAL, lexical, FORM_TYPED, datatype)
        case LanguageLiteral(lexical, language, direction):
            return (TERM_LITERAL, lexical, FORMS[direction], language)
        case Triple(s, p, o):
            return (TERM_TRIPLE, term(fold, s), term(fold, p), term(fold, o))
        case Blank(_, label):
            return (TERM_BLANK, label)
    raise ValueError(f"unknown term {value}")


# The key order of the proposal.


def term_key(value: Value) -> Value:
    tag = value[0]
    if tag == TERM_IRI:
        return (tag, value[1].encode())
    if tag == TERM_LITERAL:
        return (tag, value[1].encode(), value[2], value[3].encode())
    if tag == TERM_BLANK:
        return (tag, value[1])
    return (tag, depth(value), *(term_key(part) for part in value[1:4]))


def depth(value: Value) -> int:
    if value[0] != TERM_TRIPLE:
        return 0
    return 1 + max(depth(part) for part in value[1:4])


def component_key(index: int, value: Value) -> Value:
    if index < 3:
        return term_key(value)
    return (0,) if value[0] == 1 else (1, term_key(value[1]))


def quad_key(quad: Value) -> Value:
    return tuple(component_key(index, value) for index, value in enumerate(quad))


def freeze(value: Any) -> Any:
    return tuple(freeze(v) for v in value) if isinstance(value, list) else value


# The construction.


@dataclass(frozen=True)
class Block:
    kind: str
    data: bytes
    identity: bytes
    offset: int
    lower: Value | None
    rows: int

    @property
    def located(self) -> Value:
        return (self.identity, self.offset, len(self.data))


@dataclass(frozen=True)
class Snapshot:
    data: bytes
    blocks: list[Block]
    manifest: Block
    height: int


type Forge = Callable[[str, int, Value], Value | bytes]


def build_snapshot(
    source: Source,
    page_rows: int = PAGE_ROWS,
    fanout: int = FANOUT,
    *,
    forge: Forge | None = None,
    omit: tuple[Value, ...] = (),
) -> Snapshot:
    """Build the snapshot of 4.5, or a hostile one whose blocks are all authentic.

    `omit` leaves quads out of the sorted projection, and `forge` replaces the value
    or the encoding of one block before it is placed. Every identity, offset and
    length is then computed over the bytes written, so each block verifies.
    """
    quads = [q for q in sorted(source.quads, key=quad_key) if q not in omit]
    if len(set(quads)) != len(quads):
        raise ValueError("the projection is a set")
    out = bytearray()
    blocks: list[Block] = []

    def place(kind: str, value: Value, lower: Value | None, rows: int) -> Block:
        written: Value | bytes = value
        if forge is not None:
            written = forge(kind, sum(1 for b in blocks if b.kind == kind), value)
        data = written if isinstance(written, bytes) else cbor2.dumps(written)
        block = Block(kind, data, unit_digest(data), len(out), lower, rows)
        out.extend(data)
        blocks.append(block)
        return block

    cut = [quads[i : i + page_rows] for i in range(0, len(quads), page_rows)] or [[]]
    level = [
        place("page", (BLOCK_PAGE, tuple(rows)), rows[0] if i else None, len(rows))
        for i, rows in enumerate(cut)
    ]
    height = 0
    while height == 0 or len(level) > 1:
        height += 1
        level = [
            place(
                "directory",
                (
                    BLOCK_DIRECTORY,
                    height,
                    tuple(
                        ((1,) if c.lower is None else (2, c.lower), c.located, c.rows)
                        for c in children
                    ),
                ),
                children[0].lower,
                sum(c.rows for c in children),
            )
            for children in (
                level[i : i + fanout] for i in range(0, len(level), fanout)
            )
        ]
    manifest = place(
        "manifest",
        (
            BLOCK_MANIFEST,
            SNAPSHOT_VERSION,
            (HASH_BLAKE3_256, source.state),
            (LAW_P3_10A, VARIANT_VISIBLE),
            (AUDIENCE_PUBLIC,),
            (len(quads), source.dataset_digest),
            tuple(sorted(source.empty_graphs, key=term_key)),
            (page_rows, fanout),
            ((ORDER_SPOG, height, level[0].located),),
        ),
        None,
        len(quads),
    )
    out.extend(trailer(manifest.offset, len(manifest.data)))
    return Snapshot(bytes(out), blocks, manifest, height)


def trailer(offset: int, length: int) -> bytes:
    """The fixed-length trailer: its two uint are written with the 8-byte head."""
    data = (
        b"\x83"
        + cbor2.dumps(TRAILER_TAG)
        + b"\x1b"
        + offset.to_bytes(8, "big")
        + b"\x1b"
        + length.to_bytes(8, "big")
    )
    if len(data) != TRAILER_LENGTH:
        raise ValueError("the trailer has a fixed length")
    return data


# The query procedure.


@dataclass(frozen=True)
class Fetch:
    kind: str
    identity: bytes


@dataclass(frozen=True)
class Request:
    # `None` for a withheld trailer: the reader does not learn its offset (4.9 step 1).
    offset: int | None
    length: int
    served: bool
    identity: bytes | None


def http_range(offset: int | None, length: int, *, trailer: bool) -> str:
    if trailer:
        return f"bytes=-{length}"
    if offset is None:
        raise ValueError("a block request requires an offset")
    return f"bytes={offset}-{offset + length - 1}"


@dataclass(frozen=True)
class Capacity:
    bytes_per_block: int | None = None
    blocks_per_query: int | None = None

    def admits(self, length: int, obtained: int) -> bool:
        return (self.bytes_per_block is None or length <= self.bytes_per_block) and (
            self.blocks_per_query is None or obtained < self.blocks_per_query
        )


class Stop(Exception):
    """The procedure ends with this result (`unsupported` or `failed`)."""

    def __init__(self, result: Value) -> None:
        super().__init__(result)
        self.result = result


def unsupported(reason: str) -> Stop:
    return Stop((RESULT_UNSUPPORTED, UNSUPPORTED[reason]))


def failed(reason: str, block: bytes | None) -> Stop:
    named = (1,) if block is None else (2, block)
    return Stop((RESULT_FAILED, named, FAILED[reason]))


def prefix_cmp(key: Value, bound: Value) -> int:
    head = key[: len(bound)]
    return (head > bound) - (head < bound)


def decides(lower: Value | None, upper: Value | None, bound: Value) -> bool:
    """A node decides when its interval can hold a key with the bound prefix."""
    return (lower is None or prefix_cmp(lower, bound) <= 0) and (
        upper is None or prefix_cmp(upper, bound) >= 0
    )


@dataclass
class Reader:
    snapshot: bytes
    withheld: set[bytes]
    replaced: dict[bytes, bytes]
    transcript: list[Request]
    trailer_withheld: bool = False

    def get(self, offset: int, length: int, identity: bytes | None) -> bytes | None:
        """Serve a range; a holder may withhold a block or serve other bytes for it.

        The trailer has no identity: a holder that withholds it is the
        `trailer_withheld`
        case, and the reader then records its request without an offset (4.9 step 1).
        """
        served = identity not in self.withheld and not (
            identity is None and self.trailer_withheld
        )
        known = None if identity is None and not served else offset
        self.transcript.append(Request(known, length, served, identity))
        if not served:
            return None
        if identity in self.replaced:
            return self.replaced[identity]
        return self.snapshot[offset : offset + length]


def parse_trailer(end: bytes, total: int) -> tuple[int, int]:
    """Step 1: the manifest range of a trailer that ends the object of `total` bytes."""
    head = b"\x83" + cbor2.dumps(TRAILER_TAG)
    if (
        len(end) != TRAILER_LENGTH
        or not end.startswith(head)
        or end[15] != 0x1B
        or end[24] != 0x1B
    ):
        raise failed("trailer", None)
    offset = int.from_bytes(end[16:24], "big")
    length = int.from_bytes(end[25:33], "big")
    if offset + length != total - TRAILER_LENGTH:
        raise failed("trailer", None)
    return offset, length


def check_identity(data: bytes, identity: bytes, length: int) -> None:
    if len(data) != length or unit_digest(data) != identity:
        raise failed("identity", identity)


def decode_block(data: bytes, identity: bytes) -> Value:
    """The structure check of one block: one deterministic encoding."""
    try:
        value = freeze(cbor2.loads(data))
        deterministic = cbor2.dumps(cbor2.loads(data)) == data
    except Exception:
        raise failed("structure", identity) from None
    if not deterministic or not isinstance(value, tuple):
        raise failed("structure", identity)
    return value


def verify(
    block: Value,
    level: int,
    lower: Value | None,
    upper: Value | None,
    rows: int,
    identity: bytes,
) -> dict[bytes, int]:
    """The structure, fence and count checks of step 4; return each child's rows."""

    def inside(key: Value) -> bool:
        return (lower is None or key >= lower) and (upper is None or key < upper)

    if level == 0:
        if len(block) != 2 or block[0] != BLOCK_PAGE or not isinstance(block[1], tuple):
            raise failed("structure", identity)
        keys = [quad_key(row) for row in block[1]]
        if any(a >= b for a, b in pairwise(keys)) or not all(map(inside, keys)):
            raise failed("fence", identity)
        if lower is not None and (not keys or keys[0] != lower):
            raise failed("fence", identity)
        if not keys and upper is not None:
            raise failed("fence", identity)
        if len(keys) != rows:
            raise failed("count", identity)
        return {}
    if len(block) != 3 or block[0] != BLOCK_DIRECTORY or block[1] != level:
        raise failed("structure", identity)
    if not block[2]:
        raise failed("structure", identity)
    fences = [None if e[0][0] == 1 else quad_key(e[0][1]) for e in block[2]]
    if fences[0] != lower or any(f is None for f in fences[1:]):
        raise failed("fence", identity)
    present = [f for f in fences[1:] if f is not None]
    if any(a >= b for a, b in pairwise(present)) or not all(map(inside, present)):
        raise failed("fence", identity)
    if lower is not None and present and present[0] <= lower:
        raise failed("fence", identity)
    if sum(e[2] for e in block[2]) != rows:
        raise failed("count", identity)
    return {e[1][0]: e[2] for e in block[2]}


def query(
    snapshot: bytes,
    pin: bytes,
    order: int,
    slots: tuple[Value | None, ...],
    withheld: set[bytes],
    replaced: dict[bytes, bytes] | None = None,
    capacity: Capacity | None = None,
    trailer_withheld: bool = False,
) -> tuple[Value, list[Fetch], list[Request]]:
    """Run the procedure of 4.9: the result, its evidence, the requests.

    The evidence lists the blocks obtained and verified before the procedure
    stopped, in its order. `slots` holds one entry per component: a bound term, or
    `None` for a variable; the graph slot holds the graph term itself. An absent
    `capacity` is no limit.
    """
    capacity = Capacity() if capacity is None else capacity
    reader = Reader(snapshot, withheld, replaced or {}, [], trailer_withheld)
    evidence: list[Fetch] = []
    try:
        result = run(reader, pin, order, slots, capacity, evidence)
    except Stop as stop:
        identities = tuple(fetch.identity for fetch in evidence)
        result = (*stop.result, identities)
    return result, evidence, reader.transcript


def run(
    reader: Reader,
    pin: bytes,
    order: int,
    slots: tuple[Value | None, ...],
    capacity: Capacity,
    evidence: list[Fetch],
) -> Value:
    total = len(reader.snapshot)
    end = reader.get(total - TRAILER_LENGTH, TRAILER_LENGTH, None)
    unobtained = (RESULT_INCOMPLETE, (), ((pin, MISSING_WITHHELD),), ())
    if end is None:
        return unobtained
    manifest_offset, manifest_length = parse_trailer(end, total)
    if not capacity.admits(manifest_length, obtained=0):
        return (RESULT_INCOMPLETE, (), ((pin, MISSING_CAPACITY),), ())
    data = reader.get(manifest_offset, manifest_length, pin)
    if data is None:
        return unobtained
    check_identity(data, pin, manifest_length)
    try:
        head = cbor2.loads(data)
    except Exception:
        raise failed("structure", pin) from None
    if not (
        isinstance(head, list)
        and len(head) >= 2
        and head[0] == BLOCK_MANIFEST
        and isinstance(head[1], int)
    ):
        raise failed("structure", pin)
    evidence.append(Fetch("manifest", pin))
    if head[1] != SNAPSHOT_VERSION:
        raise unsupported("version")
    manifest = decode_block(data, pin)
    if len(manifest) != 9:
        raise failed("structure", pin)
    projection = manifest[3]
    if not (
        isinstance(projection, list | tuple)
        and len(projection) == 2
        and all(type(item) is int and item >= 0 for item in projection)
    ):
        raise failed("structure", pin)
    if projection[0] != LAW_P3_10A or projection[1] not in READER_VARIANTS:
        raise unsupported("projection")
    if manifest[4] != (AUDIENCE_PUBLIC,):
        raise unsupported("audience")
    held = {entry[0]: entry for entry in manifest[8]}
    if order not in held:
        raise unsupported("order")
    bound = tuple(
        v for v in takewhile(lambda slot: slot is not None, slots) if v is not None
    )
    if any(slot is not None for slot in slots[len(bound) :]) or order != ORDER_SPOG:
        raise unsupported("pattern")
    bound_key = tuple(
        component_key(i, (2, v) if i == 3 else v) for i, v in enumerate(bound)
    )
    _, height, root = held[order]
    rows: list[Value] = []
    missing: list[tuple[bytes, int]] = []
    counts: dict[bytes, int] = {}
    obtained = 1
    frontier: list[tuple[Value, Value | None, Value | None, int]] = [
        (root, None, None, height)
    ]
    while frontier:
        below: list[tuple[Value, Value | None, Value | None, int]] = []
        for (identity, offset, length), lower, upper, level in frontier:
            if not capacity.admits(length, obtained):
                missing.append((identity, MISSING_CAPACITY))
                continue
            data = reader.get(offset, length, identity)
            if data is None:
                missing.append((identity, MISSING_WITHHELD))
                continue
            obtained += 1
            check_identity(data, identity, length)
            block = decode_block(data, identity)
            expected = manifest[5][0] if level == height else counts[identity]
            counts.update(verify(block, level, lower, upper, expected, identity))
            evidence.append(Fetch("directory" if level else "page", identity))
            if level == 0:
                rows.extend(
                    r for r in block[1] if prefix_cmp(quad_key(r), bound_key) == 0
                )
                continue
            entries = block[2]
            for index, (fence, child, _rows) in enumerate(entries):
                child_lower = lower if fence[0] == 1 else quad_key(fence[1])
                after = entries[index + 1][0] if index + 1 < len(entries) else None
                child_upper = upper if after is None else quad_key(after[1])
                if decides(child_lower, child_upper, bound_key):
                    below.append((child, child_lower, child_upper, level - 1))
        frontier = below
    identities = tuple(fetch.identity for fetch in evidence)
    if missing:
        return (RESULT_INCOMPLETE, tuple(rows), tuple(missing), identities)
    if rows:
        return (RESULT_EXACT, tuple(rows), identities)
    return (RESULT_ABSENT, identities)


# Plain renderings for the description.


def plain_term(value: Value) -> str:
    if value[0] == TERM_IRI:
        return f"<{value[1]}>"
    if value[0] == TERM_LITERAL and value[2] == FORM_TYPED:
        return f'"{value[1]}"^^<{value[3]}>'
    if value[0] == TERM_LITERAL:
        return f'"{value[1]}"@{value[3]}'
    if value[0] == TERM_BLANK:
        return f"_:{value[1].hex()}"
    if value[0] == TERM_TRIPLE:
        return "<<( " + " ".join(plain_term(part) for part in value[1:4]) + " )>>"
    raise ValueError(f"no plain form for {value}")


def plain_quad(row: Value) -> list[str]:
    graph = "default" if row[3][0] == 1 else plain_term(row[3][1])
    return [plain_term(row[0]), plain_term(row[1]), plain_term(row[2]), graph]


def inputs_record(page_rows: int, fanout: int) -> object:
    return {
        "projection": "visible",
        "audience": "public",
        "page_rows": page_rows,
        "fanout": fanout,
    }


def certify_case(
    source: Source,
    snapshot: Snapshot,
    *,
    label: str = "certify",
    note: str = _CERTIFY_NOTE,
    source_file: str = "source.bin",
    snapshot_file: str = "snapshot.bin",
    page_rows: int = PAGE_ROWS,
    fanout: int = FANOUT,
) -> object:
    return {
        "label": label,
        "note": note,
        "source_file": source_file,
        "snapshot_file": snapshot_file,
        "inputs": inputs_record(page_rows, fanout),
        "result": {
            "outcome": "certified",
            "source_state": source.state.hex(),
            "dataset_digest": source.dataset_digest.hex(),
            "quad_count": len(source.quads),
            "empty_graphs_plain": [
                plain_term(g) for g in sorted(source.empty_graphs, key=term_key)
            ],
            "snapshot_identity": snapshot.manifest.identity.hex(),
            "snapshot_length": len(snapshot.data),
            "manifest": snapshot.manifest.data.hex(),
        },
        "blocks": [
            {
                "kind": block.kind,
                "identity": block.identity.hex(),
                "offset": block.offset,
                "length": len(block.data),
                "rows": block.rows,
                "lower_plain": None if block.lower is None else plain_quad(block.lower),
            }
            for block in snapshot.blocks
        ],
        "quads_plain": [plain_quad(q) for q in sorted(source.quads, key=quad_key)],
    }


def not_certified_case(
    label: str,
    note: str,
    held: Snapshot,
    constructed: Snapshot,
    snapshot_file: str,
    page_rows: int = PAGE_ROWS,
    fanout: int = FANOUT,
) -> object:
    """A certifier that rebuilds the projection finds another snapshot identity."""
    known = {b.identity for b in constructed.blocks}
    return {
        "label": label,
        "note": note,
        "source_file": "source.bin",
        "snapshot_file": snapshot_file,
        "inputs": inputs_record(page_rows, fanout),
        "result": {
            "outcome": "not certified",
            "snapshot_identity": held.manifest.identity.hex(),
            "construction_identity": constructed.manifest.identity.hex(),
            "blocks_not_constructed": [
                {"kind": b.kind, "identity": b.identity.hex()}
                for b in held.blocks
                if b.identity not in known
            ],
        },
    }


def outcome_name(result: Value) -> str:
    """The plain name of the outcome of a `snapshot_result`."""
    kind = result[0]
    if kind == RESULT_UNSUPPORTED:
        return "unsupported/" + next(
            k for k, v in UNSUPPORTED.items() if v == result[1]
        )
    if kind == RESULT_FAILED:
        return "failed/" + next(k for k, v in FAILED.items() if v == result[2])
    if kind == RESULT_INCOMPLETE:
        names = {MISSING_WITHHELD: "withheld", MISSING_CAPACITY: "capacity"}
        return "incomplete/" + "+".join(sorted({names[m[1]] for m in result[2]}))
    return "exact" if kind == RESULT_EXACT else "absent"


def pattern_record(order: int, slots: tuple[Value | None, ...]) -> Value:
    return (order, tuple((1,) if v is None else (2, v) for v in slots))


def subject_slots(*bound: Value) -> tuple[Value | None, ...]:
    return bound + (None,) * (4 - len(bound))


def query_case(
    snapshot: bytes,
    pin: bytes,
    label: str,
    note: str,
    slots: tuple[Value | None, ...],
    *,
    snapshot_file: str = "snapshot.bin",
    order: int = ORDER_SPOG,
    withheld: frozenset[bytes] = frozenset(),
    replaced: dict[bytes, bytes] | None = None,
    capacity: Capacity | None = None,
    expect: str | None = None,
    source_rows: list[Value] | None = None,
    trailer_withheld: bool = False,
) -> object:
    capacity = Capacity() if capacity is None else capacity
    result, evidence, transcript = query(
        snapshot,
        pin,
        order,
        slots,
        set(withheld),
        replaced,
        capacity,
        trailer_withheld=trailer_withheld,
    )
    named = expect is not None
    if expect is not None and outcome_name(result) != expect:
        raise ValueError(f"{label}: expected {expect}, the procedure gave {result}")
    rows = result[1] if result[0] in (RESULT_EXACT, RESULT_INCOMPLETE) else ()
    bound = [v for v in slots if v is not None]
    read: dict[str, Any] = {
        "pin": pin.hex(),
        "withheld": sorted(identity.hex() for identity in withheld),
    }
    if trailer_withheld:
        read["trailer_withheld"] = True
    if replaced:
        read["replaced"] = {k.hex(): v.hex() for k, v in sorted(replaced.items())}
    if capacity != Capacity():
        read["capacity"] = {
            "bytes_per_block": capacity.bytes_per_block,
            "blocks_per_query": capacity.blocks_per_query,
        }
    query_record: dict[str, Any] = {
        "pattern": cbor2.dumps(pattern_record(order, slots)).hex(),
        "bound_plain": [plain_term(v) for v in bound],
    }
    prefix = all(v is not None for v in slots[: len(bound)])
    if not prefix or order != ORDER_SPOG or named:
        query_record["bound_slots"] = [
            ("subject", "predicate", "object", "graph")[i]
            for i, v in enumerate(slots)
            if v is not None
        ]
    case: dict[str, Any] = {
        "label": label,
        "note": note,
        "input_file": snapshot_file,
        "read": read,
        "query": query_record,
        "result": cbor2.dumps(result).hex(),
    }
    if named:
        case["outcome"] = outcome_name(result)
    case["rows_plain"] = [plain_quad(row) for row in rows]
    case["evidence"] = [
        {"kind": f.kind, "identity": f.identity.hex()} for f in evidence
    ]
    case["transcript"] = [
        {
            "range": [r.offset, r.length],
            "http_range": http_range(r.offset, r.length, trailer=r.identity is None),
            "served": r.served,
            "block": None if r.identity is None else r.identity.hex(),
            **(
                {"served_length": len(replaced[r.identity])}
                if replaced and r.identity in replaced and r.served
                else {}
            ),
        }
        for r in transcript
    ]
    if source_rows is not None:
        case["source_rows_plain"] = [plain_quad(row) for row in source_rows]
    return case


def matches(source: Source, bound: tuple[Value, ...]) -> list[Value]:
    """The quads of the projection whose key has the bound prefix, by brute force."""
    key = tuple(component_key(i, (2, v) if i == 3 else v) for i, v in enumerate(bound))
    return [
        q
        for q in sorted(source.quads, key=quad_key)
        if prefix_cmp(quad_key(q), key) == 0
    ]


def iri(name: str) -> Value:
    return (TERM_IRI, _E + name)


def cases(source_bytes: bytes, source: Source, snapshot: Snapshot) -> Iterator[object]:
    second_page = [b for b in snapshot.blocks if b.kind == "page"][1].identity
    pin = snapshot.manifest.identity
    yield certify_case(source, snapshot)
    for label, note, subject, withheld in (
        ("hit", _HIT_NOTE, "b", frozenset[bytes]()),
        ("absent-neighbour", _ABSENT_NOTE, "c", frozenset[bytes]()),
        ("absent-withheld", _WITHHELD_NOTE, "c", frozenset({second_page})),
    ):
        yield query_case(
            snapshot.data,
            pin,
            label,
            note,
            subject_slots(iri(subject)),
            withheld=withheld,
        )
    yield query_case(
        snapshot.data,
        pin,
        "withheld-trailer",
        _TRAILER_NOTE,
        subject_slots(iri("b")),
        trailer_withheld=True,
        expect="incomplete/withheld",
    )


# Expected evidence and ranges, derived from the proposal text (4.8, 4.9 and 4.11) and
# the block layout of 4.5. They use no part of the query procedure above.

_QUERIES = (
    ("hit", "b", False, False),
    ("absent-neighbour", "c", False, False),
    ("absent-withheld", "c", True, False),
    ("withheld-trailer", "b", False, True),
)


def derive(
    source: Source, snapshot: Snapshot, subject: str, withhold: bool, trailer: bool
) -> object:
    """Derive the evidence, the result kind and the ranges of one subject lookup.

    The pages are the leaf blocks in key order. The interval of page `i` is from its
    fence to the fence of page `i + 1`. A page decides the subject `s` when the subject
    of its lower fence is at most `s` and the subject of its upper fence is at least `s`
    (4.8). The manifest and the root always decide. The second deciding page is the one
    that the case withholds when `withhold` is set. When `trailer` is set the holder
    withholds the trailer: the procedure stops at step 1 with no evidence, and the
    suffix request has no offset (4.9 step 1).
    """
    if trailer:
        return {
            "outcome": "incomplete",
            "evidence": [],
            "missing": [
                {"identity": snapshot.manifest.identity.hex(), "reason": "withheld"}
            ],
            "rows_plain": [],
            "requests": [("trailer", None, TRAILER_LENGTH, None, False)],
        }
    bound = (_E + subject).encode()
    sorted_quads = sorted(source.quads, key=quad_key)
    pages = [b for b in snapshot.blocks if b.kind == "page"]
    directories = [b for b in snapshot.blocks if b.kind == "directory"]
    if len(directories) != 1:
        raise ValueError("this fixture has one directory, the root")
    root = directories[0]
    deciding: list[int] = []
    for i, page in enumerate(pages):
        lower = page.lower
        upper = pages[i + 1].lower if i + 1 < len(pages) else None
        if (lower is None or lower[0][1].encode() <= bound) and (
            upper is None or upper[0][1].encode() >= bound
        ):
            deciding.append(i)
    withheld = [pages[deciding[0]].identity] if withhold else []
    obtained = [pages[i] for i in deciding if pages[i].identity not in withheld]
    matches = [
        q
        for i in deciding
        if pages[i].identity not in withheld
        for q in sorted_quads[i * PAGE_ROWS : (i + 1) * PAGE_ROWS]
        if q[0][1].encode() == bound
    ]
    if withheld:
        outcome = "incomplete"
    elif matches:
        outcome = "exact"
    else:
        outcome = "absent"

    def interval(i: int) -> object:
        lower = pages[i].lower
        upper = pages[i + 1].lower if i + 1 < len(pages) else None
        return {
            "lower": None if lower is None else plain_quad(lower),
            "upper": None if upper is None else plain_quad(upper),
        }

    evidence: list[object] = [
        {
            "kind": "manifest",
            "identity": snapshot.manifest.identity.hex(),
            "covers": "the pin",
        },
        {
            "kind": "directory",
            "identity": root.identity.hex(),
            "covers": "the whole key space",
        },
    ]
    evidence.extend(
        {
            "kind": "page",
            "identity": page.identity.hex(),
            "covers": interval(i),
            "matching_rows": sum(
                1
                for q in sorted_quads[i * PAGE_ROWS : (i + 1) * PAGE_ROWS]
                if q[0][1].encode() == bound
            ),
        }
        for i in deciding
        for page in [pages[i]]
        if page in obtained
    )
    manifest = snapshot.manifest
    requests: list[tuple[str, int, int, str | None, bool]] = [
        ("trailer", len(snapshot.data) - TRAILER_LENGTH, TRAILER_LENGTH, None, True),
        (
            "manifest",
            manifest.offset,
            len(manifest.data),
            manifest.identity.hex(),
            True,
        ),
        ("directory", root.offset, len(root.data), root.identity.hex(), True),
    ]
    requests.extend(
        (
            "page",
            pages[i].offset,
            len(pages[i].data),
            pages[i].identity.hex(),
            pages[i].identity not in withheld,
        )
        for i in deciding
    )
    return {
        "outcome": outcome,
        "evidence": evidence,
        "missing": [{"identity": m.hex(), "reason": "withheld"} for m in withheld],
        "rows_plain": [plain_quad(q) for q in matches],
        "requests": requests,
    }


def external_record(source: Source, snapshot: Snapshot) -> object:
    """Describe the external packing: the physical bytes and the logical identity."""
    return {
        "name": "snapshot/spog-public/external",
        "status": _PROPOSAL_STATUS,
        "note": (
            "the snapshot as a separate immutable object: the physical bytes are the "
            "whole file snapshot.bin, the blocks are its items in order and the "
            "trailer is its last 33 bytes. The logical rows, the projection and the "
            "snapshot identity equal those of snapshot-embedded.bin."
        ),
        "object_file": "snapshot.bin",
        "physical": {
            "length": len(snapshot.data),
            "sha256": hashlib.sha256(snapshot.data).hexdigest(),
            "trailer": snapshot.data[-TRAILER_LENGTH:].hex(),
            "blocks": [
                {
                    "kind": b.kind,
                    "identity": b.identity.hex(),
                    "offset": b.offset,
                    "length": len(b.data),
                }
                for b in snapshot.blocks
            ],
        },
        "logical": {
            "quad_count": len(source.quads),
            "rows_plain": [plain_quad(q) for q in sorted(source.quads, key=quad_key)],
            "empty_graphs_plain": [
                plain_term(g) for g in sorted(source.empty_graphs, key=term_key)
            ],
        },
        "projection_identity": {
            "law": LAW_P3_10A,
            "variant": "visible",
            "audience": "public",
            "source_state": source.state.hex(),
            "dataset_digest": source.dataset_digest.hex(),
            "snapshot_identity": snapshot.manifest.identity.hex(),
            "layout": {"page_rows": PAGE_ROWS, "fanout": FANOUT},
        },
        "embedded_packing": "snapshot-embedded.bin",
    }


def evidence_and_ranges(
    source: Source, snapshot: Snapshot, cases_json: list[Any]
) -> tuple[object, object]:
    """Write the evidence and the ranges, and check them against the procedure."""
    total = len(snapshot.data)
    evidence_cases: list[object] = []
    range_cases: list[object] = []
    for label, subject, withhold, trailer in _QUERIES:
        derived: Any = derive(source, snapshot, subject, withhold, trailer)
        case = next(c for c in cases_json if c["label"] == label)
        if [e["identity"] for e in derived["evidence"]] != [
            e["identity"] for e in case["evidence"]
        ]:
            raise ValueError(
                f"the derived evidence of {label} differs from the procedure"
            )
        if [list(r[1:3]) for r in derived["requests"]] != [
            t["range"] for t in case["transcript"]
        ]:
            raise ValueError(f"the derived ranges of {label} differ from the procedure")
        evidence_cases.append(
            {
                "label": label,
                "query": {"subject_plain": plain_term((TERM_IRI, _E + subject))},
                "outcome": derived["outcome"],
                "evidence": derived["evidence"],
                "missing": derived["missing"],
                "rows_plain": derived["rows_plain"],
            }
        )
        reads = [
            {
                "kind": kind,
                "http_range": http_range(offset, length, trailer=kind == "trailer"),
                "resolved": None if offset is None else [offset, length],
                "block": identity,
                "served": served,
            }
            for kind, offset, length, identity, served in derived["requests"]
        ]
        range_cases.append(
            {
                "label": label,
                "reads": reads,
                "requests": len(reads),
                "bytes_requested": sum(
                    length for _k, _o, length, _i, _s in derived["requests"]
                ),
                "bytes_served": sum(
                    length
                    for _k, _o, length, _i, served in derived["requests"]
                    if served
                ),
            }
        )
    status = _PROPOSAL_STATUS
    evidence_file = {
        "name": "snapshot/spog-public/evidence",
        "status": status,
        "note": (
            "the evidence of each query is the list of the identities of the deciding "
            "blocks that the reader obtained and verified, in the order of the "
            "procedure (4.8). It is defined by block identity and holds for any "
            "coalescing of the requests that fetched the blocks."
        ),
        "snapshot_file": "snapshot.bin",
        "cases": evidence_cases,
    }
    ranges_file = {
        "name": "snapshot/spog-public/ranges",
        "status": status,
        "note": (
            "the byte ranges each query reads, one request per block in the order of "
            "the procedure (4.9, 4.11), kept apart from the result and the evidence. "
            "Coalescing requests is a transport choice and changes this file, never "
            "the evidence. The trailer is a suffix range; `resolved` is its offset "
            "and length in the object, or null when a withheld trailer leaves the "
            "offset unknown."
        ),
        "snapshot_file": "snapshot.bin",
        "snapshot_length": total,
        "cases": range_cases,
    }
    return evidence_file, ranges_file


BLOB_FRAME = 9
# The blob content is `[unit_digest, media_type]`, and `media_type` is an option,
# written `[1]` when absent (P1, the frame registry and the option encoding).
MEDIA_TYPE_ABSENT = [1]


def build_embedded(snapshot: Snapshot) -> bytes:
    """Return the snapshot as a GTS segment whose blob frames hold its blocks in order.

    Each block of the external object is one blob frame whose content is its unit digest
    with no media type, and whose payload is the block. The segment ends with a commit.
    Discovery of the manifest inside the segment is not settled by the proposal.
    """
    writer = SegmentWriter()
    for block in snapshot.blocks:
        writer.append(BLOB_FRAME, [block.identity, MEDIA_TYPE_ABSENT], block.data)
    writer.commit()
    return writer.to_bytes()


# The entries beyond the base entry. Each returns its files and its description; the
# expected outcome of every query case is named and checked against the procedure.

type Files = dict[str, bytes]

_X = ("blank", "x")
_Y = ("blank", "y")
_T1 = ("triple", "b", "p1", "c")
_T2 = ("triple", _X, "p1", _T1)
_BLANK_QUADS: list[tuple[Spec, Spec, Spec, Spec | None]] = [
    ("a", "p1", _X, None),
    (_X, "p1", "e", None),
    (_X, "p2", "c", "g1"),
    (_X, "p2", "d", "g2"),
    ("s", "p2", _X, "g2"),
    ("a", "p3", _T1, None),
    ("a", "p3", _T2, None),
    (_Y, "p1", "a", None),
]
_BLANK_EMPTY = ["h"]

_HIGH_QUADS: list[tuple[Spec, Spec, Spec, Spec | None]] = [
    ("a", "p1", "o01", None),
    ("a", "p2", "o01", None),
    ("b", "p1", "o01", None),
    ("z", "p1", "o01", None),
    ("z", "p1", "o02", None),
    ("z", "p2", "o01", None),
    *(("h", "p1", f"o{n:02d}", None) for n in range(1, 5)),
    *(("h", "p2", f"o{n:02d}", None) for n in range(1, 5)),
    *(("h", "p3", f"o{n:02d}", None) for n in range(1, 3)),
]

_BLANK_NOTE = (
    "a source with blank nodes, nested triple terms and two named graphs: the blank "
    "node x occurs in the default graph and in the graphs g1 and g2, as a subject and "
    "as an object, and inside a nested triple term; the label of a blank node is the "
    "label of the canonical source, so one node has one label in every graph"
)
_BLANK_CERTIFY_NOTE = (
    "the construction applied to the state of blank-nodes/source.bin with the "
    "projection visible, the audience public and the layout [2, 16]"
)
_BLANK_HIT_IRI_NOTE = (
    "the subject a: its rows hold a blank node as an object, a triple term and a "
    "triple term that holds a blank node and another triple term, and the result is "
    "exact"
)
_BLANK_HIT_BLANK_NOTE = (
    "the subject is the blank node x, which stands in three graphs: the rows from "
    "the default graph and from g1 and g2 are returned once each"
)
_BLANK_HIT_TRIPLE_NOTE = (
    "the subject a, the predicate p3 and the object the nested triple term that "
    "holds a blank node: a bound term of tag 4 and depth 2 selects exactly one row"
)
_LAYOUT_NOTE = (
    "two layouts of the dataset of source.bin, [3, 16] (snapshot.bin) and [2, 3] "
    "(layouts/snapshot-2x3.bin, a root above two directories): the snapshot "
    "identities differ, the dataset digest and the state name are equal, and each "
    "query has the same rows in both"
)
_HIGH_NOTE = (
    "a high-degree subject h of ten rows between the subjects b and z, with pages of "
    "two rows and a fanout of three: its rows span six pages and three directories "
    "of level 1 under a root of level 2"
)
_HOSTILE_NOTE = (
    "snapshot objects whose blocks all verify against their own identity chain but "
    "that are not the construction of source.bin, and a holder that serves other "
    "bytes: a reader that holds only the snapshot applies the checks of step 4, and "
    "a certifier compares the snapshot identity with the construction"
)
_OUTCOMES_NOTE = (
    "the outcome unsupported in each reason, the outcome incomplete with the missing "
    "reason capacity, incomplete with the manifest withheld, and failed with the "
    "reason identity for a truncated, a stale and an other-layout block"
)


def check_oracle(
    source: Source, case: Any, slots: tuple[Value | None, ...], result: Value
) -> None:
    """An exact result holds the matching rows of the source, an absence none."""
    bound = tuple(v for v in slots if v is not None)
    truth = matches(source, bound)
    if result[0] == RESULT_EXACT and list(result[1]) != truth:
        raise ValueError(f"{case['label']}: rows differ from the source")
    if result[0] == RESULT_ABSENT and truth:
        raise ValueError(f"{case['label']}: an absence over matching rows")
    if result[0] == RESULT_INCOMPLETE and not set(result[1]) <= set(truth):
        raise ValueError(f"{case['label']}: a row that the source does not hold")


def run_cases(
    source: Source,
    snapshot: Snapshot,
    file: str,
    specs: list[tuple[str, str, tuple[Value | None, ...], str, dict[str, Any]]],
) -> list[object]:
    """Run each query case of a genuine snapshot and check it against the source."""
    out: list[object] = []
    for label, note, slots, expect, extra in specs:
        case: Any = query_case(
            snapshot.data,
            snapshot.manifest.identity,
            label,
            note,
            slots,
            snapshot_file=file,
            expect=expect,
            **extra,
        )
        check_oracle(
            source, case, slots, freeze(cbor2.loads(bytes.fromhex(case["result"])))
        )
        out.append(case)
    return out


def blank_entry() -> tuple[Files, object]:
    data = build_source(_BLANK_QUADS, _BLANK_EMPTY)
    source = read_source(data)
    snapshot = build_snapshot(source, 2, 16)
    x = next(q[0] for q in source.quads if q[2] == iri("e"))
    t2 = next(q[2] for q in source.quads if q[2][0] == TERM_TRIPLE and depth(q[2]) == 2)
    if x[0] != TERM_BLANK or len({q[0] for q in source.quads if q[2] == iri("e")}) != 1:
        raise ValueError("the blank node x is the subject of one row")
    graphs = {q[3] for q in source.quads if q[0] == x or q[2] == x}
    if len(graphs) < 3:
        raise ValueError("the blank node x must stand in several graphs")
    file = "blank-nodes/snapshot.bin"
    description = {
        "name": "snapshot/blank-nodes",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _BLANK_NOTE,
        "cases": [
            certify_case(
                source,
                snapshot,
                note=_BLANK_CERTIFY_NOTE,
                source_file="blank-nodes/source.bin",
                snapshot_file=file,
                page_rows=2,
                fanout=16,
            ),
            *run_cases(
                source,
                snapshot,
                file,
                [
                    (
                        "hit-iri",
                        _BLANK_HIT_IRI_NOTE,
                        subject_slots(iri("a")),
                        "exact",
                        {},
                    ),
                    (
                        "hit-blank",
                        _BLANK_HIT_BLANK_NOTE,
                        subject_slots(x),
                        "exact",
                        {},
                    ),
                    (
                        "hit-nested-triple",
                        _BLANK_HIT_TRIPLE_NOTE,
                        subject_slots(iri("a"), iri("p3"), t2),
                        "exact",
                        {},
                    ),
                ],
            ),
        ],
    }
    return {
        "blank-nodes/source.bin": data,
        file: snapshot.data,
    }, description


def layouts_entry(source: Source, snapshot: Snapshot) -> tuple[Files, object]:
    other = build_snapshot(source, 2, 3)
    file = "layouts/snapshot-2x3.bin"
    if other.height != 2 or snapshot.height != 1:
        raise ValueError("the layouts differ in height")
    if other.manifest.identity == snapshot.manifest.identity:
        raise ValueError("two layouts give one identity")
    specs: list[Any] = []
    agreement: list[object] = []
    for label, subject in (("hit", "b"), ("absent-neighbour", "c")):
        slots = subject_slots(iri(subject))
        first, _, _ = query(snapshot.data, snapshot.manifest.identity, 1, slots, set())
        second, _, _ = query(other.data, other.manifest.identity, 1, slots, set())
        if outcome_name(first) != outcome_name(second) or (
            first[0] == RESULT_EXACT and first[1] != second[1]
        ):
            raise ValueError("the layouts give different answers")
        specs.append(
            (
                f"{label}-2x3",
                f"the query of {label} of the base entry on the layout [2, 3]: the "
                "same answer, over other blocks",
                slots,
                outcome_name(first),
                {},
            )
        )
        agreement.append(
            {
                "subject_plain": plain_term(iri(subject)),
                "outcome": outcome_name(first),
                "rows_plain": [plain_quad(r) for r in first[1]]
                if first[0] == RESULT_EXACT
                else [],
            }
        )
    description = {
        "name": "snapshot/layouts",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _LAYOUT_NOTE,
        "cases": [
            certify_case(
                source,
                other,
                label="certify-2x3",
                note=(
                    "the construction applied to the state of source.bin with the "
                    "layout [2, 3]"
                ),
                snapshot_file=file,
                page_rows=2,
                fanout=3,
            ),
            *run_cases(source, other, file, specs),
            {
                "label": "agreement",
                "note": (
                    "the two layouts have equal dataset digest, state name and "
                    "answers, and different snapshot identities and heights"
                ),
                "layouts": [
                    {
                        "page_rows": rows,
                        "fanout": fan,
                        "height": built.height,
                        "snapshot_file": name,
                        "snapshot_identity": built.manifest.identity.hex(),
                    }
                    for rows, fan, built, name in (
                        (PAGE_ROWS, FANOUT, snapshot, "snapshot.bin"),
                        (2, 3, other, file),
                    )
                ],
                "dataset_digest": source.dataset_digest.hex(),
                "source_state": source.state.hex(),
                "answers": agreement,
            },
        ],
    }
    return {file: other.data}, description


def high_entry() -> tuple[Files, object]:
    data = build_source(_HIGH_QUADS, [])
    source = read_source(data)
    snapshot = build_snapshot(source, 2, 3)
    if snapshot.height != 2:
        raise ValueError("the high-degree snapshot needs two directory levels")
    level_one = [b for b in snapshot.blocks if b.kind == "directory"][:-1]
    file = "high-degree/snapshot.bin"
    description = {
        "name": "snapshot/high-degree",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _HIGH_NOTE,
        "cases": [
            certify_case(
                source,
                snapshot,
                note="the construction applied to the state of high-degree/source.bin "
                "with the layout [2, 3]",
                source_file="high-degree/source.bin",
                snapshot_file=file,
                page_rows=2,
                fanout=3,
            ),
            *run_cases(
                source,
                snapshot,
                file,
                [
                    (
                        "hit-high-degree",
                        "the subject h: its ten rows continue across six pages and "
                        "three directories of level 1, and every one is returned "
                        "once, ascending",
                        subject_slots(iri("h")),
                        "exact",
                        {},
                    ),
                    (
                        "hit-high-degree-predicate",
                        "the subject h and the predicate p2: a bound prefix of two "
                        "components inside the run of h, whose four rows continue "
                        "across a page boundary",
                        subject_slots(iri("h"), iri("p2")),
                        "exact",
                        {},
                    ),
                    (
                        "hit-left-neighbour",
                        "the subject b, whose one row shares its page with the "
                        "first row of h: the page before it decides too, because "
                        "its upper fence has the prefix b",
                        subject_slots(iri("b")),
                        "exact",
                        {},
                    ),
                    (
                        "absent-between",
                        "the subject c, which sorts between b and h: one page "
                        "decides under the first directory, and it holds no match",
                        subject_slots(iri("c")),
                        "absent",
                        {},
                    ),
                    (
                        "hit-withheld-directory",
                        "the query of hit-high-degree with the middle directory of "
                        "level 1 withheld: no block below it is visited, so the "
                        "rows of its pages are missing, and the result is "
                        "incomplete and names that directory only",
                        subject_slots(iri("h")),
                        "incomplete/withheld",
                        {"withheld": frozenset({level_one[1].identity})},
                    ),
                ],
            ),
        ],
    }
    return {"high-degree/source.bin": data, file: snapshot.data}, description


def trailer_bytes(snapshot: Snapshot, end: bytes) -> bytes:
    return snapshot.data[:-TRAILER_LENGTH] + end


def hostile_entry(source: Source, snapshot: Snapshot) -> tuple[Files, object]:
    quads = sorted(source.quads, key=quad_key)
    pages = [b for b in snapshot.blocks if b.kind == "page"]
    manifest = snapshot.manifest
    files: Files = {}
    cases_out: list[object] = []

    def forged(
        name: str,
        note: str,
        *,
        forge: Forge | None = None,
        omit: tuple[Value, ...] = (),
    ) -> tuple[Snapshot, str]:
        built = build_snapshot(source, forge=forge, omit=omit)
        file = f"hostile/{name}.bin"
        files[file] = built.data
        cases_out.append(
            not_certified_case(f"{name}-certify", note, built, snapshot, file)
        )
        return built, file

    def ask(
        built_data: bytes,
        pin: bytes,
        label: str,
        note: str,
        subject: str,
        expect: str,
        file: str,
        **extra: Any,
    ) -> None:
        slots = subject_slots(iri(subject))
        cases_out.append(
            query_case(
                built_data,
                pin,
                label,
                note,
                slots,
                snapshot_file=file,
                expect=expect,
                source_rows=matches(source, (iri(subject),)),
                **extra,
            )
        )

    def false_fence(kind: str, ordinal: int, value: Value) -> Value | bytes:
        if kind != "directory":
            return value
        entries = list(value[2])
        _, child, rows = entries[1]
        entries[1] = ((2, quads[4]), child, rows)
        return (value[0], value[1], tuple(entries))

    built, file = forged(
        "false-fence",
        "the snapshot whose root gives the second page a fence that is the key of "
        "its second row, not of its first: every block verifies against its own "
        "identity, and the snapshot is not the construction",
        forge=false_fence,
    )
    ask(
        built.data,
        built.manifest.identity,
        "false-fence-detected",
        "the subject b needs the second page: the page begins with a row below its "
        "fence, so the fence check of step 4 fails and names that page",
        "b",
        "failed/fence",
        file,
    )
    ask(
        built.data,
        built.manifest.identity,
        "false-fence-undetected",
        "the subject e needs the third page only: no deciding block meets the false "
        "fence, so the reader reports the exact rows; only certification finds the "
        "false fence",
        "e",
        "exact",
        file,
    )

    def false_count(kind: str, ordinal: int, value: Value) -> Value | bytes:
        if kind != "directory":
            return value
        entries = [
            (fence, child, rows + delta)
            for (fence, child, rows), delta in zip(value[2], (1, -1, 0), strict=True)
        ]
        return (value[0], value[1], tuple(entries))

    built, file = forged(
        "false-count",
        "the snapshot whose root gives the first page one row too many and the second "
        "one too few, so that the sum is the quad count: every block verifies, and the "
        "snapshot is not the construction",
        forge=false_count,
    )
    ask(
        built.data,
        built.manifest.identity,
        "false-count-detected",
        "the subject a needs the first page: it holds three rows and its entry counts "
        "four, so the count check of step 4 fails and names that page",
        "a",
        "failed/count",
        file,
    )
    ask(
        built.data,
        built.manifest.identity,
        "false-count-undetected",
        "the subject e needs the third page only, whose count is true: the reader "
        "reports the exact rows, and only certification finds the false counts",
        "e",
        "exact",
        file,
    )

    built, file = forged(
        "omitted-row",
        "the snapshot of a projection that lacks the sixth quad: its pages, fences "
        "and counts agree with each other and with the manifest, and the snapshot "
        "is not the construction",
        omit=(quads[5],),
    )
    ask(
        built.data,
        built.manifest.identity,
        "omitted-row-undetected",
        "the subject b: every check of step 4 passes, and the result is exact with "
        "three rows where the source holds four; only certification against the "
        "source finds the omission",
        "b",
        "exact",
        file,
    )

    def non_deterministic(kind: str, ordinal: int, value: Value) -> Value | bytes:
        if kind != "page" or ordinal != 1:
            return value
        data = cbor2.dumps(value)
        if data[0] != 0x82:
            raise ValueError("a page is an array of two items")
        return b"\x98\x02" + data[1:]

    built, file = forged(
        "non-deterministic",
        "the snapshot whose second page is written with a two-byte head for its "
        "array of two items: the page decodes to the same value, its identity is "
        "that of the bytes written, and the encoding is not the deterministic one",
        forge=non_deterministic,
    )
    ask(
        built.data,
        built.manifest.identity,
        "non-deterministic-structure",
        "the subject b needs the second page: its identity verifies, its bytes are "
        "not one deterministic encoding, so the structure check fails and names it",
        "b",
        "failed/structure",
        file,
    )

    page_bytes = pages[1].data
    swapped = page_bytes.replace(b"org/d", b"org/x", 1)
    if swapped == page_bytes or len(swapped) != len(page_bytes):
        raise ValueError("the replacement changes one byte of the page")
    ask(
        snapshot.data,
        manifest.identity,
        "replaced-page",
        "the holder serves, for the second page, bytes of the same length with one "
        "changed text byte: the identity check fails and names the page, and no "
        "row of the replaced block is used",
        "b",
        "failed/identity",
        "snapshot.bin",
        replaced={pages[1].identity: swapped},
    )
    forged_manifest = bytearray(manifest.data)
    forged_manifest[manifest.data.find(source.state)] ^= 1
    ask(
        snapshot.data,
        manifest.identity,
        "replaced-manifest",
        "the holder serves, for the manifest range, bytes with one changed byte of "
        "the state name: the identity check against the pin fails and names the pin",
        "b",
        "failed/identity",
        "snapshot.bin",
        replaced={manifest.identity: bytes(forged_manifest)},
    )

    end = bytearray(snapshot.data[-TRAILER_LENGTH:])
    end[14] = ord("X")
    tag_file = "hostile/trailer-tag.bin"
    files[tag_file] = trailer_bytes(snapshot, bytes(end))
    ask(
        files[tag_file],
        manifest.identity,
        "trailer-tag",
        "the last 33 bytes carry another text than the tag: they are not a trailer, "
        "and the outcome is failed with the reason trailer and no block",
        "b",
        "failed/trailer",
        tag_file,
    )
    range_file = "hostile/trailer-range.bin"
    files[range_file] = trailer_bytes(
        snapshot, trailer(manifest.offset, len(manifest.data) - 1)
    )
    ask(
        files[range_file],
        manifest.identity,
        "trailer-range",
        "the trailer is well formed but its manifest range ends one byte before the "
        "first byte of the trailer: the outcome is failed with the reason trailer "
        "and no block",
        "b",
        "failed/trailer",
        range_file,
    )
    description = {
        "name": "snapshot/hostile",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _HOSTILE_NOTE,
        "cases": cases_out,
    }
    return files, description


def outcomes_entry(source: Source, snapshot: Snapshot) -> tuple[Files, object]:
    manifest = snapshot.manifest
    root = next(b for b in snapshot.blocks if b.kind == "directory")
    files: Files = {}
    cases_out: list[object] = []
    slots_b = subject_slots(iri("b"))

    def unsupported_manifest(
        name: str,
        note: str,
        change: Callable[[Value], Value],
        reason: str | None = None,
        kind: str = "unsupported",
    ) -> None:
        def forge(kind: str, ordinal: int, value: Value) -> Value | bytes:
            return change(value) if kind == "manifest" else value

        built = build_snapshot(source, forge=forge)
        file = f"outcomes/{kind}-{name}.bin"
        files[file] = built.data
        cases_out.append(
            query_case(
                built.data,
                built.manifest.identity,
                f"{kind}-{name}",
                note,
                slots_b,
                snapshot_file=file,
                expect=f"{kind}/{reason or name}",
            )
        )

    unsupported_manifest(
        "version",
        "a manifest whose snapshot_version is 2 and whose other items are of no shape "
        "that this version defines: the reader checks only the array head and the "
        "version, and reports unsupported with the reason version",
        lambda v: (BLOCK_MANIFEST, 2, "a later layout"),
    )
    unsupported_manifest(
        "projection",
        "a manifest of version 1 whose projection law is 2: a law that the reader "
        "does not implement is unsupported with the reason projection",
        lambda v: (*v[:3], (2, VARIANT_VISIBLE), *v[4:]),
    )
    unsupported_manifest(
        "variant",
        "a manifest of version 1 whose projection is the law 1 and the variant 2 "
        "(whole): a variant outside the set that the reader's claim declares is "
        "unsupported with the reason projection",
        lambda v: (*v[:3], (LAW_P3_10A, VARIANT_WHOLE), *v[4:]),
        reason="projection",
    )
    unsupported_manifest(
        "float-variant",
        "a manifest of version 1 whose variant is the float 1.0: the variant is not "
        "a uint of the projection, so the structure check of step 4 fails before the "
        "claim is read, with the reason structure",
        lambda v: (*v[:3], (LAW_P3_10A, 1.0), *v[4:]),
        reason="structure",
        kind="failed",
    )
    unsupported_manifest(
        "audience",
        "a manifest of version 1 whose audience is 2: an audience that the reader "
        "does not implement is unsupported with the reason audience",
        lambda v: (*v[:4], (2,), *v[5:]),
    )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "unsupported-order",
            "a query of the order 2 over a snapshot whose manifest holds the order 1 "
            "only: unsupported with the reason order",
            slots_b,
            order=2,
            expect="unsupported/order",
        )
    )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "unsupported-pattern",
            "a pattern that binds the predicate and no subject: its bound slots are "
            "no prefix of spog, and no order of the manifest serves it, so it is "
            "unsupported with the reason pattern",
            (None, iri("p1"), None, None),
            expect="unsupported/pattern",
        )
    )
    if len(manifest.data) >= len(root.data):
        raise ValueError("the manifest must be shorter than the root")
    for limit, label, note, outcome in (
        (
            0,
            "zero-blocks",
            "Only the trailer is read. The pin is missing for capacity.",
            "incomplete/capacity",
        ),
        (
            1,
            "one-block",
            "The manifest verifies. The root is missing for capacity.",
            "incomplete/capacity",
        ),
        (
            4,
            "four-blocks",
            "The manifest, root and two deciding pages fit exactly.",
            "exact",
        ),
    ):
        cases_out.append(
            query_case(
                snapshot.data,
                manifest.identity,
                label,
                note,
                slots_b,
                capacity=Capacity(blocks_per_query=limit),
                expect=outcome,
            )
        )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "capacity-block",
            "the capacity is the length of the manifest in bytes per block: the root "
            "is longer, so it is missing with the reason capacity and is not "
            "requested, and the result has no row and names the root",
            slots_b,
            capacity=Capacity(bytes_per_block=len(manifest.data)),
            expect="incomplete/capacity",
        )
    )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "capacity-manifest",
            "the capacity is one byte less than the length of the manifest: the "
            "manifest is missing with the reason capacity and is not requested, so the "
            "result has no row, no evidence, and names the pin",
            slots_b,
            capacity=Capacity(bytes_per_block=len(manifest.data) - 1),
            expect="incomplete/capacity",
        )
    )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "capacity-blocks",
            "three blocks per query, the manifest among them: the manifest, the root "
            "and the first page are obtained, the second page would be the fourth "
            "and is missing with the reason capacity; the result holds the row of "
            "the first page and is not exact",
            slots_b,
            capacity=Capacity(blocks_per_query=3),
            expect="incomplete/capacity",
        )
    )
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "withheld-manifest",
            "the holder withholds the manifest range: the result is incomplete with no "
            "row, names the pin as the one missing block with the reason withheld, and "
            "has no evidence",
            slots_b,
            withheld=frozenset({manifest.identity}),
            expect="incomplete/withheld",
        )
    )
    pages = [b for b in snapshot.blocks if b.kind == "page"]
    earlier = build_snapshot(source, omit=(sorted(source.quads, key=quad_key)[5],))
    earlier_page = [b for b in earlier.blocks if b.kind == "page"][1]
    if earlier_page.data == pages[1].data:
        raise ValueError("the earlier page must differ")
    for label, note, served in (
        (
            "truncated-block",
            "the holder serves the second page cut short by five bytes, as a "
            "range response that ends early: the bytes are not the length of the "
            "located range and have another unit digest, so the identity check of "
            "step 4 fails and names the page",
            pages[1].data[:-5],
        ),
        (
            "stale-block",
            "the holder serves, for the range of the second page, the bytes of an "
            "earlier page that a cache kept, or that the holder served before the "
            "object changed during the read (the second page of a snapshot of a "
            "projection that lacked one quad): another unit digest, so the "
            "identity check of step 4 fails and names the page, whatever the "
            "validator of the transport",
            earlier_page.data,
        ),
    ):
        cases_out.append(
            query_case(
                snapshot.data,
                manifest.identity,
                label,
                note,
                slots_b,
                replaced={pages[1].identity: served},
                expect="failed/identity",
            )
        )
    other_layout = build_snapshot(source, 2, 3)
    other_page = [b for b in other_layout.blocks if b.kind == "page"][1]
    if other_page.data == pages[1].data:
        raise ValueError("the page of the other layout must differ")
    cases_out.append(
        query_case(
            snapshot.data,
            manifest.identity,
            "other-layout-block",
            "the holder serves, for the range of the second page, the second page of "
            "a snapshot of the same dataset with the layout [2, 3]: another unit "
            "digest, so the identity check of step 4 fails and names the page, and "
            "the read does not mix the structure of two snapshots",
            slots_b,
            replaced={pages[1].identity: other_page.data},
            expect="failed/identity",
        )
    )
    wide = build_snapshot(source, 6, 16)
    wide_pages = [b for b in wide.blocks if b.kind == "page"]
    wide_root = next(b for b in wide.blocks if b.kind == "directory")
    limit = max(len(wide.manifest.data), len(wide_root.data), len(wide_pages[1].data))
    if len(wide_pages[0].data) <= limit:
        raise ValueError("the first page must be longer than every other block")
    wide_file = "outcomes/snapshot-6x16.bin"
    files[wide_file] = wide.data
    cases_out.append(
        query_case(
            wide.data,
            wide.manifest.identity,
            "capacity-page",
            "the layout [6, 16], and a capacity that the longer first page exceeds "
            "and the other blocks meet: the subject d decides both pages, the first "
            "is missing with the reason capacity, and the rows of the second page "
            "come with it in an incomplete result",
            subject_slots(iri("d")),
            snapshot_file=wide_file,
            capacity=Capacity(bytes_per_block=limit),
            expect="incomplete/capacity",
        )
    )
    description = {
        "name": "snapshot/outcomes",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _OUTCOMES_NOTE,
        "cases": cases_out,
    }
    return files, description


def dump(value: object) -> str:
    return json.dumps(value, indent=1, ensure_ascii=False) + "\n"


def write(name: str, data: bytes, written: list[str]) -> None:
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    written.append(name)


def main() -> None:
    source_bytes = build_source()
    source = read_source(source_bytes)
    snapshot = build_snapshot(source)
    OUT.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    write("source.bin", source_bytes, written)
    write("snapshot.bin", snapshot.data, written)
    write("snapshot-embedded.bin", build_embedded(snapshot), written)
    description: dict[str, Any] = {
        "name": "snapshot/spog-public",
        "section": "GIP queryable snapshots",
        "status": "built and matches",
        "note": _ENTRY_NOTE,
        "cases": list(cases(source_bytes, source, snapshot)),
    }
    write("snapshot.json", dump(description).encode(), written)
    evidence, ranges = evidence_and_ranges(source, snapshot, description["cases"])
    write(
        "snapshot-external.json",
        dump(external_record(source, snapshot)).encode(),
        written,
    )
    write("snapshot-evidence.json", dump(evidence).encode(), written)
    write("snapshot-ranges.json", dump(ranges).encode(), written)
    for directory, (files, entry) in (
        ("blank-nodes", blank_entry()),
        ("layouts", layouts_entry(source, snapshot)),
        ("high-degree", high_entry()),
        ("hostile", hostile_entry(source, snapshot)),
        ("outcomes", outcomes_entry(source, snapshot)),
    ):
        for name, data in files.items():
            write(name, data, written)
        write(f"{directory}/snapshot.json", dump(entry).encode(), written)
    write("INDEX.md", _INDEX_TEXT.encode(), written)
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((OUT / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted(written)
        ),
        encoding="utf-8",
    )
    print((OUT / "SHA256SUMS").read_text(encoding="utf-8"), end="")


if __name__ == "__main__":
    main()
