# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Whole-input graph and blob content reading for GTS v2."""

from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from copy import copy
from dataclasses import dataclass, field, replace
from functools import partial
from hashlib import sha256
from typing import Literal, cast

from ._bundle_profile import BUNDLE_PROFILE
from ._container_profile import CANONICAL_CLAIM, CONTAINER_PROFILE
from ._container_profile import violations as container_violations
from ._content import ContentError, UnknownContentCode, judged
from ._decode import WireError, _Decoder
from ._dist_profile import DIST_PROFILE
from ._dist_profile import violations as dist_violations
from ._evidence_profile import EVIDENCE_PROFILE
from ._evidence_profile import violations as evidence_violations
from ._files_profile import FILES_PROFILE
from ._files_profile import violations as files_violations
from ._fold_record_lines import record_bodies
from ._labelling_result import ComponentStatistics, InputStatistics
from ._labelling_structure import Diagnostic
from ._nesting_probe import fails_before_refusal
from ._parity_verify import check_parity
from ._read_coverage import SegmentCoverage, file_coverage
from ._replay import ReplayCache
from ._rollset_profile import ROLLSET_PROFILE
from ._rollset_profile import violations as rollset_violations
from ._stream_profile import STREAM_PROFILE
from ._stream_profile import violations as stream_violations
from ._zstd import reference_encoder_available
from .access import Access, UnsupportedReadCapability
from .arrival import ArrivalCollector
from .authentication import (
    AuthenticationFrame,
    SegmentAuthentication,
    SegmentAuthenticator,
)
from .blobs import (
    BlobContent,
    BlobDeclaration,
    BlobRead,
    BlobSegment,
    BlobSet,
    ExternalBlob,
    StateValueScope,
    blob_set,
    decode_blob_content,
)
from .budget import (
    CANONICAL_CHECK,
    CRYPTOGRAPHIC,
    FOLD_LABELLING,
    LABELLING,
    OWN_FOLD_LABELLING,
    UINT_MAX,
    BudgetExhausted,
    BudgetRefusal,
    Cancelled,
    ReadCancelled,
    WorkBudget,
)
from .canonical_check import (
    ACCESS_NOT_CHECKED,
    ITEM_LIMIT,
    NOT_CLAIMED,
    CanonicalResult,
    CheckState,
    Difference,
    UncheckedReason,
    checked,
)
from .canonical_labelling import BlankOrigin, check_canonical_labelling
from .canonical_storage import storage_verified
from .canonical_structure import StructureFold, StructureItem, check_structure
from .certification_carrier import check_certification
from .compaction import CompactionResult, CompactionSource, ReadCoverage
from .compaction import compact as compact_fold
from .dictionary import RowResolution, TermDictionary, TermPool, TermResolution
from .fold_labelling import (
    FoldLabellingBudget,
    FoldLabellingRefused,
    LabelledFold,
    RefusalReason,
    folded_size,
)
from .frame import (
    Frame,
    FrameError,
    ReferenceStorage,
    Signature,
    _frame_field_offsets,
    _is_index_accelerator,
    _known_frame_types,
)
from .framing import NESTING_LIMIT
from .graph import GraphContent, GraphFold, GraphFrame
from .index import ClosingIndex, IndexPayload, check_index_payload, check_prefix_claims
from .index_claims import IndexStatistics
from .items import Item
from .lineage import SegmentLineage, check_lineages
from .lines import LineFold, LineResult
from .marks import MarkLimits, honoured_marks, scope_marked
from .operations import check_operation, check_snapshot
from .pack import MemberKind, PackMember
from .payload import PayloadBudget, PayloadCheck, WireCorrection, WireDebits
from .range import RangeAccumulator
from .reader import (
    RecoveryPath,
    RecoveryStep,
    WireFrame,
    WireRead,
    WireSegment,
    _read_signatures,
    _signatures_malformed,
    read_wire,
)
from .rebuild import RefusedRebuild
from .record_fold import (
    RecordFold,
    RecordFrame,
    RecordLocation,
    RecordScope,
    ResolvedBinding,
    fold_records,
)
from .records import (
    Binding,
    BlankPair,
    BlobReference,
    Leaf,
    LineTarget,
    SuppressionEntry,
    decode_bindings,
    decode_suppression,
)
from .resync import RESYNC_MAX
from .rows import DecodedRows, QuadRow, Row
from .sealed import (
    INNER_PACK,
    SealingInput,
    SealingReplay,
    SegmentOpening,
    ValidatedSealing,
    begin_opening,
    validate_sealing_input,
)
from .sealed_members import FrameView, judge_member_indexes
from .signatures import HeldKey, SignatureOutcome, SignatureVerifier
from .source_index import SourceIndex, SourceIndexStore
from .string_index import StringIndex, StringIndexStore
from .summary import Summary, SummaryStore
from .terms import (
    BlankTerm,
    DecodedTerms,
    FormedBudget,
    FormedCapacityError,
    LiteralTerm,
    TypedValue,
    TypedValueTerm,
    ValueReference,
    WireTerm,
)

_LAST_FRAME = 16
_STRUCTURAL_FRAME = 21
_STRING_INDEX_FRAME = 25
_SOURCE_INDEX_FRAME = 26
_SUMMARY_FRAME = 22
# The frame types of registry version 2 that the sealed frames of P8 introduce.
_KEYS_FRAME = 17
_SNAPSHOT_FRAME = 19
_CERTIFICATION_FRAME = 20
_SEALED_FRAME = 18
_SUPPRESS_FRAME = 7


def _item_frame_type(data: bytes, item: Item) -> int | None:
    """Return the frame type of a frame item, or None when element 1 is no value.

    The frame type is a value only in its one `uint` form (P1, "The locator").
    """
    try:
        return _Decoder(data, item.offset + 2, WireError).uint()
    except WireError:
        return None


# The `opaque_reason` values of P2, in the precedence order of P2-30.
OpaqueReason = Literal[
    "malformed",
    "chain_break",
    "stopped",
    "damaged",
    "unsupported_critical",
    "unknown_codec",
    "exceeds_capacity",
    "missing_key",
    "unknown_frame_type",
]
_OPAQUE_PRECEDENCE: tuple[OpaqueReason, ...] = (
    "malformed",
    "chain_break",
    "stopped",
    "damaged",
    "unsupported_critical",
    "unknown_codec",
    "exceeds_capacity",
    "missing_key",
    "unknown_frame_type",
)


@dataclass(frozen=True, slots=True)
class ContentCapacity:
    stored_bytes_per_frame: int = 1 << 26
    decoded_bytes_per_frame: int = 1 << 26
    decoded_bytes_per_read: int = 1 << 36
    items_per_read: int = 1 << 26
    rebuilt_bytes_per_read: int = 1 << 37
    formed_bytes_per_read: int = 1 << 37
    labelled_lines: int = 1 << 26
    labelled_bytes_per_read: int = 1 << 37
    labelling_units: int = UINT_MAX
    cryptographic_units: int = UINT_MAX
    access: Access = Access.WHOLE

    def __post_init__(self) -> None:
        """Refuse an `access` that is not a value of the P2 enumeration."""
        value = self.access
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"access {value!r} is not an access of P2")
        try:
            object.__setattr__(self, "access", Access(value))
        except ValueError:
            raise ValueError(f"access {value!r} is not an access of P2") from None


_DEFAULT_CAPACITY = ContentCapacity()


def _sealing_binding(sealing: SealingInput | None) -> bytes:
    """Bind the ordered sealing inputs without retaining secrets in the result."""
    if sealing is None:
        return b""
    digest = sha256()
    for key in sealing.segment_keys:
        digest.update(b"S" + key.key_id + key.segment_key)
    for recipient in sealing.recipient_keys:
        digest.update(
            b"R"
            + recipient.suite.to_bytes(8, "big")
            + recipient.recipient_key_id
            + recipient.seed
        )
    return digest.digest() if sealing.segment_keys or sealing.recipient_keys else b""


@dataclass(frozen=True, slots=True)
class _SummaryBinding:
    data: bytes
    capacity: ContentCapacity
    credits: tuple[int, int]
    offers: tuple[tuple[bytes, ...], tuple[HeldKey, ...]]
    sealing: bytes
    first_and_second: bool
    holds_reference_encoder: bool


# The step of the P7 procedure that produces every finding of a sealed frame: CONTENT
# (R11, P7 1.4 and the sealed frame of its step 3.6).
_SEALED_FINDING_STEP = 11
# The step ITEMS (P7 R4), which judges the frame type of an envelope. The step CONTENT
# (R11) judges an unknown value of a content record or a payload.
ITEMS_STEP = 4
# The step UNITS AND VALUES (P7 R14), which produces every finding of a segment's units.
_UNITS_STEP = 14


@dataclass(frozen=True, slots=True)
class ContentFinding:
    segment: int | None
    position: int | None
    code: str
    reason: str | None = None
    count: int | None = None
    offset: int | None = None
    length: int | None = None
    # The step of the P7 procedure that produces the finding, when it is not the step
    # that its code and reason give (P7 1.4): the CONTENT step of an inner payload.
    step: int | None = None
    # The typed subject (`subject_kind`, subject value) of a finding that states one.
    subject: tuple[int, ...] | None = None


@dataclass(frozen=True, slots=True)
class VisibleDataset:
    lines: frozenset[Row]
    bindings: frozenset[ResolvedBinding]
    blob_declarations: tuple[BlobDeclaration, ...]

    @property
    def named_graphs(self) -> frozenset[int]:
        return frozenset(row.graph for row in self.lines if row.graph is not None)


@dataclass(frozen=True, slots=True)
class LabellingReport:
    content_digest: bytes | None
    components: tuple[ComponentStatistics, ...]
    statistics: InputStatistics
    diagnostic: tuple[Diagnostic, ...]


@dataclass(frozen=True, slots=True)
class ContentFold:
    terms: TermPool
    lines: LineResult
    blobs: BlobSet
    values: frozenset[tuple[int, TypedValue]]
    records: RecordFold
    blob_declarations: tuple[BlobDeclaration, ...]
    labelling: LabellingReport | None = None
    blank_positions: Mapping[int, int] | None = None

    @property
    def content_digest(self) -> bytes | None:
        return None if self.labelling is None else self.labelling.content_digest

    @property
    def visible_dataset(self) -> VisibleDataset:
        hidden = self.records.hidden_blobs
        return VisibleDataset(
            self.lines.lines - self.records.hidden_lines,
            self.records.bindings - self.records.hidden_bindings,
            tuple(
                declaration
                for declaration in self.blob_declarations
                if BlobReference(*declaration.name) not in hidden
            ),
        )


@dataclass(frozen=True, slots=True)
class Visibility:
    unfolded_suppress: int
    unopened_sealed: int
    unauthenticated_suppress: int

    @property
    def complete(self) -> bool:
        return self.unfolded_suppress == self.unopened_sealed == 0


@dataclass(frozen=True, slots=True)
class GraphState:
    """The raw fold named by a commit at its first eligible occurrence."""

    identifier: bytes
    commit: RecordLocation
    first_segment: int
    fold: ContentFold


@dataclass(frozen=True, slots=True)
class ReadUsage:
    """What one read consumed of the values that a PF-bundle traversal shares."""

    items: int
    decoded_bytes: int
    rebuilt_bytes: int
    formed_bytes: int
    labelled_bytes: int
    labelling_units: int
    cryptographic_units: int


@dataclass(frozen=True, slots=True)
class ContentRead:
    wire: WireRead
    lineages: tuple[SegmentLineage, ...]
    blob_segments: tuple[BlobSegment | None, ...]
    findings: tuple[ContentFinding, ...]
    fold: ContentFold | None
    states: tuple[GraphState, ...] = ()
    authentication: tuple[SegmentAuthentication, ...] = ()
    visibility: Visibility | None = None
    own_labelling: tuple[LabellingReport | None, ...] = ()
    coverage: ReadCoverage | None = None
    canonical: tuple[CanonicalResult, ...] = ()
    # The P2 opaque reason of each opaque frame, keyed by (segment ordinal, position).
    opaque_reasons: dict[tuple[int, int], OpaqueReason] = field(default_factory=dict)
    # The payload state that the opening of a sealed frame gives it (P8 7.2), keyed by
    # (segment ordinal, position). A sealed frame not listed keeps its own check.
    sealed_payloads: dict[tuple[int, int], PayloadCheck] = field(default_factory=dict)
    # The position of the last valid commit of each segment that has one.
    last_commits: dict[int, int] = field(default_factory=dict)
    # The `(profile, checks)` pairs whose checks this read ran, by its access.
    profiles: tuple[tuple[int, int], ...] = ()
    summaries: tuple[Summary, ...] = ()
    string_indexes: tuple[StringIndex, ...] = ()
    source_indexes: tuple[SourceIndex, ...] = ()
    _summary_binding: _SummaryBinding | None = field(default=None, repr=False)
    usage: ReadUsage | None = None

    def checks_run(self, profile: int) -> int:
        """Return the number of checks of `profile` that this read ran, or `0`."""
        return dict(self.profiles).get(profile, 0)

    @property
    def repaired_copy(self) -> bytes | None:
        """Return the input with every accepted parity repair applied."""
        return self.wire.repaired_copy

    def compact(self, profile: int | None = None) -> CompactionResult:
        """Compact this whole read's fold with its source observations."""
        fold = self.fold
        if fold is None or self.coverage is None:
            raise ValueError("compaction requires a second-generation whole-read fold")
        refusal = next(
            (
                finding.reason
                for finding in self.findings
                if finding.segment is None and finding.code == "labelling_refused"
            ),
            None,
        )
        if refusal not in (
            None,
            "refusal_size",
            "refusal_weight",
            "refusal_term_node",
            "refusal_width",
            "refusal_limit",
        ):
            raise ValueError("unknown file labelling refusal")
        return compact_fold(
            CompactionSource(
                terms=fold.terms,
                lines=fold.lines,
                records=fold.records,
                values=fold.values,
                blobs=fold.blobs,
                declarations=fold.blob_declarations,
                rebuilds={
                    location: outcome
                    for segment in self.blob_segments
                    if segment is not None
                    for location, outcome in segment.rebuilds
                },
                coverage=self.coverage,
                content_digest=fold.content_digest,
                blank_positions=fold.blank_positions,
                formed_refused=any(
                    finding.reason == "total_formed" for finding in self.findings
                ),
                labelling_refusal=cast(RefusalReason | None, refusal),
            ),
            profile,
        )


@dataclass(frozen=True, slots=True)
class _GraphAt:
    position: int
    frame: GraphFrame
    in_doubt: bool
    hidden_before: int


@dataclass(slots=True)
class _SegmentContent:
    graph: list[_GraphAt]
    blobs: list[tuple[int, BlobContent]]
    records: list[RecordFrame]
    opaque_positions: set[int]
    index_digests: dict[int, bytes | None]
    closing_index: ClosingIndex | None
    opaque_reasons: dict[int, OpaqueReason]
    # The payloads of the frames whose depth refusal the fold settled (P1 6.3a).
    settled: dict[int, PayloadCheck]
    # The positions of the index frames that were checked (P5), in ascending order.
    # The position of each checked index and whether it is a structural index.
    checked: tuple[tuple[int, bool], ...] = ()
    summaries: tuple[Summary, ...] = ()
    string_indexes: tuple[StringIndex, ...] = ()
    source_indexes: tuple[SourceIndex, ...] = ()


@dataclass(frozen=True, slots=True)
class _StatePrefix:
    first_segment: int
    commit: RecordLocation

    def includes(self, segment: int, position: int) -> bool:
        return (
            self.first_segment <= segment < self.commit.segment
            or segment == self.commit.segment
            and position <= self.commit.position
        )

    @property
    def boundary(self) -> tuple[int, int]:
        return self.commit.segment, self.commit.position


@dataclass(frozen=True, slots=True)
class _GraphResult:
    pool: TermPool
    dictionaries: dict[int, TermDictionary]
    lines: LineResult
    values: frozenset[tuple[int, TypedValue]]
    predicates: tuple[tuple[int, int], ...]

    def with_records(
        self,
        blobs: BlobSet,
        records: RecordFold,
        declarations: tuple[BlobDeclaration, ...],
        labelled: LabelledFold | None = None,
    ) -> ContentFold:
        return ContentFold(
            self.pool,
            self.lines,
            blobs,
            self.values,
            records,
            declarations,
            None if labelled is None else _labelling_report(labelled),
            None if labelled is None else labelled.blank_positions,
        )


def _commits(
    segment: WireSegment,
    ordinal: int,
    opener: bytes,
    stored_limit: int,
    findings: list[ContentFinding],
    registry: int,
) -> tuple[int, list[tuple[int, bytes]], set[int]]:
    history = RangeAccumulator(opener)
    last_commit = 0
    tail_start = 0
    tail_count = 0
    candidates: list[tuple[int, bytes]] = []
    valid: set[int] = set()
    for wire_frame in segment.frames:
        frame = wire_frame.envelope
        position = wire_frame.position
        if (
            isinstance(frame, Frame)
            and frame.frame_type == 14
            and len(frame.content) <= stored_limit
        ):
            decoder = _Decoder(frame.content, 0, WireError)
            decoder.record(2)
            count, root = decoder.uint(), decoder.bytes(32)
            expected = history.root()
            count_holds = count == expected.count - 1
            root_holds = root == expected.digest
            if not count_holds:
                findings.append(
                    ContentFinding(
                        ordinal,
                        position,
                        "commit_count_mismatch",
                        count=expected.count - 1,
                    )
                )
            if not root_holds:
                findings.append(
                    ContentFinding(ordinal, position, "commit_root_mismatch")
                )
            if count_holds and root_holds and wire_frame.link.state != "broken":
                last_commit = position
                valid.add(position)
                tail_count = 0
                if wire_frame.payload.state == "verified":
                    identifier = wire_frame.link.effective_identifier
                    assert identifier is not None
                    candidates.append((position, identifier))

        identifier = wire_frame.link.effective_identifier
        if identifier is not None:
            history.append(identifier)
            # An index is an accelerator, and from registry version 3 so is a
            # structural index (P5 4.1, 4.1a); neither belongs to the uncommitted tail.
            accelerator = _is_index_accelerator(wire_frame.frame_type, registry)
            if position != last_commit and not accelerator:
                if not tail_count:
                    tail_start = position
                tail_count += 1
    if tail_count:
        findings.append(
            ContentFinding(ordinal, tail_start, "uncommitted_tail", count=tail_count)
        )
    return last_commit, candidates, valid


def _raw_content_and_flags(
    data: bytes, segment: WireSegment, wire_frame: WireFrame
) -> tuple[memoryview, bool | None]:
    envelope = wire_frame.envelope
    if isinstance(envelope, Frame):
        return envelope.content, envelope.critical
    starts = _frame_field_offsets(data, segment.items[wire_frame.position].offset)
    content = memoryview(data)[starts[3] : starts[4]]
    if (
        starts[2] - starts[1] == starts[3] - starts[2] == 1
        and data[starts[1]] in (0xF4, 0xF5)
        and data[starts[2]] in (0xF4, 0xF5)
    ):
        return content, data[starts[1]] == 0xF5
    return content, None


def _record_content_error(
    error: WireError | UnknownContentCode | FormedCapacityError,
    ordinal: int,
    position: int,
    findings: list[ContentFinding],
) -> bool:
    if isinstance(error, UnknownContentCode):
        findings.append(ContentFinding(ordinal, position, "unsupported_critical"))
        return True
    if isinstance(error, FormedCapacityError):
        findings.append(
            ContentFinding(
                ordinal, position, "exceeds_capacity", "total_formed", error.count
            )
        )
    else:
        findings.append(
            ContentFinding(ordinal, position, "malformed_value", error.reason)
        )
    return False


def _error_reason(
    error: WireError | UnknownContentCode | FormedCapacityError,
) -> OpaqueReason:
    """Return the opaque reason that a content error gives its frame (P2)."""
    if isinstance(error, UnknownContentCode):
        return "unsupported_critical"
    if isinstance(error, FormedCapacityError):
        return "exceeds_capacity"
    return "malformed"


def _first_ineligible(
    segment: WireSegment, opaque: dict[int, OpaqueReason]
) -> int | None:
    """Return the first ordinary frame after which no commit names a state (P3 7.2).

    It is the first that is opaque or whose link state is `broken`.
    """
    return next(
        (
            frame.position
            for frame in segment.frames
            if not frame.transparent
            and (frame.link.state == "broken" or frame.position in opaque)
        ),
        None,
    )


def _judge_member_indexes(
    ordinal: int,
    segment: WireSegment,
    opened: SegmentOpening,
    content: _SegmentContent,
    *,
    whole: bool,
) -> list[ContentFinding]:
    """Judge the layout, claims and runs of a segment's sealed member indexes (P8 8.3).

    Runs after the fold: a pack counts its members only when its inner frame passes
    the fold. A refused member index becomes opaque with `malformed`; each failed claim
    or run is one `index_claim_failed` with the reason `sealed_members` (P8-44, P8-45).
    """
    packs = {
        position: blob for position, blob in content.blobs if isinstance(blob, tuple)
    }
    views: list[FrameView] = []
    counted = 0
    for frame in segment.frames:
        identified = (
            not frame.transparent and frame.link.effective_identifier is not None
        )
        frame_ordinal = counted if identified else None
        if identified:
            counted += 1
        position = frame.position
        inner_type = opened.inner_types.get(position)
        is_pack = inner_type == INNER_PACK
        pack_units = None
        if is_pack and position in packs:
            pack_units = {
                index: member.digest
                for index, member in enumerate(packs[position])
                if member.kind in (MemberKind.CHUNK, MemberKind.BLOB)
            }
        views.append(
            FrameView(
                position,
                frame_ordinal,
                frame.transparent,
                sealed=frame.frame_type == _SEALED_FRAME,
                key_index=frame.sealed_key_index,
                resolved=inner_type is not None,
                is_pack=is_pack,
                pack_units=pack_units,
                is_member_index=position in opened.members,
                member_index=opened.members.get(position),
            )
        )
    judgement = judge_member_indexes(views, check_claims=whole)
    found: list[ContentFinding] = []
    for position, reason in judgement.broken.items():
        content.opaque_positions.add(position)
        content.opaque_reasons[position] = "malformed"
        found.append(
            ContentFinding(
                ordinal,
                position,
                "malformed_value",
                reason,
                step=_SEALED_FINDING_STEP,
            )
        )
    # The claims take the step of their code (P7 1.4: index claims are step 19).
    found.extend(
        ContentFinding(ordinal, position, "index_claim_failed", "sealed_members")
        for position in judgement.claims
    )
    return found


def _unknown_critical(
    data: bytes, segment: WireSegment, frame: WireFrame, registry: int, later: bool
) -> bool | None:
    if (
        not (registry > 1 or later)
        or frame.frame_type is None
        or frame.frame_type <= (_SEALED_FRAME if registry >= 2 else _LAST_FRAME)
    ):
        return None
    _, critical = _raw_content_and_flags(data, segment, frame)
    return critical


def _holds_seal(segment: WireSegment, reader_registry: int) -> bool:
    """Return whether a segment holds a `keys` or `sealed` frame (P8-28).

    Its header then has no `canonical` and it holds no clear closing index. The type of
    a frame is its element 1 alone, whatever version the segment declares (P1 2.6).
    """
    return reader_registry >= 2 and any(
        frame.frame_type in (_KEYS_FRAME, _SEALED_FRAME) for frame in segment.frames
    )


def _read_segment_content(
    data: bytes,
    segment: WireSegment,
    ordinal: int,
    formed: FormedBudget,
    stored_limit: int,
    last_commit: int,
    findings: list[ContentFinding],
    opened: SegmentOpening,
    reader_registry: int,
    forward: bool = False,
    arrival: ArrivalCollector | None = None,
    after_frame: Callable[[WireFrame], None] | None = None,
    pending_check: Callable[[WireFrame | None, int, bytes], None] | None = None,
    advance_projections: Callable[[int, int, int], None] | None = None,
    prepare: Callable[[int], WireSegment] | None = None,
    open_end: bool = False,
) -> _SegmentContent:
    opener = segment.opener.value
    assert not isinstance(opener, WireError) and opener.identifier is not None
    # A segment is read at the lower of its header version and the reader's registry
    # (P1 2.7). A header above the reader's registry is case (b).
    later = opener.header.registry_version > reader_registry
    registry = min(opener.header.registry_version, reader_registry)

    def judge[E](error: E) -> E | ContentError | UnknownContentCode:
        # An unknown code of a segment the reader implements is malformed (P1 2.7);
        # the header's version is judged, not the lower version the segment is read at.
        if isinstance(error, UnknownContentCode):
            return judged(error, opener.header.registry_version, reader_registry)
        return error

    # A content grammar reads a code above version 1 as unknown under the header's
    # version, so `judge` decides it: case (b) when the header is above the reader.
    stated = opener.header.registry_version
    graph = GraphContent(formed, registry_version=stated, newer=later)
    graph_frames: list[_GraphAt] = []
    blob_frames: list[tuple[int, BlobContent]] = []
    record_frames: list[RecordFrame] = []
    doubt_at = next(
        (
            position
            for position, item in enumerate(segment.items)
            if item.kind in ("opaque", "damaged_region")
        ),
        len(segment.items),
    )
    stopped = False
    hidden_before = 0
    opaque_positions: set[int] = set()
    # The payloads whose depth refusal the fold settled, by position, and the payloads
    # of the ordinary frames with an identifier, which a stored reference names.
    settled: dict[int, PayloadCheck] = {}
    ordinary_payloads: list[PayloadCheck] = []
    # The reasons each frame's own decision sites give, before the segment-level ones.
    applies: dict[int, set[OpaqueReason]] = {}
    stopped_at: int | None = None
    index_digests: dict[int, bytes | None] = {}
    checked_indexes: dict[int, IndexPayload] = {}
    summaries = SummaryStore(ordinal) if registry >= 3 else None
    string_indexes = StringIndexStore(ordinal) if registry >= 3 else None
    source_indexes = (
        SourceIndexStore(ordinal, summaries) if summaries is not None else None
    )
    sealed_segment = _holds_seal(segment, reader_registry)

    def refusal_stands(frame: WireFrame) -> bool:
        # P1 6.3a: a typed failure decided before the refused item stands in place of
        # the refusal, where the fold interprets the frame.
        envelope, decoded = frame.envelope, frame.payload.refused
        assert decoded is not None
        if not isinstance(envelope, Frame) or frame.link.state == "broken":
            return True
        if stopped and not _is_index_accelerator(envelope.frame_type, registry):
            return True
        if envelope.frame_type == _SUMMARY_FRAME and summaries is not None:
            try:
                summaries.interval(envelope.content)
            except ContentError:
                return False
        return not fails_before_refusal(
            envelope,
            decoded,
            segment_version=opener.header.registry_version,
            reader_version=reader_registry,
            expected_base=graph.next_id,
            stopped=stopped,
        )

    def settle(frame: WireFrame) -> PayloadCheck:
        payload = frame.payload
        if payload.resolved is not None:
            assert isinstance(frame.envelope, Frame)
            assert isinstance(frame.envelope.storage, ReferenceStorage)
            if ordinary_payloads[frame.envelope.storage.target].state == "unchecked":
                return replace(payload, resolved=None)
            payload = payload.resolved
            frame = replace(frame, payload=payload)
        if payload.refused is None:
            return payload
        if refusal_stands(frame):
            return replace(payload, refused=None)
        return PayloadCheck("verified", payload.stored_matches, decoded=payload.refused)

    def frames_in_order() -> Iterator[WireFrame]:
        # R11 admission sees the outcome of folding the previous clear or inner frame.
        # Forward R20 still observes every wire frame, including after a content stop.
        ordinary = 0
        waiting: WireFrame | None = None
        nonlocal segment, doubt_at, sealed_segment
        at = -1
        while True:
            at += 1
            if prepare is not None:
                latest = prepare(at)
                if latest is not segment:
                    segment = latest
                    opened.refresh(segment)
                    doubt_at = next(
                        (
                            p
                            for p, item in enumerate(segment.items)
                            if item.kind in ("opaque", "damaged_region")
                        ),
                        len(segment.items),
                    )
                    sealed_segment = _holds_seal(segment, reader_registry)
            if at >= len(segment.frames):
                break
            listed = segment.frames[at]
            if listed.payload.pending is not None:
                listed = replace(listed, payload=listed.payload.finish())
            if (
                listed.payload.refused is not None
                or listed.payload.resolved is not None
            ):
                listed = replace(listed, payload=settle(listed))
                settled[listed.position] = listed.payload
            item = segment.items[listed.position]
            offset = item.offset
            if advance_projections is not None:
                keep_from = (
                    segment.items[waiting.position].offset
                    if waiting is not None
                    else offset
                )
                advance_projections(item.end, keep_from, listed.position)
            # An intervening non-frame already resolved the prior check. A
            # frame itself awaiting a witness has no R11 opening at this point.
            if (
                waiting is not None
                and after_frame is not None
                and (
                    waiting.position + 1 < listed.position
                    or listed.pending_subject is not None
                )
            ):
                after_frame(waiting)
                waiting = None
            if listed.pending_subject is not None and pending_check is not None:
                pending_check(listed, offset, listed.pending_subject)
            if registry >= 2 and not stopped:
                opened.judge(at, listed, ordinary)
                inner = opened.inner.get(listed.position)
                if inner is not None and inner.payload.refused is not None:
                    inner = replace(inner, payload=settle(inner))
                    opened.inner[listed.position] = inner
                    if inner.payload.state == "unchecked":
                        opened.refuse_depth(listed.position)
            if waiting is not None and after_frame is not None:
                after_frame(waiting)
                waiting = None
            yield listed
            if (
                string_indexes is not None
                and not listed.transparent
                and listed.link.effective_identifier is not None
            ):
                string_indexes.observe(
                    listed.frame_type,
                    blob_frames[-1][1]
                    if blob_frames and blob_frames[-1][0] == listed.position
                    else None,
                    listed.position >= doubt_at,
                )
            if (
                summaries is not None
                and not listed.transparent
                and listed.link.effective_identifier is not None
            ):
                event = (
                    graph_frames[-1]
                    if graph_frames and graph_frames[-1].position == listed.position
                    else None
                )
                summaries.observe(
                    listed.frame_type,
                    event.frame.contribution if event else None,
                    previous_cutoff,
                    listed.position >= doubt_at,
                )
                if source_indexes is not None:
                    source_indexes.observe(
                        listed.frame_type,
                        None
                        if listed.link.state == "broken"
                        else event.frame.contribution
                        if event
                        else record_frames[-1].entries
                        if record_frames
                        and record_frames[-1].location.position == listed.position
                        else blob_frames[-1][1]
                        if blob_frames and blob_frames[-1][0] == listed.position
                        else None,
                        previous_cutoff,
                        listed.position >= doubt_at,
                    )
            if after_frame is not None:
                if listed.link.state == "healed" or listed.signature_at_witness:
                    # This frame's witness is the next frame. R11 at their
                    # shared boundary precedes both R20 checks, in frame order.
                    waiting = listed
                else:
                    after_frame(listed)
                    if (
                        listed.displaced_healing is not None
                        and pending_check is not None
                    ):
                        pending_check(listed, offset, listed.displaced_healing)
            if not listed.transparent and listed.link.effective_identifier is not None:
                ordinary += 1
                ordinary_payloads.append(listed.payload)
        if waiting is not None and after_frame is not None:
            after_frame(waiting)
        if segment.displaced_signatures is not None and pending_check is not None:
            offset, subjects = segment.displaced_signatures
            for subject in subjects:
                pending_check(None, offset, subject)

    for listed in frames_in_order():
        # An opened sealed frame is folded as its inner frame at its position (P8 6.7).
        frame = opened.inner.get(listed.position, listed)
        position = frame.position
        kind = frame.frame_type
        if isinstance(frame.envelope, FrameError):
            # An envelope that fails its grammar is a malformed value (P1, 2.2).
            applies.setdefault(position, set()).add("malformed")
        previous_cutoff = hidden_before
        if frame.link.state == "broken" and not frame.transparent:
            hidden_before = graph.next_id
        decoded = (
            frame.payload.decoded
            if isinstance(frame.envelope, Frame) and frame.link.state != "broken"
            else None
        )
        if kind == 16:
            if position in segment.parity.future_geometry:
                opaque_positions.add(position)
                applies.setdefault(position, set()).add("unknown_frame_type")
                if not stopped and decoded is not None:
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "unknown_enumeration_value",
                            "unknown_frame_type",
                        )
                    )
            continue
        opaque_positions.add(position)
        if kind is None or kind == 0:
            applies.setdefault(position, set()).add("malformed")
            continue
        if kind == 14:
            if decoded is not None and not stopped:
                opaque_positions.remove(position)
            continue
        if kind in (22, 23, 24) and reader_registry >= 3:
            if summaries is None or decoded is None or stopped:
                continue
            assert isinstance(frame.envelope, Frame)
            try:
                if kind in (23, 24):
                    check_operation(kind, frame.envelope.content, decoded, newer=later)
                    opaque_positions.remove(position)
                    continue
                identifier = frame.link.effective_identifier
                assert identifier is not None
                summary = summaries.admit(
                    position,
                    identifier,
                    frame.envelope.content,
                    decoded,
                    previous_cutoff,
                    doubt=position >= doubt_at,
                )
            except (ContentError, UnknownContentCode) as error:
                problem = judge(error)
                if isinstance(problem, UnknownContentCode):
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "unknown_enumeration_value",
                            "unknown_frame_type",
                        )
                    )
                    applies.setdefault(position, set()).add("unknown_frame_type")
                else:
                    _record_content_error(problem, ordinal, position, findings)
                    applies.setdefault(position, set()).add("malformed")
            else:
                opaque_positions.remove(position)
                for claim_reason, status in (
                    ("summary_range", summary.range_status),
                    ("summary_membership", summary.membership_status),
                ):
                    if status == "contradicted":
                        findings.append(
                            ContentFinding(
                                ordinal, position, "index_claim_failed", claim_reason
                            )
                        )
            continue
        if kind in (_STRING_INDEX_FRAME, _SOURCE_INDEX_FRAME) and reader_registry >= 3:
            store = string_indexes if kind == _STRING_INDEX_FRAME else source_indexes
            if store is None or decoded is None or stopped:
                continue
            assert isinstance(frame.envelope, Frame)
            identifier = frame.link.effective_identifier
            assert identifier is not None
            try:
                claimed = store.admit(
                    position,
                    identifier,
                    frame.envelope.content,
                    decoded,
                    doubt=position >= doubt_at,
                )
            except (ContentError, UnknownContentCode) as error:
                problem = judge(error)
                if isinstance(problem, UnknownContentCode):
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "unknown_enumeration_value",
                            "unknown_frame_type",
                        )
                    )
                    applies.setdefault(position, set()).add("unknown_frame_type")
                else:
                    _record_content_error(problem, ordinal, position, findings)
                    applies.setdefault(position, set()).add("malformed")
            else:
                opaque_positions.remove(position)
                if claimed.status == "contradicted":
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "index_claim_failed",
                            "string_index"
                            if kind == _STRING_INDEX_FRAME
                            else "source_index",
                        )
                    )
            continue
        if kind == 15 or (kind == _STRUCTURAL_FRAME and registry >= 3):
            if sealed_segment:
                if (
                    not isinstance(frame.envelope, FrameError)
                    and frame.payload.reason != "codec_constraint"
                ):
                    # A fault of the envelope or of the codec comes first and is the
                    # frame's one `malformed_value` (P1-9).
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "malformed_value",
                            "forbidden_combination",
                        )
                    )
                applies.setdefault(position, set()).add("malformed")
                continue
            if (
                not stopped
                and isinstance(frame.envelope, Frame)
                and frame.link.state != "broken"
                and _payload_refused(frame)
            ):
                index_digests[position] = None
            if decoded is not None:
                try:
                    try:
                        index = check_index_payload(
                            decoded,
                            registry_version=registry,
                            newer=later,
                            after_stop=stopped,
                            structural=kind == _STRUCTURAL_FRAME,
                        )
                    except UnknownContentCode as unknown:
                        judgement = judge(unknown)
                        if judgement is unknown:
                            raise
                        raise judgement from None
                except WireError as error:
                    _record_content_error(error, ordinal, position, findings)
                    applies.setdefault(position, set()).add(_error_reason(error))
                except UnknownContentCode:
                    if not stopped:
                        findings.append(
                            ContentFinding(
                                ordinal,
                                position,
                                "unknown_enumeration_value",
                                "unknown_frame_type",
                            )
                        )
                    applies.setdefault(position, set()).add("unknown_frame_type")
                else:
                    checked_indexes[position] = index
                    if not stopped:
                        opaque_positions.remove(position)
                        if index.content_digest is not None:
                            index_digests[position] = index.content_digest
            continue
        if registry >= 2 and kind == _KEYS_FRAME:
            if stopped:
                continue
            if arrival is not None and position in opened.layout_keys:
                arrival.layout_keys.add((ordinal, position))
            if position in opened.applied_keys:
                opaque_positions.discard(position)
            elif decoded is not None:
                applies.setdefault(position, set()).add("malformed")
            continue
        if registry >= 2 and kind == _SEALED_FRAME:
            # A sealed frame that did not open stays opaque (P8 7.2, 3.6).
            if opened.members.get(position) is not None:
                # An admitted member index gives the fold nothing; its layout is judged
                # after the fold (P8 8.3), which keeps it opaque when it is refused.
                opaque_positions.discard(position)
            refused = opened.refused_terms.get(position)
            if refused is not None and not stopped:
                # An inner `terms` frame that is not folded reserves its ids (P3 2.1).
                graph_frames.append(
                    _GraphAt(
                        position,
                        graph.read(
                            1, refused if len(refused) <= stored_limit else None, None
                        ),
                        position >= doubt_at,
                        previous_cutoff if forward or position >= last_commit else 0,
                    )
                )
            if position in opened.reasons:
                applies.setdefault(position, set()).add(opened.reasons[position])
                if opened.reasons[position] == "unsupported_critical":
                    # Every inner type is critical, so an unknown one stops the fold
                    # (P8-33).
                    stopped = True
                    stopped_at = position
            continue
        if kind in (_SNAPSHOT_FRAME, _CERTIFICATION_FRAME) and registry >= 3:
            if decoded is not None and not stopped:
                assert isinstance(frame.envelope, Frame)
                try:
                    if kind == _SNAPSHOT_FRAME:
                        check_snapshot(decoded)
                    else:
                        check_certification(
                            data, segment, frame, decoded, open_end=open_end
                        )
                except ContentError as error:
                    _record_content_error(error, ordinal, position, findings)
                    applies.setdefault(position, set()).add("malformed")
                else:
                    opaque_positions.remove(position)
            continue
        if (
            kind > _LAST_FRAME
            and not isinstance(frame.envelope, Frame)
            and (not later or kind <= _known_frame_types(registry))
        ):
            # The version of the segment does not hold the type, or the envelope of a
            # type that the reader holds has another fault (P2-57).
            continue
        if (
            kind > _LAST_FRAME
            and frame.payload.reason == "nesting_depth"
            and kind <= _known_frame_types(registry)
        ):
            # The reader holds the type (P2-58), and the refusal is the finding of the
            # frame.
            continue
        if kind > _LAST_FRAME:
            critical = _unknown_critical(data, segment, frame, registry, later)
            # A critical unknown type stops the fold only from registry version 2;
            # version 1 reports it as an unknown type. A header above the reader's
            # registry is case (b) of P1 2.7: its values are judged as unknown (P1 3.3)
            # and a critical one stops the fold.
            if critical is True:
                # ITEMS (R4) judges the type of the envelope, before its links.
                findings.append(
                    ContentFinding(
                        ordinal, position, "unsupported_critical", step=ITEMS_STEP
                    )
                )
                applies.setdefault(position, set()).add("unsupported_critical")
                stopped = True
                stopped_at = position if stopped_at is None else stopped_at
            else:
                applies.setdefault(position, set()).add("unknown_frame_type")
                if critical is False:
                    findings.append(
                        ContentFinding(
                            ordinal,
                            position,
                            "unknown_enumeration_value",
                            "unknown_frame_type",
                            step=ITEMS_STEP,
                        )
                    )
            continue
        if stopped:
            continue
        if kind <= 5:
            content, _ = _raw_content_and_flags(data, segment, frame)
            graph_frame = graph.read(
                kind, content if len(content) <= stored_limit else None, decoded
            )
            if graph_frame.error is not None:
                graph_error = judge(graph_frame.error)
                stopped = _record_content_error(
                    graph_error, ordinal, position, findings
                )
                applies.setdefault(position, set()).add(_error_reason(graph_error))
                if stopped and stopped_at is None:
                    stopped_at = position
            rows = graph_frame.contribution
            if isinstance(rows, DecodedTerms | DecodedRows):
                opaque_positions.remove(position)
            if isinstance(rows, DecodedRows) and rows.order_holds is False:
                findings.append(
                    ContentFinding(ordinal, position, "declared_order_violated")
                )
            graph_frames.append(
                _GraphAt(
                    position,
                    graph_frame,
                    position >= doubt_at,
                    previous_cutoff if forward or position >= last_commit else 0,
                )
            )
        elif isinstance(frame.envelope, Frame) and decoded is not None:
            try:
                if kind in (6, 7):
                    decode_records = (
                        decode_bindings if kind == 6 else decode_suppression
                    )
                    records = decode_records(
                        frame.envelope.content, decoded, registry_version=stated
                    )
                    record_frames.append(
                        RecordFrame(
                            RecordLocation(ordinal, position),
                            records,
                            graph.next_id,
                            previous_cutoff
                            if forward or position >= last_commit
                            else 0,
                            position >= doubt_at,
                        )
                    )
                    opaque_positions.remove(position)
                    continue
                blob_content = decode_blob_content(
                    frame.envelope, decoded, registry_version=stated
                )
            except (WireError, UnknownContentCode) as raised:
                content_error = judge(raised)
                stopped = _record_content_error(
                    content_error, ordinal, position, findings
                )
                applies.setdefault(position, set()).add(_error_reason(content_error))
                if stopped and stopped_at is None:
                    stopped_at = position
            else:
                blob_frames.append((position, blob_content))
                opaque_positions.remove(position)
    if sealed_segment and opener.header.canonical is not None:
        findings.append(
            ContentFinding(ordinal, 0, "malformed_value", "forbidden_combination")
        )
    closing_index = None
    if checked_indexes:
        prefix_findings, closing_index = check_prefix_claims(
            opener.identifier,
            segment.frames,
            checked_indexes,
            {
                event.position: batch.rows
                for event in graph_frames
                if isinstance(batch := event.frame.contribution, DecodedRows)
            },
            {
                position: blob
                for position, blob in blob_frames
                if isinstance(blob, tuple)
            },
            opaque_positions,
            forward=forward,
        )
        findings.extend(
            ContentFinding(ordinal, position, "index_claim_failed", reason)
            for position, reason in prefix_findings
        )
    frames = {frame.position: frame for frame in _settled(segment, settled).frames}
    opaque_reasons: dict[int, OpaqueReason] = {}
    for position in sorted(opaque_positions):
        frame = frames[position]
        found: set[OpaqueReason] = set(applies.get(position, ()))
        if frame.link.state == "broken" and not frame.transparent:
            found.add("chain_break")
        if stopped_at is not None and position > stopped_at:
            # P2-30 `stopped`: an earlier frame gave `unsupported_critical`.
            found.add("stopped")
        if frame.payload.state == "damaged":
            found.add("damaged")
            if frame.payload.reason == "codec_constraint" and frame.frame_type != 16:
                # P1: a codec constraint is `malformed_value`, parity frames excepted.
                found.add("malformed")
        elif frame.payload.reason == "unknown_codec":
            found.add("unknown_codec")
        elif _payload_refused(frame):
            found.add("exceeds_capacity")
        reason: OpaqueReason | None = next(
            (r for r in _OPAQUE_PRECEDENCE if r in found), None
        )
        if reason is None and frame.transparent and frame.link.state == "broken":
            # `chain_break` is a reason of an ordinary frame alone, so a transparent
            # frame of a held type with a broken link is `not_content` (P7 1.3).
            opaque_positions.discard(position)
            continue
        if reason is None:
            raise ValueError(f"opaque frame at position {position} gives no P2 reason")
        opaque_reasons[position] = reason
    return _SegmentContent(
        graph_frames,
        blob_frames,
        record_frames,
        opaque_positions,
        index_digests,
        closing_index,
        opaque_reasons,
        settled=settled,
        checked=tuple(
            (position, index.structural)
            for position, index in sorted(checked_indexes.items())
        ),
        summaries=tuple(summaries.summaries) if summaries is not None else (),
        string_indexes=tuple(string_indexes.indexes)
        if string_indexes is not None
        else (),
        source_indexes=tuple(source_indexes.indexes)
        if source_indexes is not None
        else (),
    )


def _record_scope(
    wire: WireRead,
    dictionaries: dict[int, TermDictionary],
    blobs: BlobSet,
    prefix: _StatePrefix | None = None,
) -> RecordScope:
    holders: dict[bytes, list[int]] = {}
    frames: set[bytes] = set()
    commits: set[bytes] = set()
    for ordinal in dictionaries:
        segment = wire.segments[ordinal]
        for frame in segment.frames:
            if prefix is not None and not prefix.includes(ordinal, frame.position):
                break
            identifier = frame.link.effective_identifier
            if identifier is None:
                continue
            frames.add(identifier)
            if frame.frame_type == 14:
                commits.add(identifier)
            if frame.link.state != "broken":
                owners = holders.setdefault(identifier, [])
                # A pair asks for the first holder other than its own segment.
                if len(owners) < 2 and (not owners or owners[-1] != ordinal):
                    owners.append(ordinal)
    return RecordScope(
        dictionaries,
        {name: tuple(owners) for name, owners in holders.items()},
        {BlobReference(*entry.name) for entry in blobs.entries},
        frames,
        set(),
        commits,
    )


def _values_at(
    frame: _GraphAt,
    segment: int,
    blobs: BlobRead,
    cache: dict[ValueReference, bytes],
    state: StateValueScope | None,
    *,
    own: bool,
) -> tuple[dict[ValueReference, bytes | None], set[ValueReference]]:
    batch = frame.frame.contribution
    values: dict[ValueReference, bytes | None] = {}
    refused: set[ValueReference] = set()
    if not isinstance(batch, DecodedTerms):
        return values, refused
    seen: set[ValueReference] = set()
    for term in batch.terms:
        value = _value_reference(term)
        if value is None or value in seen:
            continue
        seen.add(value)
        selected = blobs.value_before(
            value.digest,
            value.length,
            segment=segment,
            position=frame.position,
            first_segment=segment if own else 0,
            state=state,
        )
        if selected.refused:
            refused.add(value)
        if selected.rebuilt is not None:
            octets = cache.get(value)
            if octets is None:
                octets = cache[value] = selected.rebuilt.to_bytes()
            values[value] = octets
        elif selected.declared:
            values[value] = None
    return values, refused


def _value_reference(term: WireTerm) -> ValueReference | None:
    match term:
        case (
            LiteralTerm(lexical=ValueReference() as value)
            | TypedValueTerm(value=ValueReference() as value)
        ):
            return value
        case _:
            return None


def _collect_graph_items(
    arrival: ArrivalCollector,
    ordinal: int,
    position: int,
    frame: GraphFrame,
    result: TermResolution | RowResolution,
) -> None:
    """Record the term and row items of one folded graph frame (P7 3.8)."""
    if isinstance(result, TermResolution):
        for index, outcome in enumerate(result.outcomes):
            arrival.add(ordinal, position, "term", index, outcome)
    elif isinstance(result, RowResolution):
        batch = frame.contribution
        assert isinstance(batch, DecodedRows)
        for index, outcome in enumerate(result.outcomes):
            arrival.add(
                ordinal,
                position,
                "row",
                index,
                outcome,
                _row_finality(batch.frame_type, outcome),
            )


def _holds_blank(leaves: Iterable[Leaf]) -> bool:
    """Return whether a leaf holds a node of tag 2, a blank node (P7 3.8, finality)."""
    return any(isinstance(node, BlankPair) for leaf in leaves for node in leaf)


def _suppression_leaves(entry: SuppressionEntry) -> tuple[Leaf, ...]:
    """Return the leaves a suppression entry names (P3, "The hiding rule")."""
    target = entry.target
    if isinstance(target, Binding):
        return (target.term,)
    if isinstance(target, LineTarget):
        graph = () if target.graph is None else (target.graph,)
        return (*target.terms, *graph)
    if isinstance(target, BlobReference):
        return ()
    return (target,)


def _collect_record_items(
    arrival: ArrivalCollector, segments: dict[int, _SegmentContent]
) -> None:
    """Record the binding and entry items of the folded record frames (P7 3.8)."""
    for ordinal, segment in segments.items():
        for frame in segment.records:
            position = frame.location.position
            entries: Sequence[Binding | SuppressionEntry] = frame.entries
            for index, entry in enumerate(entries):
                if isinstance(entry, Binding):
                    finality = (
                        ("name", "referent", "hiding")
                        if _holds_blank((entry.term,))
                        else ("referent", "hiding")
                    )
                    arrival.add(ordinal, position, "binding", index, "folded", finality)
                else:
                    named = _holds_blank(_suppression_leaves(entry))
                    arrival.add(
                        ordinal,
                        position,
                        "entry",
                        index,
                        "folded",
                        ("name",) if named else None,
                    )


def _collect_blob_items(
    arrival: ArrivalCollector,
    segments: dict[int, _SegmentContent],
    blob_segments: Sequence[BlobSegment | None],
) -> None:
    """Record the declaration, unit and claim items of a segment (P7 3.8)."""
    for ordinal, segment in segments.items():
        rebuilt = blob_segments[ordinal]
        values = _value_members(segment)
        # A recipe's units stand in the chunk frames it uses, collected as they arrive;
        # other declarations deliver their unit at their own position.
        recipe_positions = {
            frame.position
            for frame in arrival.segments[ordinal].frames
            if frame.frame_type == _RECIPE_FRAME
        }
        if rebuilt is not None:
            for declaration in rebuilt.declarations:
                location = declaration.location
                member_index = 0 if location.member is None else location.member
                if (
                    declaration.state == "complete"
                    and location.position not in recipe_positions
                    and (
                        location.position,
                        member_index,
                    )
                    not in values
                ):
                    arrival.add(
                        ordinal, location.position, "unit", member_index, "folded"
                    )
        for position, content in segment.blobs:
            if isinstance(content, ExternalBlob):
                _collect_member(arrival, ordinal, position, 0, None)
            elif isinstance(content, PackMember):
                _collect_member(arrival, ordinal, position, 0, content)
            else:
                for index, member in enumerate(content):
                    _collect_member(arrival, ordinal, position, index, member)
        for position, structural in segment.checked:
            for code in _STRUCTURAL_CLAIMS if structural else _INDEX_CLAIMS:
                arrival.add(ordinal, position, "index_claim", code, "unverified")


def _value_members(segment: _SegmentContent) -> set[tuple[int, int]]:
    """Return the (position, index) of each member of a value frame (P4 `value`)."""
    found: set[tuple[int, int]] = set()
    for position, content in segment.blobs:
        if isinstance(content, PackMember) and content.kind is MemberKind.VALUE:
            found.add((position, 0))
        elif isinstance(content, tuple):
            for index, member in enumerate(content):
                if member.kind is MemberKind.VALUE:
                    found.add((position, index))
    return found


_RECIPE_FRAME = 10

# The claims of an index that a reader with the access forward compares are 1 and 5; the
# others are its arrival items (P2, index_claim).
_INDEX_CLAIMS = (2, 3, 4, 6, 7)
# A structural index holds no `statistics` and no `content_digest`.
_STRUCTURAL_CLAIMS = (2, 3, 7)


def _collect_member(
    arrival: ArrivalCollector,
    ordinal: int,
    position: int,
    index: int,
    member: PackMember | None,
) -> None:
    """Record the items of one blob declaration or member (P7 3.8, P4)."""
    if member is None:
        arrival.add(
            ordinal, position, "declaration", index, "folded", ("blob_entry", "hiding")
        )
        return
    if member.kind is MemberKind.CHUNK:
        arrival.add(ordinal, position, "unit", index, "folded")
    elif member.kind is MemberKind.VALUE:
        arrival.add(ordinal, position, "declaration", index, "folded")
    else:
        arrival.add(
            ordinal, position, "declaration", index, "folded", ("blob_entry", "hiding")
        )


def _row_finality(frame_type: int, status: str) -> tuple[str, ...] | None:
    """Return the open kinds of a row (P7 3.8 table of finality), None when settled."""
    if status not in ("folded", "by_reference"):
        return None
    if frame_type in (2, 3):
        return ("hiding",)
    if frame_type == 4:
        return ("count", "hiding")
    if frame_type == 5:
        return ("empty_graph", "hiding")
    return None


def _fold_graph(
    graphs: Iterable[tuple[int, list[_GraphAt]]],
    blob_read: BlobRead,
    cache: dict[ValueReference, bytes],
    findings: list[ContentFinding] | None,
    prefix: _StatePrefix | None = None,
    *,
    own: bool = False,
    arrival: ArrivalCollector | None = None,
    forward: bool = False,
) -> _GraphResult | None:
    pool = TermPool()
    lines = LineFold()
    typed_values: set[tuple[int, TypedValue]] = set()
    occurrences: Counter[int] = Counter()
    missing: set[ValueReference] = set()
    dictionaries: dict[int, TermDictionary] = {}
    state = (
        None
        if prefix is None
        else StateValueScope(prefix.first_segment, prefix.boundary)
    )
    for ordinal, frames in graphs:
        fold = GraphFold(pool, 0 if own else ordinal, lines)
        dictionaries[ordinal] = fold.dictionary
        for event in frames:
            if prefix is not None and not prefix.includes(ordinal, event.position):
                break
            values, refused = _values_at(
                event, ordinal, blob_read, cache, state, own=own
            )
            result = fold.add(
                event.frame,
                values=values,
                in_doubt=event.in_doubt,
                hidden_before=event.hidden_before,
                forward=forward,
            )
            if result is None:
                continue
            if arrival is not None and prefix is None and not own:
                _collect_graph_items(
                    arrival, ordinal, event.position, event.frame, result
                )
            if prefix is None and findings is not None:
                findings.extend(
                    ContentFinding(ordinal, event.position, code)
                    for code in sorted(result.findings)
                )
            if isinstance(result, RowResolution):
                occurrences.update(
                    row.predicate for row in result.accepted if isinstance(row, QuadRow)
                )
            if not isinstance(result, TermResolution):
                continue
            typed_values.update(result.values)
            if prefix is not None:
                batch = event.frame.contribution
                assert isinstance(batch, DecodedTerms)
                if refused and any(
                    _value_reference(term) in refused
                    and fold.dictionary.resolved_id(batch.id_base + index) is None
                    for index, term in enumerate(batch.terms)
                ):
                    return None
                continue
            if findings is None:
                continue
            if result.order_holds is False:
                findings.append(
                    ContentFinding(ordinal, event.position, "declared_order_violated")
                )
            for value in result.missing_values:
                if value not in missing:
                    missing.add(value)
                    findings.append(
                        ContentFinding(
                            ordinal, event.position, "missing_dependency", "value"
                        )
                    )
    return _GraphResult(
        pool,
        dictionaries,
        lines.result(),
        frozenset(typed_values),
        tuple(sorted(occurrences.items())),
    )


def _labelling_report(labelled: LabelledFold) -> LabellingReport:
    result = labelled.labelling
    return LabellingReport(
        labelled.content_digest, result.components, result.statistics, result.diagnostic
    )


def _label_fold(
    budget: FoldLabellingBudget,
    size: int,
    graph: _GraphResult,
    records: RecordFold,
    blobs: BlobSet,
    findings: list[ContentFinding],
    ordinal: int | None,
) -> LabelledFold | None:
    try:
        return budget.label_fold(
            graph.pool,
            graph.lines,
            records,
            blobs,
            graph.values,
            folded_size=size,
            stage=OWN_FOLD_LABELLING if ordinal is not None else FOLD_LABELLING,
        )
    except FoldLabellingRefused as exc:
        findings.append(ContentFinding(ordinal, None, "labelling_refused", exc.reason))
        return None


def _claims_canonical(segment: WireSegment) -> bool:
    opener = segment.opener.value
    return (
        segment.opener.kind == "header"
        and not isinstance(opener, WireError)
        and opener.identifier is not None
        and opener.header.canonical == 1
    )


def _depth_stopped(wire: WireRead) -> bool:
    """Whether a refusal of the wire framing ended the read (P1 6.3a)."""
    return wire.depth_refusal is not None or wire.opening.decision == "nesting_depth"


def _depth_finding(offset: int) -> ContentFinding:
    """The terminal finding of a refusal in the wire framing: one byte, count 1025."""
    return ContentFinding(
        None, None, "exceeds_capacity", "nesting_depth", NESTING_LIMIT + 1, offset, 1
    )


def _settled(segment: WireSegment, settled: Mapping[int, PayloadCheck]) -> WireSegment:
    """Return the segment with the payloads whose depth refusal the fold settled."""
    if not settled:
        return segment
    return replace(
        segment,
        frames=tuple(
            replace(frame, payload=settled[frame.position])
            if frame.position in settled
            else frame
            for frame in segment.frames
        ),
    )


def _payload_refused(frame: WireFrame) -> bool:
    return frame.payload.state == "unchecked" and frame.payload.reason in (
        "stored_size",
        "decoded_size",
        "total_decoded",
        "nesting_depth",
    )


def _blank_origins(
    segment: _SegmentContent, dictionary: TermDictionary
) -> Iterable[BlankOrigin]:
    for event in segment.graph:
        batch = event.frame.contribution
        if isinstance(batch, DecodedTerms):
            for local, term in enumerate(batch.terms, batch.id_base):
                if isinstance(term, BlankTerm):
                    ref = dictionary.resolved_id(local)
                    if ref is not None:
                        yield BlankOrigin(ref, event.position)


# The findings of the record fold that `R16` makes at the frame under `forward`; the
# others resolve a referent, match an entry or anchor a binding, which is `R17` and is
# not run (P7 3.7, STEPS BY ACCESS).
_FORWARD_RECORD_FINDINGS = frozenset(("forward_reference", "opaque_term"))


_COUNTED_FINDINGS = {
    "commit_count_mismatch",
    "commit_root_mismatch",
    "damaged_frame",
    "declared_order_violated",
    "forward_reference",
    "ill_formed_term",
    "malformed_value",
    "opaque_term",
    "position_constraint",
    "unreferenced_unit",
}


def _canonical_levels(
    wire: WireSegment,
    content: _SegmentContent,
    fold: ContentFold,
    rebuilt: BlobSegment,
    labelled: LabelledFold | None,
    origins: Iterable[BlankOrigin],
    findings: Iterable[ContentFinding],
    encoded: bytes | None,
    budget: WorkBudget,
) -> CanonicalResult:
    opener = wire.opener.value
    assert not isinstance(opener, WireError)
    refused_payloads = {
        frame.position for frame in wire.frames if _payload_refused(frame)
    }
    refused_rebuilds = {
        location
        for location, outcome in rebuilt.rebuilds
        if isinstance(outcome, RefusedRebuild)
    }
    blob_locations = {item.location for item in rebuilt.declarations}
    formed = any(item.reason == "total_formed" for item in findings)
    structure_reason: UncheckedReason | None = None
    structure = None
    if refused_payloads or refused_rebuilds or formed:
        structure_reason = "exceeds_capacity"
    else:
        counted = content.opaque_positions | {
            finding.position
            for finding in findings
            if finding.position is not None
            and (
                finding.code in _COUNTED_FINDINGS
                or finding.code == "index_claim_failed"
                and finding.reason
                not in ("index_offsets", "index_locator", "index_digest")
                or finding.code == "missing_dependency"
                and finding.reason in ("chunk", "value")
            )
        }
        counted.update(location.position for location in fold.blobs.length_conflicts)
        counted.update(
            frame.position for frame in wire.frames if frame.link.state == "healed"
        )
        frames = {frame.position: frame for frame in wire.frames}
        packs = {
            position: blob
            for position, blob in content.blobs
            if isinstance(blob, tuple)
        }
        lengths = {entry.name: entry.length for entry in fold.blobs.entries}
        verified = {
            item.name: body
            for item in rebuilt.declarations
            if item.length == lengths[item.name] and (body := item.bytes()) is not None
        }
        items = tuple(
            StructureItem(
                kind=item.kind,
                size=item.end - item.offset,
                frame_type=frame.frame_type if frame is not None else None,
                envelope=frame.envelope
                if frame is not None and isinstance(frame.envelope, Frame)
                else None,
                decoded=frame.payload.decoded if frame is not None else None,
                pack_members=packs.get(position),
                counted_failure=position in counted,
            )
            for position, item in enumerate(wire.items)
            for frame in (frames.get(position),)
        )
        structure = check_structure(
            opener.header,
            items,
            StructureFold(
                terms=fold.terms,
                rows=fold.lines.lines,
                records=fold.records,
                values=fold.values,
                blobs=fold.blobs,
                verified_blobs=verified,
                labelling_succeeded=labelled is not None,
            ),
        )
    index_position = max(content.index_digests, default=0)
    index_digest = content.index_digests.get(index_position)
    content_refused = any(
        frame.position in refused_payloads and frame.frame_type not in (14, 15, 16)
        for frame in wire.frames
    )
    labelling_reason: UncheckedReason | None = None
    labelling = None
    if (
        formed
        or content_refused
        or refused_rebuilds - blob_locations
        or (index_position and index_digest is None)
    ):
        labelling_reason = "exceeds_capacity"
    elif labelled is None:
        labelling_reason = "labelling_refused"
    else:
        budget.labelling(CANONICAL_CHECK).replay(labelled.debits)
        labelling = check_canonical_labelling(
            fold.terms,
            fold.lines.lines,
            fold.records,
            fold.values,
            labelled,
            origins,
            None if index_digest is None else (index_position, index_digest),
        )
    difference: Difference | None = structure
    if labelling is not None and (
        structure is None or labelling.position < structure.position
    ):
        difference = labelling
    return CanonicalResult(
        True,
        checked(structure, structure_reason),
        checked(labelling, labelling_reason),
        _storage_state(wire, encoded, refused_payloads=bool(refused_payloads)),
        difference,
    )


def _storage_state(
    segment: WireSegment, encoded: bytes | None, *, refused_payloads: bool
) -> CheckState:
    """The storage level of a claimed segment read whole (P7-19, P7-20).

    ``encoded`` is the input of the read when the reader holds the reference
    encoder, and ``None`` when it does not. A capacity rule gives ``unchecked`` with
    ``exceeds_capacity``. A stored form that differs from its canonical bytes is the
    check state ``failed``, which ``read_encoding`` writes as ``differs``.
    """
    if refused_payloads:
        return CheckState("unchecked", "exceeds_capacity")
    if encoded is None:
        return CheckState("unchecked", "encoder_not_held")
    if storage_verified(encoded, segment):
        return CheckState("verified")
    return CheckState("failed")


def _own_labelling(
    wire: WireRead,
    ordinal: int,
    segment: _SegmentContent,
    rebuilt: BlobSegment,
    blob_read: BlobRead,
    cache: dict[ValueReference, bytes],
    budget: FoldLabellingBudget,
    findings: list[ContentFinding],
    segment_findings_at: int,
    encoded: bytes | None,
) -> tuple[LabellingReport | None, Callable[[], CanonicalResult] | None]:
    wire_segment = wire.segments[ordinal]
    claimed = _claims_canonical(wire_segment)
    declarations = rebuilt.declarations
    size = folded_size(
        ((ordinal, (event.frame for event in segment.graph)),),
        segment.records,
        len(declarations),
    )
    admitted = True
    try:
        budget.check_size(size)
    except FoldLabellingRefused as exc:
        findings.append(ContentFinding(ordinal, None, "labelling_refused", exc.reason))
        if not claimed:
            return None, None
        admitted = False
    own_findings: list[ContentFinding] = []
    graph = _fold_graph(
        ((ordinal, segment.graph),),
        blob_read,
        cache,
        own_findings if claimed else None,
        own=True,
    )
    assert graph is not None
    blobs = blob_set(declarations)
    records = fold_records(
        segment.records,
        _record_scope(wire, graph.dictionaries, blobs),
        graph.pool,
        graph.lines.lines,
        check_referents=False,
    )
    labelled = (
        _label_fold(budget, size, graph, records, blobs, findings, ordinal)
        if admitted
        else None
    )
    report = None if labelled is None else _labelling_report(labelled)
    closing = segment.closing_index
    if labelled is not None and closing is not None:
        statistics = IndexStatistics(
            len(graph.lines.lines),
            sum(1 for _ in record_bodies(records, blobs, graph.values)),
            len(labelled.blank_positions),
        )
        findings.extend(
            ContentFinding(ordinal, closing.position, "index_claim_failed", reason)
            for reason in closing.disagrees(
                statistics,
                graph.predicates,
                labelled.content_digest,
            )
        )
    if not claimed:
        return report, None
    own_findings.extend(findings[segment_findings_at:])
    own_findings.extend(
        ContentFinding(ordinal, note.location.position, note.code, note.reason)
        for note in records.findings
    )
    fold = graph.with_records(blobs, records, declarations)
    dictionary = graph.dictionaries[ordinal]

    def check_canonical() -> CanonicalResult:
        return _canonical_levels(
            wire_segment,
            segment,
            fold,
            rebuilt,
            labelled,
            _blank_origins(segment, dictionary),
            own_findings,
            encoded,
            budget.budget,
        )

    return report, check_canonical


def read_content(
    data: bytes,
    capacity: ContentCapacity = _DEFAULT_CAPACITY,
    *,
    trusted_keys: Iterable[bytes] = (),
    held_keys: Iterable[HeldKey] = (),
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
    registry_version: int = 2,
) -> ContentRead | BudgetRefusal | Cancelled:
    """Read wire bytes and fold the supported graph and blob content.

    Return the read's `ContentRead`, or the `read_stopped` that ends it (P7 1.1, 2.2):
    the `BudgetRefusal` of a debit that its credit cannot cover, or `Cancelled` when the
    caller's signal is observed. A stopped read has no `ContentRead`. The other
    arguments and their errors are those of `_read_content_raising`.
    """
    try:
        return _read_content_raising(
            data,
            capacity,
            trusted_keys=trusted_keys,
            held_keys=held_keys,
            first_and_second=first_and_second,
            holds_reference_encoder=holds_reference_encoder,
            budget=budget,
            sealing_input=sealing_input,
            registry_version=registry_version,
        )
    except BudgetExhausted as exhausted:
        return exhausted.refusal
    except ReadCancelled:
        return Cancelled()


def _read_content_raising(
    data: bytes,
    capacity: ContentCapacity = _DEFAULT_CAPACITY,
    *,
    trusted_keys: Iterable[bytes] = (),
    held_keys: Iterable[HeldKey] = (),
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
    registry_version: int = 2,
    arrival: ArrivalCollector | None = None,
    marks: MarkLimits | None = None,
) -> ContentRead:
    """Read wire bytes and fold the supported graph and blob content.

    `registry_version` is the registry version the reader implements (P1 2.7): the
    content is interpreted at that version, whatever the header of a segment declares.
    A header above it is case (b): its values above the reader's version are judged
    as unknown values (P1 3.3) and no sealed frame is opened. From version 3 the
    reader applies the nesting bound of P1 6.3a (see `read_wire`).

    Raise `BudgetExhausted` at a failed debit and `ReadCancelled` at an observed signal.
    The callers inside the engine that propagate those exceptions use this function;
    `read_content` is the public form that returns them.

    ``trusted_keys`` and ``held_keys`` are the caller's typed verifier inputs of P6
    3.3, as the caller offers them. The read canonicalizes them under the schedule of
    tag 9 before it reads a byte of ``data`` (P7 2.2).

    ``budget`` holds the two credits of the read (P7 2.2). It defaults to a budget
    of the credits of ``capacity``. A debit that a credit cannot cover raises
    ``BudgetExhausted`` and an observed caller signal raises ``ReadCancelled``; the
    read then has no result. The signal is observed before every debit and at every
    stage boundary: before tag 9, between tag 9 and the first file byte, before the
    own-fold labelling of each segment, before the file-fold labelling, at the
    signature and canonical steps of each closing segment, and before returning.

    ``sealing_input`` is the reader's own key input for sealed frames (P8 4.4). It is
    validated under the tag-9 schedule before the file is read, and raises
    ``SealingInputRefused`` when it is not valid. A sealed frame is opened only when
    the input holds the key its key entry needs; the unwraps and openings are debited
    at tags 1 and 2 (P7 2.2). A sealed frame that stays unopened is opaque and counts
    in ``unopened_sealed``.

    The result retains generation dispatch, damage, and graph states named by
    resolved bindings, and reports authentication and suppression separately.

    ``first_and_second`` is passed to ``read_wire`` and defaults to true: a
    first-generation input is reported as a ``first_generation`` decision for
    the legacy reader. With false it is refused as ``unsupported_generation``.

    ``holds_reference_encoder`` defaults to false: the storage level of a claimed
    segment is then ``unchecked`` with ``encoder_not_held``. With true the reader
    compares the stored bytes of each claimed segment with the canonical bytes and
    reports ``verified`` or ``failed`` (the ``differs`` of P7 4.4).

    Raises ``ValueError`` when ``holds_reference_encoder`` is true and this runtime
    cannot run the reference encoder of P7 4.4. Sparse access raises
    ``UnsupportedReadCapability``. Forward access runs the steps of P7 3.7.
    """
    credits = (
        (budget.remaining[0], budget.remaining[1])
        if budget is not None
        else (capacity.labelling_units, capacity.cryptographic_units)
    )
    admitted = _admit_read(
        capacity,
        trusted_keys=trusted_keys,
        held_keys=held_keys,
        budget=budget,
        sealing_input=sealing_input,
        first_and_second=first_and_second,
        holds_reference_encoder=holds_reference_encoder,
        registry_version=registry_version,
        marks=marks,
    )
    if registry_version >= 3 and not isinstance(data, bytes):
        raise TypeError("registry version 3 requires immutable bytes")
    result = _fold_content(data, admitted, admitted.wire(data), arrival)
    if result.summaries or result.string_indexes:
        assert admitted.verifier.offers is not None
        binding = _SummaryBinding(
            data,
            capacity,
            credits,
            admitted.verifier.offers,
            _sealing_binding(sealing_input),
            first_and_second,
            holds_reference_encoder,
        )
        return replace(result, _summary_binding=binding)
    return result


@dataclass(frozen=True, slots=True)
class _AdmittedRead:
    capacity: ContentCapacity
    budget: WorkBudget
    verifier: SignatureVerifier
    sealing: ValidatedSealing
    first_and_second: bool
    holds_reference_encoder: bool
    registry_version: int
    profiles: tuple[tuple[int, int], ...] = ()
    marks: MarkLimits | None = None

    def checks_run(self, profile: int) -> int:
        """Return the checks of `profile` that a read of this access runs, or `0`.

        A profile whose checks judge the whole file does not run under the access
        `forward` and is reported `profile_not_checked` (P2-21, P7 3.7).
        """
        if (
            profile
            in (BUNDLE_PROFILE, ROLLSET_PROFILE, FILES_PROFILE, CONTAINER_PROFILE)
            and self.capacity.access is Access.FORWARD
        ):
            return 0
        return dict(self.profiles).get(profile, 0)

    @property
    def profiles_run(self) -> tuple[tuple[int, int], ...]:
        return tuple(
            (profile, checks)
            for profile, checks in self.profiles
            if self.checks_run(profile)
        )

    def wire(
        self,
        data: bytes,
        *,
        end_declared: bool = True,
        correction: WireCorrection | None = None,
    ) -> WireRead:
        trace = (
            WireDebits(correction)
            if self.capacity.access is Access.FORWARD
            and (self.sealing.segment_keys or self.sealing.recipient_seeds)
            else None
        )
        return read_wire(
            data,
            items_per_read=self.capacity.items_per_read,
            stored_bytes_per_frame=self.capacity.stored_bytes_per_frame,
            decoded_bytes_per_frame=self.capacity.decoded_bytes_per_frame,
            decoded_bytes_per_read=self.capacity.decoded_bytes_per_read,
            first_and_second=self.first_and_second,
            registry_version=self.registry_version,
            parity_recovery=self.capacity.access is Access.WHOLE,
            marks=self.marks,
            end_declared=end_declared,
            wire_debits=trace,
            pending_signatures=self.capacity.access is Access.FORWARD
            and bool(
                self.verifier.held_keys
                or self.sealing.segment_keys
                or self.sealing.recipient_seeds
            ),
        )


def _admit_read(
    capacity: ContentCapacity,
    *,
    trusted_keys: Iterable[bytes],
    held_keys: Iterable[HeldKey],
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
    registry_version: int = 2,
    profiles: tuple[tuple[int, int], ...] = (),
    marks: MarkLimits | None = None,
) -> _AdmittedRead:
    """Charge and validate caller inputs before the read inspects any file bytes."""
    if capacity.access is Access.SPARSE:
        raise UnsupportedReadCapability("sparse")
    if holds_reference_encoder and not reference_encoder_available():
        raise ValueError(
            "holds_reference_encoder requires the reference encoder of P7 4.4: "
            "libzstd 1.5.7 on x86-64"
        )
    if budget is None:
        budget = WorkBudget(capacity.labelling_units, capacity.cryptographic_units)
    budget.boundary()
    verifier = SignatureVerifier(
        trusted_keys=trusted_keys,
        held_keys=held_keys,
        budget=budget,
        retain_offers=registry_version >= 3,
    )
    if registry_version >= 2:
        sealing = validate_sealing_input(sealing_input or SealingInput(), budget)
    else:
        if sealing_input is not None and (
            sealing_input.segment_keys or sealing_input.recipient_keys
        ):
            raise ValueError("sealing_input requires registry version 2 or later")
        sealing = ValidatedSealing()
    budget.boundary()
    return _AdmittedRead(
        capacity,
        budget,
        verifier,
        sealing,
        first_and_second,
        holds_reference_encoder,
        registry_version,
        profiles,
        marks,
    )


def _suppress_items(
    data: bytes, wire: WireRead, definitive: Mapping[int, WireSegment]
) -> int:
    """Count the frame items of the readable segments that are `suppress` frames.

    The opener of a segment is not counted; the items that follow an opener that is
    not readable are delimited and never folded.
    """
    count = 0
    for ordinal, base in enumerate(wire.segments):
        segment = definitive.get(ordinal, base)
        opener = segment.opener.value
        if isinstance(opener, WireError) or opener.identifier is None:
            continue
        count += sum(
            1
            for item in segment.items[1:]
            if isinstance(item, Item)
            and item.kind == "frame"
            and _item_frame_type(data, item) == _SUPPRESS_FRAME
        )
    return count


def _last_declaring(
    wire: WireRead, definitive: Mapping[int, WireSegment], profile: int
) -> int | None:
    """Return the last segment whose header is readable and declares `profile`."""
    reporting = None
    for ordinal, base in enumerate(wire.segments):
        opener = definitive.get(ordinal, base).opener.value
        if (
            not isinstance(opener, WireError)
            and opener.identifier is not None
            and opener.header.profile == profile
        ):
            reporting = ordinal
    return reporting


def _whole_file_findings(
    wire: WireRead,
    definitive: Mapping[int, WireSegment],
    fold: ContentFold,
    admitted: _AdmittedRead,
    profile: int,
    violations: Callable[[ContentFold, int], Iterable[tuple[int, int]]],
) -> Iterator[ContentFinding]:
    """Run a whole-file profile once, at the last segment that declares it.

    The reporting segment is the last whose header is readable and declares the
    profile (P7 R21). Each failing check is one finding with its count of subjects.
    """
    checks = admitted.checks_run(profile)
    if not checks:
        return
    reporting = _last_declaring(wire, definitive, profile)
    if reporting is None:
        return
    for check, count in violations(fold, checks):
        yield ContentFinding(
            reporting,
            None,
            "profile_violation",
            count=count,
            subject=(4, profile, check),
        )


class _ChangedWireCharge(Exception):
    """The first R7 or candidate charge affected by an earlier decided inner."""


class _ForwardDecoded:
    def __init__(self, trace: WireDebits) -> None:
        assert trace.initial is not None
        self.budget = copy(trace.initial)
        self.original = trace.initial
        self.trace = trace
        self.at = 0
        self.correction: WireCorrection | None = None

    def advance(self, through: int) -> None:
        if self.correction is not None:
            return
        while self.at < through:
            length = self.trace.charges[self.at]
            before_refused = self.budget.total_refused
            before_decoded = self.budget.decoded_total
            if self.at in self.trace.per_frame:
                actual = self.budget.charge_decoded(length) if before_refused else None
                expected = None
            else:
                actual = self.budget.charge_decoded(length)
                expected = self.original.charge_decoded(length)
            if actual != expected:
                self.correction = WireCorrection(
                    self.at, before_decoded, before_refused, self.budget.inner_requested
                )
                raise _ChangedWireCharge
            self.at += 1


@dataclass(frozen=True, slots=True)
class _RecoveryBaseline:
    formed: FormedBudget
    inner_requested: int
    failed_openings: dict[bytes, int]


@dataclass(slots=True)
class _PathOpeningState:
    failed_openings: dict[bytes, int]
    opened: dict[int, SegmentOpening] = field(default_factory=dict)
    stopped: set[int] = field(default_factory=set)
    inner_totals: list[int] = field(default_factory=list)
    inner_refused: bool = False


class _RecoveryWork:
    """Perform and reuse the R11 and R20 work visible in complete recovery prefixes."""

    def __init__(
        self,
        data: bytes,
        admitted: _AdmittedRead,
        wire: WireRead,
        failed_openings: dict[bytes, int],
        formed: FormedBudget | None = None,
        primary: PayloadBudget | None = None,
        completed: set[tuple[int, int]] | None = None,
        ranges: Iterable[tuple[int, int]] = (),
    ) -> None:
        self.data = data
        self.admitted = admitted
        self.failed_openings = failed_openings
        self.prefixes = sorted(
            (
                p
                for p in wire.recovery_prefixes
                if not completed or (p.boundary, p.opener.offset) not in completed
            ),
            key=lambda p: p.boundary,
        )
        self.next = 0
        self.formed = formed or FormedBudget(admitted.capacity.formed_bytes_per_read)
        self.primary_payloads = primary or wire.payload_budget
        self.ordinal = 0
        self.uses = Counter(p.origin for p in self.prefixes)
        self.origins = iter(sorted(self.uses))
        self.next_origin = next(self.origins, None)
        self.baselines: dict[tuple[int, int], _RecoveryBaseline] = {}
        self.exposures: dict[int, list[int]] = {}
        self.path_openings: dict[RecoveryPath, _PathOpeningState] = {}
        self.walked_exposures: set[int] = set()
        primary_openers = sorted({s.opener.item.offset for s in wire.segments})
        for prefix in self.prefixes:
            offsets = {prefix.opener.offset}
            if prefix.step is not None:
                step = prefix.step
                offsets.update(
                    step.run.segments[i].opener.item.offset for i, _, _ in step.frames
                )
            elif bisect_right(primary_openers, prefix.opener.offset) < bisect_left(
                primary_openers, prefix.boundary
            ):
                # A second primary segment can begin within this exact scope.
                # Discover its actual outer observation points without retaining
                # a separate copy of every unresolved source projection.
                offsets.update(
                    s.opener.item.offset
                    for s in prefix.read(data, structure_only=True).segments
                    if s.frames
                )
            self.walked_exposures.update(offsets - {prefix.opener.offset})
            for offset in offsets:
                self.exposures.setdefault(offset, []).append(prefix.boundary)
        self.wire_slots: dict[tuple[int, int], int] = {}
        if primary is not None:
            groups: dict[int, list[tuple[int, int, int]]] = {}
            for ordinal, segment in enumerate(wire.segments):
                source = segment.opener.item.offset
                if not segment.opener.scanned and source not in self.walked_exposures:
                    continue
                boundaries = self.exposures.get(source, [])
                for at, frame in enumerate(segment.frames):
                    last = (
                        at + 1
                        if frame.link.state == "healed" and at + 1 < len(segment.frames)
                        else at
                    )
                    witness = segment.frames[last]
                    end = segment.items[witness.position].end
                    i = bisect_left(boundaries, end)
                    if i < len(boundaries):
                        groups.setdefault(boundaries[i], []).append(
                            (ordinal, frame.position, witness.wire_slot)
                        )
            for group in groups.values():
                through = max(slot for _, _, slot in group)
                for ordinal, position, _ in group:
                    self.wire_slots[ordinal, position] = through
        self.current_exposures: list[int] = []
        # Cache only operations from byte ranges seen in another projection.
        self.starts: list[int] = []
        self.ends: list[int] = []
        windows = [(p.opener.offset, p.boundary) for p in self.prefixes]
        windows.extend(ranges)
        for start, end in sorted(windows):
            if self.ends and start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], end)
            else:
                self.starts.append(start)
                self.ends.append(end)
        # A scanner may restart before the last source offset it visited.
        # Retain outcomes through the earliest remaining primary or projected opener.
        self.future_openers = [len(data)] * (len(wire.segments) + 1)
        for at in reversed(range(len(wire.segments))):
            self.future_openers[at] = min(
                self.future_openers[at + 1], wire.segments[at].opener.item.offset
            )
        self.following = len(data)
        self.future_prefixes = [len(data)] * (len(self.prefixes) + 1)
        for at in reversed(range(len(self.prefixes))):
            self.future_prefixes[at] = min(
                self.future_prefixes[at + 1], self.prefixes[at].opener.offset
            )
        self.sealing = SealingReplay(self.includes)
        self.outcomes: ReplayCache[
            tuple[int, int, bytes], tuple[SignatureOutcome, ...]
        ] = ReplayCache()

    def corrected(self, wire: WireRead, ordinal: int) -> "_RecoveryWork":
        completed = {(p.boundary, p.opener.offset) for p in self.prefixes[: self.next]}
        remaining = _RecoveryWork(
            self.data,
            self.admitted,
            wire,
            self.failed_openings,
            self.formed,
            self.primary_payloads,
            completed=completed,
            ranges=zip(self.starts, self.ends, strict=True),
        )
        remaining.baselines.update(self.baselines)
        remaining.outcomes = self.outcomes
        remaining.sealing.openings = self.sealing.openings
        remaining.sealing.resolutions = self.sealing.resolutions
        if 0 <= ordinal < len(wire.segments):
            remaining.select_segment(ordinal, wire.segments[ordinal])
        return remaining

    def includes(self, offset: int) -> bool:
        index = bisect_right(self.starts, offset) - 1
        return index >= 0 and offset < self.ends[index]

    def baseline(self) -> _RecoveryBaseline:
        return _RecoveryBaseline(
            copy(self.formed),
            self.primary_payloads.inner_requested,
            self.failed_openings.copy(),
        )

    def capture_through(self, position: tuple[int, int]) -> None:
        # A recovered opener can rewind into an earlier item. Capture cumulative
        # fold counters at the primary walk's loss, before judging that item.
        while self.next_origin is not None and self.next_origin <= position:
            origin = self.next_origin
            if origin in self.uses and origin not in self.baselines:
                self.baselines[origin] = self.baseline()
            self.next_origin = next(self.origins, None)

    def select_segment(self, ordinal: int, segment: WireSegment) -> None:
        self.ordinal = ordinal
        self.capture_through((ordinal, 0))
        self.following = self.future_openers[ordinal + 1]
        source = segment.opener.item.offset
        self.current_exposures = (
            self.exposures.get(source, [])
            if segment.opener.scanned or source in self.walked_exposures
            else []
        )

    def begin_segment(self, ordinal: int, segment: WireSegment) -> None:
        self.select_segment(ordinal, segment)
        if self.current_exposures:
            self.advance(self.current_exposures[0], segment.opener.item.offset)

    def before_frame(self, end: int, keep_from: int, position: int) -> None:
        self.capture_through((self.ordinal, position))
        # A recovered frame becomes visible with its outer logical boundary,
        # which can expose several other frames with earlier R11 operations.
        at = bisect_left(self.current_exposures, end)
        if at < len(self.current_exposures):
            end = self.current_exposures[at]
        self.advance(end, keep_from)

    def check(
        self,
        opener_offset: int,
        offset: int,
        opener: bytes,
        subject: bytes,
        signatures: tuple[Signature, ...],
    ) -> tuple[SignatureOutcome, ...]:
        key = opener_offset, offset, subject
        checked = self.outcomes.get(key)
        if checked is None:
            checked = tuple(
                self.admitted.verifier.verify(
                    sig, opener, subject, self.admitted.budget
                )
                for sig in signatures
            )
            self.outcomes.remember(offset, key, checked)
        return checked

    def advance(self, through: int, keep_from: int) -> None:
        while (
            self.next < len(self.prefixes)
            and self.prefixes[self.next].boundary <= through
        ):
            self.admitted.budget.boundary()
            prefix = self.prefixes[self.next]
            before = self.baselines.get(prefix.origin)
            if before is None:
                before = self.baselines[prefix.origin] = self.baseline()
            if prefix.step is None:
                if eligible := prefix.with_committed_inner(before.inner_requested):
                    self.observe(eligible.read(self.data), before)
            else:
                self.observe_step(prefix.step, before)
            self.uses[prefix.origin] -= 1
            if not self.uses[prefix.origin]:
                del self.uses[prefix.origin], self.baselines[prefix.origin]
            self.next += 1
        floor = min(keep_from, self.future_prefixes[self.next], self.following)
        self.outcomes.release_before(floor)
        self.sealing.openings.release_before(floor)
        self.sealing.resolutions.release_before(floor)

    def observe_step(self, step: RecoveryStep, before_fold: _RecoveryBaseline) -> None:
        state = self.path_openings.get(step.run)
        if state is None:
            state = self.path_openings[step.run] = _PathOpeningState(
                before_fold.failed_openings.copy()
            )
        admitted = self.admitted
        payload_budget = step.payload_budget.after_primary_inner(
            before_fold.inner_requested
        ).with_prior_inner(state.inner_totals, state.inner_refused)
        for ordinal, at, unwitnessed in step.frames:
            segment = step.run.segments[ordinal]
            opener = segment.opener.value
            assert not isinstance(opener, WireError)
            registry = min(opener.header.registry_version, admitted.registry_version)
            frame = segment.frames[at]
            if unwitnessed:
                assert frame.unwitnessed_link is not None
                frame = replace(frame, link=frame.unwitnessed_link)
            if registry < 2 or ordinal in state.stopped:
                continue
            if (
                frame.frame_type in (_KEYS_FRAME, _SEALED_FRAME)
                and frame.payload.pending is not None
            ):
                frame = replace(frame, payload=frame.payload.finish())
            opened = state.opened.get(ordinal)
            if opened is None:
                opened = begin_opening(
                    segment,
                    budget=admitted.budget,
                    sealing=admitted.sealing,
                    failed_openings=state.failed_openings,
                    payload_budget=payload_budget,
                    decoded_bytes_per_frame=admitted.capacity.decoded_bytes_per_frame,
                    reader_registry=admitted.registry_version,
                )
                opened.replay = self.sealing
                state.opened[ordinal] = opened
            opened.payload_budget = payload_budget
            ordinary = step.run.ordinals[ordinal][at]
            before = payload_budget.decoded_total
            opened.judge(at, frame, ordinary)
            charged = payload_budget.decoded_total - before
            if charged:
                previous = state.inner_totals[-1] if state.inner_totals else 0
                state.inner_totals.append(previous + charged)
            state.inner_refused |= payload_budget.total_refused
            opened.inner.pop(frame.position, None)
            if opened.reasons.get(
                frame.position
            ) == "unsupported_critical" or _unknown_critical(
                self.data, segment, frame, registry, opened.newer
            ):
                state.stopped.add(ordinal)
            opened.members.pop(frame.position, None)
            opened.inner_types.pop(frame.position, None)
            opened.refused_terms.pop(frame.position, None)

        for ordinal, at, unwitnessed in step.frames:
            segment = step.run.segments[ordinal]
            opener = segment.opener.value
            assert not isinstance(opener, WireError) and opener.identifier is not None
            frame = segment.frames[at]
            if unwitnessed:
                assert frame.unwitnessed_link is not None
                frame = replace(frame, link=frame.unwitnessed_link)
            self.observe_signature(
                segment,
                opener.identifier,
                opener.header.registry_version > admitted.registry_version,
                frame,
            )
        if step.last:
            del self.path_openings[step.run]

    def observe_signature(
        self, segment: WireSegment, identifier: bytes, newer: bool, frame: WireFrame
    ) -> None:
        subject = frame.link.effective_identifier
        if subject is None or frame.transparent:
            return
        offset = segment.items[frame.position].offset
        signatures = _read_signatures(
            self.data,
            offset,
            frame,
            self.admitted.capacity.stored_bytes_per_frame,
            newer,
        )
        if signatures:
            self.check(
                segment.opener.item.offset, offset, identifier, subject, signatures
            )

    def observe(self, scope: WireRead, before: _RecoveryBaseline | None = None) -> None:
        admitted = self.admitted
        before = before or self.baseline()
        formed = copy(before.formed)
        failed = before.failed_openings.copy()
        payloads = scope.payload_budget
        readable = []
        for ordinal, segment in enumerate(scope.segments):
            opener = segment.opener.value
            if isinstance(opener, WireError) or opener.identifier is None:
                continue
            newer = opener.header.registry_version > admitted.registry_version
            readable.append((segment, opener.identifier, newer))
            opened = begin_opening(
                segment,
                budget=admitted.budget,
                sealing=admitted.sealing,
                failed_openings=failed,
                payload_budget=payloads,
                decoded_bytes_per_frame=admitted.capacity.decoded_bytes_per_frame,
                reader_registry=admitted.registry_version,
            )
            opened.replay = self.sealing
            # R11 eligibility includes stops from typed clear and opened payloads.
            # The forward fold uses the preceding formed allowance across segments.
            _read_segment_content(
                self.data,
                segment,
                ordinal,
                formed,
                admitted.capacity.stored_bytes_per_frame,
                0,
                [],
                opened,
                admitted.registry_version,
                forward=True,
            )
        # Every R11 operation at this boundary precedes its R20 checks,
        # which follow segment, frame and record order even after a content stop.
        for segment, identifier, newer in readable:
            for frame in segment.frames:
                self.observe_signature(segment, identifier, newer, frame)


def _fold_content(
    data: bytes,
    admitted: _AdmittedRead,
    wire: WireRead,
    arrival: ArrivalCollector | None = None,
    *,
    open_end: bool = False,
) -> ContentRead:
    """Fold a wire read; with `open_end` its last segment can still take items."""
    trace = wire.payload_budget.trace
    timing = None if trace is None else _ForwardDecoded(trace)
    return _fold_file(data, admitted, wire, arrival, timing, open_end=open_end)


def _fold_file(
    data: bytes,
    admitted: _AdmittedRead,
    wire: WireRead,
    arrival: ArrivalCollector | None,
    timing: _ForwardDecoded | None = None,
    *,
    open_end: bool = False,
) -> ContentRead:
    capacity, budget = admitted.capacity, admitted.budget
    verifier, sealing = admitted.verifier, admitted.sealing
    holds_reference_encoder = admitted.holds_reference_encoder
    registry_version = admitted.registry_version
    forward = capacity.access is Access.FORWARD
    failed_openings: dict[bytes, int] = {}
    if arrival is not None:
        arrival.segments = wire.segments
        arrival.item_limit_reached = wire.item_limit_reached
        arrival.undecided_run_from = wire.undecided_run_from
    lineages = check_lineages(wire.segments)
    marks = honoured_marks(wire, admitted.marks)
    formed = FormedBudget(capacity.formed_bytes_per_read)
    blob_read = BlobRead(capacity.rebuilt_bytes_per_read, whole=not forward)
    labelling_budget = FoldLabellingBudget(
        labelled_lines=capacity.labelled_lines,
        labelled_bytes_per_read=capacity.labelled_bytes_per_read,
        budget=budget,
    )

    def usage() -> ReadUsage:
        return ReadUsage(
            wire.items,
            wire.payload_budget.decoded_total,
            blob_read.rebuilt,
            formed.used,
            labelling_budget.used_weight,
            budget.spent(LABELLING),
            budget.spent(CRYPTOGRAPHIC),
        )

    segments: dict[int, _SegmentContent] = {}
    coverage_observations: dict[int, SegmentCoverage] = {}
    blob_segments: list[BlobSegment | None] = []
    candidate_states: dict[bytes, list[_StatePrefix]] = {}
    authentication: list[SegmentAuthentication] = []
    own_reports: list[LabellingReport | None] = [None] * len(wire.segments)
    canonical_reports = [NOT_CLAIMED] * len(wire.segments)
    cache: dict[ValueReference, bytes] = {}
    unfolded = unopened = unauthenticated = 0
    # The positions of the sealed frames of each segment whose inner type is `suppress`.
    inner_suppress: dict[int, set[int]] = {}
    run_is_usable = False
    findings: list[ContentFinding] = []
    opaque_reasons: dict[tuple[int, int], OpaqueReason] = {}
    sealed_payloads: dict[tuple[int, int], PayloadCheck] = {}
    last_commits: dict[int, int] = {}
    valid_by_segment: dict[int, set[int]] = {}
    canonical_checks: dict[int, Callable[[], CanonicalResult]] = {}

    recovery = (
        _RecoveryWork(
            data,
            admitted,
            wire,
            failed_openings,
            formed,
            primary=timing.budget if timing else None,
        )
        if wire.recovery_prefixes or timing is not None
        else None
    )

    definitive: dict[int, WireSegment] = {}

    def advance_wire(slot: int, ordinal: int, processed: int) -> bool:
        nonlocal wire, lineages, recovery, marks
        if timing is None:
            return False
        try:
            timing.advance(slot)
        except _ChangedWireCharge:
            # The first changed refusal latches. Later wire decisions, including
            # resync, are now definitive. Continue the active fold at this item.
            previous = wire
            wire = admitted.wire(
                data, end_declared=wire.end_declared, correction=timing.correction
            )
            if 0 <= ordinal < len(wire.segments):
                # R7 already checked the immutable records this fold consumed.
                for old, new in zip(
                    previous.segments[ordinal].frames[:processed],
                    wire.segments[ordinal].frames,
                    strict=False,
                ):
                    if new.payload.pending is not None:
                        check = old.payload
                        if check.pending is not None:
                            assert check.pending.result is not None
                            check = check.pending.result
                        new.payload.pending.finish(check)
            wire.payload_budget.trace = None
            del timing.trace.charges[:]
            lineages = check_lineages(wire.segments)
            marks = honoured_marks(wire, admitted.marks)
            own_reports[ordinal + 1 :] = [None] * max(
                0, len(wire.segments) - ordinal - 1
            )
            canonical_reports[ordinal + 1 :] = [NOT_CLAIMED] * max(
                0, len(wire.segments) - ordinal - 1
            )
            if arrival is not None:
                arrival.segments = wire.segments
                arrival.item_limit_reached = wire.item_limit_reached
                arrival.undecided_run_from = wire.undecided_run_from
            if recovery is not None:
                recovery = recovery.corrected(wire, ordinal)
            return True
        return False

    def signature_observer(
        ordinal: int, opener_id: bytes, segment_version: int
    ) -> tuple[
        SegmentAuthenticator,
        Callable[[WireFrame], None],
        Callable[[WireFrame | None, int, bytes], None],
    ]:
        valid_commits = valid_by_segment[ordinal]
        auth = SegmentAuthenticator(opener_id, verifier, budget)
        newer = segment_version > registry_version

        def observe(frame: WireFrame) -> None:
            segment = wire.segments[ordinal]
            if forward:
                budget.boundary()
            offset = segment.items[frame.position].offset
            signatures = _read_signatures(
                data, offset, frame, capacity.stored_bytes_per_frame, newer
            )
            subject = frame.link.effective_identifier
            checked = None
            if (
                recovery is not None
                and signatures
                and subject is not None
                and recovery.includes(offset)
            ):
                checked = recovery.check(
                    segment.opener.item.offset, offset, opener_id, subject, signatures
                )
            auth.observe(
                AuthenticationFrame(
                    frame.position,
                    frame.frame_type,
                    frame.link,
                    signatures,
                    frame.transparent,
                    frame.detached,
                    frame.position in valid_commits,
                    _is_index_accelerator(
                        frame.frame_type, min(segment_version, registry_version)
                    ),
                ),
                checked,
            )

        def pending_check(frame: WireFrame | None, offset: int, subject: bytes) -> None:
            segment = wire.segments[ordinal]
            signatures = _read_signatures(
                data,
                offset,
                frame,
                capacity.stored_bytes_per_frame,
                newer,
            )
            if recovery is not None and recovery.includes(offset):
                recovery.check(
                    segment.opener.item.offset, offset, opener_id, subject, signatures
                )
            else:
                for signature in signatures:
                    verifier.verify(signature, opener_id, subject, budget)

        return auth, observe, pending_check

    def close_segment(ordinal: int, auth: SegmentAuthenticator | None = None) -> None:
        nonlocal unfolded, unopened, unauthenticated
        segment = definitive.get(ordinal, wire.segments[ordinal])
        opener = segment.opener.value
        if isinstance(opener, WireError) or opener.identifier is None:
            authentication.append(
                SegmentAuthentication((), frozenset(), 0, "unauthenticated")
            )
            # A frame item of a segment whose opener is not readable is delimited and
            # never folded (P7 R3).
            for item in segment.items:
                if isinstance(item, Item) and item.kind == "frame":
                    kind = _item_frame_type(data, item)
                    unfolded += kind == _SUPPRESS_FRAME
                    unopened += registry_version >= 2 and kind == _SEALED_FRAME
            return
        segment_content = segments[ordinal]
        last_commit = last_commits.get(ordinal, 0)
        if auth is None:
            budget.boundary()
            auth, observe, _ = signature_observer(
                ordinal, opener.identifier, opener.header.registry_version
            )
            for frame in segment.frames:
                observe(frame)
        authenticity = auth.finish()
        authentication.append(authenticity)
        coverage_observations[ordinal] = SegmentCoverage(
            len(segment_content.opaque_positions),
            last_commit,
            any(
                position == last_commit
                and any(result.authenticated for result in signatures)
                for position, signatures in authenticity.signatures
            ),
        )
        folded = {record.location.position for record in segment_content.records}
        opened_suppress = inner_suppress[ordinal]
        for frame in segment.frames:
            suppresses = (
                frame.frame_type == _SUPPRESS_FRAME or frame.position in opened_suppress
            )
            if suppresses and frame.position in folded:
                # An inner frame is authenticated when the sealed frame is (P3 9.4).
                unauthenticated += (
                    frame.position not in authenticity.authenticated_positions
                )
            elif frame.frame_type == _SUPPRESS_FRAME:
                unfolded += 1
            elif (
                registry_version >= 2
                and frame.frame_type == _SEALED_FRAME
                and frame.position in segment_content.opaque_positions
            ):
                # A sealed frame that the fold does not fold is not opened, in a
                # segment of any version (P8 7.2).
                unopened += 1
        stream_checks = admitted.checks_run(STREAM_PROFILE)
        if stream_checks and opener.header.profile == STREAM_PROFILE:
            findings.extend(
                ContentFinding(
                    ordinal,
                    position,
                    "profile_violation",
                    count=count,
                    subject=(4, STREAM_PROFILE, check_number),
                )
                for check_number, position, count in stream_violations(
                    segment, valid_by_segment[ordinal], stream_checks
                )
            )
        budget.boundary()
        if check := canonical_checks.pop(ordinal, None):
            canonical = check()
            canonical_reports[ordinal] = canonical
            if difference := canonical.first_difference:
                findings.append(
                    ContentFinding(
                        ordinal,
                        difference.position,
                        "canonical_violated",
                        difference.check,
                    )
                )
        dist_checks = admitted.checks_run(DIST_PROFILE)
        if dist_checks and opener.header.profile == DIST_PROFILE:
            findings.extend(
                ContentFinding(
                    ordinal,
                    position,
                    "profile_violation",
                    count=count,
                    subject=(4, DIST_PROFILE, check_number),
                )
                for check_number, position, count in dist_violations(
                    segment, canonical_reports[ordinal], len(wire.segments), dist_checks
                )
            )

        if (
            admitted.checks_run(CONTAINER_PROFILE) >= CANONICAL_CLAIM
            and opener.header.profile == CONTAINER_PROFILE
            and opener.header.canonical is not None
        ):
            findings.append(
                ContentFinding(
                    ordinal,
                    None,
                    "profile_violation",
                    subject=(4, CONTAINER_PROFILE, CANONICAL_CLAIM),
                )
            )

        evidence_checks = admitted.checks_run(EVIDENCE_PROFILE)
        if evidence_checks and opener.header.profile == EVIDENCE_PROFILE:
            tail = next(
                (
                    (note.position, note.count)
                    for note in findings
                    if note.segment == ordinal and note.code == "uncommitted_tail"
                ),
                None,
            )
            newer = opener.header.registry_version > registry_version
            malformed = {
                frame.position
                for frame in segment.frames
                if frame.frame_type == 14
                and _signatures_malformed(
                    data, segment.items[frame.position].offset, frame, newer
                )
            }
            findings.extend(
                ContentFinding(
                    ordinal,
                    position,
                    "profile_violation",
                    count=count,
                    subject=(4, EVIDENCE_PROFILE, check_number),
                )
                for check_number, position, count in evidence_violations(
                    segment,
                    valid_by_segment[ordinal],
                    evidence_checks,
                    lineage_unchecked=ordinal > 0 and not lineages[ordinal].checked,
                    tail=tail,
                    signatures=dict(authenticity.signatures),
                    malformed=malformed,
                )
            )

    def close_file() -> ReadCoverage | None:
        if not forward:
            for ordinal in range(len(wire.segments)):
                close_segment(ordinal)
        return file_coverage(wire, coverage_observations)

    def read_segment(ordinal: int) -> None:
        nonlocal run_is_usable, wire
        segment = wire.segments[ordinal]
        if recovery is not None:
            recovery.begin_segment(ordinal, segment)
        segment_findings_at = len(findings)
        opener = segment.opener.value
        if isinstance(opener, WireError) or opener.identifier is None:
            blob_segments.append(None)
            if forward:
                close_segment(ordinal)
            return
        opener_id = opener.identifier

        def wire_findings(
            segment: WireSegment, notes: list[ContentFinding]
        ) -> tuple[int, list[tuple[int, bytes]], set[int]]:
            commits = _commits(
                segment,
                ordinal,
                opener_id,
                capacity.stored_bytes_per_frame,
                notes,
                min(opener.header.registry_version, registry_version),
            )
            notes.extend(
                ContentFinding(
                    ordinal, n.position, n.code, n.reason, n.count, n.offset, n.length
                )
                for n in segment.parity.findings
            )
            return commits

        last_commit, candidates, valid_commits = wire_findings(segment, findings)
        wire_notes_end = len(findings)
        valid_by_segment[ordinal] = valid_commits
        if last_commit:
            last_commits[ordinal] = last_commit
        forward_auth, on_frame, pending_check = (
            signature_observer(
                ordinal,
                opener.identifier,
                opener.header.registry_version,
            )
            if forward
            else (None, None, None)
        )
        opened = begin_opening(
            segment,
            budget=budget,
            sealing=sealing,
            failed_openings=failed_openings,
            payload_budget=timing.budget if timing is not None else wire.payload_budget,
            decoded_bytes_per_frame=capacity.decoded_bytes_per_frame,
            reader_registry=registry_version,
        )
        if recovery is not None:
            opened.replay = recovery.sealing

        def prepare(at: int) -> WireSegment:
            nonlocal segment, candidates, last_commit
            assert timing is not None
            if at < len(segment.frames):
                listed = segment.frames[at]
                through = at
                if listed.link.state == "healed":
                    through = min(at + 1, len(segment.frames) - 1)
                slot = segment.frames[through].wire_slot
                if listed.frame_type == _KEYS_FRAME and not listed.transparent:
                    # Its table entry is decided by the next ordinary item.
                    for i in range(at + 1, len(segment.frames)):
                        following = segment.frames[i]
                        if following.position != listed.position + i - at:
                            break
                        if not following.transparent:
                            slot = max(slot, following.wire_slot)
                            break
                    else:
                        slot = segment.end_slot
                if recovery is not None:
                    slot = max(
                        slot, recovery.wire_slots.get((ordinal, listed.position), 0)
                    )
            else:
                slot = segment.end_slot
            if advance_wire(slot, ordinal, at):
                segment = wire.segments[ordinal]
                if recovery is not None:
                    opened.replay = recovery.sealing
                _, _, valid = wire_findings(segment, [])
                valid_commits.clear()
                valid_commits.update(valid)
                return prepare(at)
            if at >= len(segment.frames) and ordinal not in definitive:
                frames = tuple(
                    replace(frame, payload=frame.payload.finish())
                    if frame.payload.pending is not None
                    else frame
                    for frame in segment.frames
                )
                segment = replace(segment, frames=frames)
                parity, _ = check_parity(
                    data, segment, timing.budget, allow_repair=False
                )
                segment = replace(segment, parity=parity)
                definitive[ordinal] = segment
                authoritative_notes: list[ContentFinding] = []
                last_commit, candidates, valid = wire_findings(
                    segment, authoritative_notes
                )
                findings[segment_findings_at:wire_notes_end] = authoritative_notes
                valid_commits.clear()
                valid_commits.update(valid)
                if last_commit:
                    last_commits[ordinal] = last_commit
                else:
                    last_commits.pop(ordinal, None)
            return segment

        # An honoured `hostile` mark of the scope this segment opens judges its terms
        # frames and declarations by the totals of its limits (P7 2.1).
        scoped = (
            admitted.marks
            if admitted.marks is not None and scope_marked(opener)
            else None
        )
        formed.scope = (
            None if scoped is None else FormedBudget(scoped.formed_bytes_per_read)
        )
        segment_content = _read_segment_content(
            data,
            segment,
            ordinal,
            formed,
            capacity.stored_bytes_per_frame,
            last_commit,
            findings,
            opened,
            registry_version,
            forward=forward,
            arrival=arrival,
            after_frame=on_frame,
            pending_check=pending_check,
            advance_projections=(
                lambda end, keep, position: recovery.before_frame(end, keep, position)
            )
            if recovery is not None
            else None,
            prepare=prepare if timing is not None else None,
            open_end=open_end and ordinal == len(wire.segments) - 1,
        )
        formed.scope = None
        if segment_content.settled:
            # Every later consumer and the result see the outcome of the content phase.
            segment = _settled(segment, segment_content.settled)
            if ordinal in definitive:
                definitive[ordinal] = segment
            else:
                wire = replace(
                    wire,
                    segments=(
                        *wire.segments[:ordinal],
                        segment,
                        *wire.segments[ordinal + 1 :],
                    ),
                )
                if arrival is not None:
                    arrival.segments = wire.segments
        findings.extend(
            ContentFinding(
                ordinal,
                note.position,
                note.code,
                note.reason,
                note.count,
                note.offset,
                note.length,
                step=_SEALED_FINDING_STEP,
                subject=note.subject,
            )
            for note in opened.findings
        )
        sealed_payloads.update(
            ((ordinal, position), check) for position, check in opened.payloads.items()
        )
        findings.extend(
            _judge_member_indexes(
                ordinal, segment, opened, segment_content, whole=not forward
            )
        )
        opaque_reasons.update(
            ((ordinal, position), reason)
            for position, reason in segment_content.opaque_reasons.items()
        )
        run_start = lineages[ordinal].run_start
        if run_start == ordinal:
            run_is_usable = True
        elif run_start is None:
            run_is_usable = False
        first_ineligible = _first_ineligible(segment, segment_content.opaque_reasons)
        if run_is_usable:
            assert run_start is not None
            for position, identifier in candidates:
                if first_ineligible is not None and position >= first_ineligible:
                    break
                prefix = _StatePrefix(run_start, RecordLocation(ordinal, position))
                candidate_states.setdefault(identifier, []).append(prefix)
            run_is_usable = first_ineligible is None
        segments[ordinal] = segment_content
        blob_read.scope(None if scoped is None else scoped.rebuilt_bytes_per_read)
        rebuilt = blob_read.fold_segment(
            ordinal,
            segment_content.blobs,
            algorithm=opener.header.hash_algorithm,
            sealed_positions=frozenset(opened.inner),
        )
        blob_read.scope(None)
        blob_segments.append(rebuilt)
        inner_suppress[ordinal] = {
            position
            for position, inner in opened.inner.items()
            if inner.frame_type == _SUPPRESS_FRAME
        }
        findings.extend(
            ContentFinding(
                ordinal,
                note.location.position,
                note.code,
                note.reason,
                note.count,
                step=_UNITS_STEP,
            )
            for note in rebuilt.findings
        )
        if forward:
            close_segment(ordinal, forward_auth)
            # P7 3.7: no own labelling, no canonical check and no index statistics.
            if _claims_canonical(segment):
                canonical_reports[ordinal] = ACCESS_NOT_CHECKED
        elif wire.item_limit_offset is None and not _depth_stopped(wire):
            budget.boundary()
            labelling_budget.judge = (
                marks.limits
                if marks is not None and ordinal in marks.segments
                else None
            )
            report, check = _own_labelling(
                wire,
                ordinal,
                segment_content,
                rebuilt,
                blob_read,
                cache,
                labelling_budget,
                findings,
                segment_findings_at,
                data if holds_reference_encoder else None,
            )
            labelling_budget.judge = None
            own_reports[ordinal] = report
            if check is not None:
                canonical_checks[ordinal] = check
        elif _claims_canonical(segment):
            canonical_reports[ordinal] = ITEM_LIMIT

    ordinal = -1
    while ordinal + 1 < len(wire.segments):
        ordinal += 1
        read_segment(ordinal)
    if timing is not None:
        advance_wire(len(timing.trace.charges), ordinal, 0)
        wire = replace(
            wire,
            segments=tuple(definitive.get(i, s) for i, s in enumerate(wire.segments)),
            payload_budget=timing.budget,
        )
        if arrival is not None:
            arrival.segments = wire.segments
    if recovery is not None:
        recovery.advance(len(data), len(data))
    if wire.opening.decision == "empty_input":
        # P1: an input of zero bytes gives the finding `empty_input`, with no subject.
        findings.append(ContentFinding(None, None, "empty_input"))
    if wire.opening.decision == "item_count":
        # The item limit stops the read before its first item: the input is refused.
        findings.append(
            ContentFinding(
                None, None, "exceeds_capacity", "item_count", 1, 0, len(data)
            )
        )
    elif wire.item_limit_offset is not None:
        # The item limit stops the read at the item that exceeds it; the finding
        # counts the item that exceeds the limit and gives the bytes left.
        limit = wire.item_limit_offset
        findings.append(
            ContentFinding(
                None,
                None,
                "exceeds_capacity",
                "item_count",
                capacity.items_per_read + 1,
                limit,
                len(data) - limit,
            )
        )
    if wire.opening.decision == "nesting_depth":
        # P1 6.3a form 1: the first item of the input is refused for its depth.
        assert wire.opening.first_item is not None
        findings.append(_depth_finding(wire.opening.first_item.end))
    elif wire.depth_refusal is not None:
        findings.append(_depth_finding(wire.depth_refusal))
    first_item = wire.opening.first_item
    if (
        first_item is not None
        and isinstance(wire.opening.decision, str)
        and wire.opening.decision != "nesting_depth"
    ):
        # P2 `not_this_format` and `unsupported_generation`: the first item is the
        # finding's subject, at offset 0 with its byte length.
        findings.append(
            ContentFinding(
                None,
                None,
                wire.opening.decision,
                offset=first_item.offset,
                length=first_item.end - first_item.offset,
            )
        )
    refusal = wire.opening.refusal
    if not wire.segments and refusal is not None:
        findings.append(
            ContentFinding(
                None,
                0,
                "exceeds_capacity",
                "total_decoded",
                count=refusal.count,
                offset=refusal.offset,
                length=RESYNC_MAX,
            )
        )
    if arrival is not None:
        _collect_record_items(arrival, segments)
        _collect_blob_items(arrival, segments, blob_segments)
    if not wire.segments or wire.item_limit_offset is not None or _depth_stopped(wire):
        if forward and segments:
            # A stop prevents a file fold, but a forward read keeps the findings and
            # the entries of the frames before it (P7 3.7, FIELDS BY ACCESS; 3.8).
            graph = _fold_graph(
                ((ordinal, segment.graph) for ordinal, segment in segments.items()),
                blob_read,
                cache,
                findings,
                arrival=arrival,
                forward=True,
            )
            assert graph is not None
            stopped_blobs = blob_set(
                declaration
                for segment in blob_segments
                if segment is not None
                for declaration in segment.declarations
            )
            findings.extend(
                ContentFinding(note.location.segment, note.location.position, note.code)
                for note in fold_records(
                    (r for segment in segments.values() for r in segment.records),
                    _record_scope(wire, graph.dictionaries, stopped_blobs),
                    graph.pool,
                    graph.lines.lines,
                    check_referents=False,
                ).findings
                if note.code in _FORWARD_RECORD_FINDINGS
            )
        budget.boundary()
        coverage = close_file()
        result = ContentRead(
            wire,
            lineages,
            tuple(blob_segments),
            tuple(findings),
            None,
            authentication=tuple(authentication),
            visibility=Visibility(unfolded, unopened, unauthenticated),
            own_labelling=tuple(own_reports),
            coverage=coverage,
            canonical=tuple(canonical_reports),
            opaque_reasons=opaque_reasons,
            last_commits=last_commits,
            profiles=admitted.profiles_run,
            sealed_payloads=sealed_payloads,
            usage=usage(),
        )
        budget.boundary()
        return result

    declarations = tuple(
        declaration
        for segment in blob_segments
        if segment is not None
        for declaration in segment.declarations
    )
    file_size = folded_size(
        (
            (ordinal, (event.frame for event in segment.graph))
            for ordinal, segment in segments.items()
        ),
        (record for segment in segments.values() for record in segment.records),
        len(declarations),
    )
    file_size_admitted = not forward
    labelling_budget.judge = None if marks is None else marks.limits
    try:
        if file_size_admitted:
            labelling_budget.check_size(file_size)
    except FoldLabellingRefused as exc:
        findings.append(ContentFinding(None, None, "labelling_refused", exc.reason))
        file_size_admitted = False

    graph = _fold_graph(
        ((ordinal, segment.graph) for ordinal, segment in segments.items()),
        blob_read,
        cache,
        findings,
        arrival=arrival,
        forward=forward,
    )
    assert graph is not None
    blobs = blob_set(declarations)
    findings.extend(
        ContentFinding(loc.segment, loc.position, "conflicting_declaration")
        for loc in blobs.length_conflicts
    )
    states: dict[bytes, GraphState | None] = {}

    def resolve_state(identifier: bytes) -> bool:
        if identifier in states:
            return states[identifier] is not None
        for prefix in candidate_states.get(identifier, ()):
            ordinals = range(prefix.first_segment, prefix.commit.segment + 1)
            state_graph = _fold_graph(
                ((ordinal, segments[ordinal].graph) for ordinal in ordinals),
                blob_read,
                cache,
                findings,
                prefix,
            )
            if state_graph is None:
                continue
            state_declarations = tuple(
                blob_read.state_declaration(declaration, commit=prefix.boundary)
                for ordinal in ordinals
                if (segment := blob_segments[ordinal]) is not None
                for declaration in segment.declarations
                if prefix.includes(ordinal, declaration.location.position)
            )
            state_blobs = blob_set(state_declarations)
            state_records = fold_records(
                (
                    record
                    for ordinal in ordinals
                    for record in segments[ordinal].records
                    if prefix.includes(ordinal, record.location.position)
                ),
                _record_scope(wire, state_graph.dictionaries, state_blobs, prefix),
                state_graph.pool,
                state_graph.lines.lines,
                check_referents=False,
            )
            states[identifier] = GraphState(
                identifier,
                prefix.commit,
                prefix.first_segment,
                state_graph.with_records(
                    state_blobs, state_records, state_declarations
                ),
            )
            return True
        states[identifier] = None
        return False

    records = fold_records(
        (record for segment in segments.values() for record in segment.records),
        _record_scope(wire, graph.dictionaries, blobs),
        graph.pool,
        graph.lines.lines,
        resolve_state=resolve_state,
    )
    findings.extend(
        ContentFinding(
            note.location.segment, note.location.position, note.code, note.reason
        )
        for note in records.findings
        if not forward or note.code in _FORWARD_RECORD_FINDINGS
    )
    budget.boundary()
    labelled = (
        _label_fold(labelling_budget, file_size, graph, records, blobs, findings, None)
        if file_size_admitted
        else None
    )
    labelling_budget.judge = None
    budget.boundary()
    coverage = close_file()
    fold = graph.with_records(blobs, records, declarations, labelled)
    for profile, violations in (
        (ROLLSET_PROFILE, rollset_violations),
        (FILES_PROFILE, files_violations),
        (
            CONTAINER_PROFILE,
            partial(
                container_violations,
                suppress_frames=sum(map(len, inner_suppress.values()))
                + _suppress_items(data, wire, definitive),
                states=tuple(s for s in states.values() if s is not None),
            ),
        ),
    ):
        findings.extend(
            _whole_file_findings(wire, definitive, fold, admitted, profile, violations)
        )
    if unauthenticated and admitted.checks_run(EVIDENCE_PROFILE) >= 7:
        reporting = _last_declaring(wire, definitive, EVIDENCE_PROFILE)
        if reporting is not None:
            findings.append(
                ContentFinding(
                    reporting,
                    None,
                    "profile_violation",
                    count=unauthenticated,
                    subject=(4, EVIDENCE_PROFILE, 7),
                )
            )
    summaries = tuple(s for segment in segments.values() for s in segment.summaries)
    string_indexes = tuple(
        s for segment in segments.values() for s in segment.string_indexes
    )
    result = ContentRead(
        wire,
        lineages,
        tuple(blob_segments),
        tuple(findings),
        fold,
        tuple(state for state in states.values() if state is not None),
        tuple(authentication),
        Visibility(unfolded, unopened, unauthenticated),
        tuple(own_reports),
        coverage,
        tuple(canonical_reports),
        opaque_reasons=opaque_reasons,
        last_commits=last_commits,
        profiles=admitted.profiles_run,
        sealed_payloads=sealed_payloads,
        summaries=summaries,
        string_indexes=string_indexes,
        source_indexes=tuple(
            s for segment in segments.values() for s in segment.source_indexes
        ),
        usage=usage(),
    )
    budget.boundary()
    return result
