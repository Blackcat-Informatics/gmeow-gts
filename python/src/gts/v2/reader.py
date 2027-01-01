# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Whole-input item walk for the GTS v2 reader."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import deque
from copy import copy
from dataclasses import InitVar, dataclass, field, replace
from functools import partial
from itertools import groupby
from typing import Literal

from ._decode import WireError, _Decoder
from ._parity_repair import _Patch
from ._parity_verify import SegmentParity, check_parity
from .frame import (
    _PARITY,
    _SEALED,
    Frame,
    FrameError,
    ReferenceStorage,
    Signature,
    _decode_frame_at,
    _frame_field_offsets,
    _known_frame_types,
    _signatures,
)
from .framing import (
    NESTING_LIMIT,
    FramingReason,
    ItemFramingError,
    _generation_field,
    _head,
    item_end,
)
from .header import DecodedHeader, decode_header
from .items import (
    ClosingFinding,
    DamagedRegion,
    Item,
    _check_closing_grammar,
    _classify_item_at,
    check_closing_items,
)
from .link import (
    FrameLink,
    FrameLinkFields,
    _inspect_frame_link,
    check_frame_link,
)
from .marks import MarkLimits, scope_marked
from .parity import ParityCandidate, ParityRefusal, RecoveryResult, _ParityScanner
from .payload import PayloadBudget, PayloadCheck, ReferenceTarget, WireDebits
from .resync import (
    RESYNC_MAX,
    RESYNC_PATTERN,
    DecodedResync,
    ResyncRefusal,
    ResyncScanner,
    decode_resync,
)
from .snapshot_close import close_holds

type _OpenerKind = Literal["header", "resync"]
type _Dispatch = (
    FramingReason
    | Literal[
        "empty_input",
        "first_generation",
        "unsupported_generation",
        "not_this_format",
        "item_count",
        "nesting_depth",
    ]
)


@dataclass(frozen=True, slots=True)
class _Boundary:
    offset: int
    end: int
    failure: FramingReason | None = None
    # The first input point proving a region cannot be delimited.
    undelimitable_at: int | None = None


@dataclass(frozen=True, slots=True)
class _Opener:
    kind: _OpenerKind
    item: _Boundary
    value: DecodedHeader | DecodedResync | WireError
    # The opener as a reader of registry version 1 reads it, which alone decides the
    # framing (P1-100). It is None when that reader finds the opener unreadable.
    framing: DecodedHeader | DecodedResync | None
    scanned: bool = False


@dataclass(frozen=True, slots=True)
class _Opening:
    decision: _Opener | _Dispatch
    damaged_prefix: _Boundary | None = None
    refusal: ResyncRefusal | None = None
    # The complete first item for a refused generation, so its offset and
    # length are retained without recomputing them from the input.
    first_item: _Boundary | None = None


@dataclass(frozen=True, slots=True)
class WireFrame:
    """Envelope, link and payload observations for a frame in a readable segment."""

    position: int
    frame_type: int | None
    transparent: bool
    envelope: Frame | FrameError
    link: FrameLink
    payload: PayloadCheck
    detached: bool = False
    # P8 4.3 attributes even a refused envelope to a readable key index.
    sealed_key_index: int | None = None
    # A forward prefix judged this subject before the healing decision.
    pending_subject: bytes | None = None
    # Healing was visible before recovery displaced its witness.
    displaced_healing: bytes | None = None
    # The frame was absent from its first prefix and returned at its witness.
    signature_at_witness: bool = False
    # The prefix's link before the next physical item completed.
    unwitnessed_link: FrameLink | None = None
    wire_slot: int = 0


def _read_signatures(
    data: bytes,
    offset: int,
    frame: WireFrame | None,
    stored_limit: int,
    newer: bool,
) -> tuple[Signature, ...]:
    if frame is not None and (
        frame.transparent or frame.link.effective_identifier is None
    ):
        return ()
    if frame is not None and isinstance(frame.envelope, Frame):
        return (
            frame.envelope.signatures
            if frame.envelope.encoded_signatures_size <= stored_limit
            else ()
        )
    starts = _frame_field_offsets(data, offset)
    start, end = starts[-2:]
    if end - start > stored_limit:
        return ()
    # P6 judges signatures on ordinary frames even if another field is invalid.
    return _decode_signatures(data, start, newer) or ()


def _decode_signatures(
    data: bytes, start: int, newer: bool
) -> tuple[Signature, ...] | None:
    """Return the signatures field at `start`, or None when it is malformed."""
    try:
        return _signatures(_Decoder(data, start, FrameError), newer=newer)
    except FrameError:
        return None


def _signatures_malformed(
    data: bytes, offset: int, frame: WireFrame, newer: bool
) -> bool:
    """Whether the signatures field of an ordinary frame is malformed (P6)."""
    if isinstance(frame.envelope, Frame):
        return False
    start = _frame_field_offsets(data, offset)[-2]
    return _decode_signatures(data, start, newer) is None


def _segment_registry(segment: WireSegment, reader_registry: int) -> int:
    """Return the version a segment is read at: the lower of the opener and reader."""
    opener = segment.opener.value
    if isinstance(opener, WireError):
        return reader_registry
    return min(opener.header.registry_version, reader_registry)


@dataclass(frozen=True, slots=True)
class WireSegment:
    """Items of a segment and the results of the wire-level checks."""

    opener: _Opener
    end_offset: int
    head: bytes | None
    items: tuple[Item | DamagedRegion, ...]
    frames: tuple[WireFrame, ...]
    closing: tuple[ClosingFinding, ...]
    framing_failure: _Boundary | None
    resync_refusals: tuple[ResyncRefusal, ...]
    parity_refusals: tuple[ParityRefusal, ...]
    parity: SegmentParity = SegmentParity()
    # Source offset and already required subjects of a frame displaced by recovery.
    displaced_signatures: tuple[int, tuple[bytes, ...]] | None = None
    end_slot: int = 0


class _ProjectionCursors:
    """Wire balances at each member's byte or item cutoff, whichever comes first."""

    def __init__(
        self, ends: list[int], remaining: list[int], initial_count: int
    ) -> None:
        self.ends = ends
        self.remaining = remaining
        self.left = 0
        self.right = len(ends)
        self.slot = 0
        self.budgets: dict[int, PayloadBudget] = {}
        self.initial_count = initial_count
        self.slots: dict[tuple[int, int], int] = {}
        self.stable = True

    def scan(
        self,
        walk: _ItemWalk,
        failed: _Boundary,
        previous: _Boundary | None,
        recovered: RecoveryResult,
    ) -> None:
        # Without a candidate start, shorter scans cannot replace any items.
        start = previous.offset + 1 if previous is not None else failed.offset
        through = min(len(walk._input), failed.end + len(RESYNC_PATTERN) - 1)
        if walk._data.find(RESYNC_PATTERN, start, through) < 0:
            return
        # A nested scan can read ahead, count those items, then rewind to its
        # resync opener. Share it only if every member has the decision bytes
        # and enough original allowance for all lookahead and the opener.
        if (
            failed.failure is not None
            or max(walk.recovery_lookahead, failed.end + RESYNC_MAX) > self.ends[0]
            or walk._count - self.initial_count >= self.remaining[-1]
        ):
            self.stable = False
        if isinstance(recovered, DecodedResync):
            self.slot = walk._count - self.initial_count

    def before(self, end: int, budget: PayloadBudget) -> None:
        self.slot += 1
        former_left, former_right = self.left, self.right
        while self.left < self.right and self.ends[self.left] < end:
            self.left += 1
        while self.left < self.right and self.remaining[self.right - 1] < self.slot:
            self.right -= 1
        if self.left != former_left or self.right != former_right:
            snapshot = copy(budget)
            for i in range(former_left, self.left):
                self.budgets[i] = snapshot
            for i in range(self.right, former_right):
                self.budgets[i] = snapshot


@dataclass(eq=False, slots=True)
class RecoveryPath:
    """One recovered source path shared by successive outer item boundaries."""

    segments: tuple[WireSegment, ...]
    ordinals: list[list[int]]


@dataclass(frozen=True, slots=True)
class RecoveryStep:
    run: RecoveryPath
    frames: tuple[tuple[int, int, bool], ...]
    payload_budget: PayloadBudget
    last: bool


@dataclass(frozen=True, slots=True)
class RecoveryPrefix:
    """A complete-item boundary where a resync opener first exposes its scope."""

    boundary: int
    opener: DecodedResync
    walk: _ItemWalk
    scanner: ResyncScanner
    registry: int
    stored_limit: int
    origin: tuple[int, int]
    step: RecoveryStep | None = None

    def with_committed_inner(self, requested: int) -> RecoveryPrefix | None:
        if not requested:
            return self
        scanner, budget = self.scanner.fork(self.boundary)
        additional = requested - budget.inner_requested
        if additional > 0 and budget.charge_inner(additional) is not None:
            return None
        return replace(self, scanner=scanner)

    def read(
        self,
        data: bytes,
        *,
        through: int | None = None,
        cursors: _ProjectionCursors | None = None,
        structure_only: bool = False,
    ) -> WireRead:
        walk = copy(self.walk)
        end = self.boundary if through is None else through
        walk._input = memoryview(data)[:end]
        walk._held = deque()
        scanner, budget = self.scanner.fork(end)
        budget.defer = structure_only
        return _read_segments(
            data,
            walk,
            scanner,
            budget,
            _Opening(_scanned_opener(self.opener)),
            registry_version=self.registry,
            stored_bytes_per_frame=self.stored_limit,
            parity_recovery=False,
            pending_signatures=False,
            crypto_projection=True,
            cursors=cursors,
        )


@dataclass(frozen=True, slots=True)
class WireRead:
    """Generation dispatch and item observations for a whole byte input."""

    opening: _Opening
    # The decoded total of the read: the inner payloads of sealed frames charge it too.
    payload_budget: PayloadBudget
    segments: tuple[WireSegment, ...] = ()
    item_limit_offset: int | None = None
    repaired_copy: bytes | None = None
    # The registry version the reader implements (P1 2.7). A header above it is
    # case (b).
    reader_registry: int = 2
    # The offset of the first byte of the item at depth `NESTING_LIMIT + 1` that
    # ended the read (P1 6.3a); the first item of the input is refused through
    # `opening.decision`.
    depth_refusal: int | None = None
    # True even when the last allowed item ends exactly at EOF (P7 3.8).
    item_limit_reached: bool = False
    # First item a stream must withhold until the scan of a complete lost item settles.
    undecided_run_from: tuple[int, int] | None = None
    # Lookahead delimited while deciding a rejected first item.
    initial_scan: tuple[_Boundary, ...] = ()
    recovery_prefixes: tuple[RecoveryPrefix, ...] = ()
    end_declared: bool = True
    # The items the read delimited and counted against `items_per_read`.
    items: int = 0


@dataclass(frozen=True, slots=True)
class _Ordinary:
    frame_type: int | None
    direct: bool
    link_state: str
    payload: PayloadCheck


@dataclass(slots=True)
class _Segment:
    opener: _Opener
    data: InitVar[bytes]
    budget: InitVar[PayloadBudget]
    parity_recovery: InitVar[bool]
    head: bytes | None = field(init=False)
    predecessor: bytes | None = field(init=False)
    # The predecessor in the chain of a reader of registry version 1. It decides the
    # framing (P1 6.7) and reaches no result. It is None when that reader has no links.
    framing_predecessor: bytes | None = field(init=False)
    registry_version: int = field(init=False)
    reader_version: int = field(init=False)
    parity: _ParityScanner | None = field(init=False)
    items: list[Item | DamagedRegion] = field(init=False)
    frames: list[WireFrame] = field(default_factory=list)
    # The ordinary frames delimited so far, the lookup table of P1 §3.1a.
    ordinary: list[_Ordinary] = field(default_factory=list)
    refusals: list[ResyncRefusal] = field(default_factory=list)
    parity_refusals: list[ParityRefusal] = field(default_factory=list)
    pending: tuple[WireFrame, FrameLink] | None = None
    displaced_signatures: tuple[int, tuple[bytes, ...]] | None = None

    def __post_init__(
        self, data: bytes, budget: PayloadBudget, parity_recovery: bool
    ) -> None:
        opener = self.opener
        self.items = [Item(opener.kind, opener.item.offset, opener.item.end)]
        self.head = None
        self.registry_version = 2
        self.reader_version = budget.reader_version
        if not isinstance(opener.value, WireError):
            self.head = opener.value.identifier
            if self.head is not None:
                # Unknown kinds fail framing only under a readable version 1 opener.
                self.registry_version = opener.value.header.registry_version
        self.predecessor = self.head
        self.framing_predecessor = (
            opener.framing.identifier if opener.framing is not None else None
        )
        # An applicable `hostile` mark of the scope this segment opens judges its
        # frames against the totals of its limits (P7 2.1).
        limits = budget.marks
        budget.scope = (
            PayloadBudget(
                stored_bytes_per_frame=limits.stored_bytes_per_frame,
                decoded_bytes_per_frame=limits.decoded_bytes_per_frame,
                decoded_bytes_per_read=limits.decoded_bytes_per_read,
            )
            if limits is not None and scope_marked(opener.value)
            else None
        )
        self.parity = (
            _ParityScanner(data, self.head, budget)
            if parity_recovery and self.head is not None
            else None
        )

    def _save_frame(self, frame: WireFrame) -> None:
        if (
            frame.pending_subject is not None
            and frame.pending_subject == frame.link.effective_identifier
        ):
            # The final verdict already accounts for this subject.
            frame = replace(frame, pending_subject=None)
        self.frames.append(frame)
        if (
            self.parity is not None
            and frame.frame_type == _PARITY
            and frame.link.state != "broken"
        ):
            self.parity.remember(
                self.items[frame.position].offset,
                frame.envelope,
                newer=self.registry_version > self.reader_version,
            )

    def add_frame(self, frame: WireFrame, without_witness: FrameLink) -> None:
        if frame.link.effective_identifier is not None:
            self.head = frame.link.effective_identifier
            self.predecessor = self.head
        if frame.link.state == "healed":
            self.pending = frame, without_witness
        else:
            self._save_frame(frame)

    def resume(self, boundary: _Boundary, candidate: ParityCandidate) -> _Boundary:
        self.items.append(DamagedRegion(boundary.offset, candidate.offset))
        self.predecessor = candidate.anchor
        self.framing_predecessor = candidate.anchor
        frame = candidate.frame
        item = Item("frame", candidate.offset, frame.next_offset)
        position = len(self.items)
        self.items.append(item)
        self._save_frame(
            WireFrame(
                position,
                _PARITY,
                True,
                frame,
                FrameLink("linked", frame.identifier, None),
                PayloadCheck("verified", None, decoded=frame.stored_payload),
            )
        )
        return _Boundary(item.offset, item.end)

    def settle_witness(self, kept: bool, *, healing_observed: bool = False) -> None:
        if self.pending is None:
            return
        frame, without_witness = self.pending
        self.pending = None
        if not kept:
            healed_subject = (
                frame.link.effective_identifier if healing_observed else None
            )
            frame = replace(
                frame,
                link=without_witness,
                pending_subject=healed_subject
                if frame.pending_subject is None
                else None,
                displaced_healing=healed_subject
                if frame.pending_subject is not None
                else None,
            )
            self.head = without_witness.effective_identifier
            self.predecessor = self.head
        self._save_frame(frame)

    def finish(
        self,
        data: bytes,
        end: int,
        registry_version: int,
        failure: _Boundary | None = None,
    ) -> WireSegment:
        opened = self.opener.value
        registry = (
            registry_version
            if isinstance(opened, WireError)
            else min(opened.header.registry_version, registry_version)
        )
        closing = (
            ()
            if self.head is None
            else tuple(
                check_closing_items(
                    data,
                    self.items,
                    registry,
                    lambda distance: close_holds(
                        data, opened, self.items, self.frames, distance
                    ),
                )
            )
        )
        return WireSegment(
            self.opener,
            end,
            self.head,
            tuple(self.items),
            tuple(self.frames),
            closing,
            failure,
            tuple(self.refusals),
            tuple(self.parity_refusals),
            displaced_signatures=self.displaced_signatures,
        )


class _ItemWalk:
    """Delimit and count items, holding look-ahead without judging it."""

    def __init__(
        self,
        data: bytes,
        items_per_read: int,
        depth_limit: int | None = None,
        kept_prefix: int | None = None,
        *,
        end_declared: bool = True,
    ) -> None:
        self._data = data
        self._input = memoryview(data)
        self._depth_limit = depth_limit
        self._kept_prefix = kept_prefix
        self._end_declared = end_declared
        self._limit = items_per_read
        self._count = 0
        self._offset = 0
        self._held: deque[_Boundary] = deque()
        self.undecided_run_from: tuple[int, int] | None = None
        self.recovery_prefixes: list[RecoveryPrefix] = []
        self.project_registry: int | None = None
        self.recovery_lookahead = 0
        self.origin = (0, 0)
        self.prior_seal = False
        self.trace: WireDebits | None = None

    @property
    def item_limit_reached(self) -> bool:
        return self._count == self._limit

    @property
    def stopped_at(self) -> int | None:
        if self.item_limit_reached and self._offset < len(self._input):
            return self._offset
        return None

    def _delimit(self, end: int) -> _Boundary | None:
        offset = self._offset
        if offset >= end or self._count == self._limit:
            return None
        failure = None
        undelimitable_at = None
        try:
            next_offset = item_end(self._input[:end], offset, self._depth_limit)
        except ItemFramingError as error:
            if error.reason in ("torn_tail", "nesting_depth") and end < len(
                self._input
            ):
                return None
            if error.reason == "nesting_depth":
                # The read ends at the first byte of the refused item (P1 6.3a):
                # nothing after it is delimited, counted or held. `end` is that byte.
                self._offset = len(self._input)
                return _Boundary(offset, error.examined_end, "nesting_depth")
            failure = error.reason
            if failure == "undelimitable_input":
                undelimitable_at = error.examined_end
            next_offset = len(self._input)

        if failure != "torn_tail":
            self._count += 1
        self._offset = next_offset
        return _Boundary(offset, next_offset, failure, undelimitable_at)

    def held_boundaries(self) -> tuple[_Boundary, ...]:
        return tuple(self._held)

    def peek(self) -> _Boundary | None:
        if not self._held:
            boundary = self._delimit(len(self._input))
            if boundary is not None:
                self._held.append(boundary)
        return self._held[0] if self._held else None

    def take(self) -> _Boundary | None:
        if self._held:
            return self._held.popleft()
        return self._delimit(len(self._input))

    def project_prefix(
        self,
        scanner: ResyncScanner,
        failed: _Boundary,
        previous: _Boundary | None,
        through: int,
        following_count: int = 0,
    ) -> RecoveryPrefix | None:
        cap = self._kept_prefix
        registry = self.project_registry
        if (
            cap is None
            or registry is None
            or failed.end - failed.offset > cap
            or through - failed.end > cap
        ):
            return None
        count = (
            self._count
            - sum(b.failure != "torn_tail" for b in self._held)
            + following_count
        )
        if count >= self._limit:
            return None
        start = (
            previous.offset + 1
            if previous is not None and previous.end - previous.offset <= cap
            else failed.offset
        )
        result = scanner.project_at_boundary(start, failed.end, through)
        if result is None:
            return None
        candidate, projected_scanner = result
        return self._resume_prefix(
            through, count, candidate, projected_scanner, registry, cap
        )

    def _resume_prefix(
        self,
        through: int,
        count: int,
        candidate: DecodedResync,
        scanner: ResyncScanner,
        registry: int,
        cap: int,
    ) -> RecoveryPrefix:
        branch = copy(self)
        branch._input = self._input[:through]
        branch._end_declared = False
        branch._count = count + 1
        branch._offset = candidate.next_offset
        branch._held = deque()
        branch.project_registry = None
        branch.trace = None
        branch.recovery_prefixes = []
        branch.undecided_run_from = None
        return RecoveryPrefix(
            through, candidate, branch, scanner, registry, cap - RESYNC_MAX, self.origin
        )

    def prefix_recovers(
        self,
        scanner: ResyncScanner,
        failed: _Boundary,
        previous: _Boundary | None,
        following: _Boundary | None = None,
    ) -> bool:
        through = failed.end if following is None else following.end
        return (
            self.project_prefix(
                scanner, failed, previous, through, int(following is not None)
            )
            is not None
        )

    def remember_recovery_prefix(
        self,
        scanner: ResyncScanner,
        failed: _Boundary,
        previous: _Boundary | None,
        following: _Boundary | None = None,
    ) -> None:
        if self.project_registry is None or failed.failure is not None:
            return
        through = failed.end if following is None else following.end
        if following is not None and following.failure is not None:
            return
        scope = self.project_prefix(
            scanner, failed, previous, through, int(following is not None)
        )
        if scope is not None and scope.opener.next_offset < scope.boundary:
            self.recovery_prefixes.append(scope)

    def remember_held_run(
        self, scanner: ResyncScanner, failed: _Boundary, previous: _Boundary | None
    ) -> None:
        cap = self._kept_prefix
        registry = self.project_registry
        if (
            cap is None
            or registry is None
            or failed.failure is not None
            or failed.end - failed.offset > cap
        ):
            return
        count = self._count - sum(b.failure != "torn_tail" for b in self._held)
        ends = []
        if count < self._limit:
            ends.append(failed.end)
        for i, boundary in enumerate(self._held, 1):
            if (
                boundary.failure is not None
                or count + i >= self._limit
                or boundary.end - failed.end > cap
            ):
                break
            ends.append(boundary.end)
        if len(ends) <= 2:
            self.remember_recovery_prefix(scanner, failed, previous)
            if len(ends) == 2:
                self.remember_recovery_prefix(scanner, failed, previous, self._held[0])
            return
        start = (
            previous.offset + 1
            if previous and previous.end - previous.offset <= cap
            else failed.offset
        )
        candidates = scanner.projected_candidates(start, failed.end, ends)
        for _, items in groupby(
            candidates, key=lambda t: (t[1].offset, t[2].decoded_total)
        ):
            members = [
                self._resume_prefix(ends[i], count + i, candidate, probe, registry, cap)
                for i, candidate, probe in items
            ]
            if not self.prior_seal and _record_shared_path(
                members, self.recovery_prefixes, self._data, ends[1]
            ):
                continue
            # A changed nested recovery or P8 key layout needs each exact
            # prefix. Each walk starts immediately after its accepted opener.
            self.recovery_prefixes.extend(
                p for p in members if p.opener.next_offset < p.boundary
            )

    def recover(
        self,
        scanner: ResyncScanner,
        failed: _Boundary,
        *,
        previous: _Boundary | None = None,
        parity: _ParityScanner | None = None,
        first_held: tuple[int, int] = (0, 0),
    ) -> RecoveryResult:
        """Test the failed item's run after reaching its decision point."""
        if failed.failure == "torn_tail" and not self._end_declared:
            # The item can still complete with the marker inside its payload (P7 3.7).
            return None
        after = None
        if failed.failure is None:
            after = self.peek()
            if after is not None:
                # The next boundary can extend beyond the resync look-ahead.
                limit = min(len(self._input), failed.end + RESYNC_MAX)
                while (boundary := self._delimit(limit)) is not None:
                    self._held.append(boundary)
            if (
                self.undecided_run_from is None
                and not self.item_limit_reached
                and (
                    after is None
                    or after.failure == "torn_tail"
                    or len(self._input) < failed.end + RESYNC_MAX
                )
            ):
                # A prefix file can already decide this scan. Its forward listing
                # must wait for the full run, including an item that G witnessed.
                self.undecided_run_from = first_held
        self.recovery_lookahead = self._offset
        self.remember_held_run(scanner, failed, previous)
        if self._count == self._limit:
            return None

        if self._kept_prefix is not None:
            if after is not None:
                # The scan horizon itself always fits. Only a later witness
                # decision can require replay beyond the kept prefix.
                decided_at = (
                    after.undelimitable_at
                    if after.undelimitable_at is not None
                    else after.end
                )
                if decided_at - failed.end > self._kept_prefix:
                    return None
            # A region is scanned as bytes arrive. A lost complete or torn item
            # needs to fit in its entirety for the forward reader to replay it.
            if (
                failed.failure != "undelimitable_input"
                and failed.end - failed.offset > self._kept_prefix
            ):
                return None
            if (
                previous is not None
                and previous.end - previous.offset > self._kept_prefix
            ):
                previous = None
        start = previous.offset + 1 if previous is not None else failed.offset

        # Resumption at parity adds a damaged region if the walk saw an incomplete item.
        slots = 2 if failed.failure == "torn_tail" else 1
        if (
            failed.failure is not None
            and parity is not None
            and self._limit - self._count >= slots
        ):
            result = parity.scan(scanner, start, failed.offset, failed.end)
        else:
            result = scanner.scan(start, failed.end)
        if isinstance(result, DecodedResync):
            self._resume(result.next_offset, 1)
        elif isinstance(result, ParityCandidate):
            self._resume(result.frame.next_offset, slots)
        return result

    def _resume(self, end: int, slots: int) -> None:
        self._count += slots
        self._held.clear()
        self._offset = end


def _walked_opener(
    data: bytes, item: _Boundary, kind: _OpenerKind, reader_version: int
) -> _Opener:
    decode = decode_header if kind == "header" else decode_resync
    value: DecodedHeader | DecodedResync | WireError
    framing: DecodedHeader | DecodedResync | None
    try:
        value = framing = decode(data, item.offset, reader_version=reader_version)
    except WireError as error:
        value = error
        # A value that this reader rejects can be one of a later version to a reader
        # of version 1, which then finds the opener readable or without links.
        try:
            framing = decode(data, item.offset, reader_version=1)
        except WireError:
            framing = None
    return _Opener(kind, item, value, framing)


def _record_shared_path(
    members: list[RecoveryPrefix],
    output: list[RecoveryPrefix],
    data: bytes,
    first_successor: int,
) -> bool:
    """Read a stable path once with the earliest member's item allowance."""
    ends = [p.boundary for p in members]
    first = members[0]
    remaining = [m.walk._limit - m.walk._count for m in members]
    # Original counts increase as more outer items are held.
    negative_room = [-room for room in remaining]
    cursors = _ProjectionCursors(ends, remaining, first.walk._count)
    template = first.read(data, through=ends[-1], cursors=cursors, structure_only=True)
    if not cursors.stable:
        return False
    batches: dict[int, list[tuple[int, int, bool]]] = {
        i: []
        for i, member in enumerate(members)
        if member.boundary <= first_successor
        and member.opener.next_offset < member.boundary
    }
    ordinals: list[list[int]] = []
    for ordinal, segment in enumerate(template.segments):
        opener = segment.opener.value
        if (
            isinstance(opener, WireError)
            or opener.identifier is None
            or (
                segment.framing_failure is not None
                and segment.framing_failure.failure != "torn_tail"
            )
        ):
            return False
        if (
            opener.header.registry_version > first.registry
            and first.registry >= 2
            and any(frame.frame_type == _SEALED for frame in segment.frames)
        ):
            # An unknown typed value in a clear or opened frame can stop R11.
            # Judge it in the complete prefix's actual fold and decoded budget.
            return False
        ordinary = 0
        before: list[int] = []
        for at, frame in enumerate(segment.frames):
            before.append(ordinary)
            if not frame.transparent and frame.link.effective_identifier is not None:
                ordinary += 1
            item = segment.items[frame.position]
            slot = cursors.slots[segment.opener.item.offset, item.offset]
            start = bisect_left(ends, item.end)
            stop = bisect_right(negative_room, -slot)
            if start >= stop:
                continue
            if frame.link.state != "healed":
                batches.setdefault(start, []).append((ordinal, at, False))
                continue
            # The witness is the immediately following physical frame. A
            # later outer count can remove it while the signed frame still fits.
            if frame.frame_type in (17, _SEALED):
                # A change of key layout or opening eligibility changes later
                # P8 state. Resolve each of these shapes in its exact scope.
                return False
            witness = segment.items[frame.position + 1]
            healed = max(start, bisect_left(ends, witness.end))
            lost = min(stop, bisect_right(negative_room, -slot - 1))
            if healed >= lost:
                batches.setdefault(start, []).append((ordinal, at, True))
            else:
                batches.setdefault(healed, []).append((ordinal, at, False))
                if start < healed:
                    batches.setdefault(start, []).append((ordinal, at, True))
                elif lost < stop:
                    batches.setdefault(lost, []).append((ordinal, at, True))
        ordinals.append(before)
    run = RecoveryPath(template.segments, ordinals)
    last = max(batches, default=-1)
    for boundary in sorted(batches):
        step = RecoveryStep(
            run, tuple(batches[boundary]), cursors.budgets[boundary], boundary == last
        )
        output.append(replace(members[boundary], step=step))
    return True


def _scanned_opener(recovered: DecodedResync) -> _Opener:
    return _Opener(
        "resync",
        _Boundary(recovered.offset, recovered.next_offset),
        recovered,
        recovered,
        scanned=True,
    )


def _damage_before(data: bytes, start: int, end: int) -> _Boundary | None:
    if start < end:
        try:
            item_end(memoryview(data)[:end], start)
        except ItemFramingError as error:
            return _Boundary(start, end, error.reason)
    return None


# The first-item findings whose subject is the whole first item (P2 codes 2, 8 and 9).
_RETAINED_FIRST_ITEM_DECISIONS = frozenset(
    ("not_this_format", "torn_tail", "undelimitable_input")
)


def _open_input(
    data: bytes,
    walk: _ItemWalk,
    scanner: ResyncScanner,
    *,
    first_and_second: bool,
    reader_version: int,
) -> _Opening:
    if not data:
        return _Opening("empty_input")
    first = walk.take()
    if first is None:
        return _Opening("item_count")
    if first.failure == "nesting_depth":
        return _Opening("nesting_depth", first_item=first)

    decision: _Opener | _Dispatch
    if first.failure is not None:
        decision = first.failure
    else:
        generation = _generation_field(data, first.end)
        if generation is None:
            decision = "not_this_format"
        elif generation.grammar == "first_generation":
            if generation.value == 1 and first_and_second:
                return _Opening("first_generation")
            return _Opening("unsupported_generation", first_item=first)
        elif generation.value < 2:
            decision = "not_this_format"
        elif generation.value > 2:
            return _Opening("unsupported_generation", first_item=first)
        else:
            _, _, kind_at = _head(data, 0, 0)
            _, kind, _ = _head(data, kind_at, 0)
            decision = _walked_opener(
                data,
                first,
                "resync" if kind == 5 else "header",
                reader_version,
            )
            if decision.framing is not None:
                return _Opening(decision)

    recovered = walk.recover(scanner, first)
    if not isinstance(recovered, DecodedResync):
        return _Opening(
            decision,
            refusal=recovered if isinstance(recovered, ResyncRefusal) else None,
            first_item=first if decision in _RETAINED_FIRST_ITEM_DECISIONS else None,
        )

    return _Opening(
        _scanned_opener(recovered), _damage_before(data, 0, recovered.offset)
    )


def _resolve_reference(
    segment: _Segment, target: int, frame_type: int
) -> ReferenceTarget:
    """Look up a `stored_reference` target among the ordinary frames (P1-40c)."""
    if target >= len(segment.ordinary):
        return ReferenceTarget("damaged")
    entry = segment.ordinary[target]
    if (
        entry.frame_type != frame_type
        or not entry.direct
        or entry.link_state not in ("linked", "healed")
    ):
        return ReferenceTarget("damaged")
    payload = entry.payload.finish()
    if payload.state == "unchecked":
        return ReferenceTarget("unchecked", payload.refused, payload.reason)
    if payload.state == "damaged" or payload.decoded is None:
        return ReferenceTarget("damaged")
    return ReferenceTarget("verified", payload.decoded)


def _link_frame(
    data: bytes,
    walk: _ItemWalk,
    offset: int,
    starts: tuple[int, ...],
    predecessor: bytes,
    known: int | None,
) -> tuple[FrameLinkFields, FrameLink, FrameLink]:
    """Return a frame's link fields, its link and its link without a witness.

    `known` is the last frame type of the reader that judges the link, by default one
    of registry version 1.
    """
    fields = _inspect_frame_link(data, offset, starts, known)
    link = without_witness = check_frame_link(fields, predecessor)
    if (
        link.state == "broken"
        and not fields.transparent
        and fields.stored_identifier is not None
        and link.computed_identifier is not None
    ):
        following = walk.peek()
        if (
            following is not None
            and following.failure is None
            and data.startswith(b"\x8b\x02", following.offset)
        ):
            witness = _inspect_frame_link(
                data,
                following.offset,
                _frame_field_offsets(data, following.offset),
                known,
            )
            link = check_frame_link(fields, predecessor, witness)
    return fields, link, without_witness


def _read_frame(
    data: bytes,
    walk: _ItemWalk,
    budget: PayloadBudget,
    segment: _Segment,
    offset: int,
    predecessor: bytes,
    known: int,
) -> tuple[WireFrame, FrameLink]:
    starts = _frame_field_offsets(data, offset)
    fields, link, without_witness = _link_frame(
        data, walk, offset, starts, predecessor, known
    )

    newer = segment.registry_version > budget.reader_version
    envelope: Frame | FrameError
    try:
        envelope = decoded = _decode_frame_at(
            data,
            offset,
            newer=newer,
            known=known,
            segment_version=segment.registry_version,
        )
    except FrameError as error:
        envelope = error
        budget.segment_version = segment.registry_version
        payload = budget._check_invalid_envelope(
            data,
            starts,
            newer=newer,
            known=known,
            resolve=partial(_resolve_reference, segment),
            segment_version=segment.registry_version,
        )
        try:
            frame_type = _Decoder(data, starts[0], FrameError).uint()
        except FrameError:
            frame_type = None
    else:
        budget.segment_version = segment.registry_version
        payload = budget.check(
            decoded,
            _resolve_reference(segment, decoded.storage.target, decoded.frame_type)
            if isinstance(decoded.storage, ReferenceStorage)
            and decoded.frame_type != _SEALED
            else None,
        )
        frame_type = decoded.frame_type
    key_index = None
    if frame_type == _SEALED and segment.registry_version > 1 and known >= _SEALED:
        content = _Decoder(data, starts[3], FrameError)
        try:
            if content.array():
                key_index = content.uint()
        except FrameError:
            pass  # P8 8.3: an unreadable key index leaves the frame unattributed.
    frame = WireFrame(
        len(segment.items),
        frame_type,
        fields.transparent,
        envelope,
        link,
        payload,
        detached=not fields.transparent and predecessor != segment.head,
        sealed_key_index=key_index,
        wire_slot=budget.slot,
    )
    if not fields.transparent and link.effective_identifier is not None:
        segment.ordinary.append(
            _Ordinary(
                frame_type,
                isinstance(envelope, Frame)
                and not isinstance(envelope.storage, ReferenceStorage),
                link.state,
                payload,
            )
        )
    return frame, without_witness


def _judge_framing(
    data: bytes,
    walk: _ItemWalk,
    segment: _Segment,
    offset: int,
    frame: WireFrame | None,
) -> tuple[bool, FrameLink]:
    """Judge a frame as a reader of registry version 1 judges it (P1 6.7, test 3).

    Return whether framing is lost at it, and the link that decided. `frame` is this
    reader's observation, absent in a segment whose opener it finds unreadable. No
    capacity is charged.
    """
    predecessor = segment.framing_predecessor
    assert predecessor is not None
    if (
        frame is not None
        and frame.link.state != "broken"
        and predecessor == segment.predecessor
    ):
        # A link that holds here holds for a reader that judges fewer content records.
        link = frame.link
    else:
        starts = _frame_field_offsets(data, offset)
        _, link, _ = _link_frame(data, walk, offset, starts, predecessor, None)
    if link.state == "broken":
        return True, link
    if frame is not None and isinstance(frame.envelope, Frame):
        return False, link
    try:
        # A value that no version above 1 can add fails at every version (P1 2.7).
        _decode_frame_at(
            data, offset, newer=segment.registry_version != 1, part_rules=False
        )
    except FrameError:
        return True, link
    return False, link


def read_wire(
    data: bytes,
    *,
    items_per_read: int,
    stored_bytes_per_frame: int,
    decoded_bytes_per_frame: int,
    decoded_bytes_per_read: int,
    first_and_second: bool = True,
    registry_version: int = 2,
    parity_recovery: bool = True,
    end_declared: bool = True,
    pending_signatures: bool = False,
    wire_debits: WireDebits | None = None,
    marks: MarkLimits | None = None,
) -> WireRead:
    """Walk GTS v2 bytes and check openers, links, payloads and closing claims.

    A legacy dispatch is returned to the caller for the first-generation reader.
    With the default ``first_and_second=True``, input whose first item is a
    first-generation record (``{"v": 1}``) opens as ``first_generation``, the
    decision that hands the bytes to the legacy reader; readers keep reading
    older generations. With ``first_and_second=False`` the same input opens as
    ``unsupported_generation``, refused as a format generation the caller does
    not read. Later or unknown generations are ``unsupported_generation`` either
    way. The wire observations are inputs to parity recovery, content folding and
    construction of the typed read result.

    A forward read sets ``parity_recovery=False`` to check parity without
    resuming at a parity frame or repairing a span. Its resync scan uses only
    the eligible kept prefixes (P7 3.7 and 3.8). An open stream supplies
    ``end_declared=False`` to keep a proper incomplete item in flight.
    With ``pending_signatures``, retain the subjects and recovered scopes whose
    R11 and R20 operations are due at earlier logical boundaries.

    ``registry_version`` is the registry version the reader declares. From
    version 3 it applies the nesting bound of P1 6.3a: the first item at depth
    ``NESTING_LIMIT + 1`` ends the read in the wire framing, or refuses its frame
    when it stands in a decoded payload. The refusal of a frame is provisional here:
    the content phase judges whether a typed failure before that item stands instead.
    """
    if type(items_per_read) is not int or not 0 <= items_per_read < 1 << 64:
        raise ValueError("item limit must be a uint")
    budget = PayloadBudget(
        stored_bytes_per_frame=stored_bytes_per_frame,
        decoded_bytes_per_frame=decoded_bytes_per_frame,
        decoded_bytes_per_read=decoded_bytes_per_read,
    )
    bounded = registry_version >= 3
    budget.bound_nesting = bounded
    budget.reader_version = registry_version
    budget.marks = marks
    walk = _ItemWalk(
        data,
        items_per_read,
        NESTING_LIMIT if bounded else None,
        kept_prefix=None if parity_recovery else stored_bytes_per_frame + RESYNC_MAX,
        end_declared=end_declared,
    )
    budget.defer = bool(wire_debits and wire_debits.correction)
    walk.trace = wire_debits
    if pending_signatures and not parity_recovery:
        walk.project_registry = registry_version
        walk.prior_seal = bool(wire_debits and wire_debits.correction)
    scanner = ResyncScanner(data, budget)
    opening = _open_input(
        data,
        walk,
        scanner,
        first_and_second=first_and_second,
        reader_version=registry_version,
    )
    return _read_segments(
        data,
        walk,
        scanner,
        budget,
        opening,
        registry_version=registry_version,
        stored_bytes_per_frame=stored_bytes_per_frame,
        parity_recovery=parity_recovery,
        pending_signatures=pending_signatures,
    )


def _read_segments(
    data: bytes,
    walk: _ItemWalk,
    scanner: ResyncScanner,
    budget: PayloadBudget,
    opening: _Opening,
    *,
    registry_version: int,
    stored_bytes_per_frame: int,
    parity_recovery: bool,
    pending_signatures: bool,
    crypto_projection: bool = False,
    cursors: _ProjectionCursors | None = None,
) -> WireRead:
    if not isinstance(opening.decision, _Opener):
        return WireRead(
            opening,
            payload_budget=budget,
            item_limit_offset=0 if opening.decision == "item_count" else None,
            item_limit_reached=walk.item_limit_reached,
            initial_scan=walk.held_boundaries(),
            recovery_prefixes=tuple(walk.recovery_prefixes),
            items=walk._count,
        )

    segments: list[WireSegment] = []
    # A reader of registry version 2 knows the frame types above version 1 (P1 2.7).
    known = _known_frame_types(registry_version)
    repairs: list[_Patch] = []

    def record_segment(complete: WireSegment) -> None:
        complete = replace(complete, end_slot=budget.slot)
        if crypto_projection:
            segments.append(complete)
            return
        parity, patches = check_parity(
            data, complete, budget, allow_repair=parity_recovery
        )
        segments.append(replace(complete, parity=parity))
        repairs.extend(patches)

    segment = _Segment(opening.decision, data, budget, parity_recovery)
    if opening.refusal is not None:
        segment.refusals.append(opening.refusal)
    previous = segment.opener.item
    # Whether `previous` is a frame that is healed for a reader of registry version 1.
    previous_healed = False
    depth_refusal = None
    while (boundary := walk.take()) is not None:
        if cursors is not None:
            cursors.before(boundary.end, budget)
        if boundary.failure == "nesting_depth":
            # P1 6.3a stop rule: no scan, no later item; a pending frame has no witness.
            segment.settle_witness(kept=False)
            record_segment(segment.finish(data, previous.end, registry_version))
            depth_refusal = boundary.end
            break
        item = None
        opener = None
        frame = None
        framing_link = None
        failed = boundary.failure is not None
        if not failed:
            item = _classify_item_at(
                data,
                boundary.offset,
                boundary.end,
                segment.registry_version,
                registry_version if segment.head is not None else 1,
            )
            if item.kind in ("header", "resync"):
                opener = _walked_opener(data, boundary, item.kind, registry_version)
                failed = opener.framing is None
            elif item.kind == "opaque":
                # An unregistered kind loses the framing in a segment of version 1
                # only (P1-100).
                failed = item.tag is None or segment.registry_version == 1
            elif segment.framing_predecessor is not None:
                if item.kind == "frame" and segment.predecessor is not None:
                    if cursors is not None:
                        cursors.slots[segment.opener.item.offset, item.offset] = (
                            cursors.slot
                        )
                    frame, without_witness = _read_frame(
                        data,
                        walk,
                        budget,
                        segment,
                        item.offset,
                        segment.predecessor,
                        known,
                    )
                    if (
                        frame.frame_type == _SEALED
                        and walk.trace is not None
                        and budget.trace is None
                        and not budget.total_refused
                    ):
                        walk.trace.initial = copy(budget)
                        budget.trace = walk.trace
                        budget.defer = True
                    if crypto_projection and frame.link.state == "healed":
                        frame = replace(frame, unwitnessed_link=without_witness)
                    if cursors is not None and (
                        frame.frame_type not in (17, _SEALED)
                        or not isinstance(frame.envelope, Frame)
                        or frame.envelope.storage is not None
                    ):
                        # P8's admissible keys and sealed payloads are stored
                        # plain and refer to the source window. Other payload
                        # bytes have met their capacity and integrity checks.
                        frame = replace(
                            frame,
                            payload=replace(
                                frame.payload, decoded=None, refused=None, resolved=None
                            ),
                        )
                if item.kind == "frame":
                    failed, framing_link = _judge_framing(
                        data, walk, segment, item.offset, frame
                    )
                else:
                    try:
                        _check_closing_grammar(data, item)
                    except WireError:
                        failed = True

        walk.origin = len(segments), len(segment.items)
        previous_for_scan = None if previous_healed else previous
        healing_observed = False
        signed_pending = (
            pending_signatures
            and frame is not None
            and without_witness.state == "broken"
            and without_witness.effective_identifier is not None
            and without_witness.computed_identifier is not None
            and without_witness.effective_identifier
            != without_witness.computed_identifier
            and bool(
                _read_signatures(
                    data,
                    boundary.offset,
                    frame,
                    stored_bytes_per_frame,
                    segment.registry_version > registry_version,
                )
            )
        )
        if signed_pending:
            assert frame is not None
            absent = walk.prefix_recovers(scanner, boundary, previous_for_scan)
            frame = replace(
                frame,
                pending_subject=None
                if absent
                else without_witness.effective_identifier,
                signature_at_witness=absent,
            )
        healed = framing_link is not None and framing_link.state == "healed"
        if not failed and healed:
            if cursors is not None:
                # Before the witness, the broken frame can start its own scan.
                start = (
                    previous_for_scan.offset + 1
                    if previous_for_scan is not None
                    else boundary.offset
                )
                if (
                    data.find(
                        RESYNC_PATTERN, start, boundary.end + len(RESYNC_PATTERN) - 1
                    )
                    >= 0
                ):
                    cursors.stable = False
            walk.remember_recovery_prefix(scanner, boundary, previous_for_scan)
        if failed:
            if (
                pending_signatures
                and segment.pending is not None
                and boundary.failure is None
                and _read_signatures(
                    data,
                    previous.offset,
                    segment.pending[0],
                    stored_bytes_per_frame,
                    segment.registry_version > registry_version,
                )
            ):
                healing_observed = not walk.prefix_recovers(
                    scanner, boundary, previous_for_scan
                )
            discarded_healed_subject = None
            if signed_pending and frame is not None and frame.link.state == "healed":
                witness = walk.peek()
                assert witness is not None
                if not walk.prefix_recovers(
                    scanner, boundary, previous_for_scan, witness
                ):
                    discarded_healed_subject = frame.link.effective_identifier
            recovered = walk.recover(
                scanner,
                boundary,
                previous=previous_for_scan,
                parity=segment.parity,
                first_held=(
                    len(segments),
                    segment.pending[0].position
                    if segment.pending
                    else len(segment.items),
                ),
            )
            if cursors is not None:
                cursors.scan(walk, boundary, previous_for_scan, recovered)
            if isinstance(recovered, DecodedResync):
                segment.settle_witness(
                    kept=False,
                    healing_observed=healing_observed,
                )
                if frame is not None:
                    subjects = tuple(
                        subject
                        for subject in (frame.pending_subject, discarded_healed_subject)
                        if subject is not None
                    )
                    if subjects:
                        segment.displaced_signatures = (boundary.offset, subjects)
                failure = _damage_before(data, boundary.offset, recovered.offset)
                end = recovered.offset
                if failure is not None:
                    if failure.failure == "undelimitable_input":
                        segment.items.append(DamagedRegion(failure.offset, failure.end))
                    else:
                        end = failure.offset
                record_segment(segment.finish(data, end, registry_version, failure))
                segment = _Segment(
                    _scanned_opener(recovered), data, budget, parity_recovery
                )
                previous = segment.opener.item
                previous_healed = False
                continue
            if isinstance(recovered, ResyncRefusal):
                segment.refusals.append(recovered)
            elif isinstance(recovered, ParityRefusal):
                segment.parity_refusals.append(recovered)
            elif isinstance(recovered, ParityCandidate):
                segment.settle_witness(kept=False)
                previous = segment.resume(boundary, recovered)
                previous_healed = False
                continue

        segment.settle_witness(kept=True)
        if boundary.failure is not None:
            record_segment(
                segment.finish(data, boundary.offset, registry_version, boundary)
            )
            break
        if opener is not None:
            record_segment(segment.finish(data, boundary.offset, registry_version))
            segment = _Segment(opener, data, budget, parity_recovery)
        elif item is not None:
            segment.items.append(item)
            if frame is not None:
                segment.add_frame(frame, without_witness)
                walk.prior_seal |= frame.frame_type == _SEALED
            if framing_link is not None and framing_link.effective_identifier:
                segment.framing_predecessor = framing_link.effective_identifier
        previous = boundary
        previous_healed = healed
    else:
        segment.settle_witness(kept=True)
        record_segment(segment.finish(data, previous.end, registry_version))
    if cursors is not None:
        cursors.before(cursors.ends[-1] + 1, budget)
    repaired = None
    if repairs:
        output = bytearray(data)
        for patch in repairs:
            patch.apply(output)
        repaired = bytes(output)
    return WireRead(
        opening,
        budget,
        tuple(segments),
        walk.stopped_at,
        repaired,
        reader_registry=registry_version,
        depth_refusal=depth_refusal,
        item_limit_reached=walk.item_limit_reached,
        undecided_run_from=walk.undecided_run_from,
        recovery_prefixes=tuple(walk.recovery_prefixes),
        end_declared=walk._end_declared,
        items=walk._count,
    )
