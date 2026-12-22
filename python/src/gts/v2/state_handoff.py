# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 section 10: verify a checkpoint and handoff between two working files.

The verifier takes every release identifier, extent, pin, key, grant, head, asset
name and field mapping from its caller. Nothing in either file supplies that
authority. The operation writes no working byte and invokes no guest.
"""

import hmac
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace

import cbor2

from .content import ContentCapacity, ContentRead, read_content
from .dictionary import Iri
from .frame import decode_frame
from .rebuild import unit_digest
from .records import BlobReference
from .sealed import SealingInput, SegmentKey
from .signatures import HeldKey
from .state_image import (
    PAGES,
    InvalidContinuation,
    InvalidMigration,
    InvalidState,
    Pin,
    UnsupportedState,
    fields,
    octets,
    record,
    require,
)
from .state_publication import Indeterminate, Storage, freeze_blobs, recover
from .state_recovery import Layout, State, check_lineage, digest, layout_from_read
from .state_slots import Meter, Protection, Resources
from .validation import Head


@dataclass(frozen=True, slots=True)
class HandoffLimits:
    """The P12-2 ceilings of one verification pass."""

    input_bytes: int = 1048576
    decoded_bytes: int = 4194304
    pages: int = 64
    fields: int = 128
    references: int = 256
    bytes_hashed: int = 16777216
    cryptographic_operations: int = 1024
    bytes_written: int = 1048576
    recovery_bytes: int = 1048576


@dataclass(slots=True)
class Work:
    """Charge in procedure order. A refused charge raises `OverflowError`."""

    limits: HandoffLimits
    meter: Meter = field(init=False)
    input_bytes: int = 0
    decoded_bytes: int = 0
    pages: int = 0
    fields: int = 0
    references: int = 0

    def __post_init__(self) -> None:
        limits = self.limits
        self.meter = Meter(
            Resources(
                read=limits.recovery_bytes,
                write=limits.bytes_written,
                hashed=limits.bytes_hashed,
                crypto=limits.cryptographic_operations,
            )
        )

    def debit(self, resource: str, count: int) -> None:
        total = getattr(self, resource) + count
        if total > getattr(self.limits, resource):
            raise OverflowError(resource, total)
        setattr(self, resource, total)

    def totals(self) -> dict[str, int]:
        meter = self.meter
        return {
            "input_bytes": self.input_bytes,
            "decoded_bytes": self.decoded_bytes,
            "pages": self.pages,
            "fields": self.fields,
            "references": self.references,
            "bytes_hashed": meter.hashed,
            "cryptographic_operations": meter.crypto,
            "bytes_written": meter.write,
            "recovery_bytes": meter.read,
        }


class _Counting:
    """Count the reservations that precede each use of a secret."""

    def __init__(self, inner: object) -> None:
        self.inner = inner
        self.uses = 0

    def reserve_encryptions(self, count: int) -> None:
        self.inner.reserve_encryptions(count)  # type: ignore[attr-defined]
        self.uses += count

    def reserve_failed_open(self) -> None:
        self.inner.reserve_failed_open()  # type: ignore[attr-defined]
        self.uses += 1

    def release_successful_open(self) -> None:
        self.inner.release_successful_open()  # type: ignore[attr-defined]


@dataclass(frozen=True, slots=True)
class SlotListing:
    offset: int
    length: int
    identifier: bytes
    generation: int


@dataclass(frozen=True, slots=True)
class FileAdmission:
    """Independently admitted facts about one working file."""

    release: bytes
    length: int
    immutable_length: int
    segment_key: SegmentKey
    page_key: Protection
    epoch: int
    generation: int
    predecessor: tuple[Pin, Pin]
    assets: Mapping[str, Pin]
    slots: tuple[SlotListing, ...]
    terminal_commit: bytes
    selected_image: Pin
    manifest: Pin
    # Each key of `assets` names its member by this prefix, as an IRI.
    namespace: str


@dataclass(frozen=True, slots=True)
class Trust:
    """The publisher's P6 key and the key identifiers trusted for both releases."""

    key: HeldKey
    trusted: frozenset[bytes]


@dataclass(frozen=True, slots=True)
class FieldMap:
    """Copy an old value, or publish it as an asset and store its digest."""

    source: int
    target: int
    publish: str | None = None


@dataclass(frozen=True, slots=True)
class View:
    """What the authorized caller can see or fetch, by P4 name digest."""

    hidden: frozenset[bytes] = frozenset()
    omitted: frozenset[bytes] = frozenset()
    denied: frozenset[bytes] = frozenset()


# Return the request body that each recovered decision commits to, in the order
# of `State.decisions`. The application defines the request grammar and the
# invocation identifiers, and raises `InvalidState` for a decision whose
# generation or invocation it does not accept.
type History = Callable[[Layout, State], Sequence[bytes]]


@dataclass(slots=True)
class Handoff:
    """Each constituent outcome. A field stays `None` when its check never ran."""

    source_admitted: bool = False
    successor_admitted: bool = False
    source: str | None = None
    continuation: str | None = None
    mapping: str | None = None
    completeness: str | None = None
    key_rotation: str | None = None
    initialization: str | None = None
    successor_freshness: str | None = None
    selected_bank: tuple[int, int] | None = None
    # True only when the whole handoff verified through the candidate's
    # initialization: the source is admitted, frozen to its admitted pins and
    # current, and the continuation, key rotation, mapping and both candidate
    # banks hold. A refused check, a capacity exit or an uncertainty leaves it
    # False. The candidate's own currency gates only `dependent_effects`.
    # `frozen` records the observation whether or not export holds.
    export: bool = False
    status: str = "complete"
    capacity: tuple[str, int] | None = None
    key_uses: int = 0
    dependent_effects: int = 0
    guest_invocations: int = 0
    working_bytes_written: int = 0
    charges: dict[str, int] = field(default_factory=dict)
    frozen: tuple[bytes, bytes] | None = None
    source_assets: Mapping[Pin, bytes] = field(default_factory=dict)
    # Protected payload bytes and successful opens of the source selection
    # and of the candidate's two banks.
    selection_opens: tuple[int, int] = (0, 0)
    candidate_opens: tuple[int, int] = (0, 0)


@dataclass(frozen=True, slots=True)
class _Release:
    read: ContentRead
    assets: dict[Pin, bytes]
    completeness: str


def _snapshot(storage: Storage, size: int, work: Work | None = None) -> bytes:
    with storage.locked(exclusive=False) as file:
        raw = file.snapshot(size)
    require(type(raw) is bytes and len(raw) == size)
    return raw


def admit_release(
    raw: bytes,
    admission: FileAdmission,
    trust: Trust,
    view: View,
    capacity: ContentCapacity,
    work: Work,
) -> _Release:
    """Read the immutable prefix and resolve every required asset by its IRI."""
    prefix = raw[: admission.immutable_length]
    require(len(prefix) == admission.immutable_length)
    work.debit("input_bytes", len(prefix))
    read = read_content(
        prefix,
        capacity,
        trusted_keys=[key for key in trust.trusted],
        held_keys=[trust.key],
        sealing_input=SealingInput(segment_keys=(admission.segment_key,)),
        registry_version=3,
    )
    if not isinstance(read, ContentRead):
        raise OverflowError("release capacity", 0)
    require(read.fold is not None and len(read.wire.segments) == 1)
    segment = read.wire.segments[0]
    require(segment.end_offset == len(prefix) and segment.framing_failure is None)
    require(not read.findings)
    if read.visibility is None or not read.visibility.complete:
        raise InvalidState("incomplete sealed view")
    position = read.last_commits.get(0)
    if position is None:
        raise InvalidState("missing commit")
    commit = next((f for f in segment.frames if f.position == position), None)
    if commit is None or commit.link.effective_identifier != admission.release:
        raise InvalidState("release mismatch")
    (auth,) = read.authentication
    require(
        auth.authenticity == "authenticated"
        and position in auth.authenticated_positions
    )
    require(
        any(
            result.outcome.status == "valid"
            and result.key_id in trust.trusted
            and result.authenticated
            for at, results in auth.signatures
            if at == position
            for result in results
        )
    )
    fold = read.fold
    assert fold is not None
    names: dict[str, set[bytes]] = {}
    for binding in fold.visible_dataset.bindings:
        work.debit("references", 1)
        if not isinstance(binding.term, int):
            continue
        term = fold.terms.term(binding.term)
        ref = binding.referent
        if (
            isinstance(term, Iri)
            and isinstance(ref, BlobReference)
            and ref.algorithm == 1
        ):
            names.setdefault(term.text, set()).add(ref.digest)
    members = {
        d.name[1]: d
        for d in fold.visible_dataset.blob_declarations
        if d.name[0] == 1 and d.location.segment == 0 and d.location.position < position
    }
    assets: dict[Pin, bytes] = {}
    blocked: list[str] = []
    for suffix, pin in admission.assets.items():
        work.debit("references", 1)
        bound = names.get(admission.namespace + suffix, set())
        if pin.digest in view.hidden:
            blocked.append("opaque")
        elif pin.digest in view.denied:
            blocked.append("unavailable")
        elif pin.digest in view.omitted or not bound:
            blocked.append("incomplete")
        elif bound != {pin.digest} or pin.digest not in members:
            raise InvalidState(f"asset {suffix}")
        else:
            body = members[pin.digest].bytes()
            if body is None:
                blocked.append("incomplete")
                continue
            work.debit("decoded_bytes", len(body))
            work.meter.debit(hashed=len(body), crypto=1)
            require(len(body) == pin.size and unit_digest(body) == pin.digest)
            assets[pin] = body
    order = ("opaque", "unavailable", "incomplete")
    verdict = next((cause for cause in order if cause in blocked), "verified")
    return _Release(read, assets, verdict)


def _fields_debit(work: Work) -> Callable[[str, int], None]:
    """Charge each schema field to the pass. No other charge applies."""
    return lambda resource, n: work.debit("fields", n) if resource == "fields" else None


def _layout(
    release: _Release,
    admission: FileAdmission,
    prefix: bytes,
    predecessor: tuple[Pin, Pin],
    work: Work,
    key: Protection,
    assets: Mapping[Pin, bytes] | None = None,
) -> Layout:
    return layout_from_read(
        release.read,
        prefix,
        admission.release,
        admission.assets["definition"],
        max_elements=work.limits.fields,
        key=key,
        revision=2,
        predecessor=predecessor,
        assets=release.assets if assets is None else assets,
        debit=_fields_debit(work),
    )


def _inventory(
    raw: bytes, layout: Layout, admitted: FileAdmission, limits: HandoffLimits
) -> bool:
    """Compare each slot's extent, identifier and generation, outside the meter."""
    listing = admitted.slots
    slots = [slot for bank in layout.banks for slot in bank]
    if len(slots) != len(listing) or layout.size != len(raw):
        return False
    probe = Meter(
        Resources(len(raw), 0, limits.bytes_hashed, limits.cryptographic_operations)
    )
    for slot, wanted in zip(slots, listing, strict=True):
        if (slot.offset, slot.end - slot.offset) != (wanted.offset, wanted.length):
            return False
        opened = slot.open(raw, layout.key, probe)
        if opened is None or opened[1] != wanted.identifier:
            return False
        if int.from_bytes(opened[0][:8], "little") != wanted.generation:
            return False
    terminal = decode_frame(layout.terminal, registry_version=3).identifier
    return terminal == admitted.terminal_commit


def _check_history(layout: Layout, state: State, history: History, work: Work) -> None:
    """Require each intact decision to commit to the request the caller derives."""
    bodies = history(layout, state)
    require(len(bodies) == len(state.decisions) == 2)
    for (_, _, committed), body in zip(state.decisions, bodies, strict=True):
        require(committed == digest(body, work.meter))


def _map_image(
    old: Layout,
    image: bytes,
    new: Layout,
    mapping: tuple[FieldMap, ...],
    assets: Mapping[str, Pin],
    work: Work,
) -> bytes:
    """Apply the authorized mapping to the old image. Compare every byte later.

    Raise `UnsupportedState` for a field that is repeated or carries presence,
    which the mapping does not convert.
    """
    output = bytearray(len(new.initial))
    for row in mapping:
        before = old.fields[row.source]
        after = new.fields[row.target]
        if before.count != 1 or after.count != 1 or after.presence is not None:
            raise UnsupportedState("mapped field shape")
        value = before.decode(image, 0)
        if not isinstance(value, bytes):
            raise InvalidState("mapped value")
        if row.publish is not None:
            pin = assets[row.publish]
            work.meter.debit(hashed=len(value), crypto=1)
            require(Pin.of(value) == pin)
            value = pin.digest
        require(len(value) * 8 == after.width and after.start % 8 == 0)
        output[after.start // 8 : after.start // 8 + len(value)] = value
    return bytes(output)


def _initialization(storage: Storage, layout: Layout, work: Work) -> tuple[int, ...]:
    """Verify both banks and both decisions. Selected-page recovery cannot."""
    meter = work.meter
    with storage.locked(exclusive=False) as file:
        try:
            file.flush()
        except OSError as error:
            raise Indeterminate("initialization barrier") from error
        meter.debit(read=layout.size)
        raw = file.snapshot(layout.size)
    layout.verify_structure(raw)
    opened: list[list[tuple[bytes, bytes]]] = []
    for bank in layout.banks:
        row = []
        for slot in bank:
            item = slot.open(raw, layout.key, meter)
            if item is None:
                raise InvalidState("slot integrity")
            row.append(item)
        opened.append(row)
    pages = layout.parts(layout.initial)
    ids = []
    for which, bank_slots in enumerate(opened):
        for i, page in enumerate(pages):
            clear, identifier = bank_slots[i]
            require(clear == bytes(8) + page)
            if not which:
                ids.append(identifier)
    bits = bytes((len(pages) + 7) // 8)
    image = digest(layout.initial, meter)
    directory = digest(bits + b"".join(ids), meter)
    selections = []
    for bank_slots in opened:
        body, _ = bank_slots[-1]
        require(len(body) == 136 + len(bits) and body[:8] == bytes(8))
        require(body[8:40] == image and body[40:104] == bytes(64))
        require(body[104:136] == directory and body[136:] == bits)
        selections.append(int.from_bytes(body[136:], "little"))
    return tuple(selections)


def check_clone(
    definition: bytes,
    source_instance: bytes,
    predecessor: tuple[Pin, Pin],
    source_key: Protection,
    frozen: bytes,
    assets: Mapping[Pin, bytes],
    key: Protection,
    work: Work,
) -> tuple[str, bool]:
    """Judge a writable clone of a frozen image.

    A clone is valid when it starts a new instance at epoch zero without a
    migration, takes the admitted frozen image as its initial data and holds
    fresh key material. The lineage check of P12-3 against the source's
    admitted definition and frozen manifest decides whether it continues the
    source; a clone at epoch zero never does. The image validation charges
    `work` as the main path does and raises `OverflowError` at the first refused
    charge.
    """
    from .state_image import fields, number, record, validate_image

    d = fields(record(definition, PAGES), 10)

    def get(pin: Pin) -> bytes:
        if pin not in assets:
            raise InvalidState("unbound state asset")
        return assets[pin]

    try:
        require(d[0] == "gts2 state" and number(d[1]) == 1)
        require(number(d[3]) == 0 and cbor2.dumps(d[9]) == b"\x81\x01")
        require(octets(d[2]) != source_instance)
        require(Pin.parse(d[6]) == Pin.of(frozen))
        _, option = fields(d[8], 2)
        _, key_id = fields(option, 2)
        require(key_id == key.key_id and key_id != source_key.key_id)
        require(not hmac.compare_digest(key.secret, source_key.secret))
        objects = {pin.digest for pin in assets}
        validate_image(
            frozen,
            d[7],
            get(Pin.parse(d[4])),
            get(Pin.parse(d[5])),
            get,
            objects,
            max_elements=work.limits.fields,
            debit=_fields_debit(work),
        )
    except InvalidState:
        return "invalid", False
    try:
        check_lineage(d, predecessor, get)
    except InvalidContinuation:
        return "valid", False
    continues = True
    return "valid", continues


def attempt_write(
    storage: Storage, size: int, offset: int, data: bytes
) -> tuple[str, int]:
    """Try one exclusive write. Report its disposition and the bytes it changed."""
    with storage.locked(exclusive=True) as file:
        before = file.snapshot(size)
        outcome = "written"
        if not file.permitted(offset, len(data)):
            outcome = "denied"
        else:
            try:
                file.write(offset, data)
            except PermissionError:
                outcome = "denied"
        after = file.snapshot(size)
    return outcome, sum(a != b for a, b in zip(before, after, strict=True))


_DEFAULT_LIMITS = HandoffLimits()
_DEFAULT_VIEW = View()


def verify_handoff(
    source: Storage,
    candidate: Storage,
    old: FileAdmission,
    new: FileAdmission,
    *,
    trust: Trust,
    head: Head | None,
    mapping: tuple[FieldMap, ...] | None,
    history: History | None,
    capacity: ContentCapacity,
    limits: HandoffLimits = _DEFAULT_LIMITS,
    view: View = _DEFAULT_VIEW,
    successor_head: Head | None = None,
    effects: int = 0,
) -> Handoff:
    """Apply the checks of P12 section 10 in order and stop at the first failure.

    The verifier owns every check the procedure states: release admission and
    asset resolution, the slot inventory, P12-7 selection, the durability
    barrier, repeat verification and freeze against the admitted pins, the head
    comparison, key rotation, the lineage and mapping checks, both candidate
    banks and the candidate's freshness. The caller supplies what the procedure
    leaves to the host: each `FileAdmission` including its asset `namespace`,
    `trust`, the independently trusted heads, the authorized `mapping` and
    `view`, and `history`. `history` derives the request body that each source
    decision commits to, because the request grammar and invocation identifiers
    belong to the application. The verifier compares each committed digest with
    the digest of the body and charges the hashing. Pass `None` to make no
    application-level history check.

    The outcome reports every dimension decided before the stop. A refused
    charge reports `capacity`, the resource and its requested total. An
    unavailable page key reports `source` or `key_rotation` as `opaque`. A mapping that
    needs a repeated field or presence bit reports `mapping` as `unsupported`.
    The operation writes no working byte and invokes no guest.

    `head` is the trusted head of the source. Only `successor_head`, a separate
    trusted head of the candidate, can make the candidate current. `effects`
    counts the dependent effects waiting on a switch to the candidate. The
    result releases them only when the candidate is current.
    """
    work = Work(limits)
    result = Handoff()
    ledgers = [_Counting(old.page_key.ledger), _Counting(new.page_key.ledger)]
    old_key = replace(old.page_key, ledger=ledgers[0])
    new_key = replace(new.page_key, ledger=ledgers[1])
    try:
        _verify(
            result, work, source, candidate, old, new, old_key, new_key, trust,
            head, mapping, history, capacity, view, successor_head, effects,
        )  # fmt: skip
    except OverflowError as error:
        result.status = "capacity"
        if len(error.args) != 2 or not (
            isinstance(error.args[0], str) and isinstance(error.args[1], int)
        ):
            raise
        resource, requested = error.args
        result.capacity = (str(resource), int(requested))
    result.key_uses = sum(ledger.uses for ledger in ledgers)
    result.charges = work.totals()
    result.working_bytes_written = work.meter.write
    return result


def _verify(
    result: Handoff,
    work: Work,
    source: Storage,
    candidate: Storage,
    old: FileAdmission,
    new: FileAdmission,
    old_key: Protection,
    new_key: Protection,
    trust: Trust,
    head: Head | None,
    mapping: tuple[FieldMap, ...] | None,
    history: History | None,
    capacity: ContentCapacity,
    view: View,
    successor_head: Head | None,
    effects: int,
) -> None:
    meter = work.meter
    # 1. Admit the source and the candidate.
    old_raw = _snapshot(source, old.length)
    try:
        released = admit_release(old_raw, old, trust, View(), capacity, work)
        require(released.completeness == "verified")
        old_layout = _layout(
            released,
            old,
            old_raw[: old.immutable_length],
            old.predecessor,
            work,
            old_key,
        )
        require(old_layout.size == old.length and old_layout.epoch == old.epoch)
    except PermissionError:
        result.source = "opaque"
        return
    except (InvalidState, UnsupportedState):
        result.source = "invalid"
        return
    new_raw = _snapshot(candidate, new.length)
    try:
        arrived = admit_release(new_raw, new, trust, view, capacity, work)
    except InvalidState:
        result.completeness = "invalid"
        return
    result.completeness = arrived.completeness
    result.source_assets = released.assets
    if arrived.completeness != "verified":
        return
    result.source_admitted = _inventory(old_raw, old_layout, old, work.limits)
    if not result.source_admitted:
        # Any uncertainty about the source withholds export and every effect.
        return
    # 2. Freeze the source and compare it with the trusted head.
    mark = (meter.opened_bytes, meter.opened)
    try:
        state = recover(source, old_layout, meter)
        require(state.generation == old.generation)
        image, manifest = freeze_blobs(source, old_layout, meter)
        result.selection_opens = (
            meter.opened_bytes - mark[0],
            meter.opened - mark[1],
        )
        require(image == state.image)
        if history is not None:
            _check_history(old_layout, state, history, work)
        frozen = Pin(digest(manifest, meter), len(manifest))
        require(frozen == old.manifest)
        require(Pin(digest(image, meter), len(image)) == old.selected_image)
    except Indeterminate:
        result.source = "indeterminate"
        return
    except (InvalidState, EOFError):
        result.source = "invalid"
        return
    result.frozen = (image, manifest)
    result.source = Head(
        old_layout.instance, old_layout.epoch, state.generation, frozen
    ).compare(head)
    if result.source != "current":
        return
    # 3. Check the mapping in the separately admitted successor.
    arriving = dict(arrived.assets)
    if hmac.compare_digest(old_key.secret, new_key.secret) or (
        old_key.key_id == new_key.key_id
    ):
        result.key_rotation = "invalid"
        return
    result.key_rotation = "verified"
    new_prefix = new_raw[: new.immutable_length]
    work.debit("pages", len(old_layout.pages))

    # The lineage check decides the continuation before anything else of the
    # successor is judged. A malformed definition decides neither.
    def bound(pin: Pin) -> bytes:
        if pin not in arriving:
            raise InvalidState("unbound state asset")
        return arriving[pin]

    predecessor = (old.assets["definition"], frozen)
    try:
        definition = fields(record(bound(new.assets["definition"]), PAGES), 10)
        check_lineage(definition, predecessor, bound)
    except InvalidContinuation:
        result.continuation = "invalid"
        return
    except InvalidState:
        result.completeness = "invalid"
        return
    result.continuation = "verified"
    try:
        new_layout = _layout(
            arrived, new, new_prefix, predecessor, work, new_key, arriving
        )
    except PermissionError:
        result.key_rotation = "opaque"
        return
    except InvalidMigration:
        result.mapping = "invalid"
        return
    except InvalidState:
        result.completeness = "invalid"
        return
    work.debit("pages", len(new_layout.pages))
    try:
        require(mapping is not None)
        require(new.assets["previous"] == old.assets["definition"])
        require(arriving.get(new.assets["manifest"]) == manifest)
        require(arriving.get(new.assets["frozen"]) == image)
        mapped = _map_image(
            old_layout, image, new_layout, mapping or (), new.assets, work
        )
        new_layout.check_values(mapped)
        ok = mapped == new_layout.initial and (
            Pin(digest(mapped, work.meter), len(mapped)) == new.selected_image
        )
    except UnsupportedState:
        result.mapping = "unsupported"
        return
    except (InvalidState, KeyError, IndexError):
        ok = False
    result.mapping = "verified" if ok else "invalid"
    if not ok:
        return
    # 4. Check the candidate's two banks and both decisions.
    result.successor_admitted = _inventory(new_raw, new_layout, new, work.limits)
    if not result.successor_admitted or new_layout.size != new.length:
        result.successor_admitted = False
        result.initialization = "invalid"
        return
    mark = (meter.opened_bytes, meter.opened)
    try:
        selections = _initialization(candidate, new_layout, work)
    except Indeterminate:
        result.initialization = "indeterminate"
        return
    except (InvalidState, EOFError):
        result.initialization = "invalid"
        return
    result.candidate_opens = (
        meter.opened_bytes - mark[0],
        meter.opened - mark[1],
    )
    if selections != (0, 0):
        result.initialization = "invalid"
        return
    result.initialization = "verified"
    result.selected_bank = (state.selection, selections[0])
    # 5. Report. A separate trusted head alone establishes the candidate's currency.
    product = Work(work.limits)
    _, successor_manifest = freeze_blobs(candidate, new_layout, product.meter)
    fresh = Pin(unit_digest(successor_manifest), len(successor_manifest))
    if fresh != new.manifest:
        result.initialization = "invalid"
        return
    result.export = True
    result.successor_freshness = Head(
        new_layout.instance, new_layout.epoch, 0, fresh
    ).compare(successor_head)
    # Withhold every dependent effect unless the candidate is current.
    result.dependent_effects = (
        effects
        if result.successor_freshness == "current"
        and result.source_admitted
        and result.successor_admitted
        else 0
    )
