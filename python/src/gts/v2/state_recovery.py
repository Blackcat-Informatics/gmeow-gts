# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 fixed-address recovery over a locked, complete file snapshot."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from itertools import accumulate
from types import MappingProxyType

import cbor2

from .access import Access
from .content import ContentCapacity, ContentRead, read_content
from .dictionary import Iri
from .frame import encode_plain_frame
from .header import decode_header
from .range import RangeAccumulator
from .rebuild import unit_digest
from .records import BlobReference
from .state_image import (
    PAGES,
    Field,
    InvalidContinuation,
    InvalidMigration,
    InvalidState,
    Pin,
    UnsupportedState,
    _occupy,
    fields,
    number,
    octets,
    record,
    require,
    validate_image,
)
from .state_slots import Meter, Protection, Slot, pin_record

HEADER = cbor2.dumps([1, 2, 3, 1, [1], [1], [1]])
ZERO = bytes(32)


def digest(raw: bytes, meter: Meter) -> bytes:
    meter.debit(hashed=len(raw), crypto=1)
    return unit_digest(raw)


@dataclass(frozen=True, slots=True)
class State:
    """One verified decision. Never substitute a page from another selection."""

    generation: int
    bank: int
    invocation: bytes
    request: bytes
    selection: int
    identifiers: tuple[bytes, ...]
    page_generations: tuple[int, ...]
    image: bytes = field(repr=False)
    # Generation, invocation and request of every intact decision, oldest first.
    decisions: tuple[tuple[int, bytes, bytes], ...] = ()


@dataclass(frozen=True, slots=True)
class Layout:
    prefix: bytes
    release: bytes
    definition: Pin
    instance: bytes
    schema: Pin
    placement: Pin
    revision: int
    pages: tuple[int, ...]
    initial_digest: bytes
    initial: bytes
    fields: Mapping[int, Field]
    objects: frozenset[bytes]
    banks: tuple[tuple[Slot, ...], ...]
    terminal: bytes
    key: Protection | None
    epoch: int = 0

    @property
    def size(self) -> int:
        return self.banks[1][-1].end + len(self.terminal)

    @property
    def reserved(self) -> int:
        return sum(s.size + 64 for bank in self.banks for s in bank)

    def parts(self, image: bytes) -> tuple[bytes, ...]:
        return tuple(
            image[end - n : end]
            for end, n in zip(accumulate(self.pages), self.pages, strict=True)
        )

    def check_values(self, image: bytes) -> None:
        # The layout never changes. Start with the admitted image and permit
        # changes only inside field or presence masks, even on recovery.
        require(len(image) == len(self.initial))
        occupied = bytearray(len(image))
        for column in self.fields.values():
            for i in range(column.count):
                value = column.decode(image, i)
                if column.kind == "object" and value is not None:
                    require(value in self.objects)
                first = column.address(i)
                _occupy(occupied, first, first + column.width)
                if column.presence is not None:
                    bit = column.presence + i
                    _occupy(occupied, bit, bit + 1)
        require(
            all(not value & ~mask for value, mask in zip(image, occupied, strict=True))
        )

    def verify_structure(self, raw: bytes) -> None:
        if len(raw) < self.size:
            raise EOFError("incomplete working extent")
        require(len(raw) == self.size and raw.startswith(self.prefix + HEADER))
        for bank in self.banks:
            for slot in bank:
                slot.check_shape(raw)
        require(raw.endswith(self.terminal))

    def recover(self, raw: bytes, meter: Meter) -> State:
        """Check both decisions first, then verify only the selected pages."""
        self.verify_structure(raw)
        choices = []
        n = len(self.pages)
        for bank in (0, 1):
            opened = self.banks[bank][-1].open(raw, self.key, meter)
            if opened is None:
                continue
            body, _ = opened
            generation = int.from_bytes(body[:8], "little")
            selection = (
                int.from_bytes(body[136:], "little")
                if self.revision == 2
                else ((1 << n) - 1) * bank
            )
            require(selection < 1 << n)
            if generation == 0:
                require(body[40:104] == ZERO * 2)
                require(body[8:40] == self.initial_digest)
                require(self.revision == 1 or not selection)
            else:
                require(body[40:72] != ZERO)
            choices.append((generation, bank, body, selection))
        if not choices:
            raise InvalidState("no intact decision")
        choices.sort()
        all_choices = tuple(choices)
        if len(choices) == 2:
            a, b = choices
            if a[0] == b[0]:
                require(a[0] == 0 and a[2][:104] == b[2][:104])
                require(self.revision == 1 or a[2] == b[2])
                choices.pop()
            else:
                require(a[0] + 1 == b[0])
        generation, bank, body, selection = choices[-1]
        chunks = []
        ids = []
        generations = []
        for i in range(n):
            slot = self.banks[(selection >> i) & 1][i]
            opened = slot.open(raw, self.key, meter)
            if opened is None:
                raise InvalidState("selected page integrity")
            clear, identifier = opened
            written = int.from_bytes(clear[:8], "little")
            require(
                written <= generation and (self.revision == 2 or written == generation)
            )
            generations.append(written)
            ids.append(identifier)
            chunks.append(clear[8:])
        image = b"".join(chunks)
        require(body[104:136] == digest(body[136:] + b"".join(ids), meter))
        require(body[8:40] == digest(image, meter))
        if not generation:
            require(image == self.initial)
        self.check_values(image)
        return State(
            generation,
            bank,
            body[40:72],
            body[72:104],
            selection,
            tuple(ids),
            tuple(generations),
            image,
            tuple((c[0], c[2][40:72], c[2][72:104]) for c in all_choices),
        )


def admit_layout(
    prefix: bytes,
    release: bytes,
    definition: Pin,
    *,
    capacity: ContentCapacity,
    max_elements: int,
    key: Protection | None = None,
    revision: int = 2,
    predecessor: tuple[Pin, Pin] | None = None,
) -> Layout:
    """Admit an independently pinned, single-segment release.

    Epoch zero needs no predecessor. A later epoch requires the independently
    admitted pins of the immediately preceding definition and frozen manifest.
    Raise `InvalidContinuation` when the definition does not continue that
    predecessor and `InvalidState` for any other contradiction.
    """
    require(type(prefix) is bytes and capacity.access == Access.WHOLE)
    read = read_content(prefix, capacity, registry_version=3)
    if not isinstance(read, ContentRead):
        raise OverflowError("release capacity")
    return layout_from_read(
        read,
        prefix,
        release,
        definition,
        max_elements=max_elements,
        key=key,
        revision=revision,
        predecessor=predecessor,
    )


def release_assets(read: ContentRead, release: bytes) -> dict[Pin, bytes]:
    """Return every bound complete P4 asset that precedes the release commit."""
    if read.fold is None or len(read.wire.segments) != 1:
        raise InvalidState("invalid release")
    segment = read.wire.segments[0]
    commit = next(
        (f for f in segment.frames if f.position == read.last_commits.get(0)), None
    )
    if commit is None or commit.link.effective_identifier != octets(release):
        raise InvalidState("release mismatch")
    view = read.fold.visible_dataset
    names: dict[str, set[bytes]] = {}
    for binding in view.bindings:
        if not isinstance(binding.term, int):
            continue
        term = read.fold.terms.term(binding.term)
        ref = binding.referent
        if (
            isinstance(term, Iri)
            and isinstance(ref, BlobReference)
            and ref.algorithm == 1
        ):
            names.setdefault(term.text, set()).add(ref.digest)
    bound = {next(iter(group)) for group in names.values() if len(group) == 1}
    assets = {}
    for b in view.blob_declarations:
        if (
            b.name[0] == 1
            and b.name[1] in bound
            and b.location.position < commit.position
        ):
            body = b.bytes()
            if body is not None:
                assets[Pin(b.name[1], len(body))] = body
    return assets


def layout_from_read(
    read: ContentRead,
    prefix: bytes,
    release: bytes,
    definition: Pin,
    *,
    max_elements: int,
    key: Protection | None,
    revision: int,
    predecessor: tuple[Pin, Pin] | None,
    assets: Mapping[Pin, bytes] | None = None,
    debit: Callable[[str, int], None] | None = None,
) -> Layout:
    """Build the layout of a release that `read` folded from exactly `prefix`.

    `assets` replaces the release's bound assets when the caller has already
    resolved them under its own authority. `debit` receives each field charge.
    """
    require(revision in (1, 2))
    if read.fold is None or len(read.wire.segments) != 1:
        raise InvalidState("invalid release")
    segment = read.wire.segments[0]
    require(segment.end_offset == len(prefix) and segment.frames)
    require(not read.findings and segment.framing_failure is None)
    commit = next(
        (f for f in segment.frames if f.position == read.last_commits.get(0)), None
    )
    if commit is None or commit.link.effective_identifier != octets(release):
        raise InvalidState("release mismatch")
    require(
        all(
            f.frame_type in (15, 21)
            for f in segment.frames
            if f.position > commit.position
        )
    )
    bound = release_assets(read, release) if assets is None else dict(assets)

    def get(pin: Pin) -> bytes:
        if pin not in bound:
            raise InvalidState("unbound state asset")
        return bound[pin]

    d = fields(record(get(definition), PAGES), 10)
    require(d[0] == "gts2 state" and number(d[1]) == 1)
    epoch = number(d[3])
    if epoch == 0 and predecessor is None:
        require(cbor2.dumps(d[9]) == b"\x81\x01")
    else:
        check_lineage(d, predecessor, get)
        check_migration(d, predecessor, get)
    if d[8] == ["clear", [1]]:
        require(key is None)
        require(cbor2.dumps(d[8]) == cbor2.dumps(["clear", [1]]))
    else:
        mode, option = fields(d[8], 2)
        tag, key_id = fields(option, 2)
        require(mode == "private" and number(tag) == 2)
        octets(key_id)
        if key is None or key_id != key.key_id:
            raise PermissionError("opaque")
    initial = get(Pin.parse(d[6]))
    objects = {p.digest for p in bound}
    table = validate_image(
        initial,
        d[7],
        get(Pin.parse(d[4])),
        get(Pin.parse(d[5])),
        get,
        objects,
        max_elements=max_elements,
        debit=debit or (lambda resource, n: require(n <= max_elements)),
    )
    pages = tuple(d[7])
    opener = decode_header(HEADER).identifier
    if opener is None:
        raise InvalidState("unsupported header")
    end = len(prefix) + len(HEADER)
    decision_size = 136 + ((len(pages) + 7) // 8 if revision == 2 else 0)
    lengths = [8 + n for n in pages] + [decision_size]
    banks = []
    for bank in (0, 1):
        slots = []
        for i, n in enumerate(lengths):
            slot = Slot.at(end, opener, release, definition, revision, bank, i, n, key)
            slots.append(slot)
            end = slot.end
        banks.append(tuple(slots))
    terminal = encode_plain_frame(
        opener, 14, [0, RangeAccumulator(opener).root().digest], b""
    )
    return Layout(
        prefix,
        release,
        definition,
        octets(d[2]),
        Pin.parse(d[4]),
        Pin.parse(d[5]),
        revision,
        pages,
        Pin.parse(d[6]).digest,
        initial,
        MappingProxyType(table),
        frozenset(objects),
        tuple(banks),
        terminal,
        key,
        epoch,
    )


def check_lineage(
    d: list[object],
    predecessor: tuple[Pin, Pin] | None,
    get: Callable[[Pin], bytes],
) -> None:
    """Require the same instance and exactly the next epoch (P12-3).

    Check the immediate predecessor only, without recursing through migrations.
    Raise `InvalidContinuation` when the definition cannot continue it. Epoch
    zero never continues anything.
    """
    if predecessor is None:
        raise UnsupportedState("migrated state needs an admitted predecessor")
    epoch = number(d[3])
    if epoch == 0:
        raise InvalidContinuation("epoch zero has no predecessor")
    try:
        previous = fields(record(get(predecessor[0]), PAGES), 10)
        require(previous[0] == "gts2 state" and number(previous[1]) == 1)
        same = octets(previous[2]) == octets(d[2])
        before = number(previous[3])
    except InvalidState as error:
        raise InvalidContinuation("predecessor definition") from error
    if not same or before + 1 != epoch:
        raise InvalidContinuation("instance or epoch")


def check_migration(
    d: list[object],
    predecessor: tuple[Pin, Pin] | None,
    get: Callable[[Pin], bytes],
) -> None:
    """Require the migration to bind the predecessor pins and the initial image."""
    if predecessor is None:
        raise UnsupportedState("migrated state needs an admitted predecessor")
    old_definition, old_manifest = predecessor
    try:
        tag, pin = fields(d[9], 2)
        require(number(tag) == 2)
        migration = fields(record(get(Pin.parse(pin))), 3)
    except InvalidState as error:
        raise InvalidMigration("migration record") from error
    expected = [pin_record(old_definition), pin_record(old_manifest), d[6]]
    if cbor2.dumps(migration) != cbor2.dumps(expected):
        raise InvalidMigration("migration pins")
