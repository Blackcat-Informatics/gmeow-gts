# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 fixed-address recovery over a locked, complete file snapshot."""

from collections.abc import Mapping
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
    Field,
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
from .state_slots import Meter, Protection, Slot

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
) -> Layout:
    """Admit an independently pinned, single-segment epoch zero release."""
    require(type(prefix) is bytes and capacity.access == Access.WHOLE)
    require(revision in (1, 2))
    read = read_content(prefix, capacity, registry_version=3)
    if not isinstance(read, ContentRead):
        raise OverflowError("release capacity")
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

    def get(pin: Pin) -> bytes:
        if pin not in assets:
            raise InvalidState("unbound state asset")
        return assets[pin]

    d = fields(record(get(definition)), 10)
    require(d[0] == "gts2 state" and number(d[1]) == 1)
    if number(d[3]) != 0 or cbor2.dumps(d[9]) != b"\x81\x01":
        raise UnsupportedState("migrated state")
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
    objects = {p.digest for p in assets}
    table = validate_image(
        initial,
        d[7],
        get(Pin.parse(d[4])),
        get(Pin.parse(d[5])),
        get,
        objects,
        max_elements=max_elements,
        debit=lambda resource, n: require(n <= max_elements),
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
    )
