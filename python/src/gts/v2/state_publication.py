# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 direct publication over storage with stable identity and durable barriers."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Protocol

import cbor2

from .state_image import (
    MAX,
    InvalidState,
    Pin,
    UnsupportedState,
    fields,
    number,
    octets,
    record,
    require,
)
from .state_recovery import HEADER, ZERO, Layout, State, digest
from .state_slots import Meter, Slot, pin_record

type Outcome = tuple[str, int | None]
type Prepared = tuple[Slot, tuple[bytes, bytes, bytes]]


class LockedFile(Protocol):
    """A stable locked identity. Reads and writes are exact or raise OSError."""

    def snapshot(self, expected_size: int) -> bytes: ...
    def permitted(self, offset: int, size: int) -> bool: ...
    def write(self, offset: int, data: bytes) -> None: ...
    def flush(self) -> None: ...


class Storage(Protocol):
    """Hold a shared or exclusive lock throughout the context.

    Refuse unsupported storage before yielding. Require durable barriers, stable
    identity, isolated slot writes and an independently enforced P11 write fence.
    """

    def locked(self, *, exclusive: bool) -> AbstractContextManager[LockedFile]: ...


class Indeterminate(OSError):
    """Durability or publication is uncertain. Retry in recovery-only mode."""


def _snapshot(file: LockedFile, layout: Layout, meter: Meter) -> bytes:
    meter.debit(read=layout.size)
    data = file.snapshot(layout.size)
    require(type(data) is bytes)
    return data


def recover(
    storage: Storage, layout: Layout, meter: Meter, *, freeze: bool = False
) -> State:
    """Select under lock. For freeze, first verify a durable snapshot."""
    with storage.locked(exclusive=False) as file:
        if freeze:
            try:
                file.flush()
            except OSError as error:
                raise Indeterminate("freeze barrier") from error
        return layout.recover(_snapshot(file, layout, meter), meter)


def frozen_manifest(
    release: bytes,
    definition: Pin,
    instance: bytes,
    epoch: int,
    schema: Pin,
    layout: Pin,
    generation: int,
    image: Pin,
) -> bytes:
    """Encode the P12-14 manifest of an observation without graph or projection."""
    return cbor2.dumps(
        [
            "gts2 frozen state",
            1,
            release,
            pin_record(definition),
            instance,
            epoch,
            pin_record(schema),
            pin_record(layout),
            generation,
            pin_record(image),
            [1],
            [1],
        ]
    )


def freeze_blobs(storage: Storage, layout: Layout, meter: Meter) -> tuple[bytes, bytes]:
    """Return immutable P4 payloads in publication order for a direct observation.

    The caller checks disclosure authority and persists both blobs together.
    This operation makes no currency, graph or projection claim.
    """
    state = recover(storage, layout, meter, freeze=True)
    image = Pin(digest(state.image, meter), len(state.image))
    manifest = frozen_manifest(
        layout.release,
        layout.definition,
        layout.instance,
        layout.epoch,
        layout.schema,
        layout.placement,
        state.generation,
        image,
    )
    return state.image, manifest


def _selection(value: int, n: int) -> bytes:
    return value.to_bytes((n + 7) // 8, "little")


def _decision(
    generation: int,
    image: bytes,
    invocation: bytes,
    request: bytes,
    ids: list[bytes],
    selection: int,
    meter: Meter,
) -> bytes:
    bits = _selection(selection, len(ids))
    return (
        generation.to_bytes(8, "little")
        + digest(image, meter)
        + invocation
        + request
        + digest(bits + b"".join(ids), meter)
        + bits
    )


def initial_bytes(layout: Layout, meter: Meter) -> bytes:
    """Build an unpublished revision 2 image. Persist and verify before exposure."""
    if layout.revision != 2:
        raise UnsupportedState("revision 1 is read-only")
    meter.debit(write=layout.size)
    if layout.key:
        layout.key.ledger.reserve_encryptions(2 * (len(layout.pages) + 1))
    parts = [layout.prefix, HEADER]
    ids = []
    for bank, slots in enumerate(layout.banks):
        for slot, page in zip(slots[:-1], layout.parts(layout.initial), strict=True):
            fields_out = slot.prepare(bytes(8) + page, layout.key, meter)
            if not bank:
                ids.append(fields_out[2])
            parts.append(slot.envelope(fields_out))
        plain = _decision(0, layout.initial, ZERO, ZERO, ids, 0, meter)
        parts.append(slots[-1].envelope(slots[-1].prepare(plain, layout.key, meter)))
    return b"".join([*parts, layout.terminal])


def _replace(data: bytearray, start: int, width: int, value: int) -> None:
    left, right = start // 8, (start + width + 7) // 8
    shift = start % 8
    mask = ((1 << width) - 1) << shift
    prior = int.from_bytes(data[left:right], "little")
    data[left:right] = ((prior & ~mask) | ((value << shift) & mask)).to_bytes(
        right - left, "little"
    )


def _apply(layout: Layout, image: bytes, changes: object) -> bytes:
    if not isinstance(changes, list) or not 0 < len(changes) <= 1024:
        raise InvalidState("expected changes")
    output = bytearray(image)
    last = (0, 0)
    for change in changes:
        key, index, option = fields(change, 3)
        require(number(key) in layout.fields and last < (key, number(index)))
        last = (key, index)
        column = layout.fields[key]
        start = column.address(index)
        size = (column.width + 7) // 8
        if option == [1]:
            require(number(option[0]) == 1 and column.presence is not None)
            value = 0
            present = 0
        else:
            tag, body = fields(option, 2)
            require(number(tag) == 2)
            value = int.from_bytes(
                octets(body, size), "little", signed=column.kind == "int"
            )
            if column.kind == "int":
                require(-(1 << (column.width - 1)) <= value < 1 << (column.width - 1))
            else:
                require(value < 1 << column.width)
            present = 1
        _replace(output, start, column.width, value)
        if column.presence is not None:
            _replace(output, column.presence + index, 1, present)
    return bytes(output)


def _write(file: LockedFile, prepared: Prepared, meter: Meter) -> None:
    slot, (payload_digest, stored, identifier) = prepared
    for offset, body in (
        (slot.payload_at, stored),
        (slot.digest_at, payload_digest),
        (slot.id_at, identifier),
    ):
        meter.debit(write=len(body))
        file.write(offset, body)


def _publish(
    file: LockedFile,
    layout: Layout,
    current: State,
    image: bytes,
    invocation: bytes,
    request: bytes,
    meter: Meter,
) -> Outcome:
    require(type(image) is bytes)
    layout.check_values(image)
    generation = current.generation + 1
    selected = current.selection
    dirty = []
    for i, (before, after) in enumerate(
        zip(layout.parts(current.image), layout.parts(image), strict=True)
    ):
        if before != after:
            selected ^= 1 << i
            dirty.append((i, layout.banks[(selected >> i) & 1][i], after))
    decision = layout.banks[1 - current.bank][-1]
    for slot in [decision, *(s for _, s, _ in dirty)]:
        if not all(
            file.permitted(offset, length)
            for offset, length in (
                (slot.payload_at, slot.size),
                (slot.digest_at, 32),
                (slot.id_at, 32),
            )
        ):
            return "denied", None
    if layout.key is not None:
        layout.key.ledger.reserve_encryptions(len(dirty) + 1)
    writes = []
    ids = list(current.identifiers)
    for i, slot, body in dirty:
        parts = slot.prepare(generation.to_bytes(8, "little") + body, layout.key, meter)
        ids[i] = parts[2]
        writes.append((slot, parts))
    plain = _decision(generation, image, invocation, request, ids, selected, meter)
    metadata = decision.prepare(plain, layout.key, meter)
    # Reserve both readbacks and the full final recovery before touching storage.
    checks = [*layout.banks[0], layout.banks[1][-1]]
    meter.reserve(
        read=layout.size * (2 if writes else 1),
        write=sum(slot.size + 64 for slot, _ in writes) + decision.size + 64,
        crypto=(8 if layout.key else 2) * len(checks) + 2,
        hashed=sum(s.hash_cost + s.protection_cost for s in checks)
        + len(image)
        + len(ids) * 32
        + (len(ids) + 7) // 8,
    )
    try:
        if writes:
            for write in writes:
                _write(file, write, meter)
            file.flush()
            raw = _snapshot(file, layout, meter)
            layout.verify_structure(raw)
            for slot, parts in writes:
                require(raw[slot.offset : slot.end] == slot.envelope(parts))
        _write(file, (decision, metadata), meter)
        file.flush()
        result = layout.recover(_snapshot(file, layout, meter), meter)
        require(
            (result.generation, result.invocation, result.request, result.image)
            == (generation, invocation, request, image)
        )
    except (OSError, EOFError, InvalidState, OverflowError) as error:
        raise Indeterminate("publication readback") from error
    return "committed", generation


def publish(
    storage: Storage,
    layout: Layout,
    request: bytes,
    *,
    meter: Meter,
    authorize: Callable[[bytes], bool],
    dispatch: Callable[[bytes], bytes] | None = None,
    recovery_only: bool = False,
) -> Outcome:
    """Publish an authorized canonical request or recover its existing decision.

    The host authenticates the actor, grants all field masks and checks currency
    in authorize. Dispatch must enforce the admitted guest contract, expose no
    side effects and return only the staged image. Guest refusals propagate.
    An Indeterminate error requires recovery-only retry with unchanged bytes.
    """
    if layout.revision != 2:
        raise UnsupportedState("migrate revision 1 before publication")
    require(type(request) is bytes)
    release, pin, expected, invocation, actor, audience, command = fields(
        record(request), 7
    )
    number(expected)
    require(octets(invocation) != ZERO)
    octets(actor)
    octets(audience)
    if octets(release) != layout.release or Pin.parse(pin) != layout.definition:
        return "mismatch", None
    kind, argument = fields(command, 2)
    require(kind in ("invoke", "changes"))
    request_id = digest(request, meter)
    with storage.locked(exclusive=True) as file:
        if authorize(request) is not True:
            return "denied", None
        try:
            file.flush()
        except OSError as error:
            raise Indeterminate("durability barrier") from error
        try:
            current = layout.recover(_snapshot(file, layout, meter), meter)
        except (EOFError, InvalidState, OverflowError, OSError) as error:
            if recovery_only:
                raise Indeterminate("retry verification") from error
            raise
        if current.invocation == invocation:
            if current.request != request_id:
                return "conflict", None
            if current.generation == expected + 1:
                return "committed", current.generation
            return "indeterminate", None
        if recovery_only:
            return "indeterminate", None
        if expected != current.generation:
            return "stale", None
        if expected == MAX:
            return "overflow", None
        if kind == "changes":
            image = _apply(layout, current.image, argument)
        else:
            fields(argument, 4)
            if dispatch is None:
                raise UnsupportedState("guest runtime unavailable")
            image = dispatch(current.image)
        return _publish(file, layout, current, image, invocation, request_id, meter)
