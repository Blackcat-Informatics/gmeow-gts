# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 inspection and explicit invocation of a release-bound operation."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib.metadata import version
from types import MappingProxyType

import cbor2

from ._transaction import ARITY, Authority, Refusal, Transaction, check
from .access import Access
from .content import ContentCapacity, ContentRead, read_content
from .dictionary import Iri
from .frame import Frame
from .operations import Descriptor, descriptor
from .records import BlobReference, FrameReference, decode_bindings
from .state_image import (
    Field,
    InvalidState,
    Pin,
    StateOverflow,
    UnsupportedState,
    fields,
    number,
    octets,
    record,
    require,
    validate_image,
)

__all__ = [
    "Authority",
    "Invocation",
    "Result",
    "Inspection",
    "Refusal",
    "inspect_operation",
    "invoke",
]


@dataclass(frozen=True, slots=True)
class Inspection:
    release: bytes
    identifier: bytes
    contract: Descriptor
    assets: Mapping[Pin, bytes]

    @property
    def missing(self) -> tuple[Pin, ...]:
        op = self.contract
        return tuple(
            pin
            for pin in (op.code[1], op.definition[1], op.schema, op.layout)
            if pin not in self.assets
        )


def inspect_operation(
    data: bytes,
    release: bytes,
    operation: str,
    *,
    max_bytes: int,
    capacity: ContentCapacity,
) -> Inspection:
    """Inspect a single committed release without consulting any guest runtime.

    Require an independently admitted release ID. Raise InvalidState on a
    conflicting binding, UnsupportedState outside the single-segment view,
    and OverflowError on a read limit. Report unavailable assets separately.
    """
    require(type(data) is bytes and capacity.access == Access.WHOLE)
    if len(data) > max_bytes:
        raise OverflowError("release bytes")
    read = read_content(data, capacity, registry_version=3)
    if (
        not isinstance(read, ContentRead)
        or read.wire.item_limit_offset is not None
        or any(f.code == "exceeds_capacity" for f in read.findings)
    ):
        raise OverflowError("release read")
    if len(read.wire.segments) != 1:
        raise UnsupportedState("single release segment required")
    segment = read.wire.segments[0]
    require(
        segment.end_offset == len(data)
        and not segment.closing
        and segment.framing_failure is None
    )
    require(segment.frames and segment.frames[-1].frame_type == 14)
    commit = segment.frames[-1]
    require(read.last_commits.get(0) == commit.position)
    require(commit.link.effective_identifier == octets(release))
    require(not read.opaque_reasons and not segment.resync_refusals)
    require(
        all(
            f.code == "missing_dependency" and f.reason == "blob" for f in read.findings
        )
    )
    match = None
    bindings: dict[bytes, list[int]] = {}
    for frame in segment.frames:
        require(
            frame.link.state == "linked"
            and not frame.detached
            and frame.payload.state == "verified"
        )
        if frame.frame_type not in (1, 6, 9, 14, 24):
            raise UnsupportedState("release carrier")
        if not isinstance(frame.envelope, Frame) or frame.payload.decoded is None:
            raise InvalidState("unverified release frame")
        if frame.frame_type == 24:
            op = descriptor(frame.payload.decoded)
            if op.operation == operation:
                require(match is None)
                match = op, frame.position, octets(frame.link.effective_identifier)
        if frame.frame_type == 6:
            for binding in decode_bindings(
                frame.envelope.content, frame.payload.decoded, registry_version=3
            ):
                if isinstance(binding.referent, FrameReference):
                    bindings.setdefault(binding.referent.identifier, []).append(
                        frame.position
                    )
    if match is None or read.fold is None:
        raise InvalidState("missing operation or release state")
    op, position, identifier = match
    require(identifier in bindings and min(bindings[identifier]) > position)
    frames: set[bytes] = set()
    blobs: dict[str, set[bytes]] = {}
    for item in read.fold.visible_dataset.bindings:
        if not isinstance(item.term, int):
            continue
        term = read.fold.terms.term(item.term)
        if not isinstance(term, Iri):
            continue
        ref = item.referent
        if isinstance(ref, FrameReference) and term.text == operation:
            frames.add(ref.identifier)
        elif isinstance(ref, BlobReference) and ref.algorithm == 1:
            blobs.setdefault(term.text, set()).add(ref.digest)
    require(frames == {identifier})
    names = {name for values in blobs.values() for name in values}
    assets: dict[Pin, bytes] = {}
    for blob in read.fold.visible_dataset.blob_declarations:
        if blob.name[0] == 1 and blob.name[1] in names:
            body = blob.bytes()
            if body is not None:
                assets[Pin(blob.name[1], len(body))] = body
    available = {pin.digest: pin.size for pin in assets}
    for pin in (op.code[1], op.definition[1], op.schema, op.layout):
        require(available.get(pin.digest, pin.size) == pin.size)
    for iri, pin in (op.code, op.definition):
        if iri in blobs:
            require(blobs[iri] == {pin.digest})
        else:
            assets.pop(pin, None)
    return Inspection(release, identifier, op, MappingProxyType(assets))


@dataclass(frozen=True, slots=True)
class Invocation:
    release: bytes
    identifier: bytes
    contract: Descriptor
    generation: int
    invocation_id: bytes
    actor: bytes
    audience: bytes
    inputs: tuple[bytes, ...]
    observations: tuple[bytes, ...] = ()

    def request(self) -> bytes:
        pin = self.contract.definition[1]
        operation = [
            self.contract.operation,
            self.identifier,
            self.inputs,
            self.observations,
        ]
        return cbor2.dumps(
            [
                self.release,
                [[1, pin.digest], pin.size],
                self.generation,
                self.invocation_id,
                self.actor,
                self.audience,
                ["invoke", operation],
            ]
        )


@dataclass(frozen=True, slots=True)
class Result:
    status: str
    generation: int | None = None
    outputs: tuple[bytes, ...] = ()
    intents: tuple[tuple[str, bytes], ...] = ()


type Publish = Callable[[bytes, Callable[[bytes], bytes]], tuple[str, int | None]]


def invoke(
    data: bytes,
    request: Invocation,
    *,
    authorize: Callable[[Invocation], Authority | None],
    publish: Publish,
    max_bytes: int,
    max_elements: int,
    capacity: ContentCapacity,
) -> Result:
    """Execute only via a trusted publication adapter holding the writer lock.

    The adapter checks retry and generation before calling dispatch and
    rechecks authorization and generation before writing. On refusal it must
    propagate Refusal and discard the transaction. A retry skips dispatch.
    """
    try:
        grant = authorize(request)
        if grant is None:
            return Result("denied")
        op = request.contract
        view = inspect_operation(
            data, request.release, op.operation, max_bytes=max_bytes, capacity=capacity
        )
        check(not view.missing, "incomplete")
        check(
            view.contract == op and view.identifier == octets(request.identifier),
            "mismatch",
        )
        require(any(octets(request.invocation_id)))
        octets(request.actor)
        octets(request.audience)
        number(request.generation)
        require(type(request.inputs) is tuple and type(request.observations) is tuple)
        require(
            len(request.inputs) == len(op.inputs) and len(request.observations) <= 1024
        )
        for value, param in zip(request.inputs, op.inputs, strict=True):
            octets(value, param[3])
        require(
            all(
                type(value) is bytes and len(value) <= 65536
                for value in request.observations
            )
        )
        # Bound allocation of the canonical request, even for rejected guests.
        check(
            sum(map(len, request.inputs + request.observations)) <= 1 << 20, "capacity"
        )
        raw = request.request()
        check(len(raw) <= 1 << 20, "capacity")
        definition = fields(record(view.assets[op.definition[1]]), 10)
        require(definition[0] == "gts2 state" and number(definition[1]) == 1)
        require(
            Pin.parse(definition[4]) == op.schema
            and Pin.parse(definition[5]) == op.layout
        )
        octets(definition[2])
        if number(definition[3]) != 0:
            raise UnsupportedState("migrated state")
        require(cbor2.dumps(definition[9]) == cbor2.dumps([1]))
        protection, key = fields(definition[8], 2)
        if protection == "private":
            tag, key_id = fields(key, 2)
            require(number(tag) == 2)
            octets(key_id)
        else:
            require(protection == "clear" and cbor2.dumps(key) == cbor2.dumps([1]))
        objects = {pin.digest for pin in view.assets}

        def asset(pin: Pin) -> bytes:
            if pin not in view.assets:
                raise Refusal("incomplete")
            return view.assets[pin]

        initial = asset(Pin.parse(definition[6]))
        remaining = max_elements

        def debit(resource: str, count: int) -> None:
            nonlocal remaining
            if resource == "field_elements":
                remaining -= count
                check(remaining >= 0, "capacity")

        def validate(image: bytes) -> dict[int, Field]:
            return validate_image(
                image,
                definition[7],
                asset(op.schema),
                asset(op.layout),
                asset,
                objects,
                max_elements=max_elements,
                debit=debit,
            )

        layout = validate(initial)
        tx: Transaction | None = None

        def dispatch(image: bytes) -> bytes:
            nonlocal tx
            check(tx is None, "conflict")
            check(op.abi == 1 and set(op.imports) <= ARITY.keys(), "unsupported")
            check(op.runtime in ("lua-5.4", "wasm-core-1"), "unsupported")
            provider = "lupa" if op.runtime == "lua-5.4" else "wasmtime"
            check(
                grant.runtime_build == f"{provider}-{version(provider)}"
                and grant.features == "straight-line-1"
                and grant.meter == "python-1",
                "unsupported",
            )
            code = asset(op.code[1])
            check(len(code) <= 65536, "unsupported")
            check(
                4 * len(code) + 1 <= grant.compile_work
                and 65536 + 128 * len(code) <= grant.compile_bytes,
                "capacity",
            )
            validate(image)
            tx = Transaction(
                op, grant, request.inputs, request.observations, image, layout, objects
            )
            if op.runtime == "wasm-core-1":
                from ._guest_wasm import run
            else:
                from ._guest_lua import run
            run(tx, code)
            check(len(tx.outputs) == len(op.outputs), "invalid_result")
            check(authorize(request) == grant, "denied")
            tx.reserve(len(tx.image))
            return bytes(tx.image)

        status, generation = publish(raw, dispatch)
        if status == "committed" and tx is not None:
            return Result(status, generation, tuple(tx.outputs), tuple(tx.effects))
        return Result(status, generation)
    except Refusal as error:
        return Result(error.status)
    except (UnsupportedState, ImportError):
        return Result("unsupported")
    except StateOverflow:
        return Result("overflow")
    except InvalidState:
        return Result("mismatch")
    except OverflowError:
        return Result("capacity")
