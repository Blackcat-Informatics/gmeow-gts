# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Hosts and builders that drive the P12 operations through the Python implementation."""

from contextlib import contextmanager
from dataclasses import replace

import cbor2
import wasmtime

from gts.v2.content import ContentCapacity
from gts.v2.executable import Authority, Invocation, invoke
from gts.v2.header import Header
from gts.v2.operations import descriptor
from gts.v2.rebuild import unit_digest
from gts.v2.state_image import Pin
from gts.v2.state_publication import initial_bytes  # noqa: F401
from gts.v2.state_recovery import admit_layout
from gts.v2.state_slots import Meter, Protection, Resources
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.writer import SegmentWriter

LUA = b"""return {update=function(h)
    local x = gts.read(h,2,7,1)
    local y = gts.input(h,0)
    local z = byte(x,2)+byte(y,1)
    local hi = byte(x,3)+byte(y,2)+z//256
    gts.write(h,2,7,1,char(1,z%256,hi))
    gts.output(h,0,char(z%256,hi))
    return 0 end}"""
WASM = bytes(
    wasmtime.wat2wasm("""(module
    (import "gts" "read" (func $read (param i32 i32 i32 i32 i32 i32)(result i32)))
    (import "gts" "write" (func $write (param i32 i32 i32 i32 i32 i32)(result i32)))
    (import "gts" "input" (func $input (param i32 i32 i32 i32)(result i32)))
    (import "gts" "output" (func $output (param i32 i32 i32 i32)(result i32)))
    (memory (export "memory") 1 1)
    (func (export "update") (param i32) (result i32)
        local.get 0 i32.const 2 i32.const 7 i32.const 1
        i32.const 0 i32.const 3 call $read drop
        local.get 0 i32.const 0 i32.const 4 i32.const 2 call $input drop
        i32.const 1 i32.const 1 i32.load16_u i32.const 4 i32.load16_u
        i32.add i32.store16
        local.get 0 i32.const 2 i32.const 7 i32.const 1
        i32.const 0 i32.const 3 call $write drop
        local.get 0 i32.const 0 i32.const 1 i32.const 2 call $output drop
        i32.const 0))""")
)
START = bytes(wasmtime.wat2wasm("(module (func unreachable) (start 0))"))
CRATE = bytes(30) + b"\x2c" + bytes(101)
LIMITS = (10000, 1 << 20, 32, 8, 2)
PARAM = [["exposure", "uint", "minutes", 2]]
CAP = {"max_bytes": 1 << 20, "capacity": ContentCapacity()}


def pin(value):
    return [[1, unit_digest(value)], len(value)]


def bound(number):
    return [2, number.to_bytes(8, "little", signed=True)]


def release(
    code=LUA, *, runtime="lua-5.4", omit=False, imports=None, params=PARAM, effects=()
):
    """Write a crate release with one operation and return its bytes and an invocation."""
    schema = cbor2.dumps(
        [
            [1, "temperature", "tenths", "int", 32, bound(-32768), bound(32767), [1]],
            [2, "exposure", "minutes", "uint", 32, bound(0), bound(65535), [1]],
        ]
    )
    layout = cbor2.dumps([[1, 0, 16, 32, [2, 1024]], [2, 16, 16, 32, [1]]])
    slots = [[2, 7, 1]]
    definition = cbor2.dumps(
        [
            "gts2 state",
            1,
            b"x" * 32,
            0,
            pin(schema),
            pin(layout),
            pin(CRATE),
            [64, 68],
            ["clear", [1]],
            [1],
        ]
    )
    payload = cbor2.dumps(
        [
            "urn:gts:op",
            ["urn:gts:code", pin(code)],
            "update",
            runtime,
            1,
            ["urn:gts:def", pin(definition)],
            pin(schema),
            pin(layout),
            params,
            params,
            imports or ["read", "input", "write", "output"],
            slots,
            slots,
            effects,
            LIMITS,
        ]
    )
    writer = SegmentWriter(Header(registry_version=3))
    names = (
        b"urn:gts:op",
        b"urn:gts:code",
        b"urn:gts:def",
        b"urn:gts:schema",
        b"urn:gts:layout",
        b"urn:gts:initial",
        b"urn:gts:dictionary",
    )
    writer.append(1, *encode_terms([IriTerm(x) for x in names]))
    refs = []
    for i, value in enumerate((code, definition, schema, layout, CRATE), 1):
        if i != 1 or not omit:
            writer.append(9, [unit_digest(value), [1]], value)
        refs.append([[1, i], [1, pin(value)[0]]])
    identifier = writer.append(24, [1], payload)
    refs.append([[1, 0], [2, identifier]])
    writer.append(6, [len(refs)], cbor2.dumps(refs))
    commit = writer.commit()
    return writer.to_bytes(), Invocation(
        commit,
        identifier,
        descriptor(payload),
        0,
        b"i" * 32,
        b"a" * 32,
        b"b" * 32,
        ((2).to_bytes(params[0][3], "little"),) if params else (),
    )


class Publisher:
    """A host with one crate image, a recorded decision and a controllable flush."""

    def __init__(self, request):
        op = request.contract
        self.image = CRATE
        self.grant = Authority(
            frozenset(op.imports),
            op.reads,
            op.writes,
            frozenset(),
            True,
            LIMITS,
            "lupa-2.8" if op.runtime == "lua-5.4" else "wasmtime-51.0.0",
            "straight-line-1",
            "python-1",
            1 << 20,
            1 << 20,
        )
        self.calls = 0
        self.decision = None
        self.flushed = True

    def publish(self, raw, dispatch):
        if raw == self.decision:
            return ("committed", 1) if self.flushed else ("indeterminate", None)
        if cbor2.loads(raw)[2] != 0:
            return "stale", None
        self.calls += 1
        self.image = dispatch(self.image)
        self.decision = raw
        return ("committed", 1) if self.flushed else ("indeterminate", None)

    def run(self, data, request):
        return invoke(
            data,
            request,
            authorize=lambda _: self.grant,
            publish=self.publish,
            max_elements=4096,
            **CAP,
        )


def with_grant(host, **changes):
    host.grant = replace(host.grant, **changes)


class Ledger:
    """The key ledger of the private fixtures."""

    encryptions = 0
    failures = 0

    def reserve_encryptions(self, count):
        if self.encryptions + count > 2**32:
            raise OverflowError("encryptions")
        self.encryptions += count

    def reserve_failed_open(self):
        if self.failures >= 1024:
            raise OverflowError("opens")
        self.failures += 1

    def release_successful_open(self):
        self.failures -= 1


class Disk:
    """An in-memory state file that can fail its flush at a chosen call."""

    def __init__(self, raw):
        self.data = bytearray(raw)
        self.fail_at = None
        self.flushes = 0
        self.exclusive = False
        self.written = 0

    @contextmanager
    def locked(self, *, exclusive):
        self.exclusive = exclusive
        try:
            yield self
        finally:
            self.exclusive = False

    def snapshot(self, expected_size):
        return bytes(self.data)

    def permitted(self, offset, size):
        return self.exclusive

    def write(self, offset, data):
        self.data[offset : offset + len(data)] = data
        self.written += len(data)

    def flush(self):
        self.flushes += 1
        if self.flushes == self.fail_at:
            raise OSError("barrier")


def meter(write=65536):
    return Meter(Resources(65536, write, 65536, 256))


def open_case(corpus, case, *, private=False, revision=2, name=None):
    """Return a disk of the case's input file, its admitted layout and its request bytes."""
    raw = corpus.read("P12/" + (name or case["input_file"]))
    request = bytes.fromhex(case["request_hex"])
    decoded = cbor2.loads(request)
    key = Protection(b" " * 32, b"0" * 32, Ledger()) if private else None
    prefix = raw[: 1603 if private else 1567]
    layout = admit_layout(
        prefix,
        decoded[0],
        Pin.parse(decoded[1]),
        capacity=ContentCapacity(),
        max_elements=64,
        key=key,
        revision=revision,
    )
    return Disk(raw), layout, request


# Signed validation of the clear crate (P12 INDEX, "Signed validation").

from datetime import UTC, datetime, timedelta  # noqa: E402

from gts.v2.signatures import HeldKey, key_identifier  # noqa: E402
from gts.v2.validation import Admission, Grant, Head, Limits, Scope  # noqa: E402


def _pin(value, size):
    return Pin(bytes.fromhex(value), size)


HEAD = Head(
    bytes([17]) * 32,
    0,
    0,
    _pin("5c4dc3ad272fddddb2a1ee5b7efc62784ad5e3154478b5398af113061f14933a", 249),
)
SCOPE = Scope(
    HEAD.instance,
    0,
    ((2, 7, 1),),
    None,
    "accept cargo",
    b"C" * 32,
    _pin("7a54691e8d78d15f893bd0ba462bdf5e2529a78b3ea3d5b02b1094804318f263", 20),
    "1",
)
ADMIT = Admission(
    bytes.fromhex("18f9bc021991988bc5db94782041f378a45897c5d341ac5541d1b21fa6e2fcc6"),
    _pin("b2bb439761522f8e2e033179d3472b3739782c48df643a8b744dcfc85ee657df", 180),
    _pin("bca167653b21996ed89fc0516ff0cfac10471b51da13ac86678e22e74f1cbfcb", 99),
    _pin("4560934c8d5ef17caa3bac3c8f3f05d8fcd3cf7a8a1cc2c3e386ecc638ca1abc", 20),
    _pin("d81d6dd27f528e5529bd31351f843c29cb2887733b14559e859d147d461f2b18", 132),
    HEAD,
    SCOPE,
    "urn:x:d",
)
AT = datetime.fromtimestamp(100, UTC)
VALIDATION_LIMITS = Limits(65536, 64, 2, ContentCapacity())


def validation_options(corpus):
    """The held key, grants and limits of the signed carrier, and the carrier bytes."""
    key = corpus.read("P12/validator.bin")
    signer = HeldKey(key_identifier(2, key), 2, key)
    grant = Grant(signer.key_id, "validator", SCOPE, AT, AT + timedelta(seconds=1))
    return corpus.read("P12/validation.gts"), dict(
        grants=(grant,),
        held=(signer,),
        trusted=(signer.key_id,),
        at=AT,
        limits=VALIDATION_LIMITS,
        current=replace(HEAD, generation=1, manifest=Pin.of(b"new")),
    )
