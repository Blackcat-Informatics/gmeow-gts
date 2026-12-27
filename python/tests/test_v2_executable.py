# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Execute the crate operation in two isolated guests through one P12 ABI."""

import os
import sys
from dataclasses import replace

import cbor2
import pytest
import wasmtime

from gts.v2.content import ContentCapacity
from gts.v2.executable import Authority, Invocation, inspect_operation, invoke
from gts.v2.header import Header
from gts.v2.operations import descriptor
from gts.v2.rebuild import unit_digest
from gts.v2.state_file import StateFile
from gts.v2.state_publication import initial_bytes, publish, recover
from gts.v2.state_recovery import admit_layout
from gts.v2.state_slots import Meter, Resources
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
CRATE = bytes(30) + b"\x2c" + bytes(101)
LIMITS = (10000, 1 << 20, 32, 8, 2)
PARAM = [["exposure", "uint", "minutes", 2]]
CAP = {"max_bytes": 1 << 20, "capacity": ContentCapacity()}


def pin(value):
    return [[1, unit_digest(value)], len(value)]


def bound(number):
    return [2, number.to_bytes(8, "little", signed=True)]


def release(
    code=LUA,
    *,
    runtime="lua-5.4",
    omit=False,
    imports=None,
    params=PARAM,
    packed=False,
    effects=(),
    stride=32,
):
    schema = cbor2.dumps(
        [
            [1, "temperature", "tenths", "int", 32, bound(-32768), bound(32767), [1]],
            [2, "exposure", "minutes", "uint", 32, bound(0), bound(65535), [1]],
        ]
    )
    layout = cbor2.dumps([[1, 0, 16, 32, [2, 1024]], [2, 16, 16, stride, [1]]])
    image = CRATE
    pages = [64, 68]
    slots = [[2, 7, 1]]
    assets = [schema, layout]
    if packed:
        image = bytes(64) + b"\xf3" + bytes(191)
        pages = [256]
        slots = [[1, 257, 1]]
        dictionary = cbor2.dumps([[0, "zero"], [1, "one"], [3, "three"]])
        schema = cbor2.dumps(
            [
                [
                    1,
                    "status",
                    "one",
                    "enum",
                    1024,
                    bound(0),
                    bound(3),
                    [2, pin(dictionary)],
                ]
            ]
        )
        layout = cbor2.dumps([[1, 0, 2, 2, [1]]])
        assets = [schema, layout, dictionary]
    definition = cbor2.dumps(
        [
            "gts2 state",
            1,
            b"x" * 32,
            0,
            pin(schema),
            pin(layout),
            pin(image),
            pages,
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
    writer.append(
        1,
        *encode_terms(
            [
                IriTerm(x)
                for x in (
                    b"urn:gts:op",
                    b"urn:gts:code",
                    b"urn:gts:def",
                    b"urn:gts:schema",
                    b"urn:gts:layout",
                    b"urn:gts:initial",
                    b"urn:gts:dictionary",
                )
            ]
        ),
    )
    refs = []
    for i, value in enumerate(
        (code, definition, schema, layout, image, *assets[2:]), 1
    ):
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
    def __init__(self, request):
        self.image = CRATE
        op = request.contract
        self.grant = Authority(
            frozenset(op.imports),
            op.reads,
            op.writes,
            frozenset(),
            True,
            LIMITS,
            "lupa-2.9" if op.runtime == "lua-5.4" else "wasmtime-51.0.0",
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
            return "committed", 1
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


@pytest.mark.parametrize("runtime,code", [("lua-5.4", LUA), ("wasm-core-1", WASM)])
def test_update(runtime, code):
    data, request = release(code, runtime=runtime)
    assert inspect_operation(data, request.release, "urn:gts:op", **CAP).missing == ()
    host = Publisher(request)
    outcome = host.run(data, request)
    assert outcome.status == "committed"
    assert outcome.outputs == (b"\x2e\0",)
    assert host.image == bytes(30) + b"\x2e" + bytes(101)
    retry = host.run(data, request)
    assert retry.generation == 1 and host.calls == 1 and not retry.outputs


@pytest.mark.skipif(os.name != "posix", reason="POSIX file adapter")
@pytest.mark.parametrize("runtime,code", [("lua-5.4", LUA), ("wasm-core-1", WASM)])
def test_durable_invocation(tmp_path, runtime, code):
    data, request = release(code, runtime=runtime)
    host = Publisher(request)
    layout = admit_layout(
        data,
        request.release,
        request.contract.definition[1],
        capacity=ContentCapacity(),
        max_elements=64,
    )
    path = tmp_path / "state.gts"
    limits = Resources(65536, 65536, 65536, 256)
    path.write_bytes(initial_bytes(layout, Meter(limits)))
    storage = StateFile(path, lambda fd: True, lambda fd, offset, size: True)

    def commit(raw, dispatch):
        return publish(
            storage,
            layout,
            raw,
            meter=Meter(limits),
            authorize=lambda value: value == request.request(),
            dispatch=dispatch,
        )

    result = invoke(
        data,
        request,
        authorize=lambda _: host.grant,
        publish=commit,
        max_elements=4096,
        **CAP,
    )
    assert result.outputs == (b".\0",) and result.generation == 1
    before = path.read_bytes()
    state = recover(storage, layout, Meter(limits), freeze=True)
    assert state.image[30:32] == result.outputs[0]
    replay = invoke(
        data,
        request,
        authorize=lambda _: host.grant,
        publish=commit,
        max_elements=4096,
        **CAP,
    )
    assert replay.status == "committed" and not replay.outputs
    assert path.read_bytes() == before


START = bytes(wasmtime.wat2wasm("(module (func unreachable) (start 0))"))


@pytest.mark.parametrize(
    "options,status",
    [
        (dict(code=START, runtime="wasm-core-1"), "unsupported"),
        (dict(code=b"\x1bLua"), "unsupported"),
        (dict(code=b"return {update=function(h) return os.time() end}"), "unsupported"),
        (dict(omit=True), "incomplete"),
        (dict(runtime="absent"), "unsupported"),
        (dict(imports=["unsafe"]), "unsupported"),
        (dict(code=LUA.replace(b"write(h,2,7", b"write(h,2,8")), "denied"),
        (dict(code=LUA.replace(b"return 0", b"return 1//0")), "trap"),
        (
            dict(code=LUA.replace(b"gts.output(h,0,char(z%256,hi))", b"")),
            "invalid_result",
        ),
        (dict(code=LUA.replace(b"return 0", b"return 1")), "invalid_result"),
        (dict(stride=(1 << 64) - 1), "overflow"),
    ],
)
def test_refuse_without_publication(options, status):
    data, request = release(**options)
    host = Publisher(request)
    assert host.run(data, request).status == status
    assert host.image == CRATE and host.decision is None


@pytest.mark.parametrize(
    "code,runtime", [(START, "wasm-core-1"), (b"gts.effect(h,0,1)", "lua-5.4")]
)
def test_inspect_without_vm(monkeypatch, code, runtime):
    data, request = release(code, runtime=runtime)
    for module in ("gts.v2._guest_lua", "gts.v2._guest_wasm", "wasmtime", "lupa.lua54"):
        monkeypatch.setitem(sys.modules, module, None)
    view = inspect_operation(data, request.release, "urn:gts:op", **CAP)
    assert view.contract.runtime == runtime and view.identifier == request.identifier
    assert Publisher(request).run(data, request).status == "unsupported"


@pytest.mark.parametrize("runtime,code", [("lua-5.4", LUA), ("wasm-core-1", WASM)])
def test_limits_and_grants(runtime, code):
    data, request = release(code, runtime=runtime)
    host = Publisher(request)
    authority = host.grant
    for i in range(5):
        host.grant = replace(authority, limits=LIMITS[:i] + (0,) + LIMITS[i + 1 :])
        assert host.run(data, request).status == "capacity"
    for grant in (
        None,
        replace(authority, disclose=False),
        replace(authority, reads=()),
        replace(authority, writes=()),
        replace(authority, imports=frozenset()),
    ):
        host.grant = grant
        assert host.run(data, request).status == "denied"
    assert host.image == CRATE and host.decision is None


def test_release_contract_before_guest():
    data, request = release()
    host = Publisher(request)
    op = request.contract
    for changes in (dict(abi=2), dict(code=op.definition), dict(schema=op.layout)):
        assert (
            host.run(data, replace(request, contract=replace(op, **changes))).status
            == "mismatch"
        )
    assert host.run(data, replace(request, release=bytes(32))).status == "mismatch"
    assert host.run(data, replace(request, generation=2)).status == "stale"
    assert host.calls == 0


def test_failed_acknowledgement():
    data, request = release()
    host = Publisher(request)
    host.flushed = False
    result = host.run(data, request)
    assert result.status == "indeterminate" and not result.outputs
    retry = host.run(data, request)
    assert retry.status == "committed" and not retry.outputs and host.calls == 1


def test_unsigned_width():
    code = b"return {update=function(h) gts.output(h,0,gts.input(h,0)) return 0 end}"
    data, request = release(code, params=[["max", "uint", "one", 8]])
    request = replace(request, inputs=(b"\xff" * 8,))
    assert Publisher(request).run(data, request).outputs == request.inputs


@pytest.mark.parametrize("count,expected", [(1, "committed"), (2, "denied")])
def test_packed_neighbor(count, expected):
    code = f"""return {{update=function(h)
         gts.write(h,1,257,{count},char(1,1))
         return 0 end}}""".encode()
    data, request = release(code, packed=True, params=[])
    host = Publisher(request)
    host.image = bytes(64) + b"\xf3" + bytes(191)
    assert host.run(data, request).status == expected
    assert host.image == bytes(64) + bytes([0xF7 if count == 1 else 0xF3]) + bytes(191)


def test_intent_requires_grant_and_acknowledgement():
    code = b"""return {update=function(h)
         gts.effect(h,0,gts.observe(h,0))
         return 0 end}"""
    data, request = release(
        code, params=[], imports=["effect", "observe"], effects=["log"]
    )
    request = replace(request, observations=(b"seen",))
    for flushed in (True, False):
        host = Publisher(request)
        assert host.run(data, request).status == "denied"
        host.grant = replace(host.grant, effects=frozenset(["log"]))
        host.flushed = flushed
        result = host.run(data, request)
        assert result.intents == ((("log", b"seen"),) if flushed else ())
        assert not host.run(data, request).intents


def test_compilation_and_meter():
    data, request = release()
    host = Publisher(request)
    authority = host.grant
    for key in ("compile_bytes", "compile_work", "runtime_build", "features", "meter"):
        compile_limit = key.startswith("compile")
        host.grant = replace(authority, **{key: 0 if compile_limit else "other"})
        result = host.run(data, request)
        assert result.status == ("capacity" if compile_limit else "unsupported")
        assert host.image == CRATE


@pytest.mark.parametrize(
    "code,runtime,status",
    [
        (b"return {", "lua-5.4", "invalid"),
        (b"\0asm", "wasm-core-1", "invalid"),
        (LUA.replace(b"char(1,", b"char(2,"), "lua-5.4", "trap"),
        (LUA.replace(b"char(1,", b"char(256,"), "lua-5.4", "trap"),
        (WASM.replace(b"\x41\x03\x10\0", b"\x41\x02\x10\0"), "wasm-core-1", "trap"),
    ],
)
def test_invalid_guest(code, runtime, status):
    data, request = release(code, runtime=runtime)
    host = Publisher(request)
    assert host.run(data, request).status == status
    assert host.image == CRATE


def test_shared_releases(pytestconfig):
    import json

    root = pytestconfig.rootpath.parent / "vectors/v2/P12"
    for case in json.loads((root / "executables.json").read_bytes())["cases"]:
        data = (root / case["input_file"]).read_bytes()
        expected = case["result"]
        view = inspect_operation(
            data, bytes.fromhex(case["release"]), case["operation"], **CAP
        )
        op = view.contract
        assert view.identifier.hex() == expected["descriptor"]
        assert op.runtime == expected["runtime"]
        assert (op.code[1] in view.assets) == expected["code_available"]
        for key, p in (
            ("code", op.code[1]),
            ("definition", op.definition[1]),
            ("schema", op.schema),
            ("layout", op.layout),
        ):
            assert [p.digest.hex(), p.size] == expected[key]
        request = Invocation(
            view.release,
            view.identifier,
            op,
            0,
            b"i" * 32,
            b"a" * 32,
            b"b" * 32,
            (b"\x02\x00",),
        )
        host = Publisher(request)
        result = host.run(data, request)
        assert result.status == expected["invocation"]
        if result.status == "committed":
            assert result.outputs == (bytes.fromhex(expected["output_hex"]),)
            assert list(result.intents) == expected["intents"]
            assert unit_digest(host.image).hex() == expected["image_digest"]
