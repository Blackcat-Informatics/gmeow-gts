# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Straight-line integer Core 1 guest with one entry, one memory and no start."""

from functools import partial
from threading import Lock

import wasmtime as vm

from ._transaction import ARITY, RECEIVE, Refusal, Transaction, check

# The Python binding propagates callback exceptions through a shared slot.
_CALL_LOCK = Lock()


class _Binary:
    def __init__(self, data: bytes):
        self.data = data
        self.at = 0

    def byte(self) -> int:
        check(self.at < len(self.data), "unsupported")
        self.at += 1
        return self.data[self.at - 1]

    def number(self, bits: int = 35) -> int:
        value = 0
        for shift in range(0, bits, 7):
            digit = self.byte()
            value |= (digit & 127) << shift
            if digit < 128:
                return value
        raise Refusal("unsupported")

    def block(self) -> "_Binary":
        size = self.number()
        start = self.at
        self.at += size
        check(self.at <= len(self.data), "unsupported")
        return _Binary(self.data[start : self.at])


def _admit(code: bytes, tx: Transaction) -> None:
    check(code.startswith(b"\x00asm\x01\0\0\0") and len(code) <= 65536, "unsupported")
    sections = _Binary(code[8:])
    imports = 0
    instructions = 0
    while sections.at < len(sections.data):
        tag = sections.byte()
        if tag == 0:
            sections.block()
            continue
        check(tag in (1, 2, 3, 5, 7, 10), "unsupported")
        section = sections.block()
        count = section.number()
        if tag == 1:
            check(count <= 7, "unsupported")
            for _ in range(count):
                check(section.byte() == 96, "unsupported")
                arity = section.number()
                check(
                    arity <= 6 and all(section.byte() == 127 for _ in range(arity)),
                    "unsupported",
                )
                check(section.number() == 1 and section.byte() == 127, "unsupported")
        if tag == 2:
            check(count <= 6, "unsupported")
            imports = count
        if tag == 5:
            check(count == 1 and section.byte() == 1, "unsupported")
            tx.reserve(section.number() * 65536)
        if tag != 10:
            continue
        check(count == 1, "unsupported")
        body = section.block()
        locals_left = 128
        for _ in range(body.number()):
            locals_left -= body.number()
            check(locals_left >= 0 and body.byte() in (126, 127), "unsupported")
        while body.at < len(body.data):
            op = body.byte()
            instructions += 1
            if op == 16:
                check(body.number() < imports, "unsupported")
            elif op in (32, 33, 34, 65):
                body.number()
            elif op == 66:
                body.number(70)
            elif op in (
                40,
                41,
                44,
                45,
                46,
                47,
                48,
                49,
                50,
                51,
                52,
                53,
                54,
                55,
                58,
                59,
                60,
                61,
                62,
            ):
                body.number()
                body.number()
            else:
                check(
                    op in (0, 11, 26, 27, 167, 172, 173)
                    or 69 <= op <= 90
                    or 103 <= op <= 138,
                    "unsupported",
                )
    check(instructions > 0, "unsupported")
    check(instructions <= tx.fuel, "capacity")


def run(tx: Transaction, code: bytes) -> None:
    tx.reserve(65536 + len(code) * 8)
    config = vm.Config()
    config.max_wasm_stack = 65536
    config.consume_fuel = True
    engine = vm.Engine(config)
    try:
        vm.Module.validate(engine, code)
    except vm.WasmtimeError as error:
        raise Refusal("invalid") from error
    _admit(code, tx)
    store = vm.Store(engine)
    store.set_fuel(tx.fuel)
    linker = vm.Linker(engine)

    def call(name: str, caller: vm.Caller, token: int, *values: int) -> int:
        check(token == 1)
        memory = caller.get("memory")
        if not isinstance(memory, vm.Memory):
            raise Refusal("trap")
        *args, address, size = [v & 0xFFFFFFFF for v in values]
        check(address + size <= memory.data_len(caller))
        if name in RECEIVE:
            result = tx.transfer(name, tuple(args))
            if not isinstance(result, bytes) or size < len(result):
                raise Refusal("trap")
            if result:
                memory.write(caller, result, address)
            return len(result)
        check(size <= 65536)
        tx.check_size(name, tuple(args), size)
        tx.reserve(size * 2)
        data = bytes(memory.read(caller, address, address + size))
        return int(tx.transfer(name, tuple(args), data))

    try:
        module = vm.Module(engine, code)
        for item in module.imports:
            check(
                item.module == "gts"
                and item.name in tx.op.imports
                and isinstance(item.type, vm.FuncType),
                "unsupported",
            )
        for name in tx.op.imports:
            signature = vm.FuncType(
                [vm.ValType.i32()] * (ARITY[name] + 3), [vm.ValType.i32()]
            )
            linker.define_func(
                "gts", name, signature, partial(call, name), access_caller=True
            )
        instance = linker.instantiate(store, module)
        exports = instance.exports(store)
        entry = exports.get(tx.op.entry)
        if not isinstance(entry, vm.Func) or not isinstance(
            exports.get("memory"), vm.Memory
        ):
            raise Refusal("unsupported")
        check(len(entry.type(store).params) == 1, "unsupported")
        with _CALL_LOCK:
            check(entry(store, 1) == 0, "invalid_result")
    except vm.Trap as error:
        raise Refusal(
            "capacity" if error.trap_code == vm.TrapCode.OUT_OF_FUEL else "trap"
        ) from error
    except vm.WasmtimeError as error:
        raise Refusal("unsupported") from error
