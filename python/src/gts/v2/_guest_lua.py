# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Metered Lua 5.4 straight-line integer expressions and binary transfers."""

import re
from functools import partial
from typing import Any

import lupa.lua54 as lua54  # type: ignore[import-untyped]

from ._transaction import ARITY, RECEIVE, Refusal, Transaction, check

_TOKEN = re.compile(r"[a-zA-Z_]\w*|[0-9]+|//|\S", re.ASCII)


def _admit(tx: Transaction, code: bytes) -> None:
    """Type-check a closed subset before evaluating the compiled chunk."""
    check(len(code) <= 65536 and code.isascii(), "unsupported")
    tokens = _TOKEN.findall(code.decode())[::-1]
    variables: dict[str, str] = {}

    def pop(expected: str | None = None) -> str:
        check(tokens, "unsupported")
        value = tokens.pop()
        check(expected is None or expected == value, "unsupported")
        return value

    def take(value: str) -> bool:
        if tokens and tokens[-1] == value:
            tokens.pop()
            return True
        return False

    def name() -> str:
        key = pop()
        check(
            key.isidentifier() and key not in ("_ENV", "gts", "byte", "char"),
            "unsupported",
        )
        return key

    def expression(depth: int = 0) -> str:
        check(depth <= 32, "unsupported")
        token = pop()
        if token.isdigit():
            check(len(token) <= 18, "unsupported")
            kind = "number"
        elif token in variables:
            kind = variables[token]
        else:
            if token == "gts":
                pop(".")
                function = pop()
                check(function in tx.op.imports, "unsupported")
                pop("(")
                pop(handle)
                for _ in range(ARITY[function]):
                    pop(",")
                    check(expression(depth + 1) == "number", "unsupported")
                if function in RECEIVE:
                    kind = "bytes"
                else:
                    pop(",")
                    check(expression(depth + 1) == "bytes", "unsupported")
                    kind = "number"
            elif token == "byte":
                pop("(")
                check(expression(depth + 1) == "bytes", "unsupported")
                pop(",")
                check(expression(depth + 1) == "number", "unsupported")
                kind = "number"
            elif token == "char":
                pop("(")
                while True:
                    check(expression(depth + 1) == "number", "unsupported")
                    if not take(","):
                        break
                kind = "bytes"
            else:
                raise Refusal("unsupported")
            pop(")")
        if tokens and tokens[-1] in ("+", "-", "*", "//", "%", "&", "|"):
            pop()
            check(kind == "number" and expression(depth + 1) == "number", "unsupported")
        return kind

    check("--" not in code.decode(), "unsupported")
    for part in ("return", "{", tx.op.entry, "=", "function", "("):
        pop(part)
    handle = name()
    pop(")")
    while not take("return"):
        if take("local"):
            key = name()
            check(key != handle, "unsupported")
            pop("=")
            variables[key] = expression()
        else:
            expression()
        take(";")
    check(expression() == "number", "unsupported")
    take(";")
    pop("end")
    pop("}")
    take(";")
    check(not tokens, "unsupported")


def run(tx: Transaction, code: bytes) -> None:
    tx.reserve(65536 + len(code) * 8)
    check(not code.startswith(b"\x1b"), "unsupported")
    token = object()

    def call(name: str, handle: object, *args: Any) -> bytes | int:
        check(handle is token)
        if name in RECEIVE:
            return tx.transfer(name, args)
        *indices, value = args
        check(type(value) is bytes)
        return tx.transfer(name, tuple(indices), value)

    def byte(data: bytes, index: int) -> int:
        tx.charge()
        check(type(data) is bytes and type(index) is int and 1 <= index <= len(data))
        tx.reserve(1)
        return data[index - 1]

    def char(*values: int) -> bytes:
        tx.charge()
        check(
            1 <= len(values) <= 255
            and all(type(v) is int and 0 <= v <= 255 for v in values)
        )
        tx.reserve(len(values))
        return bytes(values)

    def charge() -> None:
        check(tx.fuel > 0, "capacity")
        tx.fuel -= 1

    try:
        check(tx.memory >= 65536, "capacity")
        heap = min(tx.memory // 2, 1 << 26)
        tx.reserve(heap)
        lua = lua54.LuaRuntime(
            encoding=None, max_memory=heap, register_eval=False, register_builtins=False
        )
        functions = lua.table()
        for name in tx.op.imports:
            functions[name.encode()] = partial(call, name)
        environment = lua.table()
        environment[b"gts"] = functions
        environment[b"char"] = char
        environment[b"byte"] = byte
        try:
            chunk = lua.eval(
                b'function(s,e) return assert(load(s,"operation","t",e)) end'
            )(code, environment)
        except lua54.LuaMemoryError:
            raise
        except lua54.LuaError as error:
            raise Refusal("invalid") from error
        _admit(tx, code)
        invoke = lua.eval(b"""
            function(chunk, entry, handle, charge)
                debug.setmetatable("", nil)
                debug.sethook(function() charge() end, "", 1)
                local result = chunk()[entry](handle)
                debug.sethook()
                return result
            end
        """)
        check(
            invoke(chunk, tx.op.entry.encode(), token, charge) == 0,
            "invalid_result",
        )
    except lua54.LuaMemoryError as error:
        raise Refusal("capacity") from error
    except lua54.LuaError as error:
        raise Refusal("trap") from error
