# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Indexed P12-11 transfers over one private image copy."""

from dataclasses import dataclass

from .operations import Descriptor, Grant
from .state_image import Field

ARITY = {"input": 1, "observe": 1, "read": 3, "write": 3, "output": 1, "effect": 1}
RECEIVE = ("read", "input", "observe")


class Refusal(Exception):
    def __init__(self, status: str):
        self.status = status
        super().__init__(status)


def check(condition: object, status: str = "trap") -> None:
    if not condition:
        raise Refusal(status)


@dataclass(frozen=True, slots=True)
class Authority:
    imports: frozenset[str]
    reads: tuple[Grant, ...]
    writes: tuple[Grant, ...]
    effects: frozenset[str]
    disclose: bool
    limits: tuple[int, int, int, int, int]
    runtime_build: str
    features: str
    meter: str
    compile_work: int
    compile_bytes: int


def _allows(grants: tuple[Grant, ...], key: int, index: int) -> bool:
    return any(
        k == key and first <= index < first + count for k, first, count in grants
    )


class Transaction:
    def __init__(
        self,
        op: Descriptor,
        grant: Authority,
        inputs: tuple[bytes, ...],
        observations: tuple[bytes, ...],
        image: bytes,
        fields: dict[int, Field],
        objects: set[bytes],
    ):
        self.op, self.grant = op, grant
        self.inputs, self.observations = inputs, observations
        self.fields, self.objects = fields, objects
        self.fuel, self.memory, self.calls, self.output, self.dirty = map(
            min, op.limits, grant.limits
        )
        self.outputs: list[bytes] = []
        self.effects: list[tuple[str, bytes]] = []
        self.touched: set[int] = set()
        self.reserve(sum(map(len, inputs + observations)) + len(image))
        self.image = bytearray(image)
        for key, start, count in op.reads + op.writes:
            check(key in fields and start + count <= fields[key].count, "mismatch")
            check(
                key < 2**32
                and start + count <= 2**32
                and fields[key].width <= 65535 * 8,
                "unsupported",
            )

    def reserve(self, size: int) -> None:
        check(size <= self.memory, "capacity")
        self.memory -= size

    def charge(self) -> None:
        check(self.calls > 0, "capacity")
        self.calls -= 1

    def check_size(self, name: str, args: tuple[int, ...], size: int) -> None:
        """Reject a wrong Wasm source extent before accessing guest memory."""
        if name == "write":
            key, first, count = args
            check(1 <= count <= 1024)
            check(
                key in self.fields
                and all(
                    _allows(self.op.writes, key, i)
                    and _allows(self.grant.writes, key, i)
                    for i in range(first, first + count)
                ),
                "denied",
            )
            check(
                1 <= count <= 1024
                and size == count * (1 + (self.fields[key].width + 7) // 8)
            )
        if name == "output":
            index = args[0]
            check(index < len(self.op.outputs) and size == self.op.outputs[index][3])
        if name in ("output", "effect"):
            check(size <= self.output, "capacity")

    def transfer(
        self, name: str, args: tuple[int, ...], data: bytes = b""
    ) -> bytes | int:
        self.charge()
        check(name in self.op.imports and name in self.grant.imports, "denied")
        check(
            len(args) == ARITY[name]
            and all(type(i) is int and 0 <= i < 2**32 for i in args)
        )
        index = args[0]
        if name not in RECEIVE:
            self.check_size(name, args, len(data))
        if name in ("input", "observe"):
            source = self.inputs if name == "input" else self.observations
            check(index < len(source))
            self.reserve(len(source[index]))
            return source[index]
        if name in ("read", "write"):
            return self._access(name, *args, data=data)
        check(type(data) is bytes and len(data) <= 65536)
        if name == "output":
            check(self.grant.disclose, "denied")
            check(
                index == len(self.outputs)
                and index < len(self.op.outputs)
                and len(data) == self.op.outputs[index][3],
                "invalid_result",
            )
        else:
            check(
                index < len(self.op.effects)
                and self.op.effects[index] in self.grant.effects,
                "denied",
            )
        check(len(data) <= self.output, "capacity")
        self.output -= len(data)
        if name == "output":
            self.outputs.append(data)
        else:
            self.effects.append((self.op.effects[index], data))
        return len(data)

    def _access(
        self, name: str, key: int, first: int, count: int, *, data: bytes
    ) -> bytes | int:
        check(1 <= count <= 1024)
        writing = name == "write"
        declared = self.op.writes if writing else self.op.reads
        granted = self.grant.writes if writing else self.grant.reads
        indices = range(first, first + count)
        check(
            all(
                _allows(declared, key, i) and _allows(granted, key, i) for i in indices
            ),
            "denied",
        )
        field = self.fields[key]
        width = (field.width + 7) // 8
        size = (width + 1) * count
        check(size <= 65536)
        self.reserve(size * 2)
        if not writing:
            return b"".join(self._read(field, i, width) for i in indices)
        check(len(data) == size)
        self.reserve(128 * size)
        patches: dict[int, int] = {}
        for i in indices:
            offset = (i - first) * (width + 1)
            present = data[offset]
            raw = data[offset + 1 : offset + 1 + width]
            check(present in (0, 1))
            if not present:
                check(field.presence is not None and not any(raw), "invalid_result")
            elif field.kind == "object":
                check(raw in self.objects, "invalid_result")
            elif field.kind != "bytes":
                number = int.from_bytes(raw, "little", signed=field.kind == "int")
                bound = 1 << (field.width - int(field.kind == "int"))
                check((-bound if field.kind == "int" else 0) <= number < bound)
                check(
                    field.low <= number <= field.high
                    and (field.kind != "enum" or number in field.codes),
                    "invalid_result",
                )
            start = field.address(i)
            for byte in range(start // 8, (start + field.width + 7) // 8):
                low = byte * 8 - start
                mask = ((1 << min(field.width - low, 8)) - 1) & (255 << max(-low, 0))
                value = (
                    raw[byte - start // 8]
                    if field.kind in ("object", "bytes")
                    else (int.from_bytes(raw, "little") << (start % 8))
                    >> ((byte - start // 8) * 8)
                )
                patches[byte] = (patches.get(byte, self.image[byte]) & ~mask) | (
                    value & mask
                )
            if field.presence is not None:
                byte, bit = divmod(field.presence + i, 8)
                patches[byte] = (patches.get(byte, self.image[byte]) & ~(1 << bit)) | (
                    present << bit
                )
        check(len(self.touched | patches.keys()) <= self.dirty, "capacity")
        self.touched.update(patches)
        for byte, value in patches.items():
            self.image[byte] = value
        return size

    def _read(self, field: Field, index: int, width: int) -> bytes:
        if field.presence is not None:
            byte, bit = divmod(field.presence + index, 8)
            if not self.image[byte] & (1 << bit):
                return bytes(width + 1)
        start = field.address(index)
        raw = bytes(self.image[start // 8 : (start + field.width + 7) // 8])
        if field.kind in ("bytes", "object"):
            return b"\x01" + raw
        value = (int.from_bytes(raw, "little") >> (start % 8)) & (
            (1 << field.width) - 1
        )
        if field.kind == "int" and value >> (field.width - 1):
            value -= 1 << field.width
        return b"\x01" + value.to_bytes(width, "little", signed=field.kind == "int")
