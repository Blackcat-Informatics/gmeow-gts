# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The outer `read_result` record of a read (P7 1.1).

The record is `[readers, registry_version, profiles, capacity, marks, inputs, file]`.
The reader's capacity and the `file_result` are the engine's own. The other five
elements are what the caller of the read declares, held by `ReadDeclaration`.
"""

from dataclasses import dataclass

import cbor2

from .arrival import ArrivalCollector
from .budget import BudgetExhausted, BudgetRefusal, Cancelled, ReadCancelled, WorkBudget
from .content import ContentCapacity, SealingInput, _read_content_raising
from .read_encoding import encode_file
from .signatures import HeldKey, _check_digest
from .typed_file import FileResult, file_result

# The `readers_claim` enumeration of P2.
SECOND_ONLY = 1
FIRST_AND_SECOND = 2

# The registry versions this engine implements in full (P2, "Registry versions").
_REGISTRY_VERSIONS = (1, 2)

# `limits` has eight `uint` (P7 1.1): the fields of `capacity` except
# `cryptographic_units`, `items_per_read` and `access`, in the order of `capacity`.
_LIMITS_FIELDS = 8

_UINT_MAX = (1 << 64) - 1


def _uint(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{what} must be an integer, not {value!r}")
    if not 0 <= value <= _UINT_MAX:
        raise ValueError(f"{what} is outside the range of a uint: {value}")
    return value


@dataclass(frozen=True, slots=True)
class ReadDeclaration:
    """The elements of a `read_result` that the caller of a read declares (P7 1.1).

    - `readers`: `SECOND_ONLY` or `FIRST_AND_SECOND`. A reader of both generations
      reads a first-generation file; the typed file result of one is not built here.
    - `registry_version`: the registry version the reader implements in full, `1` or
      `2`; the read interprets the content at that version (P1 2.7).
    - `profiles`: the `profile_checks` pairs `(profile, checks)` the reader implements,
      ascending by profile and without repeats.
    - `marks`: the eight `uint` of `limits` of the reader's input, or `None` for a
      reader that honours no mark.
    - `trusted_keys` and `held_keys`: the verifier inputs of `P6` 3.3 as the caller
      offers them. The record states them as the sets they are (P7-38).

    The defaults are what `read_result` runs: both generations, registry version `2`,
    no profile, no mark and no key.
    """

    readers: int = FIRST_AND_SECOND
    registry_version: int = 2
    profiles: tuple[tuple[int, int], ...] = ()
    marks: tuple[int, ...] | None = None
    trusted_keys: tuple[bytes, ...] = ()
    held_keys: tuple[HeldKey, ...] = ()

    def __post_init__(self) -> None:
        if self.readers not in (SECOND_ONLY, FIRST_AND_SECOND):
            raise ValueError(f"readers {self.readers!r} is not a readers_claim of P2")
        if self.registry_version not in _REGISTRY_VERSIONS:
            raise ValueError(
                f"registry_version {self.registry_version!r} is not implemented"
            )
        profiles = tuple(
            (_uint(profile, "profile"), _uint(checks, "checks"))
            for profile, checks in self.profiles
        )
        if any(a[0] >= b[0] for a, b in zip(profiles, profiles[1:], strict=False)):
            raise ValueError("profiles must ascend by profile and not repeat")
        object.__setattr__(self, "profiles", profiles)
        if self.marks is not None:
            marks = tuple(_uint(value, "a limit of marks") for value in self.marks)
            if len(marks) != _LIMITS_FIELDS:
                raise ValueError(f"marks must hold {_LIMITS_FIELDS} limits")
            object.__setattr__(self, "marks", marks)
        trusted = tuple(self.trusted_keys)
        for key_id in trusted:
            _check_digest(key_id)
        object.__setattr__(self, "trusted_keys", trusted)
        held = tuple(self.held_keys)
        if not all(isinstance(key, HeldKey) for key in held):
            raise ValueError("held_keys must be HeldKey values")
        object.__setattr__(self, "held_keys", held)


def _capacity_record(capacity: ContentCapacity) -> list[object]:
    """Return the `capacity` record of P7 1.1: ten counts, then `access`."""
    return [
        capacity.stored_bytes_per_frame,
        capacity.decoded_bytes_per_frame,
        capacity.labelling_units,
        capacity.cryptographic_units,
        capacity.labelled_lines,
        capacity.decoded_bytes_per_read,
        capacity.items_per_read,
        capacity.rebuilt_bytes_per_read,
        capacity.formed_bytes_per_read,
        capacity.labelled_bytes_per_read,
        int(capacity.access),
    ]


def _inputs_record(declaration: ReadDeclaration) -> list[object]:
    """Return `inputs` with each list a set: ascending by encoding, without repeats."""
    trusted = sorted(set(declaration.trusted_keys), key=cbor2.dumps)
    held = sorted(
        set(declaration.held_keys),
        key=lambda k: cbor2.dumps([k.key_id, k.algorithm, k.public_key]),
    )
    return [list(trusted), [[k.key_id, k.algorithm, k.public_key] for k in held]]


def encode_read_result(
    declaration: ReadDeclaration, capacity: ContentCapacity, file: FileResult
) -> list[object]:
    """Return the `read_result` record of a read made with `capacity`.

    The result is deterministic CBOR when given to `cbor2.dumps(..., canonical=True)`.
    """
    return [
        declaration.readers,
        declaration.registry_version,
        [list(pair) for pair in declaration.profiles],
        _capacity_record(capacity),
        [1] if declaration.marks is None else [2, list(declaration.marks)],
        _inputs_record(declaration),
        encode_file(file),
    ]


def read_result(
    data: bytes,
    capacity: ContentCapacity,
    declaration: ReadDeclaration | None = None,
    *,
    holds_reference_encoder: bool = False,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
    arrival: ArrivalCollector | None = None,
) -> list[object] | BudgetRefusal | Cancelled:
    """Read `data` and return its seven-element `read_result` record (P7 1.1).

    With ``arrival`` the fold records the arrival items of the read in it (P7 3.8).

    Return the `read_stopped` that ends the read, as `read_content` does, when a debit
    fails or the caller's signal is observed. Raise `NotImplementedError` for a
    declaration of `profiles` or `marks`: this engine runs no profile check and honours
    no mark, and a record that claimed either would state what the read did not do.
    Raise `NotImplementedError` for the access `sparse` and `ValueError` for a
    first-generation file, as `read_content` and `file_result` do. A `declaration` of
    `None` is the default `ReadDeclaration`.
    """
    if declaration is None:
        declaration = ReadDeclaration()
    if declaration.profiles:
        raise NotImplementedError("the engine runs no profile check (P2 9a)")
    if declaration.marks is not None:
        raise NotImplementedError("the engine honours no hostile mark (P7 2.1)")
    try:
        read = _read_content_raising(
            data,
            capacity,
            trusted_keys=declaration.trusted_keys,
            held_keys=declaration.held_keys,
            first_and_second=declaration.readers == FIRST_AND_SECOND,
            holds_reference_encoder=holds_reference_encoder,
            budget=budget,
            sealing_input=sealing_input,
            registry_version=declaration.registry_version,
            arrival=arrival,
        )
    except BudgetExhausted as exhausted:
        return exhausted.refusal
    except ReadCancelled:
        return Cancelled()
    return encode_read_result(declaration, capacity, file_result(read, data, capacity))


__all__ = [
    "FIRST_AND_SECOND",
    "SECOND_ONLY",
    "ReadDeclaration",
    "encode_read_result",
    "read_result",
]
