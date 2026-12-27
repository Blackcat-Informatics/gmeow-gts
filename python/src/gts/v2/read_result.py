# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The outer `read_result` record of a read (P7 1.1).

The record is `[readers, registry_version, profiles, capacity, marks, inputs, file]`.
The reader's capacity and the `file_result` are the engine's own. The other five
elements are what the caller of the read declares, held by `ReadDeclaration`.
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace

from ._bundle_profile import BUNDLE_CHECKS, BUNDLE_PROFILE
from ._container_profile import CONTAINER_CHECKS, CONTAINER_PROFILE
from ._dist_profile import DIST_CHECKS, DIST_PROFILE
from ._evidence_profile import EVIDENCE_CHECKS, EVIDENCE_PROFILE
from ._files_profile import FILES_CHECKS, FILES_PROFILE
from ._rollset_profile import ROLLSET_CHECKS, ROLLSET_PROFILE
from ._stream_profile import STREAM_PROFILE
from .access import UnsupportedReadCapability
from .arrival import ArrivalCollector
from .budget import BudgetExhausted, BudgetRefusal, Cancelled, ReadCancelled, WorkBudget
from .content import (
    ContentCapacity,
    SealingInput,
    _admit_read,
    _AdmittedRead,
    _fold_content,
    _last_declaring,
)
from .marks import MarkLimits
from .nested import Bundle, Offered, read_tree
from .read_encoding import encode_file
from .signatures import HeldKey, SignatureVerifier
from .typed_file import (
    FileResult,
    FirstGenerationResult,
    file_result,
    first_generation_result,
)

# The `readers_claim` enumeration of P2.
SECOND_ONLY = 1
FIRST_AND_SECOND = 2

# Registry versions selectable for a read. Version 3 has partial support.
_REGISTRY_VERSIONS = (1, 2, 3)

# The profiles this engine implements, with the numbers of checks it runs for each.
_IMPLEMENTED_PROFILES = {
    BUNDLE_PROFILE: tuple(range(1, BUNDLE_CHECKS + 1)),
    DIST_PROFILE: tuple(range(1, DIST_CHECKS + 1)),
    EVIDENCE_PROFILE: tuple(range(1, EVIDENCE_CHECKS + 1)),
    STREAM_PROFILE: (1, 2),
    FILES_PROFILE: tuple(range(1, FILES_CHECKS + 1)),
    ROLLSET_PROFILE: tuple(range(1, ROLLSET_CHECKS + 1)),
    CONTAINER_PROFILE: tuple(range(1, CONTAINER_CHECKS + 1)),
}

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
    - `registry_version`: the selected registry version, `1`, `2` or `3` (P1 2.7).
      Version `3` enables structural indexes and segment summaries.
    - `profiles`: the `profile_checks` pairs `(profile, checks)` the reader implements,
      ascending by profile and without repeats.
    - `marks`: the eight `uint` of `limits` of the reader's input, or `None` for a
      reader that honours no mark.
    - `trusted_keys` and `held_keys`: the verifier inputs of `P6` 3.3 as the caller
      offers them. Each read consumes its offered iterables once under tag 9 and
      the result states their canonical sets (P7-38). Supply re-iterable collections
      to use the same declaration for independent reads.

    The defaults are what `read_result` runs: both generations, registry version `2`,
    no profile, no mark and no key.
    """

    readers: int = FIRST_AND_SECOND
    registry_version: int = 2
    profiles: tuple[tuple[int, int], ...] = ()
    marks: tuple[int, ...] | None = None
    trusted_keys: Iterable[bytes] = ()
    held_keys: Iterable[HeldKey] = ()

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


def _admit_declaration(
    declaration: ReadDeclaration,
    capacity: ContentCapacity,
    *,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
    holds_reference_encoder: bool = False,
) -> _AdmittedRead:
    if any(
        checks not in _IMPLEMENTED_PROFILES.get(profile, ())
        for profile, checks in declaration.profiles
    ):
        raise UnsupportedReadCapability("profiles")
    return _admit_read(
        capacity,
        trusted_keys=declaration.trusted_keys,
        held_keys=declaration.held_keys,
        budget=budget,
        sealing_input=sealing_input,
        first_and_second=declaration.readers == FIRST_AND_SECOND,
        holds_reference_encoder=holds_reference_encoder,
        registry_version=declaration.registry_version,
        profiles=declaration.profiles,
        marks=None if declaration.marks is None else MarkLimits.of(declaration.marks),
    )


def encode_read_result(
    declaration: ReadDeclaration,
    capacity: ContentCapacity,
    file: FileResult | FirstGenerationResult,
) -> list[object]:
    """Encode a caller-supplied file result, admitting its keys under capacity.

    Raises `BudgetExhausted` if the capacity cannot cover the tag-9 schedule.
    """
    admitted = _admit_read(
        capacity,
        trusted_keys=declaration.trusted_keys,
        held_keys=declaration.held_keys,
        registry_version=declaration.registry_version,
    )
    return _encode_admitted_result(declaration, capacity, admitted.verifier, file)


def _encode_admitted_result(
    declaration: ReadDeclaration,
    capacity: ContentCapacity,
    verifier: SignatureVerifier,
    file: FileResult | FirstGenerationResult,
) -> list[object]:
    """Build the record using the canonical key sets of the read that produced it."""
    return [
        declaration.readers,
        declaration.registry_version,
        [list(pair) for pair in declaration.profiles],
        _capacity_record(capacity),
        [1] if declaration.marks is None else [2, list(declaration.marks)],
        [
            list(verifier.trusted_keys),
            [[k.key_id, k.algorithm, k.public_key] for k in verifier.held_keys],
        ],
        encode_file(file),
    ]


def _nested_results(declaration: ReadDeclaration, bundle: Bundle) -> list[list[object]]:
    """Encode each nested read over the finished tree, in the order of PF-bundle-12."""
    order = sorted(
        (node.depth, key, node) for key, node in bundle.tree.items() if node.read
    )
    records: list[list[object]] = []
    for depth, key, node in order:
        read = node.read
        assert read is not None
        content = read.content
        reporting = _last_declaring(content.wire, {}, BUNDLE_PROFILE)
        if reporting is not None:
            content = replace(
                content,
                findings=content.findings
                + tuple(bundle.findings(read.terms, reporting)),
            )
        file = file_result(content, read.data, read.capacity)
        result = _encode_admitted_result(
            declaration, read.capacity, bundle.admitted[key].verifier, file
        )
        records.append([list(node.name), depth, result])
    return records


def _read(
    data: bytes,
    capacity: ContentCapacity,
    declaration: ReadDeclaration | None,
    deliver: bool,
    *,
    holds_reference_encoder: bool,
    budget: WorkBudget | None,
    sealing_input: SealingInput | None,
    arrival: ArrivalCollector | None,
) -> tuple[list[object], list[list[object]]] | BudgetRefusal | Cancelled:
    if declaration is None:
        declaration = ReadDeclaration()
    try:
        if any(profile == BUNDLE_PROFILE for profile, _ in declaration.profiles):
            # Each nested read takes the offered key lists again (PF-bundle section 4).
            declaration = replace(
                declaration,
                trusted_keys=tuple(declaration.trusted_keys),
                held_keys=tuple(declaration.held_keys),
            )
        admitted = _admit_declaration(
            declaration,
            capacity,
            holds_reference_encoder=holds_reference_encoder,
            budget=budget,
            sealing_input=sealing_input,
        )
        read = _fold_content(data, admitted, admitted.wire(data), arrival)
        bundle = None
        if admitted.checks_run(BUNDLE_PROFILE):
            bundle = read_tree(
                read,
                admitted,
                Offered(
                    tuple(declaration.trusted_keys),
                    tuple(declaration.held_keys),
                    sealing_input,
                ),
            )
        if bundle is not None:
            read = replace(
                read,
                findings=read.findings
                + tuple(bundle.findings(bundle.outer, bundle.reporting)),
            )
        file = (
            first_generation_result(data)
            if read.wire.opening.decision == "first_generation"
            else file_result(read, data, capacity)
        )
        result = _encode_admitted_result(declaration, capacity, admitted.verifier, file)
        nested = (
            []
            if bundle is None or not deliver
            else _nested_results(declaration, bundle)
        )
        admitted.budget.boundary()
        return result, nested
    except BudgetExhausted as exhausted:
        return exhausted.refusal
    except ReadCancelled as stop:
        return Cancelled(stop.nested)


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
    fails or the caller's signal is observed. A read that declares PF-bundle also
    reads the nested files of the file, and a stop in one of those reads is the stop
    of the whole read. Raise `UnsupportedReadCapability` for a profile declaration
    outside PF-bundle checks 1 to 5, PF-stream checks 1 and 2, PF-files checks 1 to 11
    and PF-rollset checks 1 to 6.
    Raise `UnsupportedReadCapability` for the access `sparse` and `ValueError` for a
    first-generation file, as `read_content` and `file_result` do. A `declaration` of
    `None` is the default `ReadDeclaration`.
    """
    outcome = _read(
        data,
        capacity,
        declaration,
        False,
        holds_reference_encoder=holds_reference_encoder,
        budget=budget,
        sealing_input=sealing_input,
        arrival=arrival,
    )
    return outcome if isinstance(outcome, BudgetRefusal | Cancelled) else outcome[0]


def read_nested_results(
    data: bytes,
    capacity: ContentCapacity,
    declaration: ReadDeclaration | None = None,
    *,
    holds_reference_encoder: bool = False,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
) -> tuple[list[object], list[list[object]]] | BudgetRefusal | Cancelled:
    """Read `data` as `read_result` does and deliver the list `nested_results`.

    Return the `read_result` and the records `[name, depth, read_result]` of the
    nested files that the read made, by ascending depth and, within a depth, by
    ascending `E(name)` (PF-bundle-12). The list is empty when no nested file is
    read. Raise `ValueError` when a nested file is of the first generation, whose
    legacy result is not built here.
    """
    return _read(
        data,
        capacity,
        declaration,
        True,
        holds_reference_encoder=holds_reference_encoder,
        budget=budget,
        sealing_input=sealing_input,
        arrival=None,
    )


__all__ = [
    "FIRST_AND_SECOND",
    "SECOND_ONLY",
    "ReadDeclaration",
    "encode_read_result",
    "read_nested_results",
    "read_result",
]
