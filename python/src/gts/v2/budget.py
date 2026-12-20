# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The complete work budget of a generation 2 read: two credits, typed stops.

A read holds one remaining value for each of two credits. Every metered operation
is debited before it starts. A debit that its credit cannot cover stops the read
with ``BudgetExhausted``; a caller signal observed at an observation point stops
it with ``ReadCancelled``. Neither is a result of the read and neither can be
mistaken for a success or a partial success.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import NamedTuple

import cbor2

UINT_MAX = (1 << 64) - 1

LABELLING = 0
CRYPTOGRAPHIC = 1
RESOURCES = {LABELLING: "labelling", CRYPTOGRAPHIC: "cryptographic"}

SEALED_KEY_RESOLUTION = 1
SEALED_OPENING = 2
OWN_FOLD_LABELLING = 3
FOLD_LABELLING = 4
SIGNATURE_VERIFICATION = 5
CANONICAL_CHECK = 6
CONVERTER_LABELLING = 7
CONVERTER_COMPACTION = 8
KEY_INPUT_VALIDATION = 9

# The cryptographic constants: `base + per_block * ceil(n / 8)`, by tag and suite.
MLDSA65_ED25519 = 2
SIGNATURE_CHARGES = {MLDSA65_ED25519: 64}
KEY_IDENTIFIER_CHARGES = {MLDSA65_ED25519: 64}
# `(base, per_block)` of the sealed suites (P7 table): the unwrap of one recipient
# entry (tag 1, `hpke_base_xwing`, `n` the length of `wrapped`), the opening of one
# sealed frame (tag 2, `aes256_gcm_siv`, `n` the length of `C`), and the derivation of
# one caller recipient public key (tag 9, `hpke_base_xwing`, `n` the seed length).
UNWRAP_CHARGE = (32, 1)
OPENING_CHARGE = (8, 1)
RECIPIENT_KEY_CHARGE = (64, 1)


def blocks(length: int) -> int:
    """Return `ceil(length / 8)`."""
    return (length + 7) // 8


def primitive_charge(constant: tuple[int, int], length: int) -> int:
    """Return `base + per_block * ceil(n / 8)` for the constant of one row of P7."""
    base, per_block = constant
    return base + per_block * blocks(length)


def rounds(items: int) -> int:
    """Return `R(k)`: `ceil(log2 k)` for `k >= 2` and `0` below."""
    return (items - 1).bit_length() if items >= 2 else 0


def sort_charge(sizes: Iterable[int]) -> int:
    """Charge one merge sort of items of the given logical sizes (L1 8.6)."""
    count = 0
    total = 0
    for size in sizes:
        count += 1
        total += 1 + blocks(size)
    return rounds(count) * total


@dataclass(frozen=True, slots=True)
class NestedStop:
    """The PF-bundle diagnostic of a stop in a nested read, outside `read_stopped`.

    `name` is the qualified blob name of the nested file, `depth` its assigned
    depth, and `stage` the P7 stage tag: present for a debit, absent at an
    untagged boundary.
    """

    name: tuple[int, bytes]
    depth: int
    stage: int | None


@dataclass(frozen=True, slots=True)
class BudgetRefusal:
    """The refusal `budget` of P7: the resource of the credit and the stage tag.

    `nested` names the nested read that stopped (PF-bundle section 4); it is no part
    of the encoded `read_stopped`.
    """

    resource: int
    stage: int
    nested: NestedStop | None = field(default=None, compare=False)

    def encode(self) -> bytes:
        """Return the deterministic encoding of the `read_stopped` variant `1`."""
        return cbor2.dumps([1, self.resource, self.stage], canonical=True)


CANCELLED_ENCODING = cbor2.dumps([2], canonical=True)


@dataclass(frozen=True, slots=True)
class Cancelled:
    """The typed result `cancelled` of P7: the read stopped on the caller's signal.

    `nested` names the nested read that observed the signal (PF-bundle section 4);
    it is no part of the encoded `read_stopped`.
    """

    nested: NestedStop | None = field(default=None, compare=False)

    def encode(self) -> bytes:
        return CANCELLED_ENCODING


class BudgetExhausted(Exception):
    """A debit that its credit cannot cover stopped the read."""

    def __init__(self, refusal: BudgetRefusal) -> None:
        self.refusal = refusal
        super().__init__(
            f"work budget exhausted: {RESOURCES[refusal.resource]} credit"
            f" at stage {refusal.stage}"
        )


class ReadCancelled(Exception):
    """The caller's signal was observed at an observation point."""

    def __init__(self, nested: NestedStop | None = None) -> None:
        self.nested = nested
        super().__init__("read cancelled")

    def encode(self) -> bytes:
        """Return the deterministic encoding of the `read_stopped` variant `2`."""
        return CANCELLED_ENCODING


class Debit(NamedTuple):
    resource: int
    stage: int
    item: str
    units: int


class WorkBudget:
    """The two credits of one read and the debits made against them.

    ``cancelled`` is the caller's signal: it is observed immediately before every
    debit and at every stage boundary. ``relabel`` maps the stage tag of a
    labelling run to the tag that the debit carries (the converter of P9 debits its
    runs at tags 7 and 8). ``record`` keeps the positive charges in ``ledger`` for
    evaluating credit thresholds. The labelling meter retains zero debits for replay.
    """

    def __init__(
        self,
        labelling_units: int,
        cryptographic_units: int,
        *,
        cancelled: Callable[[], bool] | None = None,
        relabel: Mapping[int, int] | None = None,
        record: bool = False,
    ) -> None:
        for credit in (labelling_units, cryptographic_units):
            if type(credit) is not int or not 0 <= credit <= UINT_MAX:
                raise ValueError("a credit must be an unsigned 64-bit integer")
        self.credits = (labelling_units, cryptographic_units)
        self.remaining = [labelling_units, cryptographic_units]
        self._cancelled = cancelled
        self._relabel = dict(relabel or {})
        self.ledger: list[Debit] | None = [] if record else None

    def child(self, labelling_units: int, cryptographic_units: int) -> "WorkBudget":
        """Return a budget of these credits that observes the same signal."""
        return WorkBudget(
            labelling_units,
            cryptographic_units,
            cancelled=self._cancelled,
            relabel=self._relabel,
            record=self.ledger is not None,
        )

    def spent(self, resource: int) -> int:
        return self.credits[resource] - self.remaining[resource]

    def boundary(self) -> None:
        """Observe the caller's signal at a stage boundary."""
        if self._cancelled is not None and self._cancelled():
            raise ReadCancelled

    def debit(self, resource: int, stage: int, item: str, units: int) -> None:
        """Debit ``units`` of one credit before the operation that they measure."""
        self.boundary()
        stage = self._relabel.get(stage, stage) if resource == LABELLING else stage
        if units > self.remaining[resource]:
            raise BudgetExhausted(BudgetRefusal(resource, stage))
        self.remaining[resource] -= units
        if self.ledger is not None and units:
            self.ledger.append(Debit(resource, stage, item, units))

    def labelling(self, stage: int) -> "LabellingMeter":
        """Return the meter of one L1 run whose debits carry ``stage``."""
        return LabellingMeter(self, stage)


class LabellingMeter:
    """The debits of one L1 run, kept so that a cached run can be debited again."""

    def __init__(self, budget: WorkBudget, stage: int) -> None:
        self.budget = budget
        self.stage = stage
        self.entries: list[tuple[str, int]] = []

    def debit(self, item: str, units: int) -> None:
        self.budget.debit(LABELLING, self.stage, item, units)
        self.entries.append((item, units))

    def replay(self, entries: Iterable[tuple[str, int]]) -> None:
        """Debit the entries of an earlier run of the same input, in order."""
        for item, units in entries:
            self.debit(item, units)


class Recorder:
    """A meter that keeps its debits without any credit, to replay them later."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, int]] = []

    def debit(self, item: str, units: int) -> None:
        self.entries.append((item, units))


def first_refusal(
    ledger: Iterable[Debit], credits: tuple[int, int]
) -> BudgetRefusal | None:
    """Return the refusal that the debit order gives for ``credits``.

    This is the evaluation of P7's debit rule from the prefix sums of a complete
    ledger: the first debit whose running sum of its resource exceeds the credit.
    It runs no operation. A cancellation signal has no part in it.
    """
    sums = [0, 0]
    for debit in ledger:
        sums[debit.resource] += debit.units
        if sums[debit.resource] > credits[debit.resource]:
            return BudgetRefusal(debit.resource, debit.stage)
    return None
