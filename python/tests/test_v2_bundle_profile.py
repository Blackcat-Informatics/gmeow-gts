# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-bundle: nested reads share the caller's credits and a stop in one names it."""

from __future__ import annotations

from pathlib import Path

import cbor2

from gts.v2.budget import UINT_MAX, BudgetRefusal, NestedStop, WorkBudget
from gts.v2.content import ContentCapacity
from gts.v2.read_result import ReadDeclaration, read_nested_results

_VECTORS = Path(__file__).resolve().parents[2] / "vectors/v2/PF-bundle"

# The first nested file of `bundle-read-order`, which the outer read reaches after
# 1230 labelling units (the vector's first nested capacity).
_FIRST = (
    1,
    bytes.fromhex("3cb9563e28196414470239750fd8885940d4af16fa4186ee2a7b0c5bc1240f82"),
)
_OUTER_LABELLING = 1230


def test_a_nested_read_draws_on_the_callers_credit_and_its_stop_names_it() -> None:
    data = (_VECTORS / "bundle-read-order.bin").read_bytes()
    outcome = read_nested_results(
        data,
        ContentCapacity(),
        ReadDeclaration(profiles=((4, 5),)),
        budget=WorkBudget(_OUTER_LABELLING, UINT_MAX),
    )

    # The outer read spends the whole credit, so the first nested read stops at its
    # own-fold labelling debit (stage 3), not on the declared capacity's credit.
    assert isinstance(outcome, BudgetRefusal)
    assert cbor2.loads(outcome.encode()) == [1, 0, 3]
    assert outcome.nested == NestedStop(_FIRST, 1, 3)
