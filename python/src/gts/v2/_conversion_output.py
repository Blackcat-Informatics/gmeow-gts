# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Prepare the canonical candidate for the independent P9 result read."""

from collections.abc import Callable
from dataclasses import dataclass

from ._content import UINT_MAX
from .budget import (
    CONVERTER_COMPACTION,
    CONVERTER_LABELLING,
    WorkBudget,
)
from .canonical_graph import dictionary_terms
from .compaction import CompactionSource, FileEnd, ReadCoverage, Stopped, compact
from .conversion_fold import ConversionStop, FoldedSource, fold_source
from .conversion_source import SourceCapacity
from .dictionary import Triple
from .fold_labelling import FoldLabellingBudget, FoldLabellingRefused


@dataclass(frozen=True, slots=True)
class ConversionCapacity(SourceCapacity):
    labelled_lines: int = 1 << 26
    labelled_bytes_per_read: int = 1 << 37
    rebuilt_bytes_per_read: int = 1 << 37
    formed_bytes_per_read: int = 1 << 37
    labelling_units: int = UINT_MAX
    cryptographic_units: int = UINT_MAX

    def __post_init__(self) -> None:
        SourceCapacity.__post_init__(self)
        for limit in (
            self.labelled_lines,
            self.labelled_bytes_per_read,
            self.rebuilt_bytes_per_read,
            self.formed_bytes_per_read,
            self.labelling_units,
            self.cryptographic_units,
        ):
            if type(limit) is not int or not 0 <= limit <= UINT_MAX:
                raise ValueError("conversion capacity limits must be uint64 values")


_DEFAULT_CAPACITY = ConversionCapacity()

# Every L1 run of the converter outside compaction debits at tag 7 (P9 6).
_CONVERTER_RELABEL = dict.fromkeys((3, 4, 6), CONVERTER_LABELLING)


def conversion_budget(
    capacity: ConversionCapacity, cancelled: Callable[[], bool] | None = None
) -> WorkBudget:
    """Return the work budget of one conversion: the credits of its capacity."""
    return WorkBudget(
        capacity.labelling_units,
        capacity.cryptographic_units,
        cancelled=cancelled,
        relabel=_CONVERTER_RELABEL,
    )


@dataclass(frozen=True, slots=True)
class ConversionCandidate:
    file: bytes
    expected_digest: bytes
    source: FoldedSource


def _canonical_folded_size(source: FoldedSource) -> int:
    """Count P3 folded-frame contributions before assigning dictionary IDs."""
    reachable = dictionary_terms(
        source.terms,
        source.lines.lines,
        source.records,
        (ref for ref, _ in source.values),
    )
    nested = sum(
        isinstance(term, Triple) and isinstance(reachable[term.object], Triple)
        for term in reachable.values()
    )
    # P9's record terms have dictionary IDs. A held blob has one declaration,
    # and each typed value appears once in the canonical term dictionary.
    return (
        len(source.lines.lines)
        + len(source.records.bindings)
        + len(source.records.suppression)
        + len(source.blobs.entries)
        + len(source.values)
        + nested
    )


def prepare_conversion(
    read: Callable[[], bytes],
    capacity: ConversionCapacity = _DEFAULT_CAPACITY,
    budget: WorkBudget | None = None,
) -> ConversionCandidate | ConversionStop:
    """Read, label and compact a legacy file for P9 result verification.

    The labelling of step 2 debits tag 7 and the labelling of the compaction of step
    3 debits tag 8, both against the labelling credit of ``budget``. A debit that
    the credit cannot cover raises ``BudgetExhausted``.
    """
    source = fold_source(read, capacity)
    if isinstance(source, ConversionStop):
        return source
    if budget is None:
        budget = conversion_budget(capacity)
    labeller = FoldLabellingBudget(
        labelled_lines=capacity.labelled_lines,
        labelled_bytes_per_read=capacity.labelled_bytes_per_read,
        budget=budget,
    )
    try:
        labelled = labeller.label_fold(
            source.terms,
            source.lines,
            source.records,
            source.blobs,
            source.values,
            folded_size=_canonical_folded_size(source),
            stage=CONVERTER_LABELLING,
        )
    except FoldLabellingRefused:
        return ConversionStop("source_exceeds_capacity", 0)
    # Compaction takes the labelling of step 2 as its own run of P7 4.3 step 1: the
    # cached run is debited again, at tag 8, before compaction starts.
    budget.labelling(CONVERTER_COMPACTION).replay(labelled.debits)
    outcome = compact(
        CompactionSource(
            terms=source.terms,
            lines=source.lines,
            records=source.records,
            values=source.values,
            blobs=source.blobs,
            declarations=source.declarations,
            rebuilds={},
            coverage=ReadCoverage(FileEnd.NO_COMMIT, 0),
            content_digest=labelled.content_digest,
            blank_positions=labelled.blank_positions,
        ),
    ).outcome
    if isinstance(outcome, Stopped):
        if outcome.code == "labelling_refused":
            return ConversionStop("source_exceeds_capacity", 0)
        return ConversionStop("content_mismatch", 0)
    assert labelled.content_digest is not None
    return ConversionCandidate(outcome.file, labelled.content_digest, source)
