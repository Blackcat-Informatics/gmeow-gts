# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The nested reads of PF-bundle (PF-bundle section 4) and the findings they decide.

The tree of nested files is read breadth first: by ascending depth and, within a
depth, by ascending `E(name)` of the blob name, each distinct blob once, under the
allowance that the outer read and all its nested reads share. Nested reads do not
recurse. The result of a nested read is separate from the outer result, which carries
only the findings that the tree decides.
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace

from ._bundle_profile import (
    BUNDLE_PROFILE,
    DEPTH,
    Node,
    Read,
    Term,
    Tree,
    encoded,
    failures,
    terms,
)
from .access import Access
from .blobs import BlobName
from .budget import BudgetExhausted, NestedStop, ReadCancelled
from .content import (
    ContentCapacity,
    ContentFinding,
    ContentRead,
    ReadUsage,
    SealingInput,
    _admit_read,
    _AdmittedRead,
    _fold_content,
    _last_declaring,
)
from .findings import FINDING_CODES
from .signatures import HeldKey
from .typed_file import FileResult, file_result

# The finding codes that make a nested read fail the condition of check 4.
_NOT_A_FILE = tuple(
    FINDING_CODES[code] for code in ("torn_tail", "undelimitable_input", "read_failed")
)


@dataclass(frozen=True, slots=True)
class Offered:
    """The inputs of the outer read that each nested read takes again (section 4)."""

    trusted_keys: tuple[bytes, ...] = ()
    held_keys: tuple[HeldKey, ...] = ()
    sealing_input: SealingInput | None = None


@dataclass(slots=True)
class _Allowance:
    """The seven values that the outer read and all its nested reads share."""

    items: int
    decoded_bytes: int
    rebuilt_bytes: int
    formed_bytes: int
    labelled_bytes: int
    labelling_units: int
    cryptographic_units: int

    @classmethod
    def of(cls, capacity: ContentCapacity, credits: tuple[int, int]) -> "_Allowance":
        """Start from the read's capacity and the two credits of its work budget."""
        return cls(
            capacity.items_per_read,
            capacity.decoded_bytes_per_read,
            capacity.rebuilt_bytes_per_read,
            capacity.formed_bytes_per_read,
            capacity.labelled_bytes_per_read,
            *credits,
        )

    def spend(self, usage: ReadUsage) -> None:
        self.items = max(0, self.items - usage.items)
        self.decoded_bytes = max(0, self.decoded_bytes - usage.decoded_bytes)
        self.rebuilt_bytes = max(0, self.rebuilt_bytes - usage.rebuilt_bytes)
        self.formed_bytes = max(0, self.formed_bytes - usage.formed_bytes)
        self.labelled_bytes = max(0, self.labelled_bytes - usage.labelled_bytes)
        self.labelling_units = max(0, self.labelling_units - usage.labelling_units)
        self.cryptographic_units = max(
            0, self.cryptographic_units - usage.cryptographic_units
        )

    def capacity(self, outer: ContentCapacity) -> ContentCapacity:
        """Return the capacity of a nested read (PF-bundle-14)."""
        return replace(
            outer,
            items_per_read=self.items,
            decoded_bytes_per_read=self.decoded_bytes,
            rebuilt_bytes_per_read=self.rebuilt_bytes,
            formed_bytes_per_read=self.formed_bytes,
            labelled_bytes_per_read=self.labelled_bytes,
            labelling_units=self.labelling_units,
            cryptographic_units=self.cryptographic_units,
            access=Access.WHOLE,
        )


def _judge(file: FileResult | None) -> tuple[bool, bool]:
    """Return whether a read fails the condition of check 4 and is limited."""
    if file is None:
        return True, False
    capacity = FINDING_CODES["exceeds_capacity"]
    codes = [finding.code for finding in file.findings]
    not_a_file = not file.segments or any(code in _NOT_A_FILE for code in codes)
    for segment in file.segments:
        not_a_file |= segment.result.header_identifier is None
        codes.extend(finding.code for finding in segment.findings)
        for frame in segment.frames:
            codes.extend(finding.code for finding in frame.findings)
    return not_a_file, capacity in codes


@dataclass(slots=True)
class Bundle:
    """The finished tree of an outer read and the terms of the outer fold."""

    tree: Tree
    outer: list[Term]
    reporting: int
    checks: int
    # The admission of each nested read, by `E(name)`, for the encoding of its result.
    admitted: dict[bytes, _AdmittedRead]

    def findings(self, found: list[Term], reporting: int) -> list[ContentFinding]:
        """Return one finding in segment `reporting` for each failing check."""
        return [
            ContentFinding(
                reporting,
                None,
                "profile_violation",
                count=count,
                subject=(4, BUNDLE_PROFILE, check),
            )
            for check, count in failures(found, self.tree, self.checks).items()
        ]


def _enqueue(
    found: Iterable[Term], tree: Tree, level: dict[bytes, tuple[BlobName, Term | None]]
) -> list[bytes]:
    """Add the nested files of `found` to `level` and return their keys."""
    children = []
    for term in found:
        if term.name is None:
            continue
        key = encoded(term.name)
        children.append(key)
        if key in tree:
            continue
        held = level.setdefault(key, (term.name, None))[1]
        if held is None and term.kind == "readable":
            level[key] = (term.name, term)
    return children


def _nested(
    key: bytes,
    name: BlobName,
    term: Term,
    outer: _AdmittedRead,
    offered: Offered,
    allowance: _Allowance,
    tree: Tree,
    level: dict[bytes, tuple[BlobName, Term | None]],
    bundle: Bundle,
) -> Read:
    """Read the nested file `name` under what remains of the shared allowance."""
    assert term.source is not None
    data = term.source()
    capacity = allowance.capacity(outer.capacity)
    admitted = _admit_read(
        capacity,
        trusted_keys=offered.trusted_keys,
        held_keys=offered.held_keys,
        budget=outer.budget.child(
            capacity.labelling_units, capacity.cryptographic_units
        ),
        sealing_input=offered.sealing_input,
        first_and_second=outer.first_and_second,
        holds_reference_encoder=outer.holds_reference_encoder,
        registry_version=outer.registry_version,
        profiles=outer.profiles,
        marks=outer.marks,
    )
    content = _fold_content(data, admitted, admitted.wire(data))
    outer.budget.boundary()
    assert content.usage is not None
    allowance.spend(content.usage)
    first_generation = content.wire.opening.decision == "first_generation"
    file = None if first_generation else file_result(content, data, capacity)
    not_a_file, limited = _judge(file)
    read = Read(data, capacity, content, not_a_file, limited)
    bundle.admitted[key] = admitted
    if (
        content.fold is not None
        and _last_declaring(content.wire, {}, BUNDLE_PROFILE) is not None
    ):
        read.terms = terms(content.fold)
        if not not_a_file:
            read.children = _enqueue(read.terms, tree, level)
    return read


def read_tree(
    read: ContentRead, admitted: _AdmittedRead, offered: Offered
) -> Bundle | None:
    """Read the nested files of the outer `read` and return the finished tree.

    Return `None` when the read has no reporting segment or no fold: the checks of
    the profile do not run. Raise `BudgetExhausted` or `ReadCancelled` where a nested
    read's debit fails or the caller's signal is observed (PF-bundle section 4).
    """
    reporting = _last_declaring(read.wire, {}, BUNDLE_PROFILE)
    if reporting is None or read.fold is None or read.usage is None:
        return None
    checks = admitted.checks_run(BUNDLE_PROFILE)
    found = terms(read.fold)
    tree: Tree = {}
    bundle = Bundle(tree, found, reporting, checks, {})
    allowance = _Allowance.of(admitted.capacity, admitted.budget.credits)
    allowance.spend(read.usage)
    level: dict[bytes, tuple[BlobName, Term | None]] = {}
    _enqueue(found, tree, level)
    for depth in range(1, DEPTH + 1):
        following: dict[bytes, tuple[BlobName, Term | None]] = {}
        for key in sorted(level):
            if key in tree:
                continue
            name, term = level[key]
            try:
                nested = (
                    None
                    if term is None
                    else _nested(
                        key,
                        name,
                        term,
                        admitted,
                        offered,
                        allowance,
                        tree,
                        following,
                        bundle,
                    )
                )
            except BudgetExhausted as stop:
                # A stop in a nested read names that read, outside `read_stopped`.
                refusal = replace(
                    stop.refusal, nested=NestedStop(name, depth, stop.refusal.stage)
                )
                raise BudgetExhausted(refusal) from stop
            except ReadCancelled as stop:
                # Every observation point of this engine is an untagged boundary.
                raise ReadCancelled(NestedStop(name, depth, None)) from stop
            tree[key] = Node(depth, name, nested)
        level = following
    for key, (name, _) in level.items():
        tree.setdefault(key, Node(DEPTH + 1, name))
    return bundle
