# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The holder procedure of PF-rollset section 4: member agreement.

No reader runs this procedure and it adds no finding. A holder reads a catalogue that
passes the six checks, takes its entries and the digest algorithm of its first segment,
and judges each member file against its entry.
"""

from dataclasses import dataclass
from typing import Literal

from blake3 import blake3

from ._rollset_profile import ROLLSET_CHECKS, _Catalogue, violations
from .access import Access
from .budget import BudgetExhausted, ReadCancelled, WorkBudget
from .content import ContentCapacity, ContentRead, _read_content_raising

_BLAKE3_256 = 1
_UINT, _OCTETS = 2, 5

type Outcome = Literal["complete", "missing", "replaced", "rewritten"]


@dataclass(frozen=True, slots=True)
class Entry:
    """One entry of a catalogue: the identities that bind a member."""

    ordinal: int
    binds: str
    head: bytes
    file_digest: bytes
    content_digest: bytes | None


@dataclass(frozen=True, slots=True)
class NoOutcome:
    """A read that ended for the holder's own resources: it judges no file.

    The holder reads the file again with more resources. `reason` is `budget` or
    `cancelled` (P7 2.2), `capacity` when a count of the capacity refused or held a
    part of the read, and `content_digest_absent` when an entry that binds `content`
    meets a fold whose content digest is `absent`.
    """

    reason: Literal["budget", "cancelled", "capacity", "content_digest_absent"]


def entries(read: ContentRead) -> tuple[Entry, ...]:
    """Return the entries of a catalogue in the order of their ordinals.

    Raise `ValueError` when the read holds no fold, or the catalogue does not pass
    checks `1` to `6`: a holder takes entries only from a catalogue that is well formed.
    """
    fold = read.fold
    if fold is None:
        raise ValueError("the catalogue was not folded")
    if any(True for _ in violations(fold, ROLLSET_CHECKS)):
        raise ValueError("the catalogue does not pass the checks of PF-rollset")
    graph = _Catalogue(fold)
    found = []
    for member in graph.nodes_of("Member"):
        ordinal = graph.one(member, "ordinal", _UINT)
        head = graph.one(member, "head", _OCTETS)
        file_digest = graph.one(member, "fileDigest", _OCTETS)
        binds = graph.binds(member)
        assert isinstance(ordinal, int) and binds is not None
        assert isinstance(head, bytes) and isinstance(file_digest, bytes)
        content = graph.one(member, "contentDigest", _OCTETS)
        found.append(
            Entry(
                ordinal,
                binds,
                head,
                file_digest,
                content if isinstance(content, bytes) else None,
            )
        )
    return tuple(sorted(found, key=lambda entry: entry.ordinal))


def catalogue_algorithm(read: ContentRead) -> int:
    """Return the `hash_algorithm` of the header of the catalogue's first segment.

    Every digest of an entry is made with it (PF-rollset 2). Raise `ValueError` when
    the catalogue has no readable first header.
    """
    header = _algorithm_of(read, 0)
    if header is None:
        raise ValueError("the catalogue has no readable first segment header")
    return header


def _algorithm_of(read: ContentRead, ordinal: int) -> int | None:
    opener = read.wire.segments[ordinal].opener.value
    found = getattr(opener, "header", None)
    return None if found is None else found.hash_algorithm


# The refusals of the labelling that a count of the capacity decides: `labelled_lines`
# gives `refusal_size` and `labelled_bytes_per_read` gives `refusal_weight` (P2-97).
_CAPACITY_REFUSALS = frozenset(("refusal_size", "refusal_weight"))


def _capacity_held(read: ContentRead) -> bool:
    """Whether a count of the capacity refused or held a part of the read.

    The nesting limit of P1 6.3a is fixed and no resource lifts it, so it is not one.
    """
    return any(
        (finding.code == "exceeds_capacity" and finding.reason != "nesting_depth")
        or (
            finding.code == "labelling_refused" and finding.reason in _CAPACITY_REFUSALS
        )
        for finding in read.findings
    )


# The refusals of the labelling that the format itself makes, whatever the capacity.
_FIXED_REFUSALS = frozenset(("refusal_width", "refusal_term_node", "refusal_limit"))


def _fixed_limit(read: ContentRead) -> bool:
    """Whether a limit that more resources never lift refused a part of the file.

    These are the nesting limit of P1 6.3a and the refusals of the labelling that
    depend on the content alone. Such a read judges the file (PF-rollset 4).
    """
    return any(
        (finding.code == "exceeds_capacity" and finding.reason == "nesting_depth")
        or (finding.code == "labelling_refused" and finding.reason in _FIXED_REFUSALS)
        for finding in read.findings
    )


def member_outcome(
    entry: Entry,
    member: bytes | None,
    capacity: ContentCapacity,
    *,
    hash_algorithm: int,
    registry_version: int = 2,
    budget: WorkBudget | None = None,
) -> Outcome | NoOutcome:
    """Return the outcome of one entry, or `NoOutcome` when the read gives none.

    `member` is the whole bytes of the file that stands for the entry, or `None` when
    no file stands for it. The file is read with the access `whole`, and every digest
    is made with `hash_algorithm`, that of the catalogue (PF-rollset 2 and 4). A file
    that is not a file of generation 2 with a segment, or whose segments declare
    another algorithm, has no bound identity and is `replaced`. An entry that binds
    `content` whose read has no content digest is `replaced` when a fixed limit
    refused a part of the file, and otherwise gives `NoOutcome`. An entry that binds
    `content` whose member keeps the content digest but not the whole bytes is
    `rewritten`; an entry that binds `head` or `bytes` is never `rewritten`.

    Raise `ValueError` when `capacity` is not the access `whole`, or `hash_algorithm`
    is not `blake3_256`, the only algorithm this engine implements.
    """
    if capacity.access is not Access.WHOLE:
        raise ValueError("a member is read with the access whole")
    if hash_algorithm != _BLAKE3_256:
        raise ValueError("only blake3_256 is implemented")
    if member is None:
        return "missing"
    try:
        read = _read_content_raising(
            member,
            capacity,
            first_and_second=False,
            registry_version=registry_version,
            budget=budget,
        )
    except BudgetExhausted:
        return NoOutcome("budget")
    except ReadCancelled:
        return NoOutcome("cancelled")
    if _capacity_held(read):
        return NoOutcome("capacity")
    segments = read.wire.segments
    algorithms = [_algorithm_of(read, ordinal) for ordinal in range(len(segments))]
    declared = {found for found in algorithms if found is not None}
    if declared != {hash_algorithm}:
        return "replaced"
    content = None if read.fold is None else read.fold.content_digest
    if entry.binds == "content" and content is None:
        # A part of the file that a fixed limit refuses is not the member: the member
        # had a content digest when it was catalogued.
        return "replaced" if _fixed_limit(read) else NoOutcome("content_digest_absent")
    file_digest = blake3(member).digest()
    head = segments[-1].head
    bound = {
        "content": content == entry.content_digest,
        "head": head == entry.head,
        "bytes": file_digest == entry.file_digest,
    }[entry.binds]
    if not bound:
        return "replaced"
    if entry.binds == "content" and file_digest != entry.file_digest:
        return "rewritten"
    return "complete"
