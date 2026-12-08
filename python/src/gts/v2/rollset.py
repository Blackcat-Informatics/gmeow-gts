# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The holder procedure of PF-rollset section 4: member agreement.

No reader runs this procedure and it adds no finding. A holder reads a catalogue that
passes the six checks, takes its entries, and judges each member file against its
entry.
"""

from dataclasses import dataclass

from blake3 import blake3

from ._rollset_profile import ROLLSET_CHECKS, _Catalogue, violations
from .content import ContentCapacity, ContentRead, _read_content_raising

_BLAKE3_256 = 1
_UINT, _OCTETS = 2, 5


@dataclass(frozen=True, slots=True)
class Entry:
    """One entry of a catalogue: the identities that bind a member."""

    ordinal: int
    binds: str
    head: bytes
    file_digest: bytes
    content_digest: bytes | None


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
        ordinal, head = (
            graph.one(member, "ordinal", _UINT),
            graph.one(member, "head", _OCTETS),
        )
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


def _identities(
    member: bytes, capacity: ContentCapacity, registry_version: int
) -> tuple[bytes, bytes | None, bytes]:
    """Return the file digest, the content digest and the head of the last segment."""
    read = _read_content_raising(
        member, capacity, first_and_second=False, registry_version=registry_version
    )
    opener = read.wire.segments[0].opener.value if read.wire.segments else None
    header = getattr(opener, "header", None)
    if header is None or header.hash_algorithm != _BLAKE3_256:
        raise ValueError("the member has no segment of a supported hash algorithm")
    head = read.wire.segments[-1].head
    assert head is not None
    digest = None if read.fold is None else read.fold.content_digest
    return blake3(member).digest(), digest, head


def member_outcome(
    entry: Entry,
    member: bytes | None,
    capacity: ContentCapacity,
    *,
    registry_version: int = 2,
) -> str:
    """Return `complete`, `missing`, `replaced` or `rewritten` for one entry.

    `member` is the whole bytes of the file that stands for the entry, or `None` when
    no file stands for it. An entry that binds `content` and whose member keeps the
    content digest but not the whole bytes is `rewritten`; an entry that binds `head`
    or `bytes` is never `rewritten`.
    """
    if member is None:
        return "missing"
    file_digest, content_digest, head = _identities(member, capacity, registry_version)
    bound = {
        "content": content_digest == entry.content_digest,
        "head": head == entry.head,
        "bytes": file_digest == entry.file_digest,
    }[entry.binds]
    if not bound:
        return "replaced"
    if entry.binds == "content" and file_digest != entry.file_digest:
        return "rewritten"
    return "complete"
