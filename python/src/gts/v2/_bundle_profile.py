# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-bundle checks 1 to 5 over the nested-file terms of the fold of the whole file.

Checks 1 to 3 judge a term by the facts of the fold. Checks 4 and 5 judge it by the
tree of nested reads (PF-bundle sections 4 and 6), which `nested` builds.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import cbor2

from .blobs import BlobName
from .dictionary import Blank, Iri
from .records import BlobReference
from .rows import QuadRow

if TYPE_CHECKING:
    from .blobs import BlobDeclaration
    from .content import ContentCapacity, ContentFold, ContentRead

BUNDLE_PROFILE = 4
BUNDLE_CHECKS = 5

# The depth `Dmax` and the size `Smax` (section 3).
DEPTH = 4
SIZE = 1 << 32

_NESTED_FILE = "https://w3id.org/gts/pf/bundle#NestedFile"
_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def encoded(name: BlobName) -> bytes:
    """Return `E(name)`, by which the nested reads of one depth are ordered."""
    return cbor2.dumps(name)


@dataclass(frozen=True, slots=True)
class Term:
    """What the fold says of one nested-file term before any nested read.

    `kind` is `binding` (check 1 fails), `size` (check 2), `unavailable` (check 3),
    `unchecked` (no verified declaration and one refused or not run: judged by checks
    1 and 2 only, PF-bundle-15) or `readable` (the bytes of `name` are rebuilt).
    """

    kind: str
    name: BlobName | None = None
    source: Callable[[], bytes] | None = None


def _verified_source(declaration: BlobDeclaration) -> Callable[[], bytes]:
    """Return the source of a verified declaration, which holds its bytes."""

    def source() -> bytes:
        data = declaration.bytes()
        if data is None:
            raise ValueError(
                f"verified nested file {declaration.name!r} holds no bytes"
            )
        return data

    return source


def terms(fold: ContentFold) -> list[Term]:
    """Return the nested-file terms of `fold`, each judged by checks 1 to 3."""
    pool = fold.terms
    kind, nested = pool.lookup(Iri(_TYPE)), pool.lookup(Iri(_NESTED_FILE))
    if kind is None or nested is None:
        return []
    visible = fold.visible_dataset
    nodes = sorted(
        {
            row.subject
            for row in visible.lines
            if isinstance(row, QuadRow)
            and row.graph is None
            and row.predicate == kind
            and row.object == nested
            and isinstance(pool.term(row.subject), Iri | Blank)
        }
    )
    bound = defaultdict(list)
    for binding in visible.bindings:
        if isinstance(binding.term, int):
            bound[binding.term].append(binding.referent)
    entries = {entry.name: entry for entry in fold.blobs.entries}
    verified: dict[BlobName, BlobDeclaration] = {}
    for declaration in fold.blob_declarations:
        if declaration.state == "complete":
            verified.setdefault(declaration.name, declaration)
    found = []
    for node in nodes:
        referents = bound[node]
        if len(referents) != 1 or not isinstance(referents[0], BlobReference):
            found.append(Term("binding"))
            continue
        name = (referents[0].algorithm, referents[0].digest)
        entry = entries.get(name)
        if entry is not None and entry.length > SIZE:
            found.append(Term("size", name))
        elif entry is None or not entry.present or entry.state == "incomplete":
            found.append(Term("unavailable", name))
        elif entry.state == "unchecked":
            found.append(Term("unchecked", name))
        else:
            found.append(Term("readable", name, _verified_source(verified[name])))
    return found


@dataclass(slots=True)
class Read:
    """What the nested read of one file gives the checks of the files above it."""

    data: bytes
    capacity: ContentCapacity
    content: ContentRead
    # The read fails the condition of check 4.
    not_a_file: bool
    # The result holds a finding `exceeds_capacity`.
    limited: bool
    # The nested-file terms of the file, none unless it declares PF-bundle.
    terms: list[Term] = field(default_factory=list)
    # The nested files of the file by `E(name)`; none when it fails check 4's
    # condition or declares no PF-bundle.
    children: list[bytes] = field(default_factory=list)


@dataclass(slots=True)
class Node:
    """One nested file of the tree: its depth and, when it is read, its read."""

    depth: int
    name: BlobName
    read: Read | None = None


type Tree = dict[bytes, Node]


def _below(tree: Tree, key: bytes, holds: Callable[[Node], bool]) -> bool:
    """Whether the file `key` or the tree below it holds a node that `holds`."""
    seen: set[bytes] = set()
    pending = [key]
    while pending:
        current = pending.pop()
        node = tree.get(current)
        if current in seen or node is None:
            continue
        seen.add(current)
        if holds(node):
            return True
        if node.read is not None:
            pending.extend(node.read.children)
    return False


def _first_failure(term: Term, tree: Tree) -> int | None:
    """Return the first of the checks 1 to 5 that `term` fails, given the tree."""
    if term.kind == "binding":
        return 1
    if term.kind == "size":
        return 2
    if term.kind == "unavailable":
        return 3
    if term.kind == "unchecked":
        return None
    assert term.name is not None
    key = encoded(term.name)
    node = tree.get(key)
    if node is None:
        # The file stands below one that fails check 4, whose nested files are not
        # enqueued: the tree holds nothing to judge.
        return None
    if node.read is None:
        if node.depth > DEPTH:
            return 5
        raise ValueError("a readable nested file within the depth bound was not read")
    # Capacity-limited reads hold back checks 4 and 5 (PF-bundle-15).
    if _below(tree, key, lambda n: n.read is not None and n.read.limited):
        return None
    if node.read.not_a_file:
        return 4
    return 5 if _below(tree, key, lambda n: n.depth > DEPTH) else None


def failures(found: list[Term], tree: Tree, checks: int) -> dict[int, int]:
    """Return, by check, the number of terms for which it is the first to fail."""
    count: dict[int, int] = {}
    for term in found:
        check = _first_failure(term, tree)
        if check is not None and check <= checks:
            count[check] = count.get(check, 0) + 1
    return dict(sorted(count.items()))
