# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-files checks 1 to 11 over the default graph of the visible dataset."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator
from typing import TYPE_CHECKING

from .dictionary import Blank, Iri, Term, TypedLiteral
from .records import BlobReference
from .rows import QuadRow
from .terms import TypedValue

if TYPE_CHECKING:
    from .content import ContentFold

FILES_PROFILE = 5
FILES_CHECKS = 11

_F = "https://w3id.org/gts/pf/files#"
_RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_XSD_STRING = "http://www.w3.org/2001/XMLSchema#string"
_UINT, _TIME, _OCTETS = 2, 4, 5

_KINDS = (
    "RegularFile",
    "Directory",
    "SymbolicLink",
    "HardLink",
    "Fifo",
    "CharacterDevice",
    "BlockDevice",
    "Socket",
)
_PERMISSIONS = (
    "OwnerRead",
    "OwnerWrite",
    "OwnerExecute",
    "GroupRead",
    "GroupWrite",
    "GroupExecute",
    "OtherRead",
    "OtherWrite",
    "OtherExecute",
    "SetUserId",
    "SetGroupId",
    "Sticky",
)
# Property name -> the range it allows (section 2.4).
_RANGES = {
    "path": "list",
    "kind": "kind",
    "permission": "permission",
    "modified": "time",
    "ownerId": "count",
    "groupId": "count",
    "ownerName": "name",
    "groupName": "name",
    "deviceMajor": "count",
    "deviceMinor": "count",
    "linkTarget": "name",
    "hardLinkOf": "node",
    "extendedAttribute": "node",
    "attributeName": "name",
    "attributeValue": "octets",
    "archiveRecord": "node",
    "recordKey": "key",
    "recordValue": "octets",
}
_ENTRY_PROPERTIES = frozenset(
    (
        "path",
        "kind",
        "permission",
        "modified",
        "ownerId",
        "groupId",
        "ownerName",
        "groupName",
        "extendedAttribute",
        "archiveRecord",
    )
)
_FUNCTIONAL = ("modified", "ownerId", "groupId", "ownerName", "groupName")
_EXACTLY_ONE = (
    "deviceMajor",
    "deviceMinor",
    "linkTarget",
    "hardLinkOf",
    "attributeName",
    "attributeValue",
    "recordKey",
    "recordValue",
)
_REQUIRED = {
    "CharacterDevice": ("deviceMajor", "deviceMinor"),
    "BlockDevice": ("deviceMajor", "deviceMinor"),
    "SymbolicLink": ("linkTarget",),
    "HardLink": ("hardLinkOf",),
}
_KIND_OF_PROPERTY = {
    "deviceMajor": ("CharacterDevice", "BlockDevice"),
    "deviceMinor": ("CharacterDevice", "BlockDevice"),
    "linkTarget": ("SymbolicLink",),
    "hardLinkOf": ("HardLink",),
}
_INVALID_COMPONENTS = (b"", b".", b"..")


class _Tree:
    """The default-graph statements, VALUES and bindings of a fold, read by term id."""

    def __init__(self, fold: ContentFold) -> None:
        self.pool = fold.terms
        self.values: dict[int, TypedValue] = dict(fold.values)
        self.out: defaultdict[int, defaultdict[int, list[int]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.into: Counter[int] = Counter()
        for row in fold.visible_dataset.lines:
            if isinstance(row, QuadRow) and row.graph is None:
                self.out[row.subject][row.predicate].append(row.object)
                self.into[row.object] += 1
        self.blob_bindings: Counter[int] = Counter()
        self.bindings: Counter[int] = Counter()
        for binding in fold.visible_dataset.bindings:
            if isinstance(binding.term, int):
                self.bindings[binding.term] += 1
                if isinstance(binding.referent, BlobReference):
                    self.blob_bindings[binding.term] += 1
        self.property_id = {name: self.iri(_F + name) for name in _RANGES}
        self.nil = self.iri(_RDF + "nil")
        self.first = self.iri(_RDF + "first")
        self.rest = self.iri(_RDF + "rest")
        self.kind_id = {name: self.iri(_F + name) for name in _KINDS}
        self.permission_ids = {
            id_
            for id_ in (self.iri(_F + name) for name in _PERMISSIONS)
            if id_ is not None
        }
        type_id, entry_id = self.iri(_RDF + "type"), self.iri(_F + "Entry")
        self.entries = sorted(
            node
            for node, predicates in self.out.items()
            if entry_id is not None
            and type_id is not None
            and entry_id in predicates[type_id]
            and isinstance(self.pool.term(node), Iri | Blank)
        )
        self.entry_set = frozenset(self.entries)

    def iri(self, text: str) -> int | None:
        return self.pool.lookup(Iri(text))

    def term(self, term_id: int) -> Term:
        return self.pool.term(term_id)

    def objects(self, node: int, name: str) -> list[int]:
        found = self.property_id[name]
        return [] if found is None else self.out[node][found]

    def value(self, term_id: int, kind: int) -> int | bytes | None:
        pair = self.values.get(term_id)
        if pair is None or pair.kind != kind or isinstance(pair.value, bool):
            return None
        value = pair.value
        return value if isinstance(value, int | bytes) else None

    def kind_name(self, node: int) -> str | None:
        """Return the kind of `node` if it has exactly one `f:kind` of the eight."""
        found = self.objects(node, "kind")
        if len(found) != 1:
            return None
        path = self.objects(node, "path")
        if path == [self.nil] and found[0] != self.kind_id["Directory"]:
            return None
        for name, id_ in self.kind_id.items():
            if id_ is not None and id_ == found[0]:
                return name
        return None

    def path(self, node: int) -> tuple[int, ...] | None:
        """Return the member term ids of the entry's well-formed path, else `None`."""
        found = self.objects(node, "path")
        return self.members(found[0]) if len(found) == 1 else None

    def members(self, head: int) -> tuple[int, ...] | None:
        """Section 2.3: the members of the list at `head`, `()` for `rdf:nil`.

        Each node is a blank node with one `rdf:first` and one `rdf:rest`, occurs once
        and is the object of exactly one statement: the one that led here.
        """
        if head == self.nil:
            return ()
        members: list[int] = []
        seen: set[int] = set()
        node = head
        while node != self.nil:
            if (
                node in seen
                or not isinstance(self.term(node), Blank)
                or self.into[node] != 1
                or self.first is None
                or self.rest is None
            ):
                return None
            seen.add(node)
            first, rest = self.out[node][self.first], self.out[node][self.rest]
            if len(first) != 1 or len(rest) != 1:
                return None
            members.append(first[0])
            node = rest[0]
        return tuple(members)

    def valid_component(self, term_id: int) -> bool:
        octets = self.value(term_id, _OCTETS)
        return isinstance(octets, bytes) and octets not in _INVALID_COMPONENTS

    def valid_path(self, node: int) -> tuple[int, ...] | None:
        path = self.path(node)
        if path is None or not all(self.valid_component(m) for m in path):
            return None
        return path


def violations(fold: ContentFold, checks: int) -> Iterator[tuple[int, int]]:
    """Yield each failing check up to `checks`, with its count of subjects."""
    tree = _Tree(fold)
    for number, judge in enumerate(_JUDGES[:checks], 1):
        count = judge(tree)
        if count:
            yield number, count


def _entry_path(tree: _Tree) -> int:
    """Check 1: not exactly one path statement, or a path that is not well formed."""
    return sum(tree.path(node) is None for node in tree.entries)


def _component(tree: _Tree) -> int:
    """Check 2: a well-formed path with a member that is not a valid component."""
    count = 0
    for node in tree.entries:
        path = tree.path(node)
        if path is not None and not all(tree.valid_component(m) for m in path):
            count += 1
    return count


def _paths(tree: _Tree) -> dict[int, tuple[bytes, ...]]:
    found: dict[int, tuple[bytes, ...]] = {}
    for node in tree.entries:
        path = tree.valid_path(node)
        if path is not None:
            found[node] = tuple(tree.value(m, _OCTETS) for m in path)  # type: ignore[misc]
    return found


def _duplicate_path(tree: _Tree) -> int:
    """Check 3: a valid path equal to the path of another entry."""
    paths = _paths(tree)
    seen = Counter(paths.values())
    return sum(seen[path] > 1 for path in paths.values())


def _missing_parent(tree: _Tree) -> int:
    """Check 4: a proper non-empty prefix that is the path of no directory entry."""
    paths = _paths(tree)
    # Directory paths are interned as a trie keyed by (parent prefix, component), so
    # each step of a path is one lookup and no prefix is copied or hashed whole.
    trie: dict[tuple[int, bytes], int] = {}
    directories: set[int] = set()
    for node, path in paths.items():
        if tree.kind_name(node) != "Directory":
            continue
        prefix = 0
        for component in path:
            prefix = trie.setdefault((prefix, component), len(trie) + 1)
        directories.add(prefix)
    missing = 0
    for path in paths.values():
        prefix = 0
        for component in path[:-1]:
            found = trie.get((prefix, component))
            if found is None or found not in directories:
                missing += 1
                break
            prefix = found
    return missing


def _kind(tree: _Tree) -> int:
    """Check 5: not exactly one of the eight kinds, or a root that is no directory."""
    count = 0
    for node in tree.entries:
        kind = tree.kind_name(node)
        found = tree.objects(node, "path")
        root = len(found) == 1 and found[0] == tree.nil
        if kind is None or (root and kind != "Directory"):
            count += 1
    return count


def _content_binding(tree: _Tree) -> int:
    """Check 6: a regular file without one blob binding, or another kind with one."""
    count = 0
    for node in tree.entries:
        kind = tree.kind_name(node)
        if kind == "RegularFile":
            if tree.bindings[node] != 1 or tree.blob_bindings[node] != 1:
                count += 1
        elif kind is not None and tree.bindings[node]:
            count += 1
    return count


def _records(tree: _Tree, name: str) -> set[int]:
    return {obj for node in tree.out for obj in tree.objects(node, name)}


def _cardinality(tree: _Tree) -> int:
    """Check 7: a repeated functional or exactly-one property, or a missing one."""
    failing: set[int] = set()
    for node in tree.out:
        if any(len(tree.objects(node, n)) > 1 for n in (*_FUNCTIONAL, *_EXACTLY_ONE)):
            failing.add(node)
    for node in tree.entries:
        kind = tree.kind_name(node)
        if kind in _REQUIRED and any(
            not tree.objects(node, n) for n in _REQUIRED[kind]
        ):
            failing.add(node)
    for name, own in (
        ("extendedAttribute", ("attributeName", "attributeValue")),
        ("archiveRecord", ("recordKey", "recordValue")),
    ):
        for record in _records(tree, name):
            if any(not tree.objects(record, n) for n in own):
                failing.add(record)
    return len(failing)


def _domain(tree: _Tree) -> int:
    """Check 8: a property statement on a subject outside the property's domain."""
    attributes = _records(tree, "extendedAttribute")
    archives = _records(tree, "archiveRecord")
    failing: set[int] = set()
    for node in tree.out:
        for name in _RANGES:
            if not tree.objects(node, name):
                continue
            if name in _ENTRY_PROPERTIES:
                ok = node in tree.entry_set
            elif name in _KIND_OF_PROPERTY:
                ok = (
                    node in tree.entry_set
                    and tree.kind_name(node) in _KIND_OF_PROPERTY[name]
                )
            elif name in ("attributeName", "attributeValue"):
                ok = node in attributes
            elif name in ("recordKey", "recordValue"):
                ok = node in archives
            else:
                ok = True
            if not ok:
                failing.add(node)
    for name in ("extendedAttribute", "archiveRecord"):
        counted = Counter(obj for node in tree.out for obj in tree.objects(node, name))
        failing.update(record for record, n in counted.items() if n > 1)
    return len(failing)


def _in_range(tree: _Tree, kind: str, obj: int) -> bool:
    term = tree.term(obj)
    if kind == "list":
        return isinstance(term, Blank) or obj == tree.nil
    if kind == "kind":
        return obj in {i for i in tree.kind_id.values() if i is not None}
    if kind == "permission":
        return obj in tree.permission_ids
    if kind == "time":
        pair = tree.values.get(obj)
        return pair is not None and pair.kind == _TIME
    if kind == "count":
        return tree.value(obj, _UINT) is not None
    if kind == "name":
        octets = tree.value(obj, _OCTETS)
        return isinstance(octets, bytes) and bool(octets)
    if kind == "octets":
        return isinstance(tree.value(obj, _OCTETS), bytes)
    if kind == "key":
        return (
            isinstance(term, TypedLiteral)
            and term.datatype == _XSD_STRING
            and bool(term.lexical)
        )
    return isinstance(term, Iri | Blank)


def _value(tree: _Tree) -> int:
    """Check 9: a property statement whose object is not of the property's range."""
    failing: set[int] = set()
    for node in tree.out:
        for name, kind in _RANGES.items():
            if any(not _in_range(tree, kind, obj) for obj in tree.objects(node, name)):
                failing.add(node)
    return len(failing)


def _hard_link(tree: _Tree) -> int:
    """Check 10: a hard link whose single target is not a regular-file entry."""
    count = 0
    for node in tree.entries:
        if tree.kind_name(node) != "HardLink":
            continue
        found = tree.objects(node, "hardLinkOf")
        if any(
            target not in tree.entry_set or tree.kind_name(target) != "RegularFile"
            for target in found
        ):
            count += 1
    return count


def _record(tree: _Tree) -> int:
    """Check 11: two attribute records of one name or two archive records of one key."""
    count = 0
    for node in tree.entries:
        for link, name in (
            ("extendedAttribute", "attributeName"),
            ("archiveRecord", "recordKey"),
        ):
            seen: Counter[int] = Counter()
            for record in tree.objects(node, link):
                seen.update(set(tree.objects(record, name)))
            if any(n > 1 for n in seen.values()):
                count += 1
                break
    return count


_JUDGES = (
    _entry_path,
    _component,
    _duplicate_path,
    _missing_parent,
    _kind,
    _content_binding,
    _cardinality,
    _domain,
    _value,
    _hard_link,
    _record,
)
