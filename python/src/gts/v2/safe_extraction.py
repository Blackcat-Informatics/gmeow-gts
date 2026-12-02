# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reference planner for the PF-files safe host-extraction contract.

The planner is deliberately filesystem-free.  It evaluates portable host
names, host-equivalence keys, links, and authority-bearing metadata before
construction can begin.  A platform adapter executes the resulting operations
and supplies the observed identities used by the section 7 decision predicates.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Literal

EntryKind = Literal[
    "directory",
    "regular",
    "hardlink",
    "symlink",
    "fifo",
    "socket",
    "character_device",
    "block_device",
]
MappingMode = Literal["exact", "reversible"]
OperationKind = Literal[
    "directory",
    "regular",
    "hardlink",
    "fifo",
    "socket",
    "character_device",
    "block_device",
    "symlink",
    "metadata",
]

_SPECIAL_KINDS = {"fifo", "socket", "character_device", "block_device"}
_ENTRY_KINDS = {"directory", "regular", "hardlink", "symlink", *_SPECIAL_KINDS}
_CONTROL_NAMES = frozenset({".gts2-control"})
_DOS_RESERVED = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{number}" for number in range(1, 10)),
    *(f"lpt{number}" for number in range(1, 10)),
}
_FORBIDDEN_ASCII = frozenset(b'\x00/\\<>:"|?*')


@dataclass(frozen=True, slots=True)
class EntryMetadata:
    """Metadata properties relevant to extraction authority."""

    privileged_owner: bool = False
    set_user_id: bool = False
    set_group_id: bool = False
    security_xattrs: bool = False
    acl: bool = False


@dataclass(frozen=True, slots=True)
class ExtractionEntry:
    """One already validated visible PF-files entry."""

    path: tuple[bytes, ...]
    kind: EntryKind
    content_verified: bool = True
    hardlink_target: tuple[bytes, ...] | None = None
    symlink_target: bytes | None = None
    metadata: EntryMetadata = EntryMetadata()


@dataclass(frozen=True, slots=True)
class ExtractionPolicy:
    """Version 1 policy inputs not fixed by the safe default."""

    mapping: MappingMode = "exact"
    reserved_names: frozenset[str] = frozenset()
    allow_hardlinks: bool = True
    allow_symlinks: bool = False
    allow_special: bool = False
    allow_privileged_owner: bool = False
    allow_setid: bool = False
    allow_security_xattrs: bool = False
    allow_acls: bool = False
    max_component_bytes: int = 255


@dataclass(frozen=True, slots=True)
class ExtractionRefusal:
    """One preflight failure."""

    code: str
    path: tuple[bytes, ...]
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ExtractionOperation:
    """One ordered construction operation over mapped host components."""

    kind: OperationKind
    path: tuple[str, ...]
    source: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class ExtractionPlan:
    """An immutable plan produced without touching the destination."""

    mapping: MappingMode
    paths: tuple[tuple[tuple[bytes, ...], tuple[str, ...]], ...]
    operations: tuple[ExtractionOperation, ...]


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """The accepted plan or the complete ordered refusal set."""

    plan: ExtractionPlan | None
    refusals: tuple[ExtractionRefusal, ...]


@dataclass(frozen=True, slots=True)
class PublicationSnapshot:
    """Pinned identities observed through open handles."""

    parent_identity: str
    staging_identity: str
    destination_identity: str | None = None
    destination_tree_digest: str | None = None
    staging_tree_digest: str | None = None


@dataclass(frozen=True, slots=True)
class PublicationAuthority:
    """Authority for a fresh publication or one exact replacement."""

    replace: bool = False
    destination_identity: str | None = None
    destination_tree_digest: str | None = None


@dataclass(frozen=True, slots=True)
class PublicationPrimitives:
    """Atomic operations supplied by the host adapter."""

    no_replace: bool
    exchange: bool


def _portable_name(raw: bytes, policy: ExtractionPolicy) -> tuple[str | None, str]:
    if policy.max_component_bytes <= 0:
        return None, "component_limit"
    if policy.mapping == "reversible":
        name = "gts2~" + raw.hex().upper()
        if len(name.encode()) > policy.max_component_bytes:
            return None, "component_too_long"
        return name, ""
    if any(byte < 32 or byte in _FORBIDDEN_ASCII for byte in raw):
        return None, "host_forbidden_byte"
    try:
        name = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None, "host_not_utf8"
    if name.endswith((" ", ".")):
        return None, "host_trailing_dot_or_space"
    stem = name.split(".", 1)[0].rstrip(" .").casefold()
    if stem in _DOS_RESERVED:
        return None, "host_reserved_name"
    if len(name.encode()) > policy.max_component_bytes:
        return None, "component_too_long"
    return name, ""


def _keys(name: str) -> tuple[tuple[str, str], ...]:
    nfc = unicodedata.normalize("NFC", name)
    nfd = unicodedata.normalize("NFD", name)
    return (
        ("exact", name),
        ("casefold", name.casefold()),
        ("nfc", nfc),
        ("nfd", nfd),
        ("nfc_casefold", nfc.casefold()),
        ("nfd_casefold", nfd.casefold()),
        ("windows", name.rstrip(" .").casefold()),
    )


def _path_key(path: tuple[bytes, ...]) -> tuple[bytes, ...]:
    return path


def _refusal_key(value: ExtractionRefusal) -> tuple[tuple[bytes, ...], str, str]:
    return value.path, value.code, value.detail


def preflight_extraction(
    entries: tuple[ExtractionEntry, ...],
    policy: ExtractionPolicy | None = None,
) -> PreflightResult:
    """Build the version 1 plan, or refuse before any filesystem write."""

    if policy is None:
        policy = ExtractionPolicy()

    refusals: list[ExtractionRefusal] = []
    by_path: dict[tuple[bytes, ...], ExtractionEntry] = {}
    mapped: dict[tuple[bytes, ...], tuple[str, ...]] = {}
    native_index: dict[tuple[str, ...], ExtractionEntry] = {}
    sibling_keys: dict[tuple[tuple[str, ...], str, str], tuple[bytes, ...]] = {}
    reserved_keys = {
        key
        for reserved in _CONTROL_NAMES | policy.reserved_names
        for key in _keys(reserved)
    }

    if policy.mapping not in {"exact", "reversible"}:
        return PreflightResult(None, (ExtractionRefusal("mapping_mode_invalid", ()),))
    if policy.max_component_bytes <= 0:
        return PreflightResult(
            None, (ExtractionRefusal("component_limit_invalid", ()),)
        )

    for entry in sorted(entries, key=lambda item: _path_key(item.path)):
        if entry.path in by_path:
            refusals.append(ExtractionRefusal("duplicate_path", entry.path))
            continue
        by_path[entry.path] = entry
        if entry.kind not in _ENTRY_KINDS:
            refusals.append(ExtractionRefusal("entry_kind_invalid", entry.path))
        if not entry.path:
            if entry.kind != "directory":
                refusals.append(ExtractionRefusal("root_not_directory", entry.path))
            mapped[entry.path] = ()
            native_index[()] = entry
            continue

        native: list[str] = []
        bad = False
        for component in entry.path:
            if component in {b"", b".", b".."}:
                refusals.append(
                    ExtractionRefusal("invalid_archive_component", entry.path)
                )
                bad = True
                break
            name, reason = _portable_name(component, policy)
            if name is None:
                refusals.append(ExtractionRefusal(reason, entry.path, component.hex()))
                bad = True
                break
            if any(key in reserved_keys for key in _keys(name)):
                refusals.append(
                    ExtractionRefusal(
                        "adapter_reserved_name", entry.path, component.hex()
                    )
                )
                bad = True
                break
            native.append(name)
        if bad:
            continue
        host_path = tuple(native)
        mapped[entry.path] = host_path
        native_index[host_path] = entry
        parent = host_path[:-1]
        for key_kind, key in _keys(host_path[-1]):
            slot = (parent, key_kind, key)
            previous = sibling_keys.get(slot)
            if previous is not None and previous != entry.path:
                refusals.append(
                    ExtractionRefusal("host_collision", entry.path, key_kind)
                )
            else:
                sibling_keys[slot] = entry.path

    for path, entry in sorted(by_path.items(), key=lambda item: _path_key(item[0])):
        if len(path) > 1 and path[:-1] not in by_path:
            refusals.append(ExtractionRefusal("missing_parent", path))
        elif len(path) > 1 and by_path[path[:-1]].kind != "directory":
            refusals.append(ExtractionRefusal("parent_not_directory", path))

        if entry.kind == "regular" and not entry.content_verified:
            refusals.append(ExtractionRefusal("content_not_verified", path))
        if entry.kind == "hardlink" and not policy.allow_hardlinks:
            refusals.append(ExtractionRefusal("hardlink_refused", path))
        if entry.kind == "symlink" and not policy.allow_symlinks:
            refusals.append(ExtractionRefusal("symlink_refused", path))
        if entry.kind in _SPECIAL_KINDS and not policy.allow_special:
            refusals.append(ExtractionRefusal("special_refused", path, entry.kind))

        metadata = entry.metadata
        if metadata.privileged_owner and not policy.allow_privileged_owner:
            refusals.append(ExtractionRefusal("privileged_owner_refused", path))
        if (metadata.set_user_id or metadata.set_group_id) and not policy.allow_setid:
            refusals.append(ExtractionRefusal("setid_refused", path))
        if metadata.security_xattrs and not policy.allow_security_xattrs:
            refusals.append(ExtractionRefusal("security_xattr_refused", path))
        if metadata.acl and not policy.allow_acls:
            refusals.append(ExtractionRefusal("acl_refused", path))

        if entry.kind == "hardlink" and policy.allow_hardlinks:
            target = by_path.get(entry.hardlink_target or ())
            if target is None or target.kind != "regular":
                refusals.append(ExtractionRefusal("hardlink_target_not_regular", path))
            elif target.metadata != entry.metadata:
                refusals.append(ExtractionRefusal("hardlink_metadata_mismatch", path))

        if entry.kind == "symlink" and policy.allow_symlinks:
            if path not in mapped:
                continue
            refusal = _check_symlink(path, entry, mapped, native_index, policy)
            if refusal is not None:
                refusals.append(refusal)

    ordered_refusals = tuple(sorted(set(refusals), key=_refusal_key))
    if ordered_refusals:
        return PreflightResult(None, ordered_refusals)

    directories = sorted(
        (item for item in by_path.items() if item[1].kind == "directory" and item[0]),
        key=lambda item: (len(item[0]), item[0]),
    )
    regulars = sorted(
        (item for item in by_path.items() if item[1].kind == "regular"),
        key=lambda item: item[0],
    )
    hardlinks = sorted(
        (item for item in by_path.items() if item[1].kind == "hardlink"),
        key=lambda item: item[0],
    )
    specials = sorted(
        (item for item in by_path.items() if item[1].kind in _SPECIAL_KINDS),
        key=lambda item: item[0],
    )
    symlinks = sorted(
        (item for item in by_path.items() if item[1].kind == "symlink"),
        key=lambda item: item[0],
    )
    operations: list[ExtractionOperation] = [
        ExtractionOperation("directory", mapped[path]) for path, _ in directories
    ]
    operations.extend(
        ExtractionOperation("regular", mapped[path]) for path, _ in regulars
    )
    operations.extend(
        ExtractionOperation("hardlink", mapped[path], mapped[entry.hardlink_target])
        for path, entry in hardlinks
        if entry.hardlink_target is not None
    )
    operations.extend(
        ExtractionOperation(entry.kind, mapped[path]) for path, entry in specials
    )
    operations.extend(
        ExtractionOperation("symlink", mapped[path]) for path, _ in symlinks
    )
    metadata_entries = [
        (path, entry)
        for path, entry in by_path.items()
        if entry.kind not in {"hardlink", "directory"}
    ]
    metadata_entries.sort(key=lambda item: item[0])
    directory_metadata = [
        (path, entry) for path, entry in by_path.items() if entry.kind == "directory"
    ]
    directory_metadata.sort(key=lambda item: (-len(item[0]), item[0]))
    operations.extend(
        ExtractionOperation("metadata", mapped[path])
        for path, _ in [*metadata_entries, *directory_metadata]
    )
    paths = tuple(sorted(mapped.items(), key=lambda item: item[0]))
    return PreflightResult(
        ExtractionPlan(policy.mapping, paths, tuple(operations)),
        (),
    )


def _check_symlink(
    path: tuple[bytes, ...],
    entry: ExtractionEntry,
    mapped: dict[tuple[bytes, ...], tuple[str, ...]],
    native_index: dict[tuple[str, ...], ExtractionEntry],
    policy: ExtractionPolicy,
) -> ExtractionRefusal | None:
    target = entry.symlink_target
    if target is None or not target:
        return ExtractionRefusal("symlink_target_invalid", path)
    if policy.mapping != "exact":
        return ExtractionRefusal("symlink_mapping_undefined", path)
    if b"\x00" in target or b"\\" in target:
        return ExtractionRefusal("symlink_target_invalid", path)
    try:
        text = target.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return ExtractionRefusal("symlink_target_invalid", path)
    if text.startswith("/") or (
        len(text) >= 2 and text[0].isalpha() and text[1] == ":"
    ):
        return ExtractionRefusal("symlink_escape", path)

    resolved = list(mapped[path][:-1])
    for component in text.split("/"):
        if component in {"", "."}:
            continue
        if component == "..":
            if not resolved:
                return ExtractionRefusal("symlink_escape", path)
            resolved.pop()
        else:
            resolved.append(component)
    target_path = tuple(resolved)
    if not target_path or mapped[path][:-1][: len(target_path)] == target_path:
        return ExtractionRefusal("symlink_loop", path)
    target_entry = native_index.get(target_path)
    if target_entry is None or target_entry.kind == "symlink":
        return ExtractionRefusal("symlink_target_not_plain", path)
    for length in range(1, len(target_path)):
        parent = native_index.get(target_path[:length])
        if parent is None or parent.kind != "directory":
            return ExtractionRefusal("symlink_target_not_plain", path)
    return None


def check_resolution_step(
    expected_directory_identity: str,
    observed_directory_identity: str,
    *,
    child_is_symlink: bool,
    handle_relative: bool,
    no_follow: bool,
) -> str:
    """Judge one execution step before the adapter performs it."""

    if not handle_relative or not no_follow:
        return "platform_unsupported"
    if observed_directory_identity != expected_directory_identity:
        return "directory_changed"
    if child_is_symlink:
        return "symlink_encountered"
    return "allowed"


def check_publication(
    initial: PublicationSnapshot,
    current: PublicationSnapshot,
    authority: PublicationAuthority,
    primitives: PublicationPrimitives,
    *,
    planned_staging_tree_digest: str,
    exchange_performed: bool = False,
    displaced_after_exchange: tuple[str, str] | None = None,
) -> str:
    """Judge atomic publication using only identities observed through handles.

    Replacement is a two-call decision: first obtain ``exchange_authorized``;
    after the atomic exchange, call with ``exchange_performed=True`` and the
    displaced identity and digest.  Only that second call can publish or require
    reversal.
    """

    if current.parent_identity != initial.parent_identity:
        return "publication_context_changed"
    if initial.staging_tree_digest != planned_staging_tree_digest:
        return "staged_tree_mismatch"
    if not authority.replace:
        if (
            current.staging_identity != initial.staging_identity
            or current.staging_tree_digest != planned_staging_tree_digest
        ):
            return "publication_context_changed"
        if initial.destination_identity is not None:
            return "fresh_destination_required"
        if current.destination_identity is not None:
            return "destination_changed"
        return "publish_no_replace" if primitives.no_replace else "platform_unsupported"

    expected = (authority.destination_identity, authority.destination_tree_digest)
    initial_value = (initial.destination_identity, initial.destination_tree_digest)
    if None in expected or initial_value != expected:
        return "replacement_authority_mismatch"
    if not primitives.exchange:
        return "platform_unsupported"
    if not exchange_performed:
        if (
            current.staging_identity != initial.staging_identity
            or current.staging_tree_digest != planned_staging_tree_digest
        ):
            return "publication_context_changed"
        current_value = (
            current.destination_identity,
            current.destination_tree_digest,
        )
        if current_value != expected:
            return "replacement_authority_mismatch"
        return "exchange_authorized"
    if displaced_after_exchange is None:
        return "reverse_exchange_verification_missing"
    if (
        current.destination_identity != initial.staging_identity
        or current.destination_tree_digest != planned_staging_tree_digest
        or current.staging_identity != expected[0]
        or current.staging_tree_digest != expected[1]
        or displaced_after_exchange != expected
    ):
        return "reverse_exchange"
    return "publish_exchange_retain_displaced"


__all__ = [
    "EntryMetadata",
    "ExtractionEntry",
    "ExtractionOperation",
    "ExtractionPlan",
    "ExtractionPolicy",
    "ExtractionRefusal",
    "PreflightResult",
    "PublicationAuthority",
    "PublicationPrimitives",
    "PublicationSnapshot",
    "check_publication",
    "check_resolution_step",
    "preflight_extraction",
]
