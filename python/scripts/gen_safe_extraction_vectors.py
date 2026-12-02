# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the PF-files safe host-extraction conformance cases."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from gts.v2 import (
    EntryMetadata,
    ExtractionEntry,
    ExtractionPolicy,
    PublicationAuthority,
    PublicationPrimitives,
    PublicationSnapshot,
    check_publication,
    check_resolution_step,
    preflight_extraction,
)

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "vectors" / "v2" / "PF-files" / "safe-extraction.json"


def _path(path: tuple[bytes, ...]) -> list[str]:
    return [component.hex() for component in path]


def _preflight(
    entries: tuple[ExtractionEntry, ...],
    policy: ExtractionPolicy | None = None,
) -> dict[str, object]:
    result = preflight_extraction(entries, policy or ExtractionPolicy())
    if result.plan is None:
        return {
            "decision": "refused",
            "refusals": [
                {
                    "code": refusal.code,
                    "path": _path(refusal.path),
                    "detail": refusal.detail,
                }
                for refusal in result.refusals
            ],
        }
    return {
        "decision": "planned",
        "mapping": [
            {"stored": _path(stored), "host": list(host)}
            for stored, host in result.plan.paths
        ],
        "operations": [
            {
                "kind": operation.kind,
                "path": list(operation.path),
                **(
                    {"source": list(operation.source)}
                    if operation.source is not None
                    else {}
                ),
            }
            for operation in result.plan.operations
        ],
    }


def _entry(component: bytes) -> ExtractionEntry:
    return ExtractionEntry((component,), "regular")


def build() -> dict[str, object]:
    exact = ExtractionPolicy()
    mapped = ExtractionPolicy(mapping="reversible")
    links = ExtractionPolicy(allow_symlinks=True)
    simple_collision = (
        _entry(b"Readme"),
        _entry(b"readme"),
    )
    normalization_collision = (
        _entry("é".encode()),
        _entry("e\u0301".encode()),
    )
    reversible = (
        _entry(b"a/b"),
        _entry(b"a\x00b"),
        _entry(b"\xffA"),
        _entry(b"gts2~612F62"),
        *simple_collision,
    )
    ordered = (
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"a"), "regular"),
        ExtractionEntry((b"docs", b"b"), "hardlink", hardlink_target=(b"docs", b"a")),
        ExtractionEntry((b"docs", b"c"), "symlink", symlink_target=b"a"),
    )
    link_chain = (
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"a"), "regular"),
        ExtractionEntry((b"docs", b"l1"), "symlink", symlink_target=b"a"),
        ExtractionEntry((b"docs", b"l2"), "symlink", symlink_target=b"l1"),
    )
    cases: list[dict[str, object]] = [
        {
            "label": "traversal-bytes-are-one-name",
            "input": {"path": [b"../x".hex()], "mapping": "exact"},
            "result": _preflight((_entry(b"../x"),), exact),
        },
        {
            "label": "nul-is-not-truncated",
            "input": {"path": [b"a\x00b".hex()], "mapping": "exact"},
            "result": _preflight((_entry(b"a\x00b"),), exact),
        },
        {
            "label": "casefold-collision",
            "input": {"mapping": "exact"},
            "result": _preflight(simple_collision, exact),
        },
        {
            "label": "normalization-collision",
            "input": {"mapping": "exact"},
            "result": _preflight(normalization_collision, exact),
        },
        {
            "label": "portable-reserved-name",
            "input": {"path": [b"CON.txt".hex()], "mapping": "exact"},
            "result": _preflight((_entry(b"CON.txt"),), exact),
        },
        {
            "label": "adapter-control-name-exact",
            "input": {"path": [b".gts2-control".hex()], "mapping": "exact"},
            "result": _preflight((_entry(b".gts2-control"),), exact),
        },
        {
            "label": "adapter-control-name-reversible",
            "input": {
                "path": [b"control".hex()],
                "mapping": "reversible",
                "reserved_names": ["gts2~" + b"control".hex().upper()],
            },
            "result": _preflight(
                (_entry(b"control"),),
                ExtractionPolicy(
                    mapping="reversible",
                    reserved_names=frozenset({"gts2~" + b"control".hex().upper()}),
                ),
            ),
        },
        {
            "label": "reversible-mapping-round-trip",
            "input": {
                "mapping": "reversible",
                "paths": [_path(entry.path) for entry in reversible],
            },
            "result": _preflight(reversible, mapped),
        },
        {
            "label": "safe-operation-order",
            "input": {"mapping": "exact", "symlinks": True},
            "result": _preflight(ordered, links),
        },
        {
            "label": "symbolic-link-escape",
            "input": {"target": "../../outside", "symlinks": True},
            "result": _preflight(
                (
                    ExtractionEntry((b"docs",), "directory"),
                    ExtractionEntry(
                        (b"docs", b"link"),
                        "symlink",
                        symlink_target=b"../../outside",
                    ),
                ),
                links,
            ),
        },
        {
            "label": "symbolic-link-chain",
            "input": {"target": "l1", "symlinks": True},
            "result": _preflight(link_chain, links),
        },
        {
            "label": "hard-link-to-symbolic-link",
            "input": {
                "target": _path((b"docs", b"link")),
                "symlinks": True,
            },
            "result": _preflight(
                (
                    ExtractionEntry((b"docs",), "directory"),
                    ExtractionEntry((b"docs", b"a"), "regular"),
                    ExtractionEntry((b"docs", b"link"), "symlink", symlink_target=b"a"),
                    ExtractionEntry(
                        (b"docs", b"hard"),
                        "hardlink",
                        hardlink_target=(b"docs", b"link"),
                    ),
                ),
                links,
            ),
        },
        {
            "label": "authority-bearing-metadata-defaults",
            "input": {"default_policy": True},
            "result": _preflight(
                (
                    ExtractionEntry(
                        (b"privileged",),
                        "regular",
                        metadata=EntryMetadata(
                            privileged_owner=True,
                            set_user_id=True,
                            security_xattrs=True,
                            acl=True,
                        ),
                    ),
                    ExtractionEntry((b"device",), "character_device"),
                )
            ),
        },
        {
            "label": "directory-swapped-before-syscall",
            "input": {
                "expected": "dev1:ino1",
                "observed": "dev1:ino2",
                "child_is_symlink": False,
                "handle_relative": True,
                "no_follow": True,
            },
            "result": {
                "decision": check_resolution_step(
                    "dev1:ino1",
                    "dev1:ino2",
                    child_is_symlink=False,
                    handle_relative=True,
                    no_follow=True,
                )
            },
        },
        {
            "label": "component-swapped-to-symbolic-link",
            "input": {
                "expected": "dev1:ino1",
                "observed": "dev1:ino1",
                "child_is_symlink": True,
                "handle_relative": True,
                "no_follow": True,
            },
            "result": {
                "decision": check_resolution_step(
                    "dev1:ino1",
                    "dev1:ino1",
                    child_is_symlink=True,
                    handle_relative=True,
                    no_follow=True,
                )
            },
        },
        {
            "label": "destination-created-concurrently",
            "input": {
                "initial": "absent",
                "publish": ["dev1:ino9", "tree9"],
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent", "stage", staging_tree_digest="new-tree"
                    ),
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino9",
                        "tree9",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationAuthority(),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                )
            },
        },
        {
            "label": "replacement-authorized-before-exchange",
            "input": {
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": False,
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                )
            },
        },
        {
            "label": "replacement-verified-after-exchange",
            "input": {
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": True,
                "post_destination": ["stage", "new-tree"],
                "displaced": ["dev1:ino7", "tree7"],
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "dev1:ino7",
                        "stage",
                        "new-tree",
                        staging_tree_digest="tree7",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                    exchange_performed=True,
                    displaced_after_exchange=("dev1:ino7", "tree7"),
                )
            },
        },
        {
            "label": "replacement-displaced-tree-mismatch",
            "input": {
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": True,
                "post_destination": ["stage", "new-tree"],
                "displaced": ["dev1:ino8", "tree8"],
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "dev1:ino7",
                        "stage",
                        "new-tree",
                        staging_tree_digest="tree7",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                    exchange_performed=True,
                    displaced_after_exchange=("dev1:ino8", "tree8"),
                )
            },
        },
        {
            "label": "replacement-verification-omitted",
            "input": {
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": True,
                "post_destination": ["stage", "new-tree"],
                "displaced": None,
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "dev1:ino7",
                        "stage",
                        "new-tree",
                        staging_tree_digest="tree7",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                    exchange_performed=True,
                )
            },
        },
        {
            "label": "replacement-staged-tree-changed",
            "input": {
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": True,
                "post_destination": ["stage", "changed-tree"],
                "displaced": ["dev1:ino7", "tree7"],
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="new-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "dev1:ino7",
                        "stage",
                        "changed-tree",
                        staging_tree_digest="tree7",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                    exchange_performed=True,
                    displaced_after_exchange=("dev1:ino7", "tree7"),
                )
            },
        },
        {
            "label": "replacement-staged-tree-changed-before-checkpoint",
            "input": {
                "planned_staging_tree_digest": "new-tree",
                "observed_staging_tree_digest": "changed-tree",
                "authority": ["dev1:ino7", "tree7"],
                "exchange_performed": False,
                "primitives": {"no_replace": True, "exchange": True},
            },
            "result": {
                "decision": check_publication(
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="changed-tree",
                    ),
                    PublicationSnapshot(
                        "parent",
                        "stage",
                        "dev1:ino7",
                        "tree7",
                        staging_tree_digest="changed-tree",
                    ),
                    PublicationAuthority(True, "dev1:ino7", "tree7"),
                    PublicationPrimitives(True, True),
                    planned_staging_tree_digest="new-tree",
                )
            },
        },
    ]
    return {
        "name": "safe-extraction",
        "status": "built and matches",
        "note": (
            "PF-files section 7 version 1 preflights portable names and links, "
            "orders private construction, and refuses handle or publication races"
        ),
        "section": "PF-files section 7",
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    encoded = json.dumps(build(), indent=2) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != encoded:
            raise SystemExit(f"{OUTPUT.relative_to(ROOT)} is stale")
        return
    OUTPUT.write_text(encoded)


if __name__ == "__main__":
    main()
