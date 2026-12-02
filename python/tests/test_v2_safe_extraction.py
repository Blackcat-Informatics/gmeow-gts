# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Security boundaries of the PF-files safe host-extraction planner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gts.v2 import (
    ExtractionEntry,
    ExtractionPolicy,
    PublicationAuthority,
    PublicationPrimitives,
    PublicationSnapshot,
    check_publication,
    check_resolution_step,
    preflight_extraction,
)

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "PF-files"

with pytest.MonkeyPatch.context() as patch:
    patch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from gen_safe_extraction_vectors import build


def _codes(
    *entries: ExtractionEntry, policy: ExtractionPolicy | None = None
) -> set[str]:
    result = preflight_extraction(entries, policy or ExtractionPolicy())
    assert result.plan is None
    return {refusal.code for refusal in result.refusals}


def test_traversal_and_nul_bytes_are_refused_without_becoming_paths() -> None:
    assert "host_forbidden_byte" in _codes(ExtractionEntry((b"../outside",), "regular"))
    assert "host_forbidden_byte" in _codes(ExtractionEntry((b"a\x00b",), "regular"))


def test_portable_collisions_are_host_independent() -> None:
    assert "host_collision" in _codes(
        ExtractionEntry((b"Readme",), "regular"),
        ExtractionEntry((b"readme",), "regular"),
    )
    assert "host_collision" in _codes(
        ExtractionEntry(("é".encode(),), "regular"),
        ExtractionEntry(("e\u0301".encode(),), "regular"),
    )
    assert "host_reserved_name" in _codes(ExtractionEntry((b"CON.txt",), "regular"))


def test_reversible_mapping_encodes_every_component_and_round_trips() -> None:
    stored = (b"a/b", b"a\x00b", b"\xffA", b"gts2~612F62")
    entries = tuple(ExtractionEntry((component,), "regular") for component in stored)
    result = preflight_extraction(entries, ExtractionPolicy(mapping="reversible"))

    assert result.refusals == ()
    assert result.plan is not None
    host_names = [host[0] for _, host in result.plan.paths]
    assert len(host_names) == len(set(host_names))
    assert {bytes.fromhex(name.removeprefix("gts2~")) for name in host_names} == set(
        stored
    )


def test_adapter_control_names_are_reserved_in_both_mapping_modes() -> None:
    assert "adapter_reserved_name" in _codes(
        ExtractionEntry((b".gts2-control",), "regular")
    )
    mapped_control = "gts2~" + b"control".hex().upper()
    assert "adapter_reserved_name" in _codes(
        ExtractionEntry((b"control",), "regular"),
        policy=ExtractionPolicy(
            mapping="reversible", reserved_names=frozenset({mapped_control})
        ),
    )
    assert "adapter_reserved_name" in _codes(
        ExtractionEntry((b".gts2-control",), "regular"),
        policy=ExtractionPolicy(reserved_names=frozenset({"adapter-temp"})),
    )


def test_safe_creation_order_and_hardlink_metadata_once() -> None:
    entries = (
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"a"), "regular"),
        ExtractionEntry((b"docs", b"b"), "hardlink", hardlink_target=(b"docs", b"a")),
        ExtractionEntry((b"docs", b"c"), "symlink", symlink_target=b"a"),
    )
    result = preflight_extraction(entries, ExtractionPolicy(allow_symlinks=True))

    assert result.plan is not None
    assert [operation.kind for operation in result.plan.operations] == [
        "directory",
        "regular",
        "hardlink",
        "symlink",
        "metadata",
        "metadata",
        "metadata",
    ]
    assert not any(
        operation.kind == "metadata" and operation.path == ("docs", "b")
        for operation in result.plan.operations
    )


def test_links_never_resolve_through_links_or_outside_the_tree() -> None:
    policy = ExtractionPolicy(allow_symlinks=True)
    assert "symlink_escape" in _codes(
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"link"), "symlink", symlink_target=b"../../outside"),
        policy=policy,
    )
    assert "symlink_target_not_plain" in _codes(
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"a"), "regular"),
        ExtractionEntry((b"docs", b"l1"), "symlink", symlink_target=b"a"),
        ExtractionEntry((b"docs", b"l2"), "symlink", symlink_target=b"l1"),
        policy=policy,
    )
    assert "hardlink_target_not_regular" in _codes(
        ExtractionEntry((b"docs",), "directory"),
        ExtractionEntry((b"docs", b"a"), "regular"),
        ExtractionEntry((b"docs", b"link"), "symlink", symlink_target=b"a"),
        ExtractionEntry(
            (b"docs", b"hard"),
            "hardlink",
            hardlink_target=(b"docs", b"link"),
        ),
        policy=policy,
    )
    assert "host_not_utf8" in _codes(
        ExtractionEntry((b"\xff",), "symlink", symlink_target=b"a"),
        policy=policy,
    )


def test_execution_refuses_path_fallbacks_and_changed_directories() -> None:
    assert (
        check_resolution_step(
            "directory-1",
            "directory-1",
            child_is_symlink=False,
            handle_relative=False,
            no_follow=True,
        )
        == "platform_unsupported"
    )
    assert (
        check_resolution_step(
            "directory-1",
            "directory-2",
            child_is_symlink=False,
            handle_relative=True,
            no_follow=True,
        )
        == "directory_changed"
    )


def test_publication_race_and_exchange_mismatch_fail_closed() -> None:
    primitives = PublicationPrimitives(no_replace=True, exchange=True)
    fresh = PublicationSnapshot("parent", "stage", staging_tree_digest="new-tree")
    assert (
        check_publication(
            fresh,
            PublicationSnapshot(
                "parent",
                "stage",
                "destination",
                "tree",
                staging_tree_digest="new-tree",
            ),
            PublicationAuthority(),
            primitives,
            planned_staging_tree_digest="new-tree",
        )
        == "destination_changed"
    )
    initial = PublicationSnapshot(
        "parent",
        "stage",
        "destination",
        "tree",
        staging_tree_digest="new-tree",
    )
    post_exchange = PublicationSnapshot(
        "parent",
        "destination",
        "stage",
        "new-tree",
        staging_tree_digest="tree",
    )
    assert (
        check_publication(
            initial,
            post_exchange,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
            exchange_performed=True,
            displaced_after_exchange=("destination", "tree"),
        )
        == "publish_exchange_retain_displaced"
    )
    assert (
        check_publication(
            initial,
            initial,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
        )
        == "exchange_authorized"
    )
    assert (
        check_publication(
            initial,
            post_exchange,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
            exchange_performed=True,
            displaced_after_exchange=("other", "tree"),
        )
        == "reverse_exchange"
    )
    assert (
        check_publication(
            initial,
            post_exchange,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
            exchange_performed=True,
        )
        == "reverse_exchange_verification_missing"
    )
    changed_content = PublicationSnapshot(
        "parent",
        "destination",
        "stage",
        "changed-tree",
        staging_tree_digest="tree",
    )
    assert (
        check_publication(
            initial,
            changed_content,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
            exchange_performed=True,
            displaced_after_exchange=("destination", "tree"),
        )
        == "reverse_exchange"
    )
    changed_before_checkpoint = PublicationSnapshot(
        "parent",
        "stage",
        "destination",
        "tree",
        staging_tree_digest="changed-tree",
    )
    assert (
        check_publication(
            changed_before_checkpoint,
            changed_before_checkpoint,
            PublicationAuthority(True, "destination", "tree"),
            primitives,
            planned_staging_tree_digest="new-tree",
        )
        == "staged_tree_mismatch"
    )


def test_recorded_cases_match_the_reference_planner() -> None:
    recorded = json.loads((VECTORS / "safe-extraction.json").read_text())
    assert recorded == build()
