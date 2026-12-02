# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reproduce the proposed snapshot authority cases from the public snapshot corpus."""

import hashlib
import json
from pathlib import Path
from typing import Any

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gts.v2.content import read_content
from gts.v2.header import Header, Lineage, decode_header
from gts.v2.rebuild import unit_digest
from gts.v2.signatures import key_identifier, signature_message
from gts.v2.writer import SegmentWriter

ROOT = Path(__file__).resolve().parents[2] / "vectors/v2/proposals"
SNAP = ROOT / "queryable-snapshots"
OUT = ROOT / "snapshot-authority"


def manifest(path: str) -> bytes:
    raw = (SNAP / path).read_bytes()
    _, start, length = cbor2.loads(raw[-33:])
    return raw[start : start + length]


def vectors() -> dict[str, Any]:
    history = unit_digest(b"snapshot authority public fixture history")
    keys = {
        role: Ed25519PrivateKey.from_private_bytes(bytes([ordinal]) * 32)
        for ordinal, role in enumerate(("certifier", "publisher", "release"), start=1)
    }
    public = {role: key.public_key().public_bytes_raw() for role, key in keys.items()}
    ids = {role: key_identifier(1, value) for role, value in public.items()}
    snapshots = {
        "base": "snapshot.bin",
        "layout": "layouts/snapshot-2x3.bin",
        "fence": "hostile/false-fence.bin",
        "count": "hostile/false-count.bin",
        "omission": "hostile/omitted-row.bin",
    }
    base_state = cbor2.loads(manifest(snapshots["base"]))[2][1]
    source = (SNAP / "source.bin").read_bytes()
    read = read_content(source)
    head = read.wire.segments[-1].head
    assert head is not None
    appended = SegmentWriter(Header(lineage=Lineage(head, 1)))
    later = appended.commit()
    after = appended.to_bytes()
    joined = read_content(source + after)
    assert not joined.findings
    assert [
        frame.link.effective_identifier
        for ordinal, segment in enumerate(joined.wire.segments)
        for frame in segment.frames
        if frame.position == joined.last_commits[ordinal]
    ] == [base_state, later]
    envelopes = {}

    def envelope(label: str, fields: list[Any], role: str) -> None:
        key = ids[role]
        payload = cbor2.dumps(fields)
        writer = SegmentWriter()
        writer.append(9, [unit_digest(payload), [1]], payload)
        commit = writer.commit()
        unsigned = writer.to_bytes()
        opener = decode_header(unsigned)
        assert opener.identifier is not None
        message = signature_message(1, key, opener.identifier, commit)
        # The last item is the empty signature list on the commit.
        assert unsigned[-1:] == cbor2.dumps([])
        raw = unsigned[:-1] + cbor2.dumps([[1, key, keys[role].sign(message)]])
        envelopes[label] = {
            "key": role,
            "signed_segment": raw.hex(),
            "statement": payload.hex(),
            "p6_message": message.hex(),
        }

    def derivation(
        label: str,
        snapshot: str,
        role: str = "certifier",
        edits: dict[int, Any] | None = None,
    ) -> None:
        raw = manifest(snapshots[snapshot])
        m = cbor2.loads(raw)
        fields = [
            "gts2 snapshot derivation",
            1,
            ids[role],
            history,
            *m[2:5],
            [1],
            [1],
            m[5],
            unit_digest(raw),
        ]
        for index, value in (edits or {}).items():
            fields[index] = value
        envelope(label, fields, role)

    for label in ("base", "fence", "count", "omission"):
        derivation(label, label)
    derivation("publisher", "base", role="publisher")
    derivation("other-state", "base", edits={4: [1, later]})
    derivation("other-audience", "base", edits={6: [2]})

    def checkpoint(
        label: str,
        release: int,
        state: bytes,
        role: str = "release",
        origin: bytes = history,
        audience: int = 1,
    ) -> None:
        envelope(
            label,
            [
                "gts2 snapshot checkpoint",
                1,
                ids[role],
                origin,
                release,
                [audience],
                [1, state],
            ],
            role,
        )

    checkpoint("r7", 7, base_state)
    checkpoint("r8", 8, later)
    checkpoint("fork8", 8, base_state)
    checkpoint("fork7", 7, later)
    checkpoint("wrong-role", 8, later, role="certifier")
    checkpoint("other-history", 8, later, origin=unit_digest(b"other fixture history"))
    checkpoint("private-audience", 8, later, audience=2)
    return {
        "name": "snapshot-authority/derivation-and-freshness",
        "status": "built and matches",
        "section": "QSA-1 through QSA-4",
        "note": "Public history, visible projection and complete SPOG coverage.",
        "revision": 1,
        "history": history.hex(),
        "public_keys": {name: key.hex() for name, key in public.items()},
        "derivation_grants": ["certifier"],
        "release_grants": ["release"],
        "source_file": "../queryable-snapshots/source.bin",
        "snapshot_directory": "../queryable-snapshots",
        "capacity": {"carrier_bytes": 8192, "manifest_bytes": 8192, "checkpoints": 8},
        "appended_segment": after.hex(),
        "later_state": later.hex(),
        "snapshots": {
            **{
                label: {"file": path, "pin": unit_digest(manifest(path)).hex()}
                for label, path in snapshots.items()
            },
            "withheld": {
                "file": None,
                "pin": unit_digest(manifest(snapshots["base"])).hex(),
            },
            "substituted": {
                "file": snapshots["layout"],
                "pin": unit_digest(manifest(snapshots["base"])).hex(),
            },
        },
        "envelopes": envelopes,
        "derivation_fields": [
            "label",
            "snapshot",
            "attestation",
            "rebuild",
            "integrity",
            "derivation",
            "reason",
        ],
        "cases": {
            "derivations": [
                [
                    "local",
                    "base",
                    None,
                    True,
                    "verified",
                    "rebuilt",
                    "local_construction",
                ],
                [
                    "delegated",
                    "base",
                    "base",
                    False,
                    "verified",
                    "attested",
                    "delegated",
                ],
                [
                    "withheld",
                    "withheld",
                    "base",
                    False,
                    "unavailable",
                    "unestablished",
                    "manifest_unavailable",
                ],
                [
                    "substituted",
                    "substituted",
                    "base",
                    False,
                    "mismatch",
                    "unestablished",
                    "manifest_identity",
                ],
                [
                    "unauthorized",
                    "base",
                    "publisher",
                    False,
                    "verified",
                    "unestablished",
                    "unauthorized_certifier",
                ],
                [
                    "signature_unavailable",
                    "base",
                    None,
                    False,
                    "verified",
                    "unestablished",
                    "no_attestation",
                ],
                [
                    "representation_replay",
                    "layout",
                    "base",
                    False,
                    "verified",
                    "unestablished",
                    "statement_mismatch",
                ],
                [
                    "state_replay",
                    "base",
                    "other-state",
                    False,
                    "verified",
                    "unestablished",
                    "statement_mismatch",
                ],
                [
                    "audience_replay",
                    "base",
                    "other-audience",
                    False,
                    "verified",
                    "unestablished",
                    "statement_mismatch",
                ],
                [
                    "role_replay",
                    "base",
                    "r7",
                    False,
                    "verified",
                    "unestablished",
                    "statement_mismatch",
                ],
                *[
                    [
                        f"endorsed_{label}",
                        label,
                        label,
                        False,
                        "verified",
                        "attested",
                        "delegated",
                    ]
                    for label in ("fence", "count", "omission")
                ],
                *[
                    [
                        f"rechecked_{label}",
                        label,
                        label,
                        True,
                        "verified",
                        "contradicted",
                        "rebuild_mismatch",
                    ]
                    for label in ("fence", "count", "omission")
                ],
            ],
            "checkpoints": [
                ["current", "base", 7, ["r7"], "current", "selected_state"],
                ["append", "later", 8, ["r7", "r8"], "current", "selected_state"],
                [
                    "historical",
                    "base",
                    8,
                    ["r7", "r8"],
                    "historical",
                    "earlier_release",
                ],
                [
                    "different",
                    "base",
                    8,
                    ["r8"],
                    "different_state",
                    "different_selected_state",
                ],
                [
                    "replayed",
                    "base",
                    8,
                    ["r7"],
                    "unavailable",
                    "no_authorized_checkpoint",
                ],
                ["missing", "base", 8, [], "unavailable", "no_authorized_checkpoint"],
                [
                    "no_selector",
                    "base",
                    None,
                    ["r7", "r8"],
                    "unavailable",
                    "no_release_selector",
                ],
                [
                    "conflict",
                    "base",
                    8,
                    ["r7", "r8", "fork8"],
                    "conflict",
                    "conflicting_checkpoints",
                ],
                [
                    "superseded",
                    "base",
                    7,
                    ["r7", "r8"],
                    "conflict",
                    "superseded_selector",
                ],
                [
                    "wrong_role",
                    "later",
                    8,
                    ["wrong-role"],
                    "unavailable",
                    "no_authorized_checkpoint",
                ],
                [
                    "cross_scope",
                    "later",
                    8,
                    ["other-history", "private-audience"],
                    "unavailable",
                    "no_authorized_checkpoint",
                ],
                [
                    "older_conflict",
                    "base",
                    8,
                    ["r7", "fork7", "r8"],
                    "different_state",
                    "different_selected_state",
                ],
                ["duplicate", "later", 8, ["r8", "r8"], "current", "selected_state"],
            ],
            "combined": [
                [
                    "historical_derivation",
                    "delegated",
                    "historical",
                    "verified",
                    "attested",
                    "historical",
                ],
                [
                    "current_contradiction",
                    "rechecked_fence",
                    "current",
                    "verified",
                    "contradicted",
                    "current",
                ],
                [
                    "unavailable_freshness",
                    "local",
                    "replayed",
                    "verified",
                    "rebuilt",
                    "unavailable",
                ],
            ],
        },
        "checkpoint_fields": [
            "label",
            "state",
            "selected_release",
            "records",
            "freshness",
            "reason",
        ],
    }


if __name__ == "__main__":
    (OUT / "cases.json").write_text(
        json.dumps(vectors(), indent=2) + "\n", encoding="utf-8"
    )
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((OUT / name).read_bytes()).hexdigest()}  {name}\n"
            for name in ("INDEX.md", "cases.json")
        ),
        encoding="utf-8",
    )
