# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reproduce the P10 authority cases from the public snapshot corpus."""

import hashlib
import json
from pathlib import Path
from typing import Any

import cbor2

import gen_native_snapshot_vectors as native
from _fixture_composite import FixtureCompositeKey
from _historical import HistoricalSegmentWriter
from _snapshot_frames import AUTHORITY, HEADER, REGISTRY, opener, snapshot_frame
from gts.v2.content import _read_content_raising
from gts.v2.frame import Frame, decode_frame, encode_plain_frame
from gts.v2.header import Header, Lineage
from gts.v2.range import RangeAccumulator
from gts.v2.rebuild import unit_digest
from gts.v2.signatures import key_identifier, signature_message

ROOT = Path(__file__).resolve().parents[2] / "vectors/v2/P10"
OUT = ROOT / "snapshot-authority"


def edited_prefix(raw: bytes, kind: str, rows: list[Any]) -> tuple[bytes, Frame, int]:
    """Re-encode links and backward references after changing one signed claim."""
    artifact = native.Artifact()
    locations: dict[int, native.Location] = {}
    start = len(HEADER)
    changed = False
    while start < len(raw):
        frame = decode_frame(raw, start, registry_version=REGISTRY)
        role, node = cbor2.loads(bytes(frame.stored_payload))
        assert role == 2
        if kind == "repaginated" and node[0] in (2, 3) and node[1] == 2:
            start = frame.next_offset
            continue
        if kind == "repaginated" and node[0] == 0:
            old = dict(node[-1])[2]
            locations[start - old[1]] = artifact.append(
                [3, 2, native.prefix_page(rows)]
            )
            changed = True
        if kind == "layout" and node[0] in (2, 3) and node[1] == 8:
            start = frame.next_offset
            continue
        if kind == "layout" and node[0] == 0:
            if node[-1].pop()[0] != 8:
                raise ValueError(
                    "the subset fixture requires family 8 as its final root"
                )
            changed = True
        extra = []
        if kind == "all-orders" and node[0] == 0:
            for family, perm in [(9, (3, 1, 2, 0)), (10, (3, 2, 0, 1))]:
                ordered = sorted(tuple(row[i] for i in perm) for row in rows)
                top, _ = native.tree(artifact, family, ordered)
                extra.append((family, top.location))
            changed = True
        target = len(artifact.data)
        if node[0] in (0, 2):
            entries = node[-1]
            for entry in entries:
                child_start = start - entry[-1][1]
                entry[-1] = locations[child_start].relative_to(target)
        if extra:
            node[-1].extend([family, loc.relative_to(target)] for family, loc in extra)
        if not changed:
            if kind == "count" and node[0] == 0:
                node[4] += 1
                changed = True
            elif kind == "fence" and node[:2] == [2, 2] and len(node[3]) >= 2:
                node[3][1][1][-1] += 1  # False second lower fence of an SPOG directory.
                changed = True
            elif kind == "omission" and node[:2] == [3, 2] and len(node[2]) >= 2:
                node[2].pop()  # A row disappears from this advertised order.
                changed = True
        locations[start] = artifact.append(node)
        start = frame.next_offset
    assert changed or kind == "base"
    result = bytes(artifact.data)
    return result, decode_frame(result, target, registry_version=REGISTRY), target


def vectors() -> tuple[dict[str, Any], dict[str, bytes]]:
    history = unit_digest(b"snapshot authority public fixture history")
    keys = {
        role: FixtureCompositeKey(
            hashlib.sha512(b"gts2 snapshot authority " + role.encode()).digest()
        )
        for role in ("certifier", "publisher", "release")
    }
    public = {role: key.public_bytes() for role, key in keys.items()}
    ids = {role: key_identifier(2, value) for role, value in public.items()}
    built = native.fixture()
    source = built["source.bin"]
    oracle = json.loads(built["cases.json"])
    base_state = bytes.fromhex(oracle["source_state"])
    snapshots: dict[str, dict[str, Any]] = {}
    manifest_frames = {}
    changed_prefixes = {}
    for name in (
        "base",
        "layout",
        "all-orders",
        "repaginated",
        "fence",
        "count",
        "omission",
    ):
        raw, frame, start = edited_prefix(
            built["snapshot.bin"], name, oracle["quads_spog"]
        )
        file = f"{name}.bin"
        if name == "base":
            assert (
                raw == built["snapshot.bin"]
                and frame.payload_digest.hex() == oracle["pin"]
            )
            file = "../snapshot-native-layout/snapshot.bin"
        else:
            changed_prefixes[file] = raw
        snapshots[name] = {
            "file": file,
            "pin": frame.payload_digest.hex(),
            "manifest_offset": start,
            "manifest_length": frame.next_offset - start,
            "manifest_payload": bytes(frame.stored_payload).hex(),
        }
        manifest_frames[name] = frame
    graph = oracle["graph_scoped"]
    start = graph["start"]
    frame = decode_frame(built["graph-scoped.bin"], start, registry_version=REGISTRY)
    assert frame.payload_digest.hex() == graph["manifest"]
    snapshots["graph-scoped"] = {
        "file": "../snapshot-native-layout/graph-scoped.bin",
        "pin": graph["manifest"],
        "manifest_offset": start,
        "manifest_length": frame.next_offset - start,
        "manifest_payload": bytes(frame.stored_payload).hex(),
    }
    manifest_frames["graph-scoped"] = frame
    base = snapshots["base"]
    assert snapshots["repaginated"]["pin"] != base["pin"]
    changed_prefixes["manifest-only.bin"] = built["snapshot.bin"][
        base["manifest_offset"] :
    ]
    snapshots["manifest-only"] = {
        **base,
        "file": "manifest-only.bin",
        "available_from": base["manifest_offset"],
    }
    read = _read_content_raising(source)
    head = read.wire.segments[-1].head
    assert head is not None
    # The stored appended segment declares registry version 1.
    appended = HistoricalSegmentWriter(
        Header(registry_version=1, lineage=Lineage(head, 1))
    )
    later = appended.commit()
    after = appended.to_bytes()
    joined = _read_content_raising(source + after)
    assert not joined.findings
    assert [
        frame.link.effective_identifier
        for ordinal, segment in enumerate(joined.wire.segments)
        for frame in segment.frames
        if frame.position == joined.last_commits[ordinal]
    ] == [base_state, later]
    envelopes = {}
    header_id = opener()

    def envelope(label: str, fields: list[Any], role: str) -> None:
        key = ids[role]
        unsigned = snapshot_frame(header_id, AUTHORITY, fields)
        authority = decode_frame(unsigned, registry_version=REGISTRY)
        message = signature_message(2, key, header_id, authority.identifier)
        assert unsigned[-1:] == cbor2.dumps([])
        signed = unsigned[:-1] + cbor2.dumps([[2, key, keys[role].sign(message)]])
        tree = RangeAccumulator(header_id)
        tree.append(authority.identifier)
        commit = encode_plain_frame(
            authority.identifier, 14, [1, tree.root().digest], b""
        )
        envelopes[label] = {
            "key": role,
            "signed_segment": (HEADER + signed + commit).hex(),
            "authority_offset": len(HEADER),
            "authority_length": len(signed),
            "payload": bytes(authority.stored_payload).hex(),
            "p6_message": message.hex(),
        }

    def derivation(
        label: str,
        snapshot: str,
        role: str = "certifier",
        edits: dict[int, Any] | None = None,
    ) -> None:
        frame = manifest_frames[snapshot]
        _, m = cbor2.loads(bytes(frame.stored_payload))
        fields = [
            "gts2 snapshot derivation",
            1,
            ids[role],
            history,
            [1, base_state],
            [1, 1],
            [1],
            [1],
            [m[1], [f[0] for f in m[6]], []],
            [m[4], m[2]],
            frame.payload_digest,
        ]
        for index, value in (edits or {}).items():
            fields[index] = value
        envelope(label, fields, role)

    for label in (
        "base",
        "layout",
        "all-orders",
        "repaginated",
        "fence",
        "count",
        "omission",
    ):
        derivation(label, label)
    derivation("graph-scoped", "graph-scoped")
    derivation("publisher", "base", role="publisher")
    derivation("other-state", "base", edits={4: [1, later]})
    derivation("other-audience", "base", edits={6: [2]})
    derivation("unknown-required", "base", edits={8: [1, list(range(9)), [1]]})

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
        "revision": 1,
        "history": history.hex(),
        "public_keys": {name: key.hex() for name, key in public.items()},
        "key_ids": {role: key_id.hex() for role, key_id in ids.items()},
        "derivation_grants": ["certifier"],
        "release_grants": ["release"],
        "source_file": "../snapshot-native-layout/source.bin",
        "source_state": base_state.hex(),
        "family_grants": [
            [1, list(range(9)), []],
            [1, list(range(11)), []],
            [1, [*range(6), 9, 10], []],
        ],
        "capacity": {
            "authority_frame_bytes": 8192,
            "manifest_bytes": 4096,
            "checkpoints": 8,
        },
        "appended_segment": after.hex(),
        "later_state": later.hex(),
        "snapshots": {
            **snapshots,
            "withheld": {
                "file": None,
                "pin": snapshots["base"]["pin"],
            },
            "substituted": {
                **snapshots["layout"],
                "pin": snapshots["base"]["pin"],
            },
        },
        "envelopes": envelopes,
    }, changed_prefixes


if __name__ == "__main__":
    evidence, prefixes = vectors()
    for name, data in prefixes.items():
        (OUT / name).write_bytes(data)
    (OUT / "materials.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((OUT / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted(["INDEX.md", "cases.json", "materials.json", *prefixes])
        ),
        encoding="utf-8",
        newline="\n",
    )
