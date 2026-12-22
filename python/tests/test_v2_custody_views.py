# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""The four views of the custody file, read with and without the key of scope A.

`custody.json` names two scopes of one file and its original, checkpoint, predecessor
and restored views. Without the key of A its two sealed frames stay closed, B keeps its
members and every outer check keeps its result (P8 7.2; application guide, 5.13).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import cbor2
import pytest
from blake3 import blake3

from gts.v2.access import Access
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.signatures import HeldKey, key_identifier

_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
_CASE = json.loads((_VECTORS / "examples" / "custody.json").read_text(encoding="utf-8"))
_MLDSA65_ED25519 = 2


def _members(*scopes: int) -> dict[bytes, tuple[str, bytes | None]]:
    """Return the state and bytes of the two members of each scope, by their digest.

    `examples/INDEX.md` defines the members: a record of the scope, then an inventory
    that names the record twice.
    """

    def digest(unit: bytes) -> bytes:
        return blake3(unit, derive_key_context="gts2 unit").digest()

    members: dict[bytes, tuple[str, bytes | None]] = {}
    for scope in (_CASE["scopes"][index] for index in scopes):
        record = cbor2.dumps(["sample", scope["scope"], b"green"], canonical=True)
        pin = [[1, digest(record)], len(record)]
        manifest = cbor2.dumps(["inventory", 1, [pin, pin]], canonical=True)
        for stated, raw in ((scope["record"], record), (scope["manifest"], manifest)):
            name = digest(raw)
            assert stated == [[1, name.hex()], len(raw)]
            members[name] = ("complete", raw)
    return members


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize(
    ("view", "commits"),
    [("original", 2), ("checkpoint", 2), ("predecessor", 1), ("restored", 1)],
)
def test_a_view_without_the_key_of_a_keeps_b_and_its_outer_checks(
    view: str, commits: int, access: Access
) -> None:
    stated = _CASE["views"][view]
    if isinstance(stated, str):  # a copy names the view that it is a copy of
        stated = _CASE["views"][stated]
    raw = (_VECTORS / "examples" / "custody.gts").read_bytes()[: stated["length"]]
    assert hashlib.sha256(raw).hexdigest() == stated["sha256"]
    public = (_VECTORS / "P12" / "validator.bin").read_bytes()
    signer = HeldKey(key_identifier(_MLDSA65_ED25519, public), _MLDSA65_ED25519, public)
    key_a, key_b = (
        SegmentKey(*map(bytes.fromhex, scope["external_segment_key"]))
        for scope in _CASE["scopes"]
    )

    def read(*keys: SegmentKey) -> ContentRead:
        result = read_content(
            raw,
            ContentCapacity(access=access),
            trusted_keys=(signer.key_id,),
            held_keys=(signer,),
            sealing_input=SealingInput(keys),
        )
        assert isinstance(result, ContentRead)
        return result

    both, alone = read(key_a, key_b), read(key_b)
    assert both.visibility is not None and alone.visibility is not None
    assert both.visibility.unopened_sealed == 0
    assert alone.visibility.unopened_sealed == 2
    assert both.opaque_reasons == {}
    assert alone.opaque_reasons == {(0, 2): "missing_key", (0, 3): "missing_key"}

    def unheld(result: ContentRead) -> list[tuple[int | None, int | None]]:
        return [
            (finding.position, finding.count)
            for finding in result.findings
            if finding.code == "segment_key_not_held"
        ]

    assert unheld(both) == []
    assert unheld(alone) == [(2, 2)]

    def members(result: ContentRead) -> dict[bytes, tuple[str, bytes | None]]:
        assert result.fold is not None
        return {
            item.name[1]: (item.state, item.bytes())
            for item in result.fold.blob_declarations
        }

    assert members(both) == _members(0, 1)
    assert members(alone) == _members(1)

    before, after = both.wire.segments[0], alone.wire.segments[0]
    assert [frame.link for frame in after.frames] == [f.link for f in before.frames]
    assert after.head == before.head == bytes.fromhex(stated["commit"])
    assert alone.last_commits == both.last_commits == {0: 6 + commits}
    assert alone.authentication == both.authentication
    signatures = [
        (result.outcome.status, result.authenticated)
        for _, results in alone.authentication[0].signatures
        for result in results
    ]
    assert signatures == [("valid", True)] * commits
