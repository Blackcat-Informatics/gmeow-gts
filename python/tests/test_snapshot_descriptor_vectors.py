# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the physical descriptor vectors against GIP-snapshot-descriptors.md."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cbor2

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "scripts"))
import gen_snapshot_descriptor_vectors as gen  # noqa: E402
from gts.v2.frame import _payload_digest  # noqa: E402

PHYSICAL = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
DOC = json.loads((PHYSICAL / "cases.json").read_text(encoding="utf-8"))


def test_vectors_are_reproduced_byte_for_byte() -> None:
    segment, case = gen.build()
    assert segment == (PHYSICAL / "segment.bin").read_bytes()
    assert case == DOC["case"]


def test_each_payload_pin_is_the_digest_of_its_decoded_payload() -> None:
    # QM-6: a descriptor is used only when its payload matches the pin it names.
    segment = (PHYSICAL / "segment.bin").read_bytes()
    bodies = {"label": gen.label_body(), "postings": gen.postings_body()}
    for frame in DOC["case"]["frames"][:2]:
        payload = cbor2.dumps([gen.BLOCK, bodies[frame["name"]]], canonical=True)
        assert frame["payload_digest"] == _payload_digest(payload).hex()
        assert (
            cbor2.dumps(payload)
            in segment[frame["offset"] : frame["offset"] + frame["length"]]
        )


def test_catalog_locates_each_descriptor_by_backward_distance() -> None:
    # QM-8 and the native layout's located reference: a child lies `backward_distance`
    # bytes before the catalog and occupies `encoded_length` bytes.
    catalog_start = DOC["case"]["frames"][2]["offset"]
    for frame in DOC["case"]["frames"][:2]:
        assert catalog_start - frame["offset"] > 0
        assert frame["length"] <= catalog_start - frame["offset"]


def test_core_only_query_reads_no_metadata() -> None:
    # QM-8: a core-only query incurs zero metadata reads.
    assert DOC["case"]["cost"]["core_only_metadata_bytes"] == 0


def test_descriptor_lookup_reads_catalog_and_one_frame() -> None:
    cost = DOC["case"]["cost"]
    frames = {f["name"]: f["length"] for f in DOC["case"]["frames"]}
    assert cost["label_lookup_metadata_bytes"] == frames["catalog"] + frames["label"]
    assert cost["text_search_metadata_bytes"] == frames["catalog"] + frames["postings"]


def test_label_is_cut_to_the_rete_limit() -> None:
    # Rete section 6.4: a label is cut to 512 bytes at a character boundary.
    label, key = gen.label_key("é" * 400)
    assert len(label.encode("utf-8")) <= gen.LABEL_CAP
    assert key == label.lower()


def test_full_text_tokens_follow_the_rete_tokenizer() -> None:
    # Rete section 6.3: split on non-alphanumeric runs, lowercase, keep runs of two
    # or more.
    assert gen.tokens("A b, GLUCOSE-levels x") == ["glucose", "levels"]
