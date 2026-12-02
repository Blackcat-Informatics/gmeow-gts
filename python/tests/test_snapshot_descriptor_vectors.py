# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the physical descriptor vectors against GIP-snapshot-descriptors.md.

The reader in this file parses the segment with the library decoder and
recomputes each identifier from its predecessor. It shares no code with the
generator except the registry constants.
"""

from __future__ import annotations

import json
import sys
import unicodedata
from pathlib import Path

import cbor2
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "scripts"))
import gen_snapshot_descriptor_vectors as gen  # noqa: E402
from _snapshot_frames import HEADER, opener  # noqa: E402
from gts.v2.frame import _identifier, decode_frame  # noqa: E402

PHYSICAL = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
DOC = json.loads((PHYSICAL / "cases.json").read_text(encoding="utf-8"))
SEGMENT = (PHYSICAL / "segment.bin").read_bytes()
REGISTRY = 3


def _walk() -> list[dict]:
    """Decode each frame after the header; recompute identifiers from predecessors."""
    offset = len(HEADER)
    predecessor = opener()
    frames = []
    while offset < len(SEGMENT):
        frame = decode_frame(SEGMENT, offset, registry_version=REGISTRY)
        assert frame.identifier == _identifier(predecessor, frame.identity_fields)
        frames.append(
            {
                "offset": offset,
                "length": frame.next_offset - offset,
                "identifier": frame.identifier,
                "predecessor": predecessor,
                "payload_digest": bytes(frame.payload_digest),
                "stored": bytes(frame.stored_payload),
            }
        )
        predecessor = frame.identifier
        offset = frame.next_offset
    return frames


FRAMES = _walk()


def test_segment_is_reproduced_byte_for_byte() -> None:
    segment, case = gen.build()
    assert segment == SEGMENT
    assert case == DOC["case"]


def test_every_frame_names_the_identifier_before_it() -> None:
    assert FRAMES[0]["predecessor"] == opener()
    assert len(FRAMES) == 3
    assert FRAMES[1]["predecessor"] == FRAMES[0]["identifier"]
    assert FRAMES[2]["predecessor"] == FRAMES[1]["identifier"]


def test_catalog_locates_each_descriptor_and_pins_its_payload() -> None:
    catalog = FRAMES[2]
    _, body = _role_and_body(catalog["stored"])
    assert body[0] == gen.TAG_DESCRIPTORS
    descriptors = {}
    for kind, revision, requirement, _coverage, _serves, (
        digest,
        distance,
        encoded,
        _decoded,
    ) in body[2]:
        start = catalog["offset"] - distance
        frame = next(f for f in FRAMES if f["offset"] == start)
        assert frame["length"] == encoded
        assert frame["payload_digest"] == digest
        descriptors[kind] = frame
        assert kind in (1, 2) and revision == 1 and requirement in (1, 2)
    assert set(descriptors) == {1, 2}


def _role_and_body(payload: bytes) -> tuple[int, list]:
    role, body = cbor2.loads(payload)
    return role, body


def test_label_payload_follows_the_label_grammar() -> None:
    _, body = _role_and_body(FRAMES[0]["stored"])
    assert body[:2] == [1, 1]
    entries = body[2]
    assert entries == sorted(entries, key=lambda e: (e[0], e[1]))
    for key, _subject, label in entries:
        assert key == unicodedata.normalize("NFC", label.lower())
        assert label == unicodedata.normalize("NFC", label)


def test_postings_payload_follows_the_postings_grammar() -> None:
    _, body = _role_and_body(FRAMES[1]["stored"])
    assert body[:3] == [2, 1, []]
    tokens = [token for token, _ in body[3]]
    assert tokens == sorted(tokens)
    for _, subjects in body[3]:
        assert subjects == sorted(set(subjects))


def test_core_only_query_reads_no_metadata() -> None:
    assert DOC["case"]["cost"]["core_only_metadata_bytes"] == 0


def test_descriptor_queries_read_catalog_and_one_descriptor() -> None:
    cost = DOC["case"]["cost"]
    catalog = FRAMES[2]["length"]
    assert cost["label_lookup_metadata_bytes"] == catalog + FRAMES[0]["length"]
    assert cost["text_search_metadata_bytes"] == catalog + FRAMES[1]["length"]


@pytest.mark.parametrize(
    ("raw", "label", "key"),
    [
        ("école", "école", "école"),  # decomposed input is stored in NFC
        ("  Alice   Example ", "Alice Example", "alice example"),
        ("STRASSE", "STRASSE", "strasse"),  # full lowercase mapping, not casefolding
    ],
)
def test_label_form_normalises_as_specified(raw: str, label: str, key: str) -> None:
    assert gen.label_form(raw) == (label, key)


def test_label_cut_keeps_a_whole_character() -> None:
    label, key = gen.label_form("é" * 400)
    assert len(label.encode("utf-8")) <= gen.LABEL_CAP
    assert label == "é" * (gen.LABEL_CAP // 2)


def test_full_text_tokens_follow_the_tokenizer() -> None:
    assert gen.tokens("A b, GLUCOSE-levels x") == ["glucose", "levels"]


def test_token_property_is_unicode_17_alphabetic_not_python_isalnum():
    # U+0345 is Alphabetic in UCD 17.0.0 but is not str.isalnum in Python.
    assert gen.is_alphanumeric(0x0345)
    assert gen.tokens("glucoseͅx") == ["glucoseͅx"]


def test_white_space_collapse_uses_unicode_white_space_not_str_isspace():
    # U+001C is whitespace to Python but not White_Space in UCD 17.0.0, so it stays.
    assert not gen.is_white_space(0x001C)
    label, _ = gen.label_form("Alice\x1cExample")
    assert label == "Alice\x1cExample"


def test_final_sigma_is_contextual_and_other_sigma_is_not():
    assert gen.lower_full("ΟΔΟΣ") == "οδος"
    assert gen.lower_full("Σ") == "σ"
    assert gen.lower_full("AΣ b") == "aς b"


def test_label_cut_is_at_a_scalar_boundary_within_the_cap():
    raw = "é" * 300
    label, key = gen.label_form(raw)
    encoded = label.encode("utf-8")
    assert len(encoded) <= gen.LABEL_CAP
    assert encoded.decode("utf-8") == label
    assert key == gen.unicodedata.normalize("NFC", gen.lower_full(label))
