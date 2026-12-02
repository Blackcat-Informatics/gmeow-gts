# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the physical descriptor vectors against GIP-snapshot-descriptors.md.

The reader in this file parses the segment with the library decoder and
recomputes each identifier from its predecessor. It shares no code with the
generator except the registry constants.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import sys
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
NORMALIZATION_TEST = (
    ROOT
    / "python"
    / "tests"
    / "fixtures"
    / "unicode-17.0.0"
    / "NormalizationTest.txt.gz"
)
NORMALIZATION_TEST_SHA256 = (
    "5019ffd530751a741900c849c0e010332f142a3612234639bd200b82138a87db"
)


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
        assert key == gen.nfc(label.lower())
        assert label == gen.nfc(label)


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
    assert key == gen.nfc(gen.lower_full(label))


def test_nfc_reorders_by_unicode_17_combining_class_before_composing():
    # Canonical ordering puts U+05AE (ccc 228) first and U+0315 (ccc 232) last. U+05AE
    # does not block a + U+0300, so the pair composes. Unicode 15.1 (stdlib) disagrees.
    raw = "\u0061\u0315\u0300\u05ae\u0897\u0062"
    assert gen.nfc(raw) == "\u00e0\u05ae\u0897\u0315\u0062"


def test_nfc_composes_a_leading_jamo_sequence_algorithmically():
    # L + V + T composes to one syllable: U+1100 U+1161 U+11A8 is U+AC01.
    assert gen.nfc("\u1100\u1161\u11a8") == "\uac01"


def test_nfc_matches_normalization_test_suite_for_nfc_columns():
    # Each row is c1;c2;c3;c4;c5 with NFC columns c2 (for c1..c3) and c4 (for c4..c5).
    data = gzip.decompress(NORMALIZATION_TEST.read_bytes())
    assert hashlib.sha256(data).hexdigest() == NORMALIZATION_TEST_SHA256
    checked = 0
    for line in data.decode("utf-8").splitlines():
        if not line or line.startswith("#") or line.startswith("@"):
            continue
        columns = [
            "".join(chr(int(cp, 16)) for cp in field.split())
            for field in line.split("#", 1)[0].split(";")[:5]
        ]
        c1, c2, c3, c4, c5 = columns
        assert c2 == gen.nfc(c1) == gen.nfc(c2) == gen.nfc(c3), line
        assert c4 == gen.nfc(c4) == gen.nfc(c5), line
        checked += 1
    assert checked > 18000


def test_label_cut_is_taken_on_the_composed_form():
    # "e" + U+0301 composes to two bytes: 511 bytes plus the composite exceed the cap.
    # The cut keeps whole characters of the NFC form and drops the composite.
    label, _ = gen.label_form("a" * 511 + "é")
    assert label == "a" * 511
