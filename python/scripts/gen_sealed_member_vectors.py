# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the physical sealed segments of GIP-sealed-member-partial-reads.md.

Each case is one segment of sealed packs and sealed member indexes written under
one segment key, with the layouts that the logical traces of the proposal
describe. The expected findings are written here from the rules of `P8-43`,
`P8-44`, `P8-62` and the opening procedure of `P8` section 7.2, not computed by a
reader; `python/tests/test_sealed_member_physical.py` reads the segments and
compares. A case whose input is larger than 1 MiB is not stored: the file records
its length and SHA-256, and the test regenerates it.

Run `python scripts/gen_sealed_member_vectors.py` from `python/`. The output is
deterministic, with the zstd caveat that `reference_encoder_available` states.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import cbor2

from gen_snapshot_recipient_vectors import pad, seal
from gts.v2._zstd import compressed_payload, reference_compressor
from gts.v2.frame import _identifier, _payload_digest
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.rebuild import unit_digest

OUT = (
    Path(__file__).resolve().parents[2]
    / "vectors/v2/proposals/sealed-member-partial-reads"
)
PHYSICAL = OUT / "physical"

NR = 1 << 20
REGISTRY = 3
HEADER = cbor2.dumps([1, 2, REGISTRY, 1, [1], [1], [1]])
_HEAD = decode_header(HEADER).identifier
assert _HEAD is not None
OPENER: bytes = _HEAD
# The key material of vectors/v2/P8/p8-members.
KEY_ID = bytes([0x11]) * 32
SEGMENT_KEY = bytes(range(32))
CONTEXT = bytes(range(0xA0, 0xAC))
CAPACITY = {
    "stored_bytes_per_frame": 67108864,
    "decoded_bytes_per_frame": 67108864,
    "decoded_bytes_per_read": 68719476736,
    "items_per_read": 67108864,
}
STORE_LIMIT = 1 << 20

# Inner type codes of `sealed_inner_type` (P8 section 3.2).
PACK, MEMBERS = 9, 10
UNKNOWN_TYPE = 200


def member(body: bytes) -> bytes:
    return unit_digest(body)


class Seg:
    """One segment under construction: items, ordinals and the P5 range."""

    def __init__(self, registry: int = REGISTRY) -> None:
        header = cbor2.dumps([1, 2, registry, 1, [1], [1], [1]])
        head = decode_header(header).identifier
        assert head is not None
        self.opener: bytes = head
        self.data = bytearray(header)
        self.items: list[tuple[int, int]] = [(0, len(header))]
        self.previous = head
        self.range = RangeAccumulator(head)
        self.ordinal = 0
        self.layout: list[str] = []
        self.positions: dict[int, int] = {}
        self.pack_sizes: dict[int, int] = {}

    def _put(
        self,
        kind: int,
        critical: bool,
        transparent: bool,
        content: Sequence[object],
        data: bytes,
    ) -> int:
        fields = [
            kind,
            critical,
            transparent,
            list(content),
            len(data),
            _payload_digest(data),
        ]
        fid = _identifier(self.previous, b"".join(cbor2.dumps(v) for v in fields))
        encoded = cbor2.dumps([2, *fields, [1], data, fid, []])
        start = len(self.data)
        self.data.extend(encoded)
        self.items.append((start, len(self.data)))
        ordinal = self.ordinal
        if not transparent:
            self.positions[ordinal] = len(self.items) - 1
            self.previous = fid
            self.range.append(fid)
            self.ordinal += 1
        return ordinal

    def keys(self) -> int:
        payload = cbor2.dumps([[[KEY_ID, 1, CONTEXT]], []])
        self.layout.append("keys")
        return self._put(17, False, False, [1, 0], payload)

    def commit(self) -> int:
        self.layout.append("commit")
        return self._put(
            14, False, False, [self.ordinal, self.range.root().digest], b""
        )

    def transparent(self) -> None:
        """A frame of a type no reader holds that is transparent."""
        self.layout.append("transparent frame of an unknown type")
        self._put(UNKNOWN_TYPE, False, True, [], b"")

    def no_identifier(self, transparent: bool = False) -> int:
        """A frame with no effective identifier (`P1` section 3.4): no ordinal."""
        self.layout.append(
            ("transparent " if transparent else "")
            + "frame with no effective identifier"
        )
        encoded = cbor2.dumps(
            [
                2,
                UNKNOWN_TYPE,
                False,
                transparent,
                [],
                "x",
                bytes(32),
                [1],
                b"",
                None,
                [],
            ]
        )
        start = len(self.data)
        self.data.extend(encoded)
        self.items.append((start, len(self.data)))
        return len(self.items) - 1

    def unattributed(self) -> int:
        """A sealed frame whose `content` gives no `key_index` (`P8-19`)."""
        self.layout.append("sealed, content gives no key_index")
        return self._put(18, True, False, [], bytes(32))

    def _seal(
        self,
        inner_type: int,
        inner_content: Sequence[object],
        payload: bytes,
        *,
        compress: bool,
        tamper: bool,
    ) -> int:
        ordinal = self.ordinal
        storage: list[int] = [1]
        stored = payload
        if compress:
            packed = compressed_payload(payload, reference_compressor())
            assert packed is not None
            storage, stored = [2, 1], packed
        inner = [
            inner_type,
            list(inner_content),
            len(payload),
            _payload_digest(payload),
            storage,
            stored,
        ]
        ad = cbor2.dumps([self.opener, KEY_ID, CONTEXT, 0, ordinal])
        sv, ciphertext = seal(SEGMENT_KEY, ad, pad(cbor2.dumps(inner)))
        if tamper:
            ciphertext = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        return self._put(18, True, False, [0, ordinal, sv], ciphertext)

    def pack(
        self,
        bodies: Sequence[bytes],
        *,
        claim: int | None = None,
        compress: bool = False,
        tamper: bool = False,
        label: str = "",
    ) -> int:
        """A sealed pack of `chunk` members, one for each body."""
        directory = [[1, [member(b)], len(b)] for b in bodies]
        payload = cbor2.dumps([directory, b"".join(bodies)])
        count = len(bodies) if claim is None else claim
        content = [count, sum(len(b) for b in bodies)]
        self.layout.append(label or f"pack of {len(bodies)} member(s)")
        ordinal = self._seal(PACK, content, payload, compress=compress, tamper=tamper)
        self.pack_sizes[ordinal] = len(bodies)
        return ordinal

    def terms(self) -> int:
        """A valid sealed `terms` frame under the key (an inner frame, no pack)."""
        payload = bytes.fromhex(
            "828184018100811151687474703a2f2f652f6c6f6f6b75702f3680"
        )
        self.layout.append("sealed terms frame")
        return self._seal(
            1, [0, [[1, 1]], 2, 16], payload, compress=False, tamper=False
        )

    def index(
        self,
        first: int,
        entries: Sequence[tuple[bytes, int, int]],
        *,
        count: int | None = None,
        compress: bool = False,
    ) -> int:
        """A sealed member index; `entries` are sorted here (`P8-43`)."""
        ordered = sorted(entries)
        payload = cbor2.dumps([list(e) for e in ordered])
        claimed = len(ordered) if count is None else count
        self.layout.append(f"member index, first {first}")
        return self._seal(
            MEMBERS, [first, claimed], payload, compress=compress, tamper=False
        )


def entries(ordinal: int, bodies: Sequence[bytes]) -> list[tuple[bytes, int, int]]:
    return [(member(b), ordinal, i) for i, b in enumerate(bodies)]


A3, B3 = [b"a", b"b", b"c"], [b"d", b"e", b"f"]
ONE_A, ONE_B, ONE_C, ONE_D = [b"a"], [b"b"], [b"c"], [b"d"]


def finding(seg: Seg, ordinal: int, code: str, reason: str) -> dict[str, Any]:
    return {
        "ordinal": ordinal,
        "position": seg.positions[ordinal],
        "code": code,
        "reason": reason,
    }


def case_two_runs(seg: Seg) -> dict[str, Any]:
    seg.keys()
    big = [b"a"] * NR
    seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    first = seg.index(0, entries(1, big), compress=True)
    seg.pack(ONE_B)
    second = seg.index(first, entries(3, ONE_B))
    seg.commit()
    return {
        "trace": "conforming-two-runs",
        "note": (
            "two runs of a conforming writer: a pack of Nr members and its index, a "
            "pack of one member and its index, whose first is the ordinal of the "
            "previous index; both admitted, both claims borne out, both runs followed "
            "by their index"
        ),
        "expect": {
            "opening": [],
            "index": [],
            "admitted": [first, second],
            "claims": [],
        },
    }


def case_unattributed_names_first(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(ONE_A)
    odd = seg.unattributed()
    seg.pack(ONE_B)
    index = seg.index(odd, entries(3, ONE_B))
    seg.commit()
    return {
        "trace": "unattributed-candidate-names-opaque-ordinal",
        "note": (
            "an index whose first names the unattributed frame is admitted, so no "
            "layout finding; a whole read still fails the P8-44 clause on first, "
            "since the unattributed frame is no member index; the forward read makes "
            "no claim"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [],
            "admitted": [index],
            "claims": [finding(seg, index, "index_claim_failed", "sealed_members")],
        },
    }


def case_unattributed_bogus_entry(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.terms()
    odd = seg.unattributed()
    pack = seg.pack(ONE_A)
    bogus = (bytes(32), pack, 0)
    index = seg.index(0, [*entries(pack, ONE_A), bogus])
    seg.commit()
    return {
        "trace": "unattributed-candidate-applies-to-every-key",
        "note": (
            "an unattributed frame, a pack and an index with first 0 and one entry "
            "that no pack bears out: admitted by both accesses, with no layout "
            "finding; the whole read reports the failed claim of P8-44 at the index, "
            "the forward read none"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [],
            "admitted": [index],
            "claims": [finding(seg, index, "index_claim_failed", "sealed_members")],
        },
    }


def case_transparent(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(ONE_A)
    seg.transparent()
    seg.transparent()
    index = seg.index(0, entries(1, ONE_A))
    seg.commit()
    return {
        "trace": "transparent-frames-are-skipped-by-the-neighbour-rule",
        "note": (
            "two transparent frames of an unknown type between the last pack and its "
            "index: the neighbour is the pack, the index is admitted; the trace names "
            "a clear transparent frame (a parity frame) as well, which no case here "
            "writes"
        ),
        "expect": {"opening": [], "index": [], "admitted": [index], "claims": []},
    }


def case_broken_not_boundary(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(A3)
    broken = seg.index(1, entries(1, A3))
    seg.pack(B3)
    index = seg.index(0, [*entries(1, A3), *entries(3, B3)])
    seg.commit()
    return {
        "trace": "broken-index-leaves-boundary-first-zero-admitted",
        "note": (
            "an index whose first names its neighbour pack breaks the layout, is "
            "no boundary, and the later index with first 0 covers both packs and "
            "is admitted; the packs' members total at most Nr, so P8-45 forms one "
            "run from them, whose last pack the later index directly follows"
        ),
        "expect": {
            "opening": [],
            "index": [finding(seg, broken, "malformed_value", "unordered_or_repeated")],
            "admitted": [index],
            "claims": [],
        },
    }


def case_unresolved_then_run(seg: Seg) -> dict[str, Any]:
    seg.keys()
    lost = seg.pack(ONE_A, tamper=True, label="pack, ciphertext changed")
    seg.pack(ONE_B, claim=2, label="pack whose member_count is wrong")
    bad = lost + 1
    seg.pack(ONE_C)
    first = seg.index(lost, entries(3, ONE_C))
    seg.pack(ONE_D)
    second = seg.index(first, entries(5, ONE_D))
    seg.commit()
    return {
        "trace": "unresolved-admission-resets-state-for-next-run",
        "note": (
            "a frame that does not open and a pack that is not counted, then an index "
            "whose first names the unopened frame: admitted without a layout claim; "
            "the next index names it, and is admitted; a whole read makes no claim "
            "for a key with a frame it did not open"
        ),
        "expect": {
            "opening": [
                finding(seg, lost, "seal_failed", "aead"),
                finding(seg, bad, "malformed_value", "inconsistent_counts"),
            ],
            "index": [],
            "admitted": [first, second],
            "claims": [],
        },
    }


def case_collision_unattributed(seg: Seg) -> dict[str, Any]:
    seg.keys()
    pack = seg.pack(ONE_A)
    odd = seg.unattributed()
    index = seg.index(odd, [])
    seg.commit()
    return {
        "trace": "collision-unattributed-neighbour-rejected",
        "note": (
            "an index whose first names its unattributed neighbour is refused; the "
            "pack's run has no index directly after it, so a whole read fails the "
            "missing-run claim at the pack and a forward read does not"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_precedence(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(A3)
    index = seg.index(2, entries(1, A3), count=99)
    seg.commit()
    return {
        "trace": "reason-precedence-counts-before-first",
        "note": (
            "an index with a wrong entry_count and a first equal to its own ordinal: "
            "the count mismatch is reported, and not out_of_range"
        ),
        "expect": {
            "opening": [],
            "index": [finding(seg, index, "malformed_value", "inconsistent_counts")],
            "admitted": [],
            "claims": [],
        },
    }


def case_collision_pack(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(A3)
    index = seg.index(1, entries(1, A3))
    seg.commit()
    return {
        "trace": "decided-pack-cannot-be-predecessor",
        "note": (
            "a nonzero first equal to the ordinal of the neighbour pack: refused with "
            "unordered_or_repeated; the refused index still ends the pack's run, so "
            "there is no missing-run claim"
        ),
        "expect": {
            "opening": [],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [],
        },
    }


def case_no_identifier(seg: Seg) -> dict[str, Any]:
    seg.keys()
    pack = seg.pack(ONE_A)
    seg.no_identifier()
    index = seg.index(0, entries(1, ONE_A))
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a frame with no effective identifier between the last pack and "
            "its index has no ordinal and is the neighbour of the index, so the "
            "index breaks the layout; it also stands directly after the pack, so a "
            "whole read fails the missing-run claim at the pack and a forward "
            "read does not"
        ),
        "expect": {
            "opening": [],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_no_identifier_after_pack(seg: Seg) -> dict[str, Any]:
    seg.keys()
    pack = seg.pack(ONE_A)
    seg.no_identifier()
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a frame with no effective identifier directly after the last pack, "
            "with no index: it is no member index, so a whole read fails the "
            "missing-run claim at the pack, and a forward read makes no claim; "
            "it changes no run counter"
        ),
        "expect": {
            "opening": [],
            "index": [],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_transparent_no_identifier(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.pack(ONE_A)
    seg.no_identifier(transparent=True)
    index = seg.index(0, entries(1, ONE_A))
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a transparent frame with no effective identifier between the last "
            "pack and its index is passed over, not taken as the neighbour of "
            "the nontransparent clause: the index is admitted and the run "
            "has its index directly after its last pack"
        ),
        "expect": {"opening": [], "index": [], "admitted": [index], "claims": []},
    }


def case_keys_before_unattributed(seg: Seg) -> dict[str, Any]:
    keys = seg.keys()
    odd = seg.unattributed()
    pack = seg.pack(ONE_A)
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a keys frame whose next nontransparent item is an unattributed sealed "
            "frame breaks the layout of P8-61 and adds no entry, so the sealed "
            "frames after it name a key index the table does not hold; both "
            "accesses judge the keys frame before any frame is opened"
        ),
        "expect": {
            "opening": [
                finding(seg, keys, "malformed_value", "unordered_or_repeated"),
                finding(seg, odd, "malformed_value", "wrong_length"),
                finding(seg, pack, "malformed_value", "out_of_range"),
            ],
            "index": [],
            "admitted": [],
            "claims": [],
        },
    }


def case_no_identifier_between_packs(seg: Seg) -> dict[str, Any]:
    seg.keys()
    big = [b"a"] * NR
    pack = seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    seg.no_identifier()
    seg.pack(ONE_B)
    index = seg.index(0, [])
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a pack of Nr members, a frame with no effective identifier, a pack of "
            "one member and an index with first 0: the frame has no ordinal and "
            "changes no counter, so the two counted packs exceed Nr and both "
            "accesses refuse the index on the size bound; a whole read also fails "
            "the missing-run claim at the pack of Nr members, which the frame "
            "without an identifier directly follows"
        ),
        "expect": {
            "opening": [],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_certain_cut(seg: Seg) -> dict[str, Any]:
    seg.keys()
    seg.terms()
    odd = seg.unattributed()
    big = [b"a"] * NR
    pack = seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    seg.pack(ONE_B)
    index = seg.index(0, [])
    seg.commit()
    return {
        "trace": "certain-break-from-counted-packs-after-unattributed",
        "note": (
            "an unattributed frame, a pack of Nr members, a pack of one member and "
            "an index with first 0 and no entry: the counted packs after the "
            "unattributed frame alone exceed Nr, so both accesses refuse the index "
            "for layout; a whole read also fails the missing-run claim at the "
            "pack of Nr members, whose run the next pack ends"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_cascade_after_size(seg: Seg) -> dict[str, Any]:
    seg.keys()
    big = [b"a"] * NR
    pack = seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    seg.pack(ONE_B)
    refused = seg.index(0, [])
    seg.pack(ONE_C)
    named = seg.index(refused, [])
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a pack of Nr members, a pack of one member, an index with first 0 and "
            "no entry, a pack of one member and an index whose first names the "
            "first index: the first index is refused on the size bound and stays "
            "no boundary, so the second names a frame that is not the last "
            "admitted index and a pack stands between them; place refuses it and "
            "the counters, which still hold the packs of the refused run, break "
            "the size bound too. The replaced rule admits the second index. A "
            "whole read also fails the missing-run claim at the pack of Nr "
            "members, whose run the next pack ends"
        ),
        "expect": {
            "opening": [],
            "index": [
                finding(seg, refused, "malformed_value", "unordered_or_repeated"),
                finding(seg, named, "malformed_value", "unordered_or_repeated"),
            ],
            "admitted": [],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_certain_cut_after_unresolved(seg: Seg) -> dict[str, Any]:
    seg.keys()
    lost = seg.pack(ONE_A, tamper=True, label="pack, ciphertext changed")
    big = [b"a"] * NR
    seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    seg.pack(ONE_B)
    index = seg.index(0, [])
    seg.commit()
    return {
        "trace": None,
        "note": (
            "a frame under the key that does not open, a pack of Nr members, a pack "
            "of one member and an index with first 0 and no entry: first 0 lies in "
            "the window from the last admitted index to the unresolved frame, but "
            "the two counted packs after the unresolved frame exceed Nr, so both "
            "accesses refuse the index for layout; a whole read makes no claim for "
            "a key with a frame it did not open"
        ),
        "expect": {
            "opening": [finding(seg, lost, "seal_failed", "aead")],
            "index": [finding(seg, index, "malformed_value", "unordered_or_repeated")],
            "admitted": [],
            "claims": [],
        },
    }


def _lost_size_run(seg: Seg, unlisted: bool) -> tuple[int, int, int]:
    """Keys, a pack of Nr members, an unattributed frame, a pack of one member, and
    an index with first 0 that lists every member, or every member but the last."""
    seg.keys()
    big = [b"a"] * NR
    pack = seg.pack(big, compress=True, label=f"pack of {NR} members (Nr)")
    odd = seg.unattributed()
    last = seg.pack(ONE_B)
    listed = entries(pack, big) + ([] if unlisted else entries(last, ONE_B))
    index = seg.index(0, listed, compress=True)
    seg.commit()
    return pack, odd, index


def case_lost_size_finding(seg: Seg) -> dict[str, Any]:
    pack, odd, index = _lost_size_run(seg, unlisted=False)
    return {
        "trace": "unattributed-frame-loses-size-finding",
        "note": (
            "the size break of the unattributed-frame case of the proposal, which the "
            "unattributed frame between the two packs loses: the index with first 0 "
            "is admitted with no "
            "layout finding, and its entries list every member, so the whole read "
            "gives no P8-44 finding. The run of the pack of Nr members is followed "
            "by the unattributed frame and not by its index, so the whole read gives "
            "the missing-run claim at that pack; the forward read makes no claim"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [],
            "admitted": [index],
            "claims": [finding(seg, pack, "index_claim_failed", "sealed_members")],
        },
    }


def case_lost_size_finding_unlisted(seg: Seg) -> dict[str, Any]:
    pack, odd, index = _lost_size_run(seg, unlisted=True)
    return {
        "trace": "unattributed-frame-loses-size-finding",
        "note": (
            "the segment of case unattributed-frame-loses-size-finding with the entry "
            "of the one-member pack left out of the index: the layout outcome is the "
            "same, and the whole read adds index_claim_failed at the index for the "
            "member no entry lists; the forward read makes no claim, so the claim "
            "is judged on the whole read alone"
        ),
        "expect": {
            "opening": [finding(seg, odd, "malformed_value", "wrong_length")],
            "index": [],
            "admitted": [index],
            "claims": [
                finding(seg, pack, "index_claim_failed", "sealed_members"),
                finding(seg, index, "index_claim_failed", "sealed_members"),
            ],
        },
    }


def case_reset_at_opener(first: Seg, second: Seg) -> dict[str, Any]:
    """Segment 1 ends with U set and counters at their cap; segment 2 must not see them.

    In segment 1 the unresolved frame sets U and the counting start, the pack of Nr
    members and the pack of one member leave n at 2 and s at Nr + 1. Segment 2 holds
    one counted pack and an index with first 0. With the state reset at its opener,
    n is 1 and the index is admitted. If the state of segment 1 carried over, U would
    make the candidate window [0, 1] and n = 2 with s >= Nr + 1 would break the size
    condition, so the index would be refused.
    """
    first.keys()
    lost = first.pack(ONE_A, tamper=True, label="pack, ciphertext changed")
    first.pack([b"a"] * NR, compress=True, label=f"pack of {NR} members (Nr)")
    first.pack(ONE_B)
    first.commit()
    second.keys()
    counted = second.pack(ONE_C)
    index = second.index(0, entries(counted, ONE_C))
    second.commit()
    return {
        "trace": "segment-reset-at-opener",
        "note": (
            "two segments. Segment 1 leaves an unresolved frame, a pack of Nr members "
            "and a pack of one member: U, the counting start and the counters n and s "
            "are dirty at its end. Segment 2 opens with its own keys frame, then one "
            "counted pack and an index with first 0 that the admitted layout accepts "
            "with clean state; a carried-over state would refuse it. Both segments "
            "are judged separately, each with its own opening and claims"
        ),
        "expect": {
            "segments": [
                {
                    "opening": [finding(first, lost, "seal_failed", "aead")],
                    "index": [],
                    "admitted": [],
                    "claims": [],
                },
                {
                    "opening": [],
                    "index": [],
                    "admitted": [index],
                    "claims": [],
                },
            ]
        },
    }


SEGMENTED: dict[str, Callable[[Seg, Seg], dict[str, Any]]] = {
    "segment-reset-at-opener": case_reset_at_opener,
}

CASES: dict[str, Callable[[Seg], dict[str, Any]]] = {
    "two-runs-at-the-bound": case_two_runs,
    "unattributed-frame-named-by-first": case_unattributed_names_first,
    "unattributed-frame-with-bogus-entry": case_unattributed_bogus_entry,
    "transparent-frames-before-an-index": case_transparent,
    "broken-index-is-no-boundary": case_broken_not_boundary,
    "unresolved-admission-then-valid-run": case_unresolved_then_run,
    "collision-with-unattributed-predecessor": case_collision_unattributed,
    "count-mismatch-before-collision": case_precedence,
    "collision-with-pack-neighbour": case_collision_pack,
    "frame-with-no-identifier-before-an-index": case_no_identifier,
    "frame-with-no-identifier-after-the-last-pack": case_no_identifier_after_pack,
    "transparent-frame-with-no-identifier-before-an-index": (
        case_transparent_no_identifier
    ),
    "keys-frame-before-an-unattributed-frame": case_keys_before_unattributed,
    "frame-with-no-identifier-between-oversized-packs": (
        case_no_identifier_between_packs
    ),
    "unattributed-frame-before-an-oversized-run": case_certain_cut,
    "index-naming-an-index-refused-by-size": case_cascade_after_size,
    "oversized-run-after-an-unresolved-frame": case_certain_cut_after_unresolved,
    "unattributed-frame-loses-size-finding": case_lost_size_finding,
    "unattributed-frame-loses-size-finding-unlisted-member": (
        case_lost_size_finding_unlisted
    ),
}


def build(name: str) -> tuple[bytes, dict[str, Any], Seg]:
    """The bytes of a case: one segment, or the segments of `SEGMENTED` in order.

    The items of the case are offsets into the bytes. The returned Seg is the first.
    """
    if name in SEGMENTED:
        segs = [Seg(), Seg(registry=2)]
        case = SEGMENTED[name](*segs)
    else:
        segs = [Seg()]
        case = CASES[name](segs[0])
    case["name"] = name
    layout = [text for seg in segs for text in seg.layout]
    case["layout"] = [f"{i} {text}" for i, text in enumerate(layout)]
    data, items, offset = bytearray(), [], 0
    for seg in segs:
        data += seg.data
        items += [(start + offset, end + offset) for start, end in seg.items]
        offset += len(seg.data)
    case["items"] = items
    return bytes(data), case, segs[0]


P8 = Path(__file__).resolve().parents[2] / "vectors/v2/P8"
# The empty fold: a segment whose frames are keys frames and sealed packs and indexes
# folds to nothing, as in vectors/v2/P8/p8-members.
EMPTY_FOLD = bytes.fromhex(
    "287a5238decb71db5af2923d8c6e75845afe186c8827f88afd3ab3645df5c381"
)
WHOLE_CAPACITY = [67108864, 67108864, 0, 67108864, 68719476736, 67108864]
WHOLE_CAPACITY += [137438953472] * 3 + [1]


def corpus_result(seg: Seg, broken_ordinal: int) -> bytes:
    """The typed read result of a segment with one frame refused by `P8-62`.

    The refused index is opaque with `unordered_or_repeated`, counted in
    `unopened_sealed` and `left_out`.
    """
    frames: list[list[Any]] = []
    count = len(seg.items) - 1
    for position in range(1, len(seg.items)):
        start, end = seg.items[position]
        kind = 17 if position == 1 else 18
        fold: list[int] = [1]
        findings: list[Any] = []
        if position == 1:
            findings = [[17, [1], [1], [2, 1], [1], [1], [2, count]]]
        elif position - 1 in seg.pack_sizes:
            findings = [[44, [1], [1], [2, position], [1], [1], [1]]] * seg.pack_sizes[
                position - 1
            ]
        if position - 1 == broken_ordinal:
            fold = [3, 2]
            findings = [
                [7, [2, 8], [1], [2, position], [2, start], [2, end - start], [1]]
            ]
        frames.append(
            [
                position,
                start,
                end - start,
                [2, kind],
                1,
                [1],
                [1],
                [],
                fold,
                [],
                findings,
            ]
        )
    segment = [
        0, 0, len(seg.data), [1], [2, seg.opener], [2, 2], [2, 1], [1],
        3, 3, count, 0, 0, [], [False, [2, 5], [2, 5], [2, 5], [1]],
        [2, EMPTY_FOLD], frames, [],
    ]  # fmt: skip
    result = [
        1, 2, [], WHOLE_CAPACITY, [1], [[], []],
        [2, [segment], [], [2, EMPTY_FOLD], [2, 0, 1, 0], 4, 1],
    ]  # fmt: skip
    return cbor2.dumps(result)


def corpus_entry(
    name: str, note: str, build: Callable[[Seg], int]
) -> tuple[dict[str, bytes], Any]:
    seg = Seg(registry=2)
    seg.keys()
    broken = build(seg)
    result = corpus_result(seg, broken)
    case = {
        "label": "",
        "input_file": f"{name}.bin",
        "read_result": result.hex(),
        "capacity": {
            "stored_bytes_per_frame": 67108864,
            "decoded_bytes_per_frame": 67108864,
            "labelling_units": 0,
            "labelled_lines": 67108864,
            "decoded_bytes_per_read": 68719476736,
            "items_per_read": 67108864,
            "rebuilt_bytes_per_read": 137438953472,
            "formed_bytes_per_read": 137438953472,
            "labelled_bytes_per_read": 137438953472,
            "access": "whole",
        },
        "read": {
            "sealing_input": {
                "segment_keys": [
                    {"key_id": KEY_ID.hex(), "segment_key": SEGMENT_KEY.hex()}
                ],
                "recipient_keys": [],
            }
        },
    }
    document = {
        "name": name,
        "status": "derived from the text",
        "note": note,
        "cases": [case],
    }
    return {f"{name}.bin": bytes(seg.data)}, document


def corpus_first_names_neighbour(seg: Seg) -> int:
    seg.pack(ONE_A)
    return seg.index(1, entries(1, ONE_A))


def corpus_first_below_boundary(seg: Seg) -> int:
    seg.pack(ONE_A)
    seg.index(0, entries(1, ONE_A))
    seg.pack(ONE_B)
    return seg.index(0, [*entries(1, ONE_A), *entries(3, ONE_B)])


def write_corpus() -> dict[str, str]:
    """Write the two corpus entries that tell the adopted `P8-62` from the old one."""
    written: dict[str, str] = {}
    entries_ = [
        (
            "p8-members-first-names-neighbour",
            "one sealed pack of one member and a sealed member index whose first is "
            "the ordinal of the pack, which is the index's neighbour: the index "
            "breaks the layout of P8-62, malformed_value unordered_or_repeated at "
            "the index (position 3), opaque and counted in unopened_sealed; no "
            "claim finding. The rule that P8-62 replaced admits it, and a whole "
            "read then reports index_claim_failed with sealed_members at the "
            "index, since its first names no member index (P8-44)",
            corpus_first_names_neighbour,
        ),
        (
            "p8-members-first-below-boundary",
            "a sealed pack, a member index with first 0, a second pack and a "
            "second member index with first 0 whose entries list both packs: the "
            "second index breaks the layout of P8-62, malformed_value "
            "unordered_or_repeated at position 5, since its first differs from the "
            "last admitted index; the first index is admitted. The rule that "
            "P8-62 replaced admits both and gives no finding",
            corpus_first_below_boundary,
        ),
    ]
    for name, note, build in entries_:
        files, document = corpus_entry(name, note, build)
        for filename, data in files.items():
            (P8 / filename).write_bytes(data)
            written[f"P8/{filename}"] = hashlib.sha256(data).hexdigest()
        text = json.dumps(document, indent=1) + "\n"
        (P8 / f"{name}.json").write_text(text)
        written[f"P8/{name}.json"] = hashlib.sha256(text.encode()).hexdigest()
    return written


def update_corpus_sums(written: dict[str, str]) -> None:
    """Put the digests of the corpus entries into `vectors/v2/SHA256SUMS`.

    The file keeps its order: the entries stand before `P8/p8-members-grammar`.
    """
    path = OUT.parents[1] / "SHA256SUMS"
    stale = {
        name: hashlib.sha256((path.parent / name).read_bytes()).hexdigest()
        for name in ("P8/INDEX.md", "P8/p8-members.json", "P8/p8-members-lookup.json")
    }
    kept = [
        f"{stale[line.split('  ', 1)[1]]}  {line.split('  ', 1)[1]}"
        if line.split("  ", 1)[1] in stale
        else line
        for line in path.read_text().splitlines()
        if line.split("  ", 1)[1] not in written
    ]
    at = next(i for i, ln in enumerate(kept) if "  P8/p8-members-grammar" in ln)
    added = [f"{digest}  {name}" for name, digest in sorted(written.items())]
    path.write_text("\n".join([*kept[:at], *added, *kept[at:]]) + "\n")


def write_index(records: list[dict[str, Any]]) -> str:
    """The `INDEX.md` of the proposal folder, from the cases."""
    rows = "".join(
        f"| `{c['name']}` | {c['trace'] or 'none'} | {c['note']} |\n" for c in records
    )
    return (
        "<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. "
        "<paudley@blackcatinformatics.ca> -->\n"
        "<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->\n\n"
        "# Vectors of the sealed member index proposal\n\n"
        "`cases.json` holds the logical traces of "
        "[the proposal](../../../../docs/proposals/GIP-sealed-member-partial-reads.md) "
        "and `physical/` holds sealed segments with the findings of a whole read and "
        "of a forward read. They are not entries of the corpus: they state findings "
        "by access, not the typed `read_result` that an entry records. The "
        "corpus entries `p8-members-first-names-neighbour` and "
        "`p8-members-first-below-boundary` of [P8](../../P8/INDEX.md) hold the rule "
        "in the typed form. The physical cases stay here as an explicit "
        "exception to the rule that vectors move on acceptance: deriving full typed "
        "results for them is costly, and no independent producer exists to check "
        "such results.\n\n"
        "An input of more than 1 MiB is not stored; its length and SHA-256 are in "
        "`physical/cases.json` and the test regenerates it.\n\n"
        "| physical case | logical trace | what it checks |\n|---|---|---|\n" + rows
    )


def main() -> None:
    PHYSICAL.mkdir(exist_ok=True)
    sums: dict[str, str] = {}
    records = []
    for name in [*CASES, *SEGMENTED]:
        data, case, _ = build(name)
        digest = hashlib.sha256(data).hexdigest()
        if len(data) <= STORE_LIMIT:
            (PHYSICAL / f"{name}.bin").write_bytes(data)
            sums[f"physical/{name}.bin"] = digest
            case["input"] = {"file": f"{name}.bin"}
        else:
            case["input"] = {"generated": True}
        case["input"].update({"length": len(data), "sha256": digest})
        records.append(case)
    document = {
        "name": "sealed-member-partial-reads/physical",
        "status": "derived from the text; physical proposal vector, not conformance",
        "note": (
            "Sealed segments of one key, read whole and forward. Findings are listed "
            "in item order. `opening` holds the findings of the opening procedure (P8 "
            "section 7.2, P4-21) and `index` those of P8-43 and P8-62, both of every "
            "access; `claims` holds the P8-44 and missing-run findings (P8-44, "
            "P8-62), which only the access whole makes. An input of more than 1 MiB "
            "is not stored: its length and SHA-256 are those of the generator's "
            "output where reference_encoder_available holds."
        ),
        "nr": NR,
        "capacity": CAPACITY,
        "sealing_input": {
            "segment_keys": [{"key_id": KEY_ID.hex(), "segment_key": SEGMENT_KEY.hex()}]
        },
        "cases": records,
    }
    text = json.dumps(document, indent=1, sort_keys=True) + "\n"
    (PHYSICAL / "cases.json").write_text(text)
    sums["physical/cases.json"] = hashlib.sha256(text.encode()).hexdigest()
    index = write_index(records)
    (OUT / "INDEX.md").write_text(index)
    sums["INDEX.md"] = hashlib.sha256(index.encode()).hexdigest()
    cases_path = OUT / "cases.json"
    sums["cases.json"] = hashlib.sha256(cases_path.read_bytes()).hexdigest()
    corpus = write_corpus()
    update_corpus_sums(corpus)
    (OUT / "SHA256SUMS").write_text(
        "".join(f"{digest}  {path}\n" for path, digest in sorted(sums.items()))
    )


if __name__ == "__main__":
    main()
