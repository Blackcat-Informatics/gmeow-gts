# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Read a sealed segment whole or forward and judge its member indexes.

The wire phase is the repository reader (`gts.v2.reader.read_wire`): framing, envelope,
link and payload check. This module adds what that reader does not hold: the opening of
a sealed frame (`P8` section 7.2), the layout judgment of `P8-62` (the
incremental `Judge` of the oracle of the logical traces), and, for the access whole, the
claims of `P8-44` and the missing-run rule of `P8-62`.

Steps of `P8` 7.2 as implemented. Step 1 only as the wire status (payload verified,
link not broken). Steps 2 and 3 as `P8-19` to `P8-22` and the key lookup. Step 4, the
count of failed openings, is not implemented. Steps 5 to 7 are implemented. Step 8
(`P8-31`, `P8-32`) and step 9 (the inner payload check) hold by assertion: a fixture
that breaks them raises. Step 10 is implemented for the inner type `pack`
(`decode_pack`, the member digests) and for the entries of a member index; other inner
types are resolved and not judged.

Limits of this oracle. It reads with a held credential for every key entry and
does not exercise the missing-key outcome of `P8` 7.2, step 3 (`segment_key_not_held`,
an opaque frame with the reason `missing_key`); a read with no credential raises here.
It gives the reason `wrong_length` to every list that is not a typed three-element
array and `wrong_type` to any other value, so it does not tell a wrong-typed field of
a three-element array from a wrong length; no case holds either distinction.

The forward reader holds one decision per frame as the frame is delivered. A frame is
delivered when the item after it has arrived, or at the end (`P7` section 3.7, `R5`),
and the decided frames of every prefix are checked against the whole read.
"""

from __future__ import annotations

import functools
import hmac
import io
from dataclasses import dataclass, field
from typing import Any

import cbor2
import zstandard
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from gts.v2._zstd import zstd_header
from gts.v2.frame import Frame, _payload_digest
from gts.v2.pack import MemberKind, PackError, decode_pack
from gts.v2.reader import WireFrame, WireSegment, read_wire
from gts.v2.rebuild import unit_digest
from test_sealed_member_partial_reads import NR, Judge

SEALED, KEYS = 18, 17
PACK, MEMBERS = 9, 10
REGISTRY = 3


@dataclass(frozen=True)
class Opened:
    """What the opening of one sealed frame gives (`P8` section 7.2)."""

    key: int | None  # the key index the envelope gives, None when unattributed
    resolved: bool
    inner: str | None = None  # "pack", "sealed_members" or "other"
    counted: bool = False
    members: tuple[tuple[bytes, int], ...] = ()  # chunk and blob members: digest, kind
    first: int = 0
    entry_count: int = 0
    entries: tuple[tuple[bytes, int, int], ...] = ()
    order_ok: bool = True
    findings: tuple[tuple[str, str], ...] = ()


def _derive(segment_key: bytes) -> tuple[bytes, bytes]:
    prk = hmac.digest(bytes(32), segment_key, "sha256")
    return tuple(  # type: ignore[return-value]
        hmac.digest(prk, cbor2.dumps([1, p]) + b"\x01", "sha256") for p in (1, 2)
    )


def readable_key_index(content: Any) -> int | None:
    """The `key_index` of a sealed `content`, from its first element alone (P8-49).

    The other fields can fail their grammar without affecting the attribution.
    """
    if isinstance(content, list) and content and type(content[0]) is int:
        return content[0] if content[0] >= 0 else None
    return None


def _typed(content: Any) -> bool:
    return (
        isinstance(content, list)
        and len(content) == 3
        and all(type(v) is int and v >= 0 for v in content[:2])
        and isinstance(content[2], bytes)
        and len(content[2]) == 32
    )


def open_sealed(
    wf: WireFrame,
    ordinal: int,
    table: list[tuple[bytes, bytes]],
    segment_keys: dict[bytes, bytes],
    h0: bytes,
) -> Opened:
    """Open a sealed frame; `table` holds the (key_id, context) of the key entries.

    Every check that depends on the read runs here, on each call: the wire status
    of the frame, the grammar of its content, the admitted key table and the input
    credential. Only the authenticated decryption and decoding, a pure function of
    its arguments, is cached.
    """
    frame = wf.envelope
    if not isinstance(frame, Frame):
        # The envelope failed, the shape of the content included (P1-42), so the frame
        # is not opened. It is under the key index that its content still gives (P8-62).
        fault = (("malformed_value", frame.reason),)
        return Opened(wf.sealed_key_index, False, findings=fault)
    content = cbor2.loads(bytes(frame.content))
    index = readable_key_index(content)
    if wf.payload.state != "verified" or wf.link.state == "broken":
        return Opened(index, False)  # step 1; no case here reaches it
    if not _typed(content):  # P8-19: attributed when the key index is readable
        reason = "wrong_length" if isinstance(content, list) else "wrong_type"
        return Opened(index, False, findings=(("malformed_value", reason),))
    index, claimed, sv = content
    ciphertext = bytes(frame.stored_payload)
    if index >= len(table):  # P8-20
        return Opened(index, False, findings=(("malformed_value", "out_of_range"),))
    if claimed != ordinal:  # P8-21
        return Opened(index, False, findings=(("malformed_value", "sealed_ordinal"),))
    if not 17 <= len(ciphertext) <= (1 << 27) + 16:  # P8-22
        return Opened(index, False, findings=(("malformed_value", "out_of_range"),))
    key_id, context = table[index]
    return _authenticated(
        segment_keys[key_id], h0, key_id, context, index, ordinal, sv, ciphertext
    )


@functools.cache
def _authenticated(
    segment_key: bytes,
    h0: bytes,
    key_id: bytes,
    context: bytes,
    index: int,
    ordinal: int,
    sv: bytes,
    ciphertext: bytes,
) -> Opened:
    """Steps 5 to 10 of `P8` 7.2: a pure function of its arguments."""
    aead, commit = _derive(segment_key)
    ad = cbor2.dumps([h0, key_id, context, index, ordinal])
    try:
        plain = AESGCMSIV(aead).decrypt(sv[:12], ciphertext, ad)
    except InvalidTag:
        return Opened(index, False, findings=(("seal_failed", "aead"),))
    if hmac.digest(commit, ad + plain, "sha256") != sv:
        return Opened(index, False, findings=(("seal_failed", "commitment"),))
    stream = io.BytesIO(plain)
    inner = cbor2.CBORDecoder(stream).decode()
    assert not any(plain[stream.tell() :]), "padding is zero"
    inner_type, inner_content, length, digest, storage, payload = inner
    if storage == [1]:
        decoded = payload
    else:
        assert storage == [2, 1] and payload.startswith(zstd_header(length))
        decoded = zstandard.ZstdDecompressor().decompress(
            payload, max_output_size=length
        )
    assert len(decoded) == length and _payload_digest(decoded) == digest
    if inner_type == PACK:
        return _pack(index, inner_content, decoded)
    if inner_type == MEMBERS:
        return _members(index, inner_content, decoded)
    return Opened(index, True, "other")


def _pack(index: int, content: list[int], payload: bytes) -> Opened:
    try:
        members = decode_pack(
            payload, member_count=content[0], unit_length=content[1], registry_version=2
        )
    except PackError as error:  # step 10: resolved, its members are not counted
        return Opened(
            index, True, "pack", findings=(("malformed_value", error.reason),)
        )
    held = tuple((m.digest, int(m.kind)) for m in members if m.kind <= MemberKind.BLOB)
    checked: set[tuple[bytes, bytes]] = set()
    findings = []
    for m in members:
        if m.kind <= MemberKind.BLOB and (m.digest, bytes(m.body)) not in checked:
            checked.add((m.digest, bytes(m.body)))
            if unit_digest(m.body) != m.digest:
                findings.append(("damaged_frame", "payload_digest"))
    return Opened(index, True, "pack", True, held, findings=tuple(findings))


def _members(index: int, content: list[int], payload: bytes) -> Opened:
    entries = [tuple(e) for e in cbor2.loads(payload)]
    first, count = content
    return Opened(
        index,
        True,
        "sealed_members",
        first=first,
        entry_count=count,
        entries=tuple(entries),  # type: ignore[arg-type]
        order_ok=all(a < b for a, b in zip(entries, entries[1:], strict=False)),
    )


@dataclass
class Result:
    opening: list[dict[str, Any]] = field(default_factory=list)
    index: list[dict[str, Any]] = field(default_factory=list)
    admitted: list[int] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)


def _record(position: int, ordinal: int, code: str, reason: str) -> dict[str, Any]:
    return {"ordinal": ordinal, "position": position, "code": code, "reason": reason}


class Segment:
    """The decisions of one segment, one delivered frame at a time."""

    def __init__(
        self, h0: bytes, segment_keys: dict[bytes, bytes], judge: Judge
    ) -> None:
        self.h0 = h0
        self.segment_keys = segment_keys
        self.table: list[tuple[bytes, bytes]] = []
        self.judge = judge
        self.ordinal = 0
        self.result = Result()
        self.frames: list[tuple[int, int, WireFrame, Opened | None]] = []
        self.finished = False
        # The judge is shared by the segments of a file; this segment reports only
        # the findings and admissions that its own frames produce.
        self._judged = len(judge.findings)
        self._admitted0 = len(judge.admitted)
        # A keys frame is judged and applied when the next item that is not a
        # transparent frame has arrived (P8-61; P7 section 3.8).
        self._keys: (
            tuple[WireFrame, int, list[tuple[bytes, bytes]], frozenset[int]] | None
        ) = None
        self._sealed_indexes: set[int] = set()

    def _settle_keys(self, nxt: WireFrame | None) -> None:
        """Judge the layout of the pending keys frame before anything is opened."""
        if self._keys is None:
            return
        keys, o, entries, earlier = self._keys
        self._keys = None
        n = len(self.table)
        index = _envelope_key_index(nxt)
        if len(entries) != 1 or index != n or n in earlier:
            self.result.opening.append(
                _record(keys.position, o, "malformed_value", "unordered_or_repeated")
            )
            return  # a malformed keys frame adds no entry (P8-13)
        self.table.extend(entries)

    def finish(self) -> None:
        self._settle_keys(None)
        self.finished = True

    def deliver(self, wf: WireFrame) -> None:
        if not wf.transparent:
            self._settle_keys(wf)
        # An earlier use counts on a transparent sealed frame too (P8-61).
        index = _envelope_key_index(wf)
        if index is not None:
            self._sealed_indexes.add(index)
        o = self.ordinal
        opened = None
        if wf.transparent:
            logical: dict[str, Any] = {"o": o, "outer": "unknown", "transparent": True}
        elif wf.link.effective_identifier is None:
            # No ordinal (P8 section 0), and no `first` can name it.
            logical = {"o": -1, "outer": "unknown", "transparent": False}
            o = -1
        else:
            self.ordinal += 1
            if wf.frame_type == KEYS:
                frame = wf.envelope
                assert isinstance(frame, Frame)
                entries, _wraps = cbor2.loads(bytes(frame.stored_payload))
                self._keys = (
                    wf,
                    o,
                    [(e[0], e[2]) for e in entries],
                    frozenset(self._sealed_indexes),
                )
            if wf.frame_type == SEALED:
                opened = open_sealed(wf, o, self.table, self.segment_keys, self.h0)
                logical = self._sealed(o, opened)
                for code, reason in opened.findings:
                    self.result.opening.append(_record(wf.position, o, code, reason))
            else:
                logical = {"o": o, "outer": "clear", "transparent": False}
        self.frames.append((o, wf.position, wf, opened))
        self.judge.feed(logical)
        for finding in self.judge.findings[self._judged :]:
            self.result.index.append(
                _record(wf.position, o, finding["code"], finding["reason"])
            )
        self._judged = len(self.judge.findings)
        self.result.admitted = self.judge.admitted[self._admitted0 :]

    @staticmethod
    def _sealed(o: int, opened: Opened) -> dict[str, Any]:
        base: dict[str, Any] = {"o": o, "outer": "sealed", "key": opened.key}
        if not opened.resolved and opened.key is not None:
            return {**base, "inner": "unresolved"}
        if opened.key is None:
            return {**base, "inner": "unattributed"}
        if opened.inner == "pack":
            return {
                **base,
                "inner": "pack",
                "counted": opened.counted,
                "members": len(opened.members),
            }
        if opened.inner == "other":
            return {**base, "inner": "other"}
        return {
            **base,
            "inner": "sealed_members",
            "first": opened.first,
            "count_ok": opened.entry_count == len(opened.entries),
            "order_ok": opened.order_ok,
        }

    def claims(self) -> list[dict[str, Any]]:
        """`P8-44` and the missing-run rule of `P8-62`, for the access whole."""
        found: list[dict[str, Any]] = []
        by_ordinal = {o: (pos, op) for o, pos, _wf, op in self.frames if op}
        for key in sorted(
            {op.key for _o, _p, _w, op in self.frames if op and op.key is not None}
        ):
            of_key = {o: v for o, v in by_ordinal.items() if v[1].key == key}
            if any(
                not op.resolved or (op.inner == "pack" and not op.counted)
                for _pos, op in of_key.values()
            ):
                continue  # not every sealed frame of the key was opened
            packs = {o: v for o, v in of_key.items() if v[1].inner == "pack"}
            admitted = [o for o in self.result.admitted if o in of_key]
            for o in admitted:
                pos, op = of_key[o]
                bad = 0
                covered = {
                    (po, i): d
                    for po, (_pp, pk) in packs.items()
                    if op.first <= po < o
                    for i, (d, _k) in enumerate(pk.members)
                }
                listed = set()
                for digest, po, i in op.entries:
                    if covered.get((po, i)) == digest:
                        listed.add((po, i))
                    else:
                        bad += 1
                bad += len(covered) - len(listed)
                if op.first > 0 and op.first not in admitted:
                    bad += 1
                found += [_record(pos, o, "index_claim_failed", "sealed_members")] * bad
            found += self._missing_runs(packs, of_key)
        return sorted(found, key=lambda f: f["position"])

    def _missing_runs(
        self, packs: dict[int, Any], of_key: dict[int, Any]
    ) -> list[dict[str, Any]]:
        runs: list[list[int]] = []
        total = 0
        for o, (_pos, op) in sorted(packs.items()):
            size = len(op.members)
            if runs and total + size <= NR:
                runs[-1].append(o)
                total += size
            else:
                runs.append([o])
                total = size
        order = [(o, wf, op) for o, _p, wf, op in self.frames if not wf.transparent]
        found = []
        for run in runs:
            last = run[-1]
            at = next(i for i, (o, _wf, _op) in enumerate(order) if o == last)
            after = order[at + 1][2] if at + 1 < len(order) else None
            if not (
                after
                and after.resolved
                and after.inner == "sealed_members"
                and after.key == packs[last][1].key
            ):
                found.append(
                    _record(
                        packs[last][0], last, "index_claim_failed", "sealed_members"
                    )
                )
        return found


def _envelope_key_index(wf: WireFrame | None) -> int | None:
    """The `key_index` of a sealed frame, judged on the envelope alone (P8-49)."""
    if wf is None or wf.frame_type != SEALED or not isinstance(wf.envelope, Frame):
        return None
    return readable_key_index(cbor2.loads(bytes(wf.envelope.content)))


def _opener_of(wire: WireSegment) -> bytes | None:
    """The identifier of a segment's opener, or None until the opener has arrived."""
    return getattr(wire.opener.value, "identifier", None)


def read(
    data: bytes,
    capacity: dict[str, int],
    keys: dict[bytes, bytes],
    cuts: list[int] | None = None,
    mutant: str | None = None,
) -> list[Result]:
    """Read `data` whole (`cuts` is None) or forward, delivered in pieces cut at `cuts`.

    One Result is returned for each segment, in file order. Each opener starts its
    segment with a reset judge (`Judge.open_segment`), so no candidate, counter or
    neighbour state crosses an opener. `mutant` names a departure for `Judge`.

    The forward reader reads each prefix with the wire reader and delivers the frames
    that the item after them has decided; each delivered frame must equal the frame
    of the whole read, which is the wire classification that the transitions rely on.
    """
    limits = {
        "items_per_read": capacity["items_per_read"],
        "stored_bytes_per_frame": capacity["stored_bytes_per_frame"],
        "decoded_bytes_per_frame": capacity["decoded_bytes_per_frame"],
        "decoded_bytes_per_read": capacity["decoded_bytes_per_read"],
    }
    whole = read_wire(data, **limits).segments
    assert all(_opener_of(s) is not None for s in whole), "an opener did not decode"
    judge = Judge(mutant)
    if cuts is None:
        results = []
        for wire_segment in whole:
            judge.open_segment()
            segment = Segment(_opener_of(wire_segment), keys, judge)
            for wf in wire_segment.frames:
                segment.deliver(wf)
            segment.finish()
            segment.result.opening.sort(key=lambda f: f["position"])
            segment.result.claims = segment.claims()
            results.append(segment.result)
        return results
    started: list[Segment] = []
    delivered: list[int] = []
    for cut in [*cuts, len(data)]:
        final = cut == len(data)
        opened = [s for s in read_wire(data[:cut], **limits).segments if _opener_of(s)]
        for j, wire_segment in enumerate(opened):
            if j == len(started):
                judge.open_segment()
                started.append(Segment(_opener_of(wire_segment), keys, judge))
                delivered.append(0)
            segment = started[j]
            frames = wire_segment.frames
            # A segment is closed once the next opener has arrived, or at the end.
            closed = final or j < len(opened) - 1
            ready = len(frames) if closed else len(frames) - 1
            for i in range(delivered[j], ready):
                assert _same(frames[i], whole[j].frames[i]), (cut, j, i)
                segment.deliver(frames[i])
            delivered[j] = max(delivered[j], ready)
            if closed and not segment.finished:
                segment.finish()
    assert len(started) == len(whole)
    assert delivered == [len(s.frames) for s in whole]
    results = [segment.result for segment in started]
    for result in results:
        result.opening.sort(key=lambda f: f["position"])
    return results


def _same(a: WireFrame, b: WireFrame) -> bool:
    ea, eb = a.envelope, b.envelope
    if isinstance(ea, Frame) and isinstance(eb, Frame):
        held = bytes(ea.content) == bytes(eb.content) and bytes(
            ea.stored_payload
        ) == bytes(eb.stored_payload)
    else:  # an envelope that failed: the error stands for the frame
        held = repr(ea) == repr(eb)
    return (
        held
        and a.position == b.position
        and a.frame_type == b.frame_type
        and a.transparent == b.transparent
        and a.link == b.link
        and a.payload.state == b.payload.state
    )
