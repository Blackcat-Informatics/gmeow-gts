# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 byte-for-byte publication and recovery at durability boundaries."""

import json
import os
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import cbor2
import pytest

from gts.v2.content import ContentCapacity
from gts.v2.header import decode_header
from gts.v2.state_file import StateFile
from gts.v2.state_image import Field, InvalidState, Pin, UnsupportedState
from gts.v2.state_publication import (
    Indeterminate,
    freeze_blobs,
    initial_bytes,
    publish,
    recover,
)
from gts.v2.state_recovery import HEADER, admit_layout
from gts.v2.state_slots import Meter, Protection, Resources, Slot
from gts.v2.validation import Head

ROOT = Path(__file__).resolve().parents[2] / "vectors/v2/P12"
CASES = json.loads((ROOT / "publication.json").read_bytes())["cases"]


class Ledger:
    encryptions = 0
    failures = 0

    def reserve_encryptions(self, count):
        if self.encryptions + count > 2**32:
            raise OverflowError("encryptions")
        self.encryptions += count

    def reserve_failed_open(self):
        if self.failures >= 1024:
            raise OverflowError("opens")
        self.failures += 1

    def release_successful_open(self):
        self.failures -= 1


class Disk:
    def __init__(self, raw):
        self.data = bytearray(raw)
        self.fail_at = None
        self.flushes = 0
        self.exclusive = False
        self.written = 0

    @contextmanager
    def locked(self, *, exclusive):
        self.exclusive = exclusive
        try:
            yield self
        finally:
            self.exclusive = False

    def snapshot(self, expected_size):
        return bytes(self.data)

    def permitted(self, offset, size):
        return self.exclusive

    def write(self, offset, data):
        assert self.exclusive
        self.data[offset : offset + len(data)] = data
        self.written += len(data)

    def flush(self):
        self.flushes += 1
        if self.flushes == self.fail_at:
            raise OSError("barrier")


def meter(write=65536):
    return Meter(Resources(65536, write, 65536, 256))


def setup_case(private=False, revision=2):
    case = CASES[int(private)]
    raw = (ROOT / case["input_file"]).read_bytes()
    request = bytes.fromhex(case["request_hex"])
    decoded = cbor2.loads(request)
    key = Protection(b" " * 32, b"0" * 32, Ledger()) if private else None
    prefix = raw[: 1603 if private else 1567]
    layout = admit_layout(
        prefix,
        decoded[0],
        Pin.parse(decoded[1]),
        capacity=ContentCapacity(),
        max_elements=64,
        key=key,
        revision=revision,
    )
    return Disk(raw), layout, request


def run(disk, layout, request, *, usage=None, **kw):
    return publish(
        disk,
        layout,
        request,
        meter=usage or meter(),
        authorize=lambda r: r == request,
        **kw,
    )


@pytest.mark.parametrize("private", [False, True])
def test_exact_publication(private, monkeypatch):
    case = CASES[int(private)]
    disk, layout, request = setup_case(private)
    salts = iter(bytes([i]) * 32 for i in range(1, 9))
    monkeypatch.setattr("gts.v2.state_slots.secrets.token_bytes", lambda _: next(salts))
    assert initial_bytes(layout, meter()) == disk.data
    assert layout.reserved == case["result"]["reserved"]
    usage = meter()
    assert run(disk, layout, request, usage=usage) == ("committed", 1)
    expected = (14148, 20636, 87) if private else (9648, 3369, 27)
    assert (usage.read, usage.hashed, usage.crypto) == expected
    assert disk.written == usage.write == case["result"]["written"]
    assert disk.data == (ROOT / case["result"]["file"]).read_bytes()
    state = recover(disk, layout, meter(), freeze=True)
    assert state.image[30:32] == b".\0"
    assert state.page_generations == (1, 0) and state.selection == 1
    assert state.request.hex() == case["request_digest"]
    assert run(disk, layout, request, recovery_only=True) == ("committed", 1)
    assert disk.written == usage.write
    if private:
        assert layout.key.ledger.encryptions == 8 and layout.key.ledger.failures == 0


def test_freeze_matches_signed_history_after_update():
    disk, layout, request = setup_case()
    image, manifest = freeze_blobs(disk, layout, meter())
    assert run(disk, layout, request) == ("committed", 1)
    assert image[30:32] == b",\0"
    assert manifest in (ROOT / "validation.gts").read_bytes()
    current, newer = freeze_blobs(disk, layout, meter())
    assert current != image and cbor2.loads(newer)[8] == 1
    assert Pin.parse(cbor2.loads(newer)[9]) == Pin.of(current)


def test_legacy_decision_has_no_selection_bitmap():
    _, layout, request = setup_case(revision=1)
    parts = [layout.prefix, b"\x87\x01\x02\x03\x01\x81\x01\x81\x01\x81\x01"]
    for slots in layout.banks:
        ids = []
        for slot, page in zip(slots[:-1], layout.parts(layout.initial), strict=True):
            prepared = slot.prepare(bytes(8) + page, None, meter())
            ids.append(prepared[2])
            parts.append(slot.envelope(prepared))
        body = (
            bytes(8) + layout.initial_digest + bytes(64) + Pin.of(b"".join(ids)).digest
        )
        parts.append(slots[-1].envelope(slots[-1].prepare(body, None, meter())))
    disk = Disk(b"".join(parts) + layout.terminal)
    assert freeze_blobs(disk, layout, meter())[0] == layout.initial
    with pytest.raises(UnsupportedState):
        run(disk, layout, request)
    assert disk.written == 0


def test_incomplete_extent_and_interrupted_two_page_update():
    disk, layout, request = setup_case()
    with pytest.raises(EOFError):
        recover(Disk(disk.data[: layout.banks[1][0].offset]), layout, meter())
    decoded = cbor2.loads(request)
    decoded[-1][1].append([2, 16, [2, b"\x11\0"]])
    disk.fail_at = 2
    with pytest.raises(Indeterminate):
        run(disk, layout, cbor2.dumps(decoded))
    assert disk.written == sum(s.size + 64 for s in layout.banks[1][:-1])
    assert recover(disk, layout, meter()).image == layout.initial


def test_mixed_banks_and_no_fallback():
    disk, layout, request = setup_case()
    run(disk, layout, request)
    second = cbor2.loads(request)
    second[2:4] = [1, b"N" * 32]
    second[-1][1] = [[2, 16, [2, b"\x11\0"]]]
    usage = meter()
    assert run(disk, layout, cbor2.dumps(second), usage=usage) == ("committed", 2)
    assert usage.write == 341
    state = recover(disk, layout, meter())
    assert (state.selection, state.page_generations) == (3, (1, 2))
    assert run(disk, layout, request) == ("stale", None)
    disk.data[layout.banks[1][0].payload_at] ^= 1
    with pytest.raises(InvalidState):
        recover(disk, layout, meter())


@pytest.mark.parametrize("step,generation", [(2, 0), (3, 1)])
def test_barrier_failure_never_replays(step, generation):
    disk, layout, request = setup_case()
    disk.fail_at = step
    with pytest.raises(Indeterminate):
        run(disk, layout, request)
    written = disk.written
    expected = ("committed", 1) if generation else ("indeterminate", None)
    assert run(disk, layout, request, recovery_only=True) == expected
    assert recover(disk, layout, meter()).generation == generation
    assert disk.written == written


def test_interrupted_private_handoff():
    """Open both candidate banks after a crash before witness advancement."""
    directory = ROOT.parent / "proposals/working-state-handoff"
    pair = json.loads((directory / "pair.json").read_bytes())
    source, candidate = pair["cases"]
    data = (directory / candidate["input_file"]).read_bytes()
    assert sha256(data).hexdigest() == candidate["sha256"]

    def pin(value):
        (_, digest), size = value
        return Pin(bytes.fromhex(digest), size)

    def credential(case):
        ledger = Ledger()
        ledger.encryptions = case["encryptions"]
        return Protection(*map(bytes.fromhex, case["external_page_key"]), ledger)

    stale, key = credential(source), credential(candidate)

    def open_slot(slot, supplied):
        if supplied.key_id != key.key_id:
            raise PermissionError("stale page credential")
        return slot.open(data, supplied, usage)

    offset = candidate["immutable_length"]
    assert data[offset : offset + len(HEADER)] == HEADER
    opener = decode_header(HEADER).identifier
    definition = pin(candidate["assets"]["definition"])
    release = bytes.fromhex(candidate["release"])
    usage = meter()
    for i, expected in enumerate(candidate["slots"]):
        bank, index = divmod(i, 2)
        size = 137 if index else 8 + candidate["selected_image"][1]
        slot = Slot.at(
            expected["offset"], opener, release, definition, 2, bank, index, size, key
        )
        slot.check_shape(data)
        assert slot.end - slot.offset == expected["length"]
        if i == 0:
            with pytest.raises(PermissionError, match="stale page credential"):
                open_slot(slot, stale)
            assert stale.ledger.failures == 0
            # Even relabelling the previous secret cannot open the new page.
            assert open_slot(slot, replace(stale, key_id=key.key_id)) is None
            assert stale.ledger.failures == 1
        body, identifier = open_slot(slot, key)
        assert identifier.hex() == expected["identifier"]
        assert int.from_bytes(body[:8], "little") == expected["generation"] == 0
        if not index:
            assert Pin.of(body[8:]) == pin(candidate["selected_image"])
    assert key.ledger.failures == 0
    instance, epoch, generation, manifest = pair["source_witness"]
    witness = Head(bytes.fromhex(instance), epoch, generation, pin(manifest))
    restored = Head(
        bytes.fromhex(pair["instance"]),
        candidate["epoch"],
        candidate["generation"],
        pin(candidate["manifest"]),
    )
    assert (
        restored.compare(witness) == pair["result"]["successor_freshness"] == "unknown"
    )
    assert usage.write == 0


def test_refuse_before_overwrite():
    disk, layout, request = setup_case()
    with pytest.raises(OverflowError):
        run(disk, layout, request, usage=meter(336))
    with pytest.raises(OverflowError):
        run(disk, layout, request, usage=Meter(Resources(layout.size, 337, 65536, 256)))
    assert publish(disk, layout, request, meter=meter(), authorize=lambda _: False) == (
        "denied",
        None,
    )
    assert disk.written == 0
    disk.data[layout.banks[1][0].offset] ^= 1
    with pytest.raises(InvalidState):
        recover(disk, layout, meter())


@pytest.mark.skipif(os.name != "posix", reason="POSIX file adapter")
def test_file_barrier_and_write_fence(tmp_path):
    disk, layout, request = setup_case()
    path = tmp_path / "working.gts"
    path.write_bytes(disk.data)
    identity = path.stat().st_ino
    fence = layout.banks[1][-1].offset
    file = StateFile(path, lambda fd: True, lambda fd, offset, size: offset < fence)
    assert run(file, layout, request) == ("denied", None)
    assert path.read_bytes() == disk.data
    file = replace(file, allowed=lambda fd, offset, size: True)
    assert run(file, layout, request) == ("committed", 1)
    assert path.stat().st_ino == identity
    assert path.read_bytes() == (ROOT / "clear-1.gts").read_bytes()


def test_two_clients_and_present_zero():
    disk, layout, request = setup_case()
    second = cbor2.loads(request)
    second[3] = b"N" * 32
    second[-1][1] = [[1, 7, [2, bytes(2)]]]
    assert run(disk, layout, cbor2.dumps(second)) == ("committed", 1)
    assert run(disk, layout, request) == ("stale", None)
    image = recover(disk, layout, meter()).image
    assert layout.fields[1].decode(layout.initial, 7) is None
    assert layout.fields[1].decode(image, 7) == 0
    assert image[128] == 128


def test_two_bit_transfer():
    from gts.v2.state_publication import _apply

    _, layout, _ = setup_case()
    column = Field("enum", 1024, 0, 2, 2, None, 0, 3, frozenset({0, 1, 3}))
    layout = replace(layout, fields={1: column}, initial=bytes(256))
    before = bytes(64) + b"\xf3" + bytes(191)
    after = _apply(layout, before, [[1, 257, [2, b"\1"]]])
    layout.check_values(after)
    assert after == bytes(64) + b"\xf7" + bytes(191)
    with pytest.raises(InvalidState):
        layout.check_values(_apply(layout, before, [[1, 257, [2, b"\2"]]]))


def test_opaque_private_slot_is_never_a_clear_page():
    disk, layout, _ = setup_case(True)
    with pytest.raises(PermissionError):
        admit_layout(
            layout.prefix,
            layout.release,
            layout.definition,
            capacity=ContentCapacity(),
            max_elements=64,
        )
    layout.key.ledger.failures = 1024
    with pytest.raises(OverflowError):
        recover(disk, layout, meter())
    assert disk.written == 0
