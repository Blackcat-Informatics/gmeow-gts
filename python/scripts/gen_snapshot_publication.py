# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generate the native publication and transport conformance inputs."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import cbor2

from _historical import REGISTRY_1, HistoricalSegmentWriter, historical_opener
from _snapshot_frames import BLOCK, HEADER, REGISTRY, opener
from _snapshot_publication import (
    Arena,
    Binding,
    Bounds,
    Catalog,
    DiscoveryError,
    Location,
    Offer,
    RangeRead,
    Selector,
    discover,
    publish,
)
from _snapshot_transport import Member, ObjectRange, PhysicalFrame
from gen_snapshot_vectors import Source, read_source, term_key
from gts.v2._zstd import reference_compressor
from gts.v2.compaction import Written
from gts.v2.content import _read_content_raising
from gts.v2.frame import _encode_frame, decode_frame, encode_plain_frame
from gts.v2.header import Header, decode_header, encode_header
from gts.v2.index_claims import IndexStatistics, _IndexClaims
from gts.v2.items import encode_locator, encode_offsets
from gts.v2.range import RangeAccumulator
from gts.v2.rebuild import unit_digest
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.terms import IriTerm, encode_terms

OUT = Path(__file__).resolve().parents[2] / "vectors/v2/P10/snapshot-publication"
BOUNDS = Bounds(128, 1048576, 65536, 1048576, 65536)
ORDERS = ((0, 1, 2, 3), (1, 2, 0, 3), (2, 0, 1, 3), (3, 0, 1, 2))


def holder(raw: bytes, bounds: Bounds = BOUNDS) -> RangeRead:
    return RangeRead(lambda p, n: raw[p : p + n], len(raw), bounds)


def source_file() -> bytes:
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.append(
        1, *encode_terms([IriTerm(f"https://example.org/{x}".encode()) for x in "zpa"])
    )
    writer.append(*encode_rows([QuadRow(0, 1, 2, None)]))
    writer.commit()
    return writer.to_bytes()


def layout(start: int, source: Source, *, reverse: bool = False) -> tuple[bytes, Offer]:
    # The worked projections have zero or one quad; all families are single leaves.
    arena = Arena(start)
    dictionary = sorted({t for quad in source.quads for t in quad[:3]}, key=term_key)
    ids = {t: i for i, t in enumerate(dictionary, 1)}
    rows = [[ids[s], ids[p], ids[o], 0] for s, p, o, _ in source.quads]
    assert len(rows) <= 1 and not source.empty_graphs
    contents: list[object] = [dictionary, []]
    contents.extend([tuple(row[i] for i in order) for row in rows] for order in ORDERS)
    links = {}
    for family in reversed(range(6)) if reverse else range(6):
        links[family] = arena.put([3, family, contents[family]])
    parent = arena.end
    manifest = arena.put(
        [
            0,
            1,
            source.dataset_digest,
            len(dictionary),
            len(rows),
            0,
            [[i, links[i].record(parent)] for i in range(6)],
        ]
    )
    return bytes(arena.data), Offer(
        Binding(source.state, 1, manifest), source.dataset_digest, (0, 2)
    )


def measure(
    file: bytes, selector: Selector | None, pin: bytes, *, prefetch: bool = False
) -> dict[str, Any]:
    reader = holder(file)
    selected = discover(reader, selector, publication=pin, prefetch=prefetch)
    assert selected is not None
    return {
        "source_bytes": len(file),
        "requests": reader.requests,
        "physical_bytes": reader.physical_bytes,
        "decoded_bytes": reader.decoded_bytes,
        "manifest": selected.binding.manifest.digest.hex(),
        "ranges": reader.trace,
    }


def projected_row(source: RangeRead, pin: bytes) -> tuple[list[int], str]:
    """Read the complete SPOG leaf of the worked single-leaf artifact."""
    catalog = Catalog.open(source, pin)
    assert catalog.default is not None
    loc = catalog.default.manifest
    dec = loc.read(source, BLOCK)
    dec.record(7)
    dec.uint(maximum=0)
    dec.uint(minimum=1, maximum=1)
    digest = bytes(dec.bytes(32))
    assert [dec.uint(), dec.uint(), dec.uint()] == [3, 1, 0]
    at = None
    for _ in range(dec.array()):
        dec.record(2)
        family = dec.uint()
        ref = Location.parse(dec, loc.start)
        if family == 2:
            at = ref
    assert at is not None and dec.offset == len(dec.data)
    leaf = at.read(source, BLOCK)
    leaf.record(3)
    leaf.uint(minimum=3, maximum=3)
    leaf.uint(minimum=2, maximum=2)
    leaf.record(1)
    leaf.record(4)
    row = [leaf.uint() for _ in range(4)]
    assert leaf.offset == len(leaf.data)
    return row, digest.hex()


def object_carrier(raw: bytes, kind: str) -> tuple[bytes, Member, dict[bytes, Member]]:
    # Every returned address is recorded during append, under an immutable source slot.
    # The object carriers are stored segments that declare registry version 1.
    buf = bytearray(historical_opener(REGISTRY_1))
    head = decode_header(bytes(buf)).identifier
    assert head is not None
    prev: bytes = head
    position = 0

    def append(
        t: int, content: list[object], body: bytes, *, compress: bool = False
    ) -> Member:
        nonlocal position, prev
        data, identifier = _encode_frame(
            prev,
            t,
            content,
            body,
            compressor=reference_compressor() if compress else None,
        )
        physical = PhysicalFrame(
            len(buf), len(data), len(body), prev, identifier, 0, position
        )
        buf.extend(data)
        prev = identifier
        position += 1
        return Member(physical)

    size = len(raw)
    name = unit_digest(raw)
    units: dict[bytes, Member] = {}
    if kind == "external":
        declaration = append(12, [[1, name], size, [1]], b"")
    elif kind == "inline":
        declaration = append(9, [name, [1]], raw)
    else:
        pieces = [raw[: size // 2], raw[size // 2 :]]
        entries = cbor2.dumps([[unit_digest(piece), len(piece)] for piece in pieces])
        content: list[object] = [name, size, [1], len(pieces)]
        if kind == "recipe":
            for piece in pieces:
                units[unit_digest(piece)] = append(8, [unit_digest(piece)], piece)
            declaration = append(10, content, entries)
        elif kind == "pack":
            records: list[list[object]] = [
                [1, [unit_digest(piece)], len(piece)] for piece in pieces
            ]
            # A recipe can use another member of the same pack, even when later.
            records.insert(0, [3, content, len(entries)])
            pack = append(
                13, [3, size], cbor2.dumps([records, entries + raw]), compress=True
            )
            declaration = Member(pack.frame, 0)
            units = {
                unit_digest(piece): Member(pack.frame, i)
                for i, piece in enumerate(pieces, 1)
            }
        else:
            raise ValueError("unknown fixture transport")
    return bytes(buf), declaration, units


def mapping_json(loc: Member) -> list[object]:
    f = loc.frame
    return [
        f.start,
        f.encoded,
        f.decoded,
        f.predecessor.hex(),
        f.identifier.hex(),
        f.segment,
        f.position,
        loc.slot,
    ]


def vectors() -> tuple[dict[str, bytes], dict[str, Any]]:
    start = source_file()
    source = read_source(start)
    prefix, offer = layout(0, source)
    suffix, pin = publish(len(prefix), [offer])
    standalone = prefix + suffix
    published = start + standalone
    second, other = layout(len(published), source, reverse=True)
    first = replace(
        offer,
        binding=replace(
            offer.binding,
            manifest=replace(
                offer.binding.manifest, start=len(start) + offer.binding.manifest.start
            ),
        ),
    )
    tail, pin2 = publish(len(published) + len(second), [first, other])
    competing = published + second + tail
    selector = Selector("state", source.state)
    files = {
        "source.bin": start,
        "standalone.bin": standalone,
        "published.bin": published,
        "competing.bin": competing,
    }
    cases: dict[str, Any] = {
        "source_state": source.state.hex(),
        "dataset": source.dataset_digest.hex(),
        "first_publication": pin.hex(),
        "second_publication": pin2.hex(),
        "competing_manifests": sorted(
            b.binding.manifest.digest.hex() for b in (first, other)
        ),
        "standalone": measure(standalone, selector, pin),
        "before_append": measure(published, selector, pin),
        "after_append": measure(competing, selector, pin2),
        "default_exact": measure(standalone, None, pin),
        "default_prefetch": measure(standalone, None, pin, prefetch=True),
    }
    compact = _read_content_raising(start).compact().outcome
    assert isinstance(compact, Written)
    after = read_source(compact.file)
    assert after.state != source.state and after.dataset_digest == source.dataset_digest
    blocks, rebuilt = layout(len(compact.file), after)
    end, compact_pin = publish(len(compact.file) + len(blocks), [rebuilt])
    files["compacted.bin"] = compact.file + blocks + end
    cases["compaction"] = {
        "removed_state": source.state.hex(),
        "surviving_dataset": source.dataset_digest.hex(),
        "replacement_state": after.state.hex(),
        "publication": compact_pin.hex(),
        "resolved": measure(
            files["compacted.bin"],
            Selector("dataset", source.dataset_digest),
            compact_pin,
        ),
    }
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.commit()
    empty = read_source(writer.to_bytes())
    scaling = []
    for n in (1, 17, 257):
        history = HistoricalSegmentWriter(REGISTRY_1)
        names = [history.commit() for _ in range(n)]
        history_bytes = history.to_bytes()
        frames, empty_offer = layout(len(history_bytes), empty)
        inventory = [
            replace(
                empty_offer,
                binding=replace(empty_offer.binding, state=state),
                position=(0, i),
            )
            for i, state in enumerate(names)
        ]
        close, history_pin = publish(len(history_bytes) + len(frames), inventory)
        scaling.append(
            {
                "keys": n + 2,
                **measure(
                    history_bytes + frames + close,
                    Selector("state", names[0]),
                    history_pin,
                ),
            }
        )
    cases["catalog_growth"] = scaling
    pad = bytes(1024 * 1024)
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.append(9, [unit_digest(pad), [1]], pad)
    writer.commit()
    huge = writer.to_bytes() + published
    cases["source_growth"] = measure(huge, selector, pin)
    cases["bootstrap"] = {}
    for label, file in (
        ("standalone", standalone),
        ("large", huge),
        ("ordinary_append", published + start),
        ("short", HEADER[:9]),
    ):
        methods = {}
        for coalesce in (False, True):
            read = holder(file)
            try:
                outcome = Catalog.open(read, pin, prefetch=coalesce).publication.hex()
            except DiscoveryError as failure:
                outcome = str(failure)
            methods["prefetch" if coalesce else "exact"] = [
                outcome,
                read.trace,
                read.physical_bytes,
            ]
        cases["bootstrap"][label] = methods
    # Compare the smallest ordinary P5 closing index for this exact root.
    # Infer the bounded publication start from its marker for the fixture alone.
    close_at = len(standalone) - 11 - int.from_bytes(standalone[-8:], "big")
    close_body = standalone[close_at:-11]
    frame = decode_frame(close_body, len(HEADER), registry_version=REGISTRY)
    commit = decode_frame(close_body, frame.next_offset)
    tree = RangeAccumulator(opener())
    claims = _IndexClaims()
    for f in (frame, commit):
        tree.append(f.identifier)
        claims.observe(f.frame_type)
    empty_fold = _read_content_raising(encode_header(Header())).fold
    assert empty_fold is not None and empty_fold.content_digest is not None
    idx = encode_plain_frame(
        commit.identifier,
        15,
        [2, commit.identifier],
        claims.payload(
            IndexStatistics(0, 0, 0), tree.root().digest, empty_fold.content_digest
        ),
    )
    offsets = encode_offsets(
        [
            len(HEADER),
            frame.next_offset - len(HEADER),
            len(close_body) - frame.next_offset,
            len(idx),
        ]
    )
    existing = encode_locator(len(idx) + len(offsets))
    cases["index_comparison"] = {
        "indexed_exact": [len(existing), len(idx) + len(offsets), len(close_body)],
        "direct_exact": [11, len(close_body)],
        "indexed_prefetch_max": 418 + len(idx) + 11 + len(existing),
        "direct_prefetch_max": 429,
    }
    cases["forward"] = {
        "start": close_at,
        "bytes": len(standalone) - close_at,
        "publication": Catalog.from_segment(
            holder(standalone + start), close_at, standalone[close_at:], pin
        ).publication.hex(),
    }
    reverse_prefix, reverse_offer = layout(0, source, reverse=True)
    reverse_close, reverse_pin = publish(len(reverse_prefix), [reverse_offer])
    alternative = reverse_prefix + reverse_close
    files["repacked.bin"] = alternative
    cases["packing_rows"] = []
    for raw, pub in ((standalone, pin), (alternative, reverse_pin)):
        physical_read = holder(raw)
        row, identity = projected_row(physical_read, pub)
        cases["packing_rows"].append(
            {
                "publication": pub.hex(),
                "row": row,
                "dataset": identity,
                "physical_bytes": physical_read.physical_bytes,
                "ranges": physical_read.trace,
            }
        )
    carriers = {}
    for kind in ("inline", "recipe", "pack", "external"):
        data, decl, units = object_carrier(standalone, kind)
        files[f"object-{kind}.bin"] = data
        phys = holder(data)
        ext = (
            phys.related(lambda p, n: standalone[p : p + n], len(standalone))
            if kind == "external"
            else None
        )
        mapped = ObjectRange(
            phys, decl, unit_digest(standalone), len(standalone), units, external=ext
        )
        row, digest = projected_row(mapped.native_reader(), pin)
        carriers[kind] = {
            "declaration": mapping_json(decl),
            "units": {k.hex(): mapping_json(v) for k, v in units.items()},
            "logical_bytes": mapped.logical_bytes,
            "physical_bytes": phys.physical_bytes,
            "decoded_bytes": phys.decoded_bytes,
            "requests": phys.requests,
            "ranges": phys.trace,
            "external_ranges": [] if ext is None else ext.trace,
            "row": row,
            "dataset": digest,
        }
    cases["transport"] = {
        "object_digest": unit_digest(standalone).hex(),
        "object_length": len(standalone),
        "mappings": carriers,
    }
    return files, cases


if __name__ == "__main__":
    physical, metadata = vectors()
    for filename, encoded in physical.items():
        (OUT / filename).write_bytes(encoded)
    (OUT / "discovery.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
