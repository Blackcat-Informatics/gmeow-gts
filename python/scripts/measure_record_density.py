# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Measure record density and single-record read cost of pages stored as packs.

Gate A compares, on 100,000 log-shaped records of about 150 bytes, the stored bytes
per record and the cost of reading one random record for: pages of records as `pack`
frames, plain zstd of the whole stream, and plain zstd of each page as its own frame.
Gate B compares, on short repetitive records, stored bytes per record at flush sizes
F for independent zstd frames, packs of F single-record members, and independent
frames under a trained dictionary.

A pack is built with the engine's own pack encoder, stored with its own storage choice
(level 12, window log 26, plain below 64 bytes or without a saving), and read back with
`decode_pack`. A page is two `chunk` members: the page's records, and the typed rows
(a CBOR array of [offset, length]) of its records. Stored bytes are the stored payload
plus the CBOR `content` of the frame; the frame envelope is not counted for any layout.
The out-of-band offset index of the plain zstd layouts is not counted either.

Every record read back is compared with its input; any mismatch exits with status 1.

Run from `python/`: `uv run python scripts/measure_record_density.py`
"""

import io
import random
import sys
from time import perf_counter_ns
from typing import cast

import cbor2
import zstandard
from zstandard import ZstdCompressor, ZstdDecompressor

from gts.v2._zstd import compressed_payload, reference_compressor
from gts.v2.canonical_blobs import _Member, _pack
from gts.v2.pack import MemberKind, decode_pack
from gts.v2.rebuild import unit_digest

SEED = 980
RECORDS = 100_000
READS = 2_000
TRAIN = 10_000
PAGES = ((4, 1), (16, 1), (64, 1), (256, 1), (16, 16), (64, 64))  # records, pages/pack
FLUSH = (1, 8, 64, 512)
DICT_SIZES = (16 * 1024, 112 * 1024)
LEVEL_PARAMS = reference_compressor()


def fail(message: str) -> None:
    print(f"ROUND-TRIP FAILURE: {message}", file=sys.stderr)
    raise SystemExit(1)


def log_records(seed: int, count: int) -> list[bytes]:
    """Log-shaped records of about 150 UTF-8 bytes from `random.Random(seed)`."""
    rng = random.Random(seed)
    services = [f"svc-{n}" for n in "alpha beta gamma delta eps zeta eta theta".split()]
    paths = [
        f"/api/v{rng.randint(1, 3)}/{w}"
        for w in "users orders items cart pay search login logout feed tags".split()
    ]
    agents = ("curl/8.5", "Mozilla/5.0", "okhttp/4.12", "python-requests/2.32")
    ms = 1_772_366_400_000
    out = []
    for _ in range(count):
        ms += rng.randint(1, 40)
        t = f"{ms // 1000}.{ms % 1000:03}"
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        line = (
            f"{t} {rng.choice(('INFO',) * 8 + ('WARN', 'ERROR'))} "
            f"{rng.choice(services)}"
            f"[{rng.randint(100, 999)}] {rng.choice(('GET', 'GET', 'POST', 'PUT'))} "
            f"{rng.choice(paths)}?id={rng.getrandbits(32):08x} "
            f"status={rng.choice((200, 200, 200, 201, 304, 404, 500))} "
            f"dur={rng.randint(1, 900)}ms client={ip} ua={rng.choice(agents)} "
            f"trace={rng.getrandbits(64):016x}"
        )
        out.append(line.encode())
    return out


def short_records(seed: int, count: int) -> list[bytes]:
    """Short repetitive records of about 50 bytes from `random.Random(seed)`."""
    rng = random.Random(seed)
    sec = 1_772_366_400
    out = []
    for _ in range(count):
        sec += rng.randint(0, 2)
        out.append(
            f"{sec} {rng.choice(('INFO', 'INFO', 'WARN'))} "
            f"{rng.choice(('auth', 'cart', 'feed', 'pay'))} "
            f"{rng.choice(('login ok', 'logout ok', 'read ok', 'write ok', 'retry'))} "
            f"user={rng.randint(1000, 1099)}".encode()
        )
    return out


def pack_frame(members: list[_Member]) -> tuple[bytes, bytes, list[int]]:
    """Return (stored bytes, decoded payload, content) of one pack frame."""
    _, content, payload = _pack(members)
    stored = compressed_payload(payload, LEVEL_PARAMS)
    return (payload if stored is None else stored), payload, cast(list[int], content)


def stored_size(stored: bytes, content: list[int]) -> int:
    return len(stored) + len(cbor2.dumps(content))


def chunk(body: bytes) -> _Member:
    return _Member(MemberKind.CHUNK, [unit_digest(body)], body)


def page_members(page: list[bytes]) -> list[_Member]:
    rows, offset = [], 0
    for record in page:
        rows.append([offset, len(record)])
        offset += len(record)
    return [chunk(b"".join(page)), chunk(cbor2.dumps(rows))]


def timed(read, indexes: list[int], records: list[bytes]) -> tuple[float, float]:
    """Return (mean microseconds, mean decoded bytes) over `indexes`, verified."""
    total_ns = total_bytes = 0
    for i in indexes:
        start = perf_counter_ns()
        data, decoded = read(i)
        total_ns += perf_counter_ns() - start
        total_bytes += decoded
        if data != records[i]:
            fail(f"record {i} differs")
    return total_ns / len(indexes) / 1000, total_bytes / len(indexes)


def verify_all(read, records: list[bytes], name: str) -> None:
    for i in range(0, len(records), 7):
        if read(i)[0] != records[i]:
            fail(f"{name}: record {i} differs")
    if read(len(records) - 1)[0] != records[-1]:
        fail(f"{name}: last record differs")


def gate_a(
    records: list[bytes], indexes: list[int]
) -> list[tuple[str, float, float, float]]:
    rows = []
    n = len(records)
    inflate = ZstdDecompressor()

    # Whole stream, one frame; a read decompresses from the start to the record end.
    stream = LEVEL_PARAMS.compress(b"".join(records))
    ends, acc = [], 0
    for record in records:
        acc += len(record)
        ends.append(acc)

    def read_stream(i: int) -> tuple[bytes, int]:
        reader = ZstdDecompressor().stream_reader(io.BytesIO(stream))
        got = reader.read(ends[i])
        while len(got) < ends[i]:
            more = reader.read(ends[i] - len(got))
            if not more:
                fail("stream ended early")
            got += more
        return got[ends[i] - len(records[i]) :], ends[i]

    verify_all(read_stream, records, "whole stream")
    us, by = timed(read_stream, indexes, records)
    rows.append(("zstd, whole stream, 1 frame", len(stream) / n, us, by))

    # Plain zstd, one frame per page, offsets held out of band.
    for size in (4, 16, 64, 256):
        frames = [
            LEVEL_PARAMS.compress(b"".join(records[s : s + size]))
            for s in range(0, n, size)
        ]

        def read_frame(i: int, size=size, frames=frames) -> tuple[bytes, int]:
            first = (i // size) * size
            base = ends[first] - len(records[first])
            page = inflate.decompress(frames[i // size])
            offset = ends[i] - len(records[i]) - base  # out-of-band index
            return page[offset : offset + len(records[i])], len(page)

        verify_all(read_frame, records, f"zstd frame/{size}")
        us, by = timed(read_frame, indexes, records)
        rows.append(
            (f"zstd, 1 frame per {size} records", sum(map(len, frames)) / n, us, by)
        )

    # Pages as pack members.
    for size, per_pack in PAGES:
        span = size * per_pack
        packs = []
        for s in range(0, n, span):
            members: list[_Member] = []
            for p in range(s, min(s + span, n), size):
                members += page_members(records[p : min(p + size, n)])
            stored, _, content = pack_frame(members)
            packs.append((stored, content))
        total = sum(stored_size(s, c) for s, c in packs)

        def read_pack(i: int, size=size, span=span, packs=packs) -> tuple[bytes, int]:
            stored, content = packs[i // span]
            payload = (
                inflate.decompress(stored)
                if stored[:4] == b"\x28\xb5\x2f\xfd"
                else stored
            )
            members = decode_pack(
                payload, member_count=content[0], unit_length=content[1]
            )
            page = (i % span) // size
            body, rowbytes = members[2 * page].body, members[2 * page + 1].body
            offset, length = cbor2.loads(rowbytes)[i % size]
            return bytes(body[offset : offset + length]), len(payload)

        verify_all(read_pack, records, f"pack {size}x{per_pack}")
        us, by = timed(read_pack, indexes, records)
        label = f"pack, {size} records/page, {per_pack} page(s)/pack"
        rows.append((label, total / n, us, by))
    return rows


def gate_b(records: list[bytes], train: list[bytes]) -> tuple[dict, dict[int, bytes]]:
    n = len(records)
    result: dict[str, dict[int, float]] = {}
    inflate = ZstdDecompressor()

    def groups(f: int):
        return (records[s : s + f] for s in range(0, n, f))

    result["independent frames"] = {}
    result["packs (1 record = 1 chunk member)"] = {}
    for f in FLUSH:
        size = 0
        for g in groups(f):
            blob = b"".join(g)
            frame = LEVEL_PARAMS.compress(blob)
            if inflate.decompress(frame) != blob:
                fail("independent frame differs")
            size += len(frame)
        result["independent frames"][f] = size / n
        size = 0
        for g in groups(f):
            stored, payload, content = pack_frame([chunk(r) for r in g])
            members = decode_pack(
                payload, member_count=content[0], unit_length=content[1]
            )
            if [bytes(m.body) for m in members] != g:
                fail("pack members differ")
            size += stored_size(stored, content)
        result["packs (1 record = 1 chunk member)"][f] = size / n
    whole = LEVEL_PARAMS.compress(b"".join(records))
    dicts = {}
    for dsize in DICT_SIZES:
        samples: list[bytes | bytearray | memoryview] = [*train]
        data = zstandard.train_dictionary(dsize, samples, level=12)
        dicts[dsize] = data.as_bytes()
        comp = ZstdCompressor(level=12, dict_data=data)
        decomp = ZstdDecompressor(dict_data=data)
        row = {}
        for f in FLUSH:
            size = 0
            for g in groups(f):
                blob = b"".join(g)
                frame = comp.compress(blob)
                if decomp.decompress(frame) != blob:
                    fail("dictionary frame differs")
                size += len(frame)
            row[f] = size / n
        result[f"dictionary {dsize // 1024} KiB, independent frames"] = row
    result["_whole"] = {0: len(whole) / n}
    return result, dicts


def main() -> None:
    rng = random.Random(SEED)
    records = log_records(SEED, RECORDS)
    indexes = [rng.randrange(RECORDS) for _ in range(READS)]
    mean = sum(map(len, records)) / RECORDS
    print(
        f"# Record density measurement\n\nseed {SEED}, "
        f"zstandard {zstandard.__version__} "
        f"(libzstd {'.'.join(map(str, zstandard.ZSTD_VERSION))}), "
        "level 12, window log 26.\n"
    )
    print(
        f"## Gate A: {RECORDS} log records, mean {mean:.1f} bytes, "
        f"{READS} random reads\n"
    )
    print("| layout | stored bytes/record | read us/record | decoded bytes/read |")
    print("|---|---:|---:|---:|")
    for label, per, us, by in gate_a(records, indexes):
        print(f"| {label} | {per:.2f} | {us:.1f} | {by:.0f} |")

    short = short_records(SEED, RECORDS)
    train = short_records(SEED + 1, TRAIN)
    mean = sum(map(len, short)) / RECORDS
    print(
        f"\n## Gate B: {RECORDS} short records, mean {mean:.1f} bytes, "
        f"dictionary training split {TRAIN} records (seed {SEED + 1})\n"
    )
    result, dicts = gate_b(short, train)
    whole = result.pop("_whole")[0]
    print("| layout | " + " | ".join(f"F={f}" for f in FLUSH) + " |")
    print("|---|" + "---:|" * len(FLUSH))
    for name, row in result.items():
        print(f"| {name} | " + " | ".join(f"{row[f]:.2f}" for f in FLUSH) + " |")
    print(
        f"\nWhole stream in one zstd frame: {whole:.2f} bytes/record. "
        "Dictionary sizes are one-time and not in the rows: "
        + ", ".join(f"{k // 1024} KiB = {len(v)} bytes" for k, v in dicts.items())
        + "."
    )
    ind, pk = result["independent frames"], result["packs (1 record = 1 chunk member)"]
    big = max(FLUSH)
    best_pack = min(pk.values())
    best_dict = min(
        min(r.values()) for k, r in result.items() if k.startswith("dictionary")
    )
    print(
        f"\n- independent F={big} minus pack F={big}: "
        f"{ind[big] - pk[big]:+.2f} bytes/record"
    )
    print(f"- independent F=1 minus pack F={big}: {ind[1] - pk[big]:+.2f} bytes/record")
    print(
        f"- best pack ({best_pack:.2f}) minus best dictionary ({best_dict:.2f}): "
        f"{best_pack - best_dict:+.2f} bytes/record"
    )
    print("\nAll round-trip checks passed.")


if __name__ == "__main__":
    main()
