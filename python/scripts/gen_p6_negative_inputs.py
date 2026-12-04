# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Derive the P6 composite and signature order inputs from existing corpus files.

Each input can be rebuilt from the corpus file it alters.

`composite-ed25519-zeroed.bin` is `composite-honest.bin` with the Ed25519 half of its
composite signature value set to zero. The value is the only byte string of 3373 bytes
in the file, written with the CBOR header `59 0d 2d` and preceded by the 32-byte key
identifier `58 20`. The program refuses an input whose layout it does not find exactly
once.

Usage, from `python/`:

    # rewrite each derived file that differs
    uv run python scripts/gen_p6_negative_inputs.py
    # rewrite nothing; exit 1 if any differs
    uv run python scripts/gen_p6_negative_inputs.py --check
"""

from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path

import cbor2

P6_DIR = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P6"

COMPOSITE_VALUE_LENGTH = 3373
ED25519_HALF_LENGTH = 64
_KEY_ID_HEADER = b"\x58\x20"
_VALUE_HEADER = b"\x59\x0d\x2d"
_KEY_ID_LENGTH = 32


def _value_offset(honest: bytes) -> int:
    """Return the offset of the composite signature value in `honest`."""
    offsets = []
    start = honest.find(_VALUE_HEADER)
    while start != -1:
        offsets.append(start)
        start = honest.find(_VALUE_HEADER, start + 1)
    if len(offsets) != 1:
        raise ValueError(f"expected one composite value header, found {len(offsets)}")
    offset = offsets[0]
    key_start = offset - 2 - _KEY_ID_LENGTH
    if key_start < 0 or honest[key_start : key_start + 2] != _KEY_ID_HEADER:
        raise ValueError(
            "the composite value header is not preceded by a 32-byte key identifier"
        )
    if len(honest) < offset + 3 + COMPOSITE_VALUE_LENGTH:
        raise ValueError("the composite value is truncated")
    return offset + 3


def zeroed_ed25519_half(honest: bytes) -> bytes:
    """Return `honest` with the Ed25519 half of its composite value set to zero."""
    value = _value_offset(honest)
    end = value + COMPOSITE_VALUE_LENGTH
    half = end - ED25519_HALF_LENGTH
    return honest[:half] + bytes(ED25519_HALF_LENGTH) + honest[end:]


def build(folder: Path) -> dict[str, bytes]:
    """Return every derived input file of the P6 corpus by name."""
    honest = (folder / "composite-honest.bin").read_bytes()
    inputs = {"composite-ed25519-zeroed.bin": zeroed_ed25519_half(honest)}
    source = io.BytesIO((folder / "proc-unknown-algorithm.bin").read_bytes())
    header, first, signed = (cbor2.load(source) for _ in range(3))
    if source.read(1) or len(signed[-1]) != 1 or signed[-1][0][0] != 3:
        raise ValueError("expected one signature with algorithm 3 in the final frame")
    signed[-1].insert(0, [2, signed[-1][0][1], bytes(COMPOSITE_VALUE_LENGTH)])
    inputs["sig-list-reader-registry.bin"] = b"".join(
        cbor2.dumps(item, canonical=True) for item in (header, first, signed)
    )
    source = io.BytesIO((folder / "sig-same-key-two-values.bin").read_bytes())
    header, frame = cbor2.load(source), cbor2.load(source)
    if source.read(1):
        raise ValueError("expected one header and one signed frame")
    algorithm, key, _ = frame[-1][0]
    for octet in (3373, 3374):
        value = bytearray(3374)
        value[octet - 1] = 1
        # The shorter record puts the deciding octets beyond the recovery prefix.
        frame[-1] = [
            [algorithm, key, bytes(3372)],
            [algorithm, key, bytes(3374)],
            [algorithm, key, bytes(value)],
        ]
        inputs[f"sig-order-prefix.byte-{octet}.bin"] = cbor2.dumps(
            header, canonical=True
        ) + cbor2.dumps(frame, canonical=True)
    return inputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Derive the P6 composite and signature order inputs."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="rewrite nothing; exit 1 if any derived file differs",
    )
    args = parser.parse_args(argv)
    differing = []
    inputs = build(P6_DIR)
    for name, data in inputs.items():
        path = P6_DIR / name
        if not path.exists() or path.read_bytes() != data:
            differing.append(name)
            if not args.check:
                path.write_bytes(data)
    for name in differing:
        print(("differs: " if args.check else "wrote: ") + name)
    print(f"{len(inputs)} derived input files, {len(differing)} differ")
    return 1 if args.check and differing else 0


if __name__ == "__main__":
    sys.exit(main())
