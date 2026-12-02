# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The shared P1 codec constraint and P7 storage choice for zstd."""

import platform

import zstandard
from zstandard import ZstdCompressionParameters, ZstdCompressor

from ._content import UINT_MAX

ZSTD_CODEC = 1
_MAGIC = b"\x28\xb5\x2f\xfd"
_REFERENCE_LIBRARY = (1, 5, 7)
_REFERENCE_MACHINES = frozenset(("x86_64", "amd64"))


def reference_compressor() -> ZstdCompressor:
    """Return a compressor with the two parameters of the P7 reference encoder.

    The parameters are the compression level 12 and the window log 26. Its
    output is the reference encoder's output only where
    `reference_encoder_available` is true.
    """
    return ZstdCompressor(
        compression_params=ZstdCompressionParameters(
            compression_level=12, window_log=26
        )
    )


def reference_encoder_available() -> bool:
    """Report whether this runtime runs the reference encoder of P7 4.4.

    It does when the linked libzstd is version 1.5.7 and the machine is x86-64.
    """
    return (
        zstandard.ZSTD_VERSION == _REFERENCE_LIBRARY
        and platform.machine().lower() in _REFERENCE_MACHINES
    )


def zstd_header(length: int) -> bytes:
    """Generate the sole compressed frame header assigned to a decoded length."""
    if not 1 <= length <= UINT_MAX:
        raise ValueError("compressed payload length must be a positive uint")
    if length <= 255:
        return _MAGIC + b"\x20" + length.to_bytes(1, "little")
    if length <= 65791:
        return _MAGIC + b"\x60" + (length - 256).to_bytes(2, "little")
    if length <= 1 << 26:
        return _MAGIC + b"\xa0" + length.to_bytes(4, "little")
    if length < (1 << 32) - 1:
        return _MAGIC + b"\x80\x80" + length.to_bytes(4, "little")
    return _MAGIC + b"\xc0\x80" + length.to_bytes(8, "little")


def compressed_payload(payload: bytes, compressor: ZstdCompressor) -> bytes | None:
    """Choose compressed storage when the prescribed header and saving hold."""
    length = len(payload)
    if length < 64:
        return None
    encoded = compressor.compress(payload)
    if len(encoded) + 16 < length and encoded.startswith(zstd_header(length)):
        return encoded
    return None
