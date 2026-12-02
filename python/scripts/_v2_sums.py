# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Refresh lines of `vectors/v2/SHA256SUMS` for corpus files that a script wrote."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
SUMS = CORPUS / "SHA256SUMS"


def refresh(relative_paths: Iterable[str]) -> None:
    """Set the digest of each path, adding a missing line; keep the list sorted."""
    entries: dict[str, str] = {}
    for line in SUMS.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        entries[name] = digest
    for name in relative_paths:
        entries[name] = hashlib.sha256((CORPUS / name).read_bytes()).hexdigest()
    SUMS.write_text(
        "".join(f"{entries[name]}  {name}\n" for name in sorted(entries)),
        encoding="utf-8",
    )
