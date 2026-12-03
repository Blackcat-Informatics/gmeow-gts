# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Shared decoded-content field checks for registry version 1."""

from collections.abc import Mapping

from ._decode import WireError, _Decoder

UINT_MAX = (1 << 64) - 1


class ContentError(WireError):
    """A malformed value in a content record or decoded payload."""


class UnknownContentCode(ValueError):
    """A content code that the segment's registry version does not let the grammar read.

    `introduced` is the registry version that first holds the code, or 0 when no
    version holds it. `judged` turns it into the finding of P1 2.7.
    """

    def __init__(self, code: int, offset: int, introduced: int = 0) -> None:
        self.code = code
        self.offset = offset
        self.introduced = introduced
        super().__init__(f"unknown content code {code} at offset {offset}")


def content_code(
    decoder: _Decoder,
    last: int,
    registry_version: int,
    introduced: Mapping[int, int] | None = None,
) -> int:
    """Read a code of an enumeration whose last code in registry version 1 is `last`.

    `introduced` maps a code above `last` to the registry version that adds it. A
    code that a later version adds is raised as unknown under any version below it,
    so that a caller can judge it by P1 2.7; any other code above `last` is
    unregistered under version 1 and unknown above it.
    """
    offset = decoder.offset
    value = decoder.uint(minimum=1, reason="unregistered_value")
    if value <= last:
        return value
    since = 0 if introduced is None else introduced.get(value, 0)
    if registry_version > 1 or since > registry_version:
        raise UnknownContentCode(value, offset, since)
    raise decoder.error("unregistered_value", offset)


def judged(
    error: UnknownContentCode, segment_version: int, reader_version: int
) -> ContentError | UnknownContentCode:
    """Judge an unknown code of a segment of `segment_version` for a reader (P1 2.7).

    Returns the error unchanged when the segment's version is above the reader's, or
    when the segment's own version holds the code and this grammar does not read it.
    Otherwise the value is a `malformed_value`: `forbidden_combination` when a later
    version that the reader implements holds it, `unregistered_value` when none does.
    """
    if segment_version > reader_version or 0 < error.introduced <= segment_version:
        return error
    later = segment_version < error.introduced <= reader_version
    return ContentError(
        "forbidden_combination" if later else "unregistered_value", error.offset
    )
