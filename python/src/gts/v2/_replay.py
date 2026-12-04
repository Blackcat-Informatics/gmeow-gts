# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Retain work for source bytes a live recovery decision can still revisit."""

import heapq
from itertools import count


class ReplayCache[K, V]:
    def __init__(self) -> None:
        self._values: dict[K, V] = {}
        self._offsets: list[tuple[int, int, K]] = []
        self._serial = count()

    def get(self, key: K) -> V | None:
        return self._values.get(key)

    def remember(self, offset: int, key: K, value: V) -> None:
        if key not in self._values:
            heapq.heappush(self._offsets, (offset, next(self._serial), key))
            self._values[key] = value

    def release_before(self, offset: int) -> None:
        while self._offsets and self._offsets[0][0] < offset:
            _, _, key = heapq.heappop(self._offsets)
            del self._values[key]
