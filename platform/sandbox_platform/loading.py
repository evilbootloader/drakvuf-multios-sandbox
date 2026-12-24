"""Reading a run's documents: once each, few at a time, and kept within a number of bytes.

The report, the calls and timeline indexes and the screenshot index are read
from the store and parsed whole, up to 64 MiB, and parsing takes 3 to 23 times
the document's size for as long as it runs. An `lru_cache` in front of that
bounds neither: requests that arrive together all miss it, and its entries were
counted, not weighed. Eight readers of one 16 MiB report took 331 MiB, and
forty can run at once (finding 23 of 2026-12-24).

One `Shelf` for all four kinds, because it is one process's memory:

- **One read per document.** Whoever asks for it meanwhile waits for that one.
- **`PARALLEL` reads at a time.** The others wait up to `PATIENCE` seconds, and
  no more than `WAITING` of them: every one holds a thread of the pool that also
  serves the analysis host's heartbeats. Past either, `Busy`.
- **`KEPT_BYTES` in all**, the longest unused going first.

`Busy` and a store that did not answer say nothing about the document, so
neither is ever kept.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from typing import Any

PARALLEL = 2
WAITING = 12
PATIENCE = 10.0
KEPT_BYTES = 256 * 1024 * 1024


class Busy(Exception):
    """Too many documents are being read. Not a fact about the one asked for."""

    def __init__(self):
        super().__init__("the server is busy reading other reports; try again in a few seconds")


class Shelf:
    def __init__(self, parallel: int, waiting: int, patience: float, kept_bytes: int):
        self.parallel, self.waiting, self.patience, self.kept_bytes = parallel, waiting, patience, kept_bytes
        self._changed = threading.Condition()
        self._kept: OrderedDict[Hashable, tuple[Any, int]] = OrderedDict()
        self._bytes = self._waiters = 0
        self._reading: set[Hashable] = set()

    def get(self, key: Hashable, read: Callable[[], tuple[Any, int | None]]) -> Any:
        """The value for `key`. `read` gives it with its weight in bytes, or
        with None for one that must not be kept."""
        deadline = time.monotonic() + self.patience
        with self._changed:
            while True:
                if key in self._kept:
                    self._kept.move_to_end(key)
                    return self._kept[key][0]
                if key not in self._reading and len(self._reading) < self.parallel:
                    self._reading.add(key)
                    break
                left = deadline - time.monotonic()
                if left <= 0 or self._waiters >= self.waiting:
                    raise Busy
                self._waiters += 1
                try:
                    self._changed.wait(left)
                finally:
                    self._waiters -= 1
        weight = None
        try:
            value, weight = read()
            return value
        finally:
            with self._changed:
                self._reading.discard(key)
                if weight is not None and weight <= self.kept_bytes:
                    self._kept[key] = value, weight
                    self._bytes += weight
                    while self._bytes > self.kept_bytes:
                        self._bytes -= self._kept.popitem(last=False)[1][1]
                self._changed.notify_all()

    def cache_clear(self) -> None:
        with self._changed:
            self._kept.clear()
            self._bytes = 0


shelf = Shelf(PARALLEL, WAITING, PATIENCE, KEPT_BYTES)
