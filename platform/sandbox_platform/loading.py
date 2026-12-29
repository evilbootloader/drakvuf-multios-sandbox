"""Reading a run's documents: once each, few at a time, and kept within a number of bytes.

The report, the calls and timeline indexes and the screenshot index are read
from the store and parsed whole, up to 64 MiB, and parsing takes 3 to 23 times
the document's size for as long as it runs. An `lru_cache` in front of that
bounds neither: requests that arrive together all miss it, and its entries were
counted, not weighed. Eight readers of one 16 MiB report took 331 MiB, and
forty can run at once (finding 23 of 2026-12-24).

One `Shelf` for all four kinds, because it is one process's memory:

- **One read per document.** Whoever asks for it meanwhile waits for that one.
- **`PARALLEL` reads at a time**, `EACH` of them for one caller. The others wait
  up to `PATIENCE` seconds, and no more than `WAITING` of them, `WAITING_EACH` of
  one caller: every one holds a thread of the pool that also serves the analysis
  host's heartbeats. Past any of it, `Busy`.
- **`KEPT_BYTES` in all**, the longest unused going first.

`Busy` and a store that did not answer say nothing about the document, so
neither is ever kept.

A `Gate` is the limit alone, for work whose result is not kept: the admissions
(`routers/jobs.py`), and a page or a search of the calls and timeline logs,
which is read and parsed for each request that asks (`members`).

Both know who asks (`auth.counted_as`): no caller has more than its share of the
places, and all visitors without an account are one caller. So neither they nor
one account can keep a report from everybody else.

Both count in this process. The unit runs one (Makefile, `web_sandbox`); each
further one would have as many places again.
"""

from __future__ import annotations

import contextlib
import functools
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Hashable, Iterator
from typing import Any

PARALLEL = 2
EACH = 1
WAITING = 12
WAITING_EACH = 6
PATIENCE = 10.0
KEPT_BYTES = 256 * 1024 * 1024

# Pages and searches of the calls and timeline logs at a time, of all callers
# and of one; and how many more may wait, likewise. A search is up to a second
# or two of parsing, nearly all of it under the interpreter's lock, so more at
# a time finish no sooner. With the shelf's 14 and the admissions' places
# (`config.max_admissions`), what waits here leaves threads of the pool's forty.
MEMBER_READS = 4
MEMBER_READS_EACH = 2
MEMBER_WAITING = 8
MEMBER_WAITING_EACH = 4


class Busy(Exception):
    """Too many documents are being read. Not a fact about the one asked for.
    `mine`: the caller's own requests are what is in the way."""

    def __init__(self, mine: bool = False):
        self.mine = mine
        super().__init__("the server is busy reading other reports; try again in a few seconds")


def _leave(counter: Counter, who: Hashable | None) -> None:
    # Not left at zero: a counter with every caller there ever was grows
    counter[who] -= 1
    if not counter[who]:
        del counter[who]


class Gate:
    """`parallel` pieces of work at a time, at most `each` of them for one
    caller. Up to `waiting` more, `waiting_each` of one caller, wait for a
    place for `patience` seconds; past any of it, `Busy`.

    A caller of None is held to the totals only. Not to be entered again by
    whoever is inside: it could wait for itself.
    """

    def __init__(self, parallel: int, each: int, waiting: int = 0, waiting_each: int = 0, patience: float = 0.0):
        self.parallel, self.each, self.patience = parallel, each, patience
        self.waiting, self.waiting_each = waiting, waiting_each
        self._changed = threading.Condition()
        self._inside: Counter = Counter()
        self._waiters: Counter = Counter()

    @contextlib.contextmanager
    def place(self, who: Hashable | None) -> Iterator[None]:
        deadline = time.monotonic() + self.patience
        with self._changed:
            while True:
                mine = who is not None and self._inside[who] >= self.each
                if not mine and self._inside.total() < self.parallel:
                    self._inside[who] += 1
                    break
                left = deadline - time.monotonic()
                crowd = who is not None and self._waiters[who] >= self.waiting_each
                if left <= 0 or crowd or self._waiters.total() >= self.waiting:
                    raise Busy(mine)
                self._waiters[who] += 1
                try:
                    self._changed.wait(left)
                finally:
                    _leave(self._waiters, who)
        try:
            yield
        finally:
            with self._changed:
                _leave(self._inside, who)
                self._changed.notify_all()


class Shelf:
    """`parallel` reads at a time and `waiting` callers that wait for one, `each`
    and `waiting_each` of them for one caller; None for as many as there are."""

    def __init__(self, parallel: int, waiting: int, patience: float, kept_bytes: int,
                 each: int | None = None, waiting_each: int | None = None):
        self.parallel, self.waiting, self.patience, self.kept_bytes = parallel, waiting, patience, kept_bytes
        self.each = parallel if each is None else each
        self.waiting_each = waiting if waiting_each is None else waiting_each
        self._changed = threading.Condition()
        self._kept: OrderedDict[Hashable, tuple[Any, int]] = OrderedDict()
        self._bytes = 0
        self._waiters: Counter = Counter()
        self._reading: dict[Hashable, Hashable | None] = {}     # and who reads it

    def get(self, key: Hashable, read: Callable[[], tuple[Any, int | None]], who: Hashable | None = None) -> Any:
        """The value for `key`. `read` gives it with its weight in bytes, or
        with None for one that must not be kept. A `who` of None is held to the
        totals only."""
        deadline = time.monotonic() + self.patience
        with self._changed:
            while True:
                if key in self._kept:
                    self._kept.move_to_end(key)
                    return self._kept[key][0]
                mine = who is not None and list(self._reading.values()).count(who) >= self.each
                if key not in self._reading and not mine and len(self._reading) < self.parallel:
                    self._reading[key] = who
                    break
                left = deadline - time.monotonic()
                crowd = who is not None and self._waiters[who] >= self.waiting_each
                if left <= 0 or crowd or self._waiters.total() >= self.waiting:
                    raise Busy(mine)
                self._waiters[who] += 1
                try:
                    self._changed.wait(left)
                finally:
                    _leave(self._waiters, who)
        weight = None
        try:
            value, weight = read()
            return value
        finally:
            with self._changed:
                del self._reading[key]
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


shelf = Shelf(PARALLEL, WAITING, PATIENCE, KEPT_BYTES, EACH, WAITING_EACH)
members = Gate(MEMBER_READS, MEMBER_READS_EACH, MEMBER_WAITING, MEMBER_WAITING_EACH, PATIENCE)


def reads_members(work: Callable) -> Callable:
    """`work(log, ...)` in a place of `members`, taken for `log.who`: one for
    the whole of it, however many members it goes through."""
    @functools.wraps(work)
    def placed(log, *args, **kw):
        with members.place(log.who):
            return work(log, *args, **kw)
    return placed
