"""The report's lists, and the whole of it, no longer than its page reads.

The platform takes the first MAX_ITEMS of every list (platform/sandbox_platform/
cape.py) and said nothing of the rest: a program that wrote 20,000 files and
then one more had the last one, the interesting one, left out (2026-12-24). The
cut is made here instead, where it can be chosen and said: `incomplete` has a
line for every list that was cut.

And it shows nothing of a report over 64 MiB. The sample chooses how many of
these entries there are and how long each is, in some thirty lists: a budget
for the document (`fitted`) instead of one for each of them.
"""
import re
from collections import Counter
from typing import Callable, List, Tuple

from .incomplete import note

# The page's own limit; a list up to it is written whole
MAX_ITEMS = 20_000
# Of a longer one: what happened first, what happened last, and between them
# the entries that are least like the others
FIRST, LAST = 8_000, 8_000

# Of the whole, as JSON: under the platform's 64 MiB (cape.py,
# MAX_RESULTS_BYTES). The largest recorded job's report is some MB.
MAX_BYTES = 60 << 20
# Characters the page shows of one text (cape.py, MAX_STRING); cut only where
# the whole is over MAX_BYTES
MAX_TEXT = 16 * 1024
# A mapping with more keys than this is a list by another name: no part of the
# report has as many fields
MAX_FIELDS = 1000
# What the rest hangs on: a finding, a process
_WHOLE = (["signatures"], ["behavior", "processes"])

_PARENT = re.compile(r"\A(.*)[\\/][^\\/]*\Z", re.DOTALL)
_WHERE = ("ip", "dst", "domain", "request", "host", "uri", "url", "path", "file", "regkey", "name")


def _kind(entry) -> str:
    """What an entry has in common with others: a file's folder, a key's
    parent, a connection's far end, a name's domain."""
    if isinstance(entry, dict):
        inner = entry.get("data") if isinstance(entry.get("data"), dict) else entry
        value = next((inner[k] for k in _WHERE if isinstance(inner.get(k), str)), "")
        return f"{entry.get('event', '')}|{entry.get('object', '')}|{_kind(value)}"
    if not isinstance(entry, str):
        return ""
    text = entry
    parent = _PARENT.match(text)
    if parent:
        return parent.group(1).lower()
    return ".".join(text.lower().rsplit(".", 2)[-2:]) if " " not in text else text.split(" ", 1)[0].lower()


def shorten(entries: list) -> list:
    """The first FIRST, the last LAST, and from between them the ones whose
    kind is rarest, in their order: MAX_ITEMS in all."""
    if len(entries) <= MAX_ITEMS:
        return entries
    kinds = [_kind(e) for e in entries]
    often = Counter(kinds)
    between = sorted(range(FIRST, len(entries) - LAST), key=lambda i: (often[kinds[i]], i))
    keep = sorted(between[:MAX_ITEMS - FIRST - LAST])
    return [*entries[:FIRST], *(entries[i] for i in keep), *entries[-LAST:]]


def shortened(results: dict) -> dict:
    """`results` with every list and mapping in it at most MAX_ITEMS long, as
    a copy where one was longer, and that said in `incomplete`."""
    said: dict = {"incomplete": list(results.get("incomplete", []))}

    def cut(value, at: List[str]):
        if isinstance(value, dict):
            items = value
            if len(value) > MAX_ITEMS:
                keys = list(value)
                half = MAX_ITEMS // 2
                items = {k: value[k] for k in (*keys[:half], *keys[-half:])}
                tell(at, len(value))
            out = {k: cut(v, [*at, str(k)]) for k, v in items.items()}
            return out if items is not value or any(out[k] is not v for k, v in value.items()) else value
        if isinstance(value, list):
            items = shorten(value)
            if items is not value:
                tell(at, len(value))
            out = [cut(v, at) if isinstance(v, (dict, list)) else v for v in items]
            return out if items is not value or any(a is not b for a, b in zip(out, value)) else value
        return value

    def tell(at: List[str], total: int) -> None:
        note(said, f"the list {'.'.join(at)}: {total:,} entries",
             "cut to the first, the last and the least common ones between them; the timeline has every event",
             limit=MAX_ITEMS, count=total - MAX_ITEMS)

    out = cut({k: v for k, v in results.items() if k != "incomplete"}, [])
    return {**out, "incomplete": said["incomplete"]} if said["incomplete"] else out


def _has_list(value) -> bool:
    if isinstance(value, dict):
        return any(_has_list(v) for v in value.values())
    return isinstance(value, (list, tuple))


def _by_size(entries: list, sizes: List[int], room: int) -> List[int]:
    """Which of `entries` are kept in `room`: two fifths of it for the first,
    two for the last, and one for the least common between them (`shorten`)."""
    share, used, start, end = room * 2 // 5, 0, 0, len(entries)
    while start < end and used + sizes[start] <= share:
        used += sizes[start]
        start += 1
    left = share
    while end > start and sizes[end - 1] <= left:
        end -= 1
        left -= sizes[end]
    left = room - used - (share - left)
    kinds = {i: _kind(entries[i]) for i in range(start, end)}
    often, between = Counter(kinds.values()), []
    for i in sorted(kinds, key=lambda i: (often[kinds[i]], i)):
        if sizes[i] <= left:
            left -= sizes[i]
            between.append(i)
    return [*range(start), *sorted(between), *range(end, len(entries))]


class _Fit:
    """One pass over the document in which no list keeps more than `room`
    bytes; those whose entries have lists of their own only with `outer`."""

    def __init__(self, room: int, outer: bool, dumps: Callable[[object], bytes]):
        self.room, self.outer, self.dumps = room, outer, dumps
        self.lists: Counter = Counter()     # which -> entries left out
        self.texts = self.saved = 0         # texts cut, and the bytes that was

    def value(self, value, at: List[str]) -> Tuple[object, int]:
        """`value` cut, and its size."""
        if isinstance(value, str):
            if len(value) > MAX_TEXT:
                whole = len(self.dumps(value))
                value = value[:MAX_TEXT] + " [cut]"     # ASCII: another character makes every one of them wider
                self.texts += 1
                self.saved += whole - len(self.dumps(value))
        elif isinstance(value, dict):
            entries = [(k, *self.value(v, [*at, str(k)])) for k, v in value.items()]
            sizes = [len(self.dumps(str(k))) + 2 + size for k, _, size in entries]
            if len(entries) > MAX_FIELDS and self.outer:
                entries, sizes = self.cut(entries, sizes, at)
            return {k: v for k, v, _ in entries}, 2 + sum(sizes)
        elif isinstance(value, (list, tuple)):
            entries, sizes = [], []
            for v in value:
                kept, size = self.value(v, at)
                entries.append(kept)
                sizes.append(size + 1)
            if self.outer and at not in _WHOLE or not any(map(_has_list, value)):
                entries, sizes = self.cut(entries, sizes, at)
            return entries, 2 + sum(sizes)
        return value, len(self.dumps(value))

    def cut(self, entries: list, sizes: List[int], at: List[str]) -> Tuple[list, List[int]]:
        if sum(sizes) <= self.room:
            return entries, sizes
        keep = _by_size(entries, sizes, self.room)
        # One list for each process is one line
        self.lists[".".join("*" if part.isdigit() else part for part in at)] += len(entries) - len(keep)
        return [entries[i] for i in keep], [sizes[i] for i in keep]


def fitted(doc: dict, dumps: Callable[[object], bytes]) -> dict:
    """`doc`, or where it is more than MAX_BYTES as `dumps` writes it a copy
    whose longest texts and largest lists are cut until it is not, and that
    said in `incomplete`. The large ones only: every list keeps what the
    others need less than."""
    for outer in (False, True):
        room = MAX_BYTES
        while room >= 1024:
            one = _Fit(room, outer, dumps)
            smaller, size = one.value(doc, [])
            if not one.lists and size + one.saved <= MAX_BYTES:
                return doc
            if size <= MAX_BYTES - 4096:        # the lines below
                if one.lists:
                    names = [f"{name} ({n:,} entries)" for name, n in one.lists.most_common()]
                    more = f" and {len(names) - 8} more" if len(names) > 8 else ""
                    note(smaller, "the largest lists of this report: " + ", ".join(names[:8]) + more,
                         "the report would be larger than what its page reads (bytes): they are cut to the first, the last and "
                         "the least common ones between them; the timeline has every event", MAX_BYTES, sum(one.lists.values()))
                if one.texts:
                    note(smaller, "the longest texts of this report", "the report would be larger than what its page reads: they "
                         "are cut (characters)", MAX_TEXT, one.texts)
                return smaller
            room //= 2
    return doc
