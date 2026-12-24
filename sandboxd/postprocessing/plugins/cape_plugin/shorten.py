"""The report's lists, no longer than its page reads.

The platform takes the first MAX_ITEMS of every list (platform/sandbox_platform/
cape.py) and said nothing of the rest: a program that wrote 20,000 files and
then one more had the last one, the interesting one, left out (2026-12-24). The
cut is made here instead, where it can be chosen and said: `incomplete` has a
line for every list that was cut.
"""
import re
from collections import Counter
from typing import List, Optional

from .incomplete import note

# The page's own limit; a list up to it is written whole
MAX_ITEMS = 20_000
# Of a longer one: what happened first, what happened last, and between them
# the entries that are least like the others
FIRST, LAST = 8_000, 8_000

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
