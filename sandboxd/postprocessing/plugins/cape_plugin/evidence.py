"""What a matched signature shows as its evidence, no larger than a report can carry.

The texts are the sample's: one command line of 32,000 characters that five
keywords match, or a buffer of a megabyte kept once for each of forty domains,
made a report that the page refuses whole. The match counts either way.
"""
from __future__ import annotations

import orjson

# Characters of one text. The longest that tells anything are command lines
# and registry values
MAX_TEXT = 4096
# Of one signature's evidence as JSON. Ordinary runs have less than 10 KiB
MAX_BYTES = 256 << 10


def _shortened(value):
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else f"{value[:MAX_TEXT]}... [{len(value) - MAX_TEXT} more characters]"
    if isinstance(value, dict):
        return {_shortened(k): _shortened(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_shortened(v) for v in value]
    return value


def bounded(*lists: list) -> tuple[list[list], int]:
    """The lists with their texts shortened and nothing in one of them twice,
    up to MAX_BYTES together, and how many entries that leaves out."""
    out, room, left_out = [], MAX_BYTES, 0
    for entries in lists:
        kept, seen = [], set()
        for entry in entries:
            entry = _shortened(entry)
            text = orjson.dumps(entry, default=str, option=orjson.OPT_NON_STR_KEYS)
            if text in seen:
                continue
            if len(text) > room:
                left_out += 1
                continue
            seen.add(text)
            room -= len(text)
            kept.append(entry)
        out.append(kept)
    return out, left_out
