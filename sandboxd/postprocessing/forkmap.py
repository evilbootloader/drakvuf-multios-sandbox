"""The open files of a process, as a map that a fork does not copy.

A sample that holds a thousand files open and forks a hundred times makes
eleven hundred calls, and a table copied at each fork a hundred thousand
entries. Here parent and child share what was there at the fork, in blocks of
32, and the first of them to change a block copies that one: what is held
grows with the calls, whatever they are.
"""
from __future__ import annotations

# A file descriptor's bits above the last five. Linux gives numbers under 2^20
# (fs.nr_open); one above lands in the block of its lower bits, under its own key.
_SHIFTS = (15, 10, 5)


class ForkMap:
    """{int: value}. The values are shared too: replace one, do not change it."""

    __slots__ = ("_owner", "_root", "_count")

    def __init__(self) -> None:
        self._owner = object()
        self._root: tuple = (self._owner, {})       # a block: whose it is, and what is in it
        self._count = 0

    def fork(self) -> "ForkMap":
        new = ForkMap.__new__(ForkMap)
        new._root, new._count = self._root, self._count
        new._owner, self._owner = object(), object()    # what there is by now is neither's own
        return new

    def _own(self, block: tuple | None) -> tuple:
        if block is None:
            return self._owner, {}
        return block if block[0] is self._owner else (self._owner, dict(block[1]))

    def _last(self, key: int) -> dict:
        """The contents of the key's last block, this map's own from the root down."""
        block = self._root = self._own(self._root)
        for shift in _SHIFTS:
            digit = key >> shift & 31
            below = self._own(block[1].get(digit))
            block[1][digit] = below
            block = below
        return block[1]

    def get(self, key: int, default=None):
        block = self._root
        for shift in _SHIFTS:
            block = block[1].get(key >> shift & 31)
            if block is None:
                return default
        return block[1].get(key, default)

    def __contains__(self, key: int) -> bool:
        return self.get(key, self) is not self

    def __len__(self) -> int:
        return self._count

    def __setitem__(self, key: int, value) -> None:
        self._count += key not in self
        self._last(key)[key] = value

    def pop(self, key: int, default=None):
        if key not in self:
            return default
        self._count -= 1
        return self._last(key).pop(key)

    def items(self) -> list:
        blocks = [self._root]
        for _ in _SHIFTS:
            blocks = [below for block in blocks for below in block[1].values()]
        return [item for block in blocks for item in block[1].items()]

    def values(self) -> list:
        return [value for _, value in self.items()]
