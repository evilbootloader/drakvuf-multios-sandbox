"""A Windows file's name as capemon logs it, from the names a trace has for it.

DRAKVUF names a file it resolved from a handle by the volume it is on, `\\Device\\HarddiskVolume2\\x`, and one it read out of an
argument as the caller wrote it, `\\??\\C:\\x`. capemon logs both as `C:\\x`, and CAPE's signatures are written for that: a name
that begins with `\\Device\\Harddisk` is raw disk access to them (direct_hdd_access, physical_drive_access,
read_file_raw_disk_access). So a file gets its drive, and what is not a file keeps its device: a handle on the disk
(`\\Device\\Harddisk0\\DR0`) or on a whole volume (`\\Device\\HarddiskVolume2`, with nothing after it).
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, Optional, Tuple

# A file on a volume: something follows the device
_ON_VOLUME = re.compile(r"(\\Device\\HarddiskVolume\d+)(\\.*)\Z", re.I | re.S)
_SYSTEM_PROGRAM = re.compile(r"(\\Device\\HarddiskVolume\d+)\\Windows\\", re.I)
# The object directory of the drive letters: `\??\C:\x`, and Win32's `\\?\C:\x`
_DOS_PREFIX = re.compile(r"\\\?\?\\|\\\\\?\\")
_BY_DRIVE = re.compile(r"[A-Za-z]:\\")


class Volumes:
    """The drive letter of each volume, `{device in lower case: "C:"}`, as far as the trace tells.

    The volume Windows runs from is C: on every guest image here; it is the one of the running programs in \\Windows, whichever
    process they are. Another volume's letter shows when a file is opened by it: `\\??\\E:\\b.tmp` gave a handle, and that handle's
    name is `\\Device\\HarddiskVolume5\\b.tmp`. A letter a program gave a directory (DefineDosDevice, subst) shows as a name that
    ends otherwise, and says nothing about the volume."""

    #: Handles remembered, of files opened by a letter other than C: and not seen again; the oldest goes first
    MAX_OPENED = 4096

    def __init__(self, programs: Iterable[str] = ()):
        self.letters: Dict[str, str] = {}
        self._opened: Dict[Tuple[int, str], Tuple[str, str]] = {}
        for path in programs:
            if self._system_program(path):
                break

    def _system_program(self, path) -> bool:
        m = _SYSTEM_PROGRAM.match(path) if isinstance(path, str) else None
        if m:
            self.letters[m.group(1).lower()] = "C:"
        return m is not None

    def feed(self, rec: dict) -> None:
        """One filetracer record, in the order of the trace."""
        if not self.letters:
            self._system_program(rec.get("ProcessName"))        # a trace without procmon
        name, handle = rec.get("FileName"), rec.get("FileHandle")
        if not isinstance(name, str) or not isinstance(handle, str):
            return
        if name.startswith("\\??\\") and rec.get("Method") in ("NtCreateFile", "NtOpenFile"):
            opened = self._opened
            opened.pop((rec.get("PID"), handle), None)
            letter = name[4:6].upper()
            if _BY_DRIVE.match(name, 4) and letter != "C:" and len(name) > 7:
                if len(opened) >= self.MAX_OPENED:
                    del opened[next(iter(opened))]
                opened[rec.get("PID"), handle] = letter, name[6:].lower()
            return
        if not self._opened:
            return
        m = _ON_VOLUME.match(name)
        if m and m.group(1).lower() not in self.letters:
            letter, rest = self._opened.get((rec.get("PID"), handle), ("", ""))
            if rest == m.group(2).lower() and letter not in self.letters.values():
                self.letters[m.group(1).lower()] = letter


class FileNames:
    """Names by drive, for one report. `letters` are Volumes'."""

    def __init__(self, letters: Optional[Dict[str, str]] = None):
        self.letters = letters or {}

    def by_drive(self, path: str) -> Optional[str]:
        """`C:\\x`, whichever way `path` names that file; None where it is no file on a volume with a letter."""
        m = _DOS_PREFIX.match(path)
        rest = path[m.end():] if m else path
        m = _ON_VOLUME.match(rest)
        if m:
            letter = self.letters.get(m.group(1).lower())
            return letter + m.group(2) if letter else None
        return rest if _BY_DRIVE.match(rest) else None

    def listed(self, path: str) -> str:
        """How the summary and the timeline list `path`: by drive, or without the `\\??\\` of any other DOS name."""
        return self.by_drive(path) or (path[4:] if path.startswith("\\??\\") else path)
