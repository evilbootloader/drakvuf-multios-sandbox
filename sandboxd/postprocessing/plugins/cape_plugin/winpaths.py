"""A Windows file's name as capemon logs it, from the names a trace has for it.

DRAKVUF names a file it resolved from a handle by the volume it is on, `\\Device\\HarddiskVolume2\\x`, and one it read out of an
argument as the caller wrote it, `\\??\\C:\\x`. capemon logs both as `C:\\x`, and CAPE's signatures are written for that: a name
that begins with `\\Device\\Harddisk` is raw disk access to them (direct_hdd_access, physical_drive_access,
read_file_raw_disk_access). So a file gets its drive, and what is not a file keeps its device: a handle on the disk
(`\\Device\\Harddisk0\\DR0`) or on a whole volume (`\\Device\\HarddiskVolume2`, with nothing after it).

A caller chooses among many names of one file, and Windows keeps the one it chose. The object manager's (`\\GLOBAL??\\C:\\x`,
`\\??\\GLOBALROOT\\Device\\HarddiskVolume2\\x`, `\\SystemRoot\\x`) and the file system's (`x\\`, `x::$DATA`) are undone here. An
8.3 short name (`MICROS~1`) is not derived from the long one alone but from what else was in the folder when it was made, so
only the guest knows it: here are those of Windows' own folders, and the users' as far as programs ran from them. The others
stay as they are, and the report says so (`has_short`).
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, Optional, Set, Tuple

# A file on a volume: something follows the device
_ON_VOLUME = re.compile(r"(\\Device\\HarddiskVolume\d+)(\\.*)\Z", re.I | re.S)
_SYSTEM_PROGRAM = re.compile(r"(\\Device\\HarddiskVolume\d+)\\Windows\\", re.I)
_USER_PROGRAM = re.compile(r"(?:\\\?\?\\)?(?:[A-Z]:|\\Device\\HarddiskVolume\d+)\\Users\\([^\\]+)\\", re.I)
# The object directory of the drive letters: `\??\C:\x`, and Win32's `\\?\C:\x`
_DOS_PREFIX = re.compile(r"\\\?\?\\(?:Global\\)?|\\\\\?\\(?:Global\\)?|\\GLOBAL\?\?\\|\\DosDevices\\(?:Global\\)?", re.I)
_GLOBALROOT = "globalroot\\"
_SYSTEM_ROOT = "\\systemroot\\"
_BY_DRIVE = re.compile(r"[A-Za-z]:\\")
# A volume by the letter or the GUID a caller opened a file with
_ASKED = re.compile(r"\\\?\?\\([A-Za-z]:|Volume\{[^\\}]*\})(\\.+)\Z", re.I | re.S)
_BY_GUID = re.compile(r"(Volume\{[^\\}]*\})(\\.*)\Z", re.I | re.S)
# `Windows::$INDEX_ALLOCATION` is the folder, as `x::$DATA` is the file
_FOLDER_STREAM = re.compile(r":(?:\$I30)?:\$INDEX_ALLOCATION(?=\\|\Z)", re.I)

# One component in the form of a short name: eight characters with the `~1`, and three. Also inside a command line
_SHORT = re.compile(r"\\(?=[^\\.~]{1,6}~\d)(?![^\\.:\"\s]{9})([^\\/:*?\"<>|.\s~]{1,6}~[1-9]\d{0,5}(?:\.[^\\/:*?\"<>|.\s~]{1,3})?)(?=[\\:\"\s]|\Z)")
_NOT_IN_SHORT = re.compile(r"[ .]")
_REPLACED_IN_SHORT = re.compile(r"[+,;=\[\]]")
# The folders of a 64-bit Windows whose short name its installation settles: (the folder they are in, {short: long})
_LONG = (
    (re.compile(r""), {"progra~1": "Program Files", "progra~2": "Program Files (x86)", "progra~3": "ProgramData"}),
    (re.compile(r"\\programdata|\\users\\[^\\]+\\appdata\\(?:local|roaming)"), {"micros~1": "Microsoft"}),
    (re.compile(r"(?:\\programdata|\\users\\[^\\]+\\appdata\\roaming)\\microsoft\\windows"), {"startm~1": "Start Menu"}),
)
# Backslashes in the deepest of them, `\\users\\x\\appdata\\roaming\\microsoft\\windows`
_DEEPEST = 6


class Volumes:
    """The drive letter of each volume, `{device in lower case: "C:"}`, as far as the trace tells.

    The volume Windows runs from is C: on every guest image here; it is the one of the running programs in \\Windows, whichever
    process they are. Another volume's letter shows when a file is opened by it: `\\??\\E:\\b.tmp` gave a handle, and that handle's
    name is `\\Device\\HarddiskVolume5\\b.tmp`. A letter a program gave a directory (DefineDosDevice, subst) shows as a name that
    ends otherwise, and says nothing about the volume. A volume's GUID (`\\??\\Volume{...}\\b.tmp`) shows the same way.

    `users`: the folders under C:\\Users that programs ran from."""

    #: Handles remembered, of files opened by a letter other than C: and not seen again; the oldest goes first
    MAX_OPENED = 4096

    def __init__(self, programs: Iterable[str] = ()):
        self.letters: Dict[str, str] = {}
        self.guids: Dict[str, str] = {}
        self.users: Set[str] = set()
        self._opened: Dict[Tuple[int, str], Tuple[str, str]] = {}
        for path in programs:
            if not isinstance(path, str):
                continue
            if not self.letters:
                self._system_program(path)
            m = _USER_PROGRAM.match(path)
            if m:
                self.users.add(m.group(1))

    def _system_program(self, path) -> None:
        m = _SYSTEM_PROGRAM.match(path) if isinstance(path, str) else None
        if m:
            self.letters[m.group(1).lower()] = "C:"

    def feed(self, rec: dict) -> None:
        """One filetracer record, in the order of the trace."""
        if not self.letters:
            self._system_program(rec.get("ProcessName"))        # a trace without procmon
        name, handle = rec.get("FileName"), rec.get("FileHandle")
        if not isinstance(name, str) or not isinstance(handle, str):
            return
        key = rec.get("PID"), handle
        if name.startswith("\\??\\") and rec.get("Method") in ("NtCreateFile", "NtOpenFile"):
            self._opened.pop(key, None)
            m = _ASKED.match(name)
            if m and m.group(1).upper() != "C:":
                if len(self._opened) >= self.MAX_OPENED:
                    del self._opened[next(iter(self._opened))]
                self._opened[key] = m.group(1).upper(), m.group(2).lower()
            return
        asked, rest = self._opened.get(key, ("", ""))
        m = _ON_VOLUME.match(name) if asked else None
        if m and rest == m.group(2).lower():
            device = m.group(1).lower()
            if len(asked) > 2:
                self.guids[asked] = device
            elif device not in self.letters and asked not in self.letters.values():
                self.letters[device] = asked


class FileNames:
    """Names by drive, for one report."""

    def __init__(self, volumes: Optional[Volumes] = None):
        self._volumes = volumes or Volumes()
        self._users: Dict[str, Dict[str, str]] = {}     # short name -> the folders it may be, by lower case
        for user in sorted(self._volumes.users):
            if not self.has_short("\\" + user):         # a program run by the short name tells no long one
                self._users.setdefault(_first_short_name(user), {}).setdefault(user.lower(), user)

    def by_drive(self, path: str) -> Optional[str]:
        """`C:\\x`, whichever way `path` names that file; None where it is no file on a volume with a letter."""
        rest = path
        for _ in range(4):                          # GLOBALROOT leads back to where a name begins
            m = _DOS_PREFIX.match(rest)
            if not m:
                break
            rest = rest[m.end():]
            if rest[:len(_GLOBALROOT)].lower() != _GLOBALROOT:
                break
            rest = rest[len(_GLOBALROOT) - 1:]
        if rest is not path:
            m = _BY_GUID.match(rest)
            if m:
                rest = self._volumes.guids.get(m.group(1).upper(), "") + m.group(2)
        if rest[:len(_SYSTEM_ROOT)].lower() == _SYSTEM_ROOT:
            rest = "C:\\Windows\\" + rest[len(_SYSTEM_ROOT):]
        m = _ON_VOLUME.match(rest)
        if m:
            letter = self._volumes.letters.get(m.group(1).lower())
            if not letter:
                return None
            rest = letter + m.group(2)
        if not _BY_DRIVE.match(rest):
            return None
        name = _FOLDER_STREAM.sub("", rest[2:]) if "$" in rest else rest[2:]
        name = name.rstrip("\\") or "\\"
        if name[-6:].lower() == ":$data":
            name = name[:-6].removesuffix(":")
        return self.expand(rest[:2].upper() + name)

    def listed(self, path: str) -> str:
        """How the summary and the timeline list `path`: by drive, or without the `\\??\\` of any other DOS name."""
        return self.by_drive(path) or (path[4:] if path.startswith("\\??\\") else path)

    @staticmethod
    def is_file(path: str) -> bool:
        """Whether a name `listed` gave is a file's: by drive, or on a volume without a letter."""
        return bool(len(path) >= 3 and path[1] == ":" or _ON_VOLUME.match(path))

    def expand(self, text: str) -> str:
        """`text`, a path or a command line, with the short names that are known as the long ones."""
        if "~" not in text:
            return text
        out, last = [], 0
        folder = ""         # what is written since the last colon, None once no folder of _LONG is as deep
        for m in _SHORT.finditer(text):
            between = text[last:m.start()]
            colon = between.rfind(":")
            if colon >= 0:
                folder = between[colon + 1:]
            elif folder is not None:
                folder += between
            # A path of 32,000 characters is 8,000 short names, and each was looked up with all of what is before it
            if folder is not None and folder.count("\\") > _DEEPEST:
                folder = None
            name = (self._long(folder.lower(), m.group(1).lower()) if folder is not None else None) or m.group(1)
            if folder is not None:
                folder += "\\" + name
            out += between, "\\", name
            last = m.end()
        return "".join(out) + text[last:]

    def _long(self, folder: str, short: str) -> Optional[str]:
        for pattern, names in _LONG:
            if short in names and pattern.fullmatch(folder):
                return names[short]
        users = self._users.get(short, {}) if folder == "\\users" else {}
        return next(iter(users.values())) if len(users) == 1 else None

    @staticmethod
    def has_short(path: str) -> bool:
        """Whether a component of `path` still has the form of a short name."""
        return "~" in path and _SHORT.search(path) is not None


def _first_short_name(name: str) -> str:
    """The short name (lower case) Windows gives `name` where no other has it: six characters and `~1`."""
    stem, dot, extension = name.rpartition(".")
    stem, extension = (_REPLACED_IN_SHORT.sub("_", _NOT_IN_SHORT.sub("", part)) for part in ((stem, extension) if dot else (name, "")))
    return (stem[:6] + "~1" + ("." + extension[:3] if extension else "")).lower()
