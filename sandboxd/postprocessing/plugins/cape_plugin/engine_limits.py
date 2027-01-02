"""What DRAKVUF says it could not do, or stopped doing: a few counted entries of `incomplete`.

The engine has a record for each file it could not copy, each process it could
not dump, each call it lost. They were in the trace and nothing read them, so
a payload that was not copied looked like one that was never written. Three
kinds of records say it:

- `<plugin>_fail` and `<plugin>_skip`, with a `Message`, and any plugin's
  record whose `Event` is `not_tracked` or `calls_dropped`, with a `Reason`
  (trace_split sets them aside in `aux/engine_limits.log`);
- fileextractor's own record on Linux, whose `Reason` then names a cap;
- memdump's, whose `DumpFilename` is then `(not dumped: ...)`, or whose
  `RegionSize` is more than its `DumpSize`.

**One entry for each kind of loss, not for each record**, and only for what is
the sample's: libmon gives up on some of the guest's own processes in every
run, and a write to a pipe or the console is "failed" with its device type.
What is left out of `incomplete` for being ordinary is still counted, in the
key `engine_limits`.
"""
from __future__ import annotations

import os
import re
import stat
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ....guests import TargetOs
from .behaviour import OwnProcess
from .incomplete import module_failed, note
from .modules import CAPPED, Dropped, _Module, aux_records, dump_is_empty, dumps_on_disk
from .trace_split import LIMITS_LOG

# Files, regions told apart; past it they are counted no further
MAX_NAMES = 10_000
# Kinds of messages kept apart in `engine_limits`: a message can hold a number
# the guest chose
MAX_KINDS = 50
# Failures of plugins this does not know that are said; `engine_limits` has all
MAX_OTHERS = 3
MAX_NAME_CHARS = 160

COPY = "the copy is"
UNFOLLOWED = "which is not followed"
WHY = {
    "cut": "only in part among the dropped files: larger than what is copied of one file, written to while they were "
           "copied, or not all of what was written could be read. Their hashes and YARA hits are the copy's",
    "unfollowed": "not among the dropped files, or only in part: the kernel copied into them (sendfile, splice, "
                  "copy_file_range), or a process wrote through a shared mapping, and DRAKVUF follows neither",
    "full": "not copied out of the guest, or only in part: the copies of one trace have a limit together, and it was reached",
    "failed": "not copied out of the guest as they were left: a step of the copy failed, or the trace ended first",
    "excluded": "not copied out of the guest: files of this directory never are, the browser updates itself there",
}
# (plugin, what its message has, the kind of WHY or None where it is no loss), the first that fits
FILES = (
    # A pipe, a console, NUL: nothing that could be copied
    ("fileextractor_fail", "stop processing device type", None),
    # Linux; `Source` is the file the kernel copied from
    ("fileextractor_fail", UNFOLLOWED, "unfollowed"),
    ("fileextractor_fail", COPY, "cut"),
    ("fileextractor_fail", "Per-trace extraction cap", "full"),
    ("fileextractor_fail", "", "failed"),
    ("fileextractor_skip", "", "excluded"),
)
# libmon starts over, and says so
RELEARNS = "re-learning"
# No interpreter, so no library that could be watched: most of what is written
# for Linux devices is like that, and its system calls are all there. It is
# said of a program that was started as an argument of the loader, which the
# kernel gives no interpreter either.
STATIC = "no AT_BASE"
LOADER = re.compile(r"(?:^|/)ld(?:-[^/]*)?\.so[^/]*$")
NOT_DUMPED = "(not dumped"
# What is lost where a plugin did not look at something that is of no process
NOBODYS = {
    "rootkitmon": "changes of the guest's kernel",
    "regmon": "registry calls of the guest's processes",
    "fileextractor": "the content of files that were copied from the guest",
    "procmon": "memory that programs made executable",
    "socketmon": "whose the guest's TCP connections are",
}
# procdump_fail, in our words; another message is given as it is
NO_DUMP = {
    "Timeout": "the time for the dumps was up",
    "Failed to read process memory": "its memory could not be read",
}
PART_DUMPED = "a part of the region is dumped"


def _key(name: str) -> int:
    """Without the drive: a copy's name has one where the sample's own calls
    name the file, and the engine's record of a failure never has."""
    return hash(name[2:] if name[1:3] == ":\\" else name)


class _Names:
    """Different ones: hash -> (the last time, the name)."""

    def __init__(self) -> None:
        self.seen: Dict[int, Tuple[float, str]] = {}

    def add(self, name: str, ts: float = 0.0) -> None:
        key = _key(name)
        if key in self.seen or len(self.seen) < MAX_NAMES:
            self.seen[key] = ts, _short(name) or "one whose name could not be read"

    def __bool__(self) -> bool:
        return bool(self.seen)

    @property
    def first(self) -> str:
        return next(iter(self.seen.values()))[1]


def _short(name: str) -> str:
    return name if len(name) <= MAX_NAME_CHARS else name[:MAX_NAME_CHARS] + "…"


class EngineLimits(_Module):
    """`engine_limits`: [{plugin, says, records, of_sample}], every such record
    by what it says, numbers left out; and what of it is a loss, in `incomplete`."""

    key = "engine_limits"
    order = 4       # after Dropped and ProcDump, whose results it reads

    def run(self):
        self.counts: Dict[Tuple[str, str], list] = {}
        # Without sandboxd's own launch. And no PID 0: that is a process in the
        # moment of its creation, before the kernel gave it its PID, with which
        # it is there as well
        self.own: Dict[int, List[OwnProcess]] = {}
        for process in sorted(self.options.own_processes, key=lambda p: p.since):
            if process.pid:
                self.own.setdefault(process.pid, []).append(process)
        files = {kind: _Names() for kind in WHY}
        calls, other, nobodys = Counter(), Counter(), Counter()
        unwatched: Dict[OwnProcess, str] = {}       # why
        undumped: Dict[OwnProcess, str] = {}
        # Each step by itself: one that cannot read its file fails the module as ever, at the end, and keeps no other
        # from its word. Above all not `_dumps`: a sample whose memory nobody has would be Clean without it
        errors: List[Exception] = []
        heard = self._try(errors, self._read, files, calls, other, nobodys, unwatched, undumped)
        self._try(errors, self._files, files)
        undumped = self._dumps(undumped, heard, errors)
        why = "no dump of it, or an empty one, and nothing of it was scanned with YARA"
        # One that ran on is part of the recording. One that had ended is not:
        # the engine may have let it go (`procdump_fail` says why)
        self._note_processes("the memory", {p: w for p, w in undumped.items() if p.dumped_at_end}, why, recording=True)
        self._note_processes("the memory", {p: w for p, w in undumped.items() if not p.dumped_at_end}, why)
        self._try(errors, self._regions)
        self._note_processes("the library calls", unwatched, "not watched, or not all of them; the system calls are there")
        if calls:
            note(self.results, f"calls of the guest's processes ({', '.join(sorted(calls))})",
                 "more calls had not returned than DRAKVUF keeps: the oldest are in no record, and it is not known "
                 "which processes made them", count=sum(calls.values()))
        for (plugin, says), n in nobodys.items():
            note(self.results, NOBODYS.get(plugin, f"what {plugin} records"), f"DRAKVUF says: {_short(says)}", count=n)
        for (plugin, says), n in other.items():
            note(self.results, f"what {plugin[:-len('_fail')]} records of the sample", f"DRAKVUF says: {_short(says)}", count=n)
        for error in errors[1:]:
            module_failed(self.results, self.key, error)
        if errors:
            raise errors[0]
        return [{"plugin": plugin, "says": says, "records": n, "of_sample": own}
                for (plugin, says), (n, own) in sorted(self.counts.items(), key=lambda kv: -kv[1][0])]

    @staticmethod
    def _try(errors: List[Exception], step, *args) -> bool:
        try:
            step(*args)
        except Exception as e:  # noqa: BLE001 - `run` raises it when everything is said
            errors.append(e)
            return False
        return True

    # -- the records ----------------------------------------------------------

    def _read(self, files: Dict[str, _Names], calls: Counter, other: Counter, nobodys: Counter,
              unwatched: Dict[OwnProcess, str], undumped: Dict[OwnProcess, str]) -> None:
        for rec in aux_records(self.aux_path, LIMITS_LOG):
            plugin, says = str(rec.get("Plugin")), str(rec.get("Message") or rec.get("Reason") or rec.get("Event") or "")
            pid = rec.get("PID")
            if rec.get("Event") == "calls_dropped":
                # It names no process: the calls' own are not looked up any more
                lost = rec.get("Calls")
                calls[plugin] += lost if isinstance(lost, int) else 1
                self._count(plugin, says, True)
                continue
            own = pid is None or self._sample_only(pid, rec.get("TimeStamp"), rec.get("ProcessName"))
            self._count(plugin, says, own)
            if not own:
                continue
            if plugin.startswith("fileextractor_"):
                kind = next((kind for name, part, kind in FILES if name == plugin and part in says), None)
                if kind:
                    files[kind].add(self._guest_path(rec), self._when(rec))
            elif rec.get("Event") == "not_tracked" and pid is None:
                if (plugin, says) in nobodys or len(nobodys) < MAX_OTHERS:
                    nobodys[plugin, says] += 1
            elif rec.get("Event") == "not_tracked":
                process = self._process(pid)        # libmon gives no time
                if process and RELEARNS not in says and (STATIC not in says or LOADER.search(process.program)):
                    unwatched.setdefault(process, says)
            elif plugin == "procdump_fail":
                process = self._process(pid, self._when(rec) or None)
                if process:
                    undumped.setdefault(process, NO_DUMP.get(says) or f"DRAKVUF says: {_short(says)}")
            elif plugin.endswith("_fail") and ((plugin, says) in other or len(other) < MAX_OTHERS):
                other[plugin, says] += 1

    def _process(self, pid, ts: Optional[float] = None) -> Optional[OwnProcess]:
        """The sample's process that had this PID at `ts`: the last one that
        had begun by then. Without a time, the last one of all."""
        had = self.own.get(pid) or ()
        return next((p for p in reversed(had) if ts is None or p.since <= ts), None)

    def _count(self, plugin: str, says: str, own: bool) -> None:
        key = plugin, re.sub(r"0x[0-9A-Fa-f]+|\d+", "N", says)[:200]
        if key not in self.counts and len(self.counts) >= MAX_KINDS:
            key = plugin, "others"
        entry = self.counts.setdefault(key, [0, 0])
        entry[0] += 1
        entry[1] += own

    def _guest_path(self, rec: dict) -> str:
        path = str(rec.get("FileName") or "")
        names = getattr(self.options, "file_names", None)
        if self.platform != TargetOs.WINDOWS or names is None:
            return path
        return names.by_drive(path) or names.expand(path)

    @staticmethod
    def _when(rec: dict) -> float:
        try:
            return float(rec.get("TimeStamp") or 0)
        except (TypeError, ValueError):
            return 0.0

    # -- what is said ---------------------------------------------------------

    def _files(self, files: Dict[str, _Names]) -> None:
        full = False
        for rec in aux_records(self.aux_path, "fileextractor"):
            says = str(rec.get("Reason") or "")
            if CAPPED.search(says):
                own = self._sample_only(rec.get("PID"), rec.get("TimeStamp"))
                self._count("fileextractor", says, own)
                # Said once, by whichever process came to it; nobody's files are copied after it
                full = full or "per-trace" in says
                if own:
                    files["cut"].add(self._guest_path(rec))
            elif files["failed"]:
                # A copy is of the whole file: a later one has what an earlier one failed to get
                name = _key(self._guest_path(rec))
                if name in files["failed"].seen and files["failed"].seen[name][0] <= self._when(rec):
                    del files["failed"].seen[name]
        for entry in self.results.get("dropped") or ():
            if entry.get("reason") == Dropped.INCOMPLETE:
                for path in entry["guest_paths"][:1]:
                    files["cut"].add(path)
        for name in files["cut"].seen:
            files["failed"].seen.pop(name, None)
        for kind, names in files.items():
            if names:
                note(self.results, f"files the sample wrote, among them {names.first}", WHY[kind], count=len(names.seen))
        if full:
            note(self.results, "files written in the guest late in the trace",
                 "not copied out of it: the copies of one trace have a limit together, and it was reached")

    def _dumps(self, undumped: Dict[OwnProcess, str], heard: bool, errors: List[Exception]) -> Dict[OwnProcess, str]:
        """Why there is no dump, of the sample's processes without one. It is decided by the processes and the files of
        the dumps, and the logs only add to it: when a dump was finished, and why there is none (`heard`: that one was
        read)."""
        dumped = set()
        at_the_end, made = False, {}        # name of a dump's file -> when it was finished
        try:
            for rec in aux_records(self.aux_path, "procdump"):
                at_the_end = at_the_end or rec.get("DumpReason") == "FinishAnalysis"
                made[f"procdump.{rec.get('SN')}"] = self._when(rec) or None
        except Exception as e:  # noqa: BLE001 - a dump without its time counts below, but for a PID that several had
            errors.append(e)
            heard = False
        entries = self.results.get("procdump")
        late = "the trace ended before its turn came"
        if not heard or entries is None:
            late += ", or what DRAKVUF wrote about its dump could not be read"
        if entries is None:     # making it failed, which is said. The dumps are there all the same
            entries = dumps_on_disk(Path(self.procdump_path))
        shared = getattr(self.options, "shared_pids", None) or {}
        for entry in entries:
            pid, when = entry["pid"], made.get(entry["name"][0])
            if when is None and (pid in shared or len(self.own.get(pid, ())) > 1):
                continue        # of which of those that had the PID, nothing says: a dump of one is none of another
            process = self._process(pid, when)
            if process is None:
                continue
            if entry.get("status") not in (None, "Success", "Truncated"):
                undumped.setdefault(process, "the trace ended before it was finished")
            elif dump_is_empty(entry):
                undumped.setdefault(process, "the file of its dump has nothing in it")
            else:       # A Truncated one is there and was scanned; ProcDump says what it lacks
                dumped.add(process)
        # The processes still there are dumped at the end, so one without a
        # word is one it did not come to: where the end was, and in a trace
        # that has no dump at all because it broke off, or the engine was not
        # done with the first (sandboxd makes the folder where dumps are asked for)
        try:
            asked = stat.S_ISDIR(os.stat(self.procdump_path).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            asked = False
        except OSError:     # it is there, and cannot be read
            asked = True
        for process in (p for had in self.own.values() for p in had):
            if process.running and (at_the_end or undumped) or asked and process.dumped_at_end:
                undumped.setdefault(process, late)
        return {process: why for process, why in undumped.items() if process not in dumped}

    def _regions(self) -> None:
        regions, parts = _Names(), _Names()
        for rec in aux_records(self.aux_path, "memdump"):
            name, whole = rec.get("DumpFilename"), rec.get("RegionSize")
            if not isinstance(name, str):
                continue
            lost = name.startswith(NOT_DUMPED)
            if not lost and (whole is None or whole == rec.get("DumpSize")):
                continue
            own = rec.get("DumpPID") != 4 and self._sample_only(rec.get("PID"), rec.get("TimeStamp"))
            self._count("memdump", name if lost else PART_DUMPED, own)
            if own:
                size = rec.get("DumpSize") if lost else whole
                (regions if lost else parts).add(
                    f"{size} bytes at {rec.get('DumpAddr')} of PID {rec.get('DumpPID', rec.get('PID'))}")
        if regions:
            note(self.results, f"memory regions the sample used, among them {regions.first}",
                 "not dumped, and not scanned with YARA: larger than what is dumped of one region, past what is dumped "
                 "of one trace, or not in memory. A dump of the whole process has them, where there is one",
                 count=len(regions.seen))
        if parts:
            note(self.results, f"memory regions the sample used, among them {parts.first}",
                 "dumped, and scanned with YARA, only in part: at most 64 MiB of one, from the address of the call on, and "
                 "less at the end of what is dumped of one trace. `region_size` in `procmemory` is the whole",
                 count=len(parts.seen))

    def _note_processes(self, what: str, processes: Dict[OwnProcess, str], why: str, recording: bool = False) -> None:
        if not processes:
            return
        first = min(processes)      # by its PID
        reasons = list(dict.fromkeys(processes.values()))[:3]
        note(self.results, f"{what} of processes of the sample, among them "
             f"{_short(self._process_name(first.program) or '?')} (PID {first.pid})",
             f"{why}: {'; '.join(reasons)}", count=len(processes), recording=recording)
