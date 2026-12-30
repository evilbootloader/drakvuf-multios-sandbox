"""Hooks for what the sample drops and then runs, added while the trace runs.

`samplehooks` reads the submitted file before the trace. A dropper's work is
done by the file it writes or downloads, which did not exist then. DRAKVUF's
fileextractor copies every file the guest writes into the job's `extracted/`
directory as it is written; this watches that directory during the trace,
runs the same locator on each program that appears, and adds its lines to the
end of the job's hook list. libmon and apimon read what a list has gained
(`hook_list_tail` in the fork) and place it, in a process that starts later
and in one that is already running.

What this does not reach, and the job is not told otherwise by it: a payload
that never touches the disk (memfd, a reflective load), code a packer unpacks
in place, and the calls a second stage makes before its lines are read --
the locator takes about a second, and a file may be run the moment it is
closed. The first two, where the code ends up in the program's own image,
are what a job's second pass is for (sandboxd/stagehints.py).

How a finished file and its guest path are known is the extractor's, per OS:

- Linux logs a record with `FileName` and `DumpFile` when it is done with a
  file, and writes no sidecar. The trace is read as it grows for those.
- Windows writes `file.NNNNNN.metadata` beside `file.NNNNNN.mm`, with
  `FileName`, and adds `FileHash` when the file is complete.

**This runs in the daemon, and the sample decides how fast the trace grows**
(29 MiB/s from one clone on 2026-12-24) and how long a locator takes (up to
its 120 s budget). So the trace is read in pieces of READ_CHUNK, of which only
the extractor's records are kept, and by a thread of its own: a locator that
is busy holds up the next locator, never the reading. What was not followed
is told to the report (`StageWatcher.incomplete`).
"""
from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path
from typing import Callable, Iterator

from . import timing
from .samplehooks import trace_record

log = logging.getLogger(__name__)

#: Programs looked at per job. A sample that writes a thousand executables is
#: not followed into each: the locator is a second of a Dom0 core apiece.
MAX_STAGES = 16
#: Larger than this is not read (the submitted sample has its own limit)
MAX_BYTES = 64 << 20
POLL = 1.0
#: The trace is read this much at a time, and a line longer than MAX_LINE is
#: passed over: together what a reader holds, however far behind it is. A
#: record names a file twice; the longest path Linux takes is 4 KiB, 24 KiB
#: as JSON escapes it.
READ_CHUNK = 1 << 20
MAX_LINE = 1 << 20
#: Files a job's watcher remembers by name: 10 MB of the daemon
MAX_SEEN = 100_000
_MAGIC = (b"\x7fELF", b"MZ")


class TraceTail:
    """The lines holding `needle` of a file that is being written, each once
    it is whole. What is held is one piece and one unfinished line."""

    def __init__(self, path: Path, needle: bytes) -> None:
        self._path = path
        self._needle = needle
        self.offset = 0
        self._tail = b""            # an unfinished line
        self._passing = False       # inside a line longer than MAX_LINE
        #: Lines with the needle in their first MAX_LINE that were too long
        self.too_long = 0

    def lines(self) -> Iterator[bytes]:
        try:
            fh = open(self._path, "rb")
        except OSError:
            return
        with fh:
            fh.seek(self.offset)
            while data := fh.read(READ_CHUNK):
                self.offset += len(data)
                yield from self._whole(data)

    def _whole(self, data: bytes) -> Iterator[bytes]:
        if self._passing:
            end = data.find(b"\n")
            if end == -1:
                return
            data, self._passing = data[end + 1:], False
        data = self._tail + data if self._tail else data
        end = data.rfind(b"\n") + 1
        self._tail = data[end:]
        if len(self._tail) > MAX_LINE:
            self.too_long += self._needle in self._tail
            self._tail, self._passing = b"", True
        at = data.find(self._needle, 0, end)
        while at != -1:
            stop = data.find(b"\n", at)
            line = data[data.rfind(b"\n", 0, at) + 1:stop]
            if len(line) > MAX_LINE:
                self.too_long += 1
            else:
                yield line
            at = data.find(self._needle, stop, end)


class LinuxFiles:
    """(file in `extracted`, guest path) for each file fileextractor has
    logged since the last call."""

    def __init__(self, trace_log: Path, extracted: Path) -> None:
        self._trace = TraceTail(trace_log, b'"fileextractor"')
        self._extracted = extracted
        self._torn = 0

    @property
    def unread(self) -> int:
        return self._trace.too_long + self._torn

    def __call__(self) -> Iterator[tuple]:
        for line in self._trace.lines():
            record = trace_record(line)
            if record is None:
                self._torn += 1
                continue
            if record.get("Plugin") != "fileextractor":
                continue
            name, dump = record.get("FileName"), record.get("DumpFile")
            if isinstance(name, str) and isinstance(dump, str):
                # The name only: the record is the guest's to shape, the directory ours
                yield self._extracted / Path(dump).name, name


class WindowsFiles:
    """(file in `extracted`, guest path) for each file whose sidecar says it
    is complete and that was not given before."""

    def __init__(self, extracted: Path) -> None:
        self._extracted = extracted
        self._seen: set = set()
        self.unread = 0

    def __call__(self) -> Iterator[tuple]:
        # The new names alone: the directory holds every file of the run
        try:
            with os.scandir(self._extracted) as entries:
                new = [e.name for e in entries if e.name.startswith("file.")
                       and e.name.endswith(".metadata") and e.name not in self._seen]
        except OSError:
            return
        for name in sorted(new):
            sidecar = self._extracted / name
            try:
                with sidecar.open("rb") as fh:
                    record = trace_record(fh.readline(MAX_LINE))
            except OSError:
                continue
            if record is None or "FileHash" not in record:
                continue        # still being read out of the guest
            if len(self._seen) >= MAX_SEEN:
                self.unread = len(new)
                return
            self._seen.add(name)
            if isinstance(record.get("FileName"), str):
                yield sidecar.with_suffix(".mm"), record["FileName"]


def candidates(how: str, trace_log: Path, extracted: Path) -> Callable[[], Iterator[tuple]]:
    """The source of finished files for a guest whose extractor announces
    them `how` (guests.EXTRACTED_ANNOUNCED): "log" or "sidecar"."""
    if how == "sidecar":
        return WindowsFiles(extracted)
    if how == "log":
        return LinuxFiles(trace_log, extracted)
    raise ValueError(f"no source of extracted files called {how!r}")


def program_size(path: Path) -> int:
    """How large an ELF or PE file is; 0 for anything else."""
    try:
        if not path.is_file() or path.is_symlink():
            return 0
        with path.open("rb") as fh:
            if not fh.read(4).startswith(_MAGIC):
                return 0
        return path.stat().st_size
    except OSError:
        return 0


class StageWatcher:
    """Runs beside one trace. `candidates` is one of the sources above, bound
    to the job's paths; `run` is the Runner's.

    Two threads: one reads what is announced and queues the programs, one
    runs the locator on them, so that a locator held to its budget by the
    file it reads does not keep the trace from being read."""

    def __init__(self, run: Callable, candidates: Callable[[], Iterator[tuple]],
                 hooks_list: Path, static_list: Path, report_dir: Path) -> None:
        self._run = run
        self._candidates = candidates
        self._hooks_list = hooks_list
        self._static_list = static_list
        self._report_dir = report_dir
        self._stop = threading.Event()
        self._threads: list = []
        self._queued = threading.Condition()
        self._pending: dict = {}    # file name -> (path, guest path), MAX_STAGES at most
        self._done: dict = {}       # file name -> size it was read at
        self._reports: dict = {}    # file name -> number of its report
        self._too_many: set = set()
        self._too_large: set = set()
        self._failed: list = []
        self.stages = 0

    def start(self) -> None:
        for loop, name in ((self._read_loop, "stagehooks"), (self._locate_loop, "stagehooks-locate")):
            thread = threading.Thread(target=loop, daemon=True, name=name)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        with self._queued:
            self._queued.notify_all()
        for thread in self._threads:
            # A locator in flight is let finish: its budget bounds the wait
            thread.join(timeout=timing.SAMPLEHOOKS_BUDGET + 5)

    def _read_loop(self) -> None:
        while not self._stop.wait(POLL):
            try:
                self._read()
            except Exception:  # noqa: BLE001 - never the trace's problem
                log.exception("stagehooks: a poll failed")

    def _locate_loop(self) -> None:
        while not self._stop.is_set():
            with self._queued:
                while not self._pending and not self._stop.is_set():
                    self._queued.wait()
            try:
                self._locate()
            except Exception:  # noqa: BLE001 - never the trace's problem
                log.exception("stagehooks: a locator failed")

    def poll(self) -> None:
        """One turn of both threads, in the caller's."""
        self._read()
        self._locate()

    def _read(self) -> None:
        for path, guest_path in self._candidates():
            if self._stop.is_set():
                return
            size = program_size(path)
            # Written again and larger: a download that was logged part-way
            if not size or self._done.get(path.name) == size:
                continue
            with self._queued:
                if size > MAX_BYTES:
                    self._remember(self._too_large, path.name)
                elif path.name in self._pending:
                    pass            # read at the size it has by then
                elif self.stages + len(self._pending) >= MAX_STAGES:
                    self._remember(self._too_many, path.name)
                else:
                    self._pending[path.name] = (path, guest_path)
                    self._queued.notify()

    @staticmethod
    def _remember(names: set, name: str) -> None:
        if len(names) < MAX_SEEN:
            names.add(name)

    def _locate(self) -> None:
        """Run the locator on what is queued, one file after the other."""
        while not self._stop.is_set():
            with self._queued:
                if not self._pending:
                    return
                name = next(iter(self._pending))
                path, guest_path = self._pending.pop(name)
                size = program_size(path)
                if not 0 < size <= MAX_BYTES or self._done.get(name) == size:
                    continue
                self._done[name] = size
                self.stages += 1
                # A file read before it was whole has one report: the last
                number = self._reports.setdefault(name, self.stages)
            try:
                result = self._run(
                    [sys.executable, "-m", "sandboxd.samplehooks", str(path),
                     "--guest-path", guest_path, "--static", str(self._static_list),
                     "--append-to", str(self._hooks_list),
                     "--json", str(self._report_dir / f"located.stage{number:02d}.json")],
                    timeout=timing.SAMPLEHOOKS_BUDGET, what="samplehooks")
                failed = "" if result.ok else "timed out" if result.timed_out else f"exit {result.returncode}"
            except Exception as exc:  # noqa: BLE001 - no child was made, and the next program is still to be read
                failed = type(exc).__name__
            if failed:
                self._failed.append(name)
                log.warning("stagehooks: %a was not read (%s)", name, failed)

    def incomplete(self) -> list:
        """What was dropped and not followed, for the report: the arguments of
        cape_plugin/incomplete.note()."""
        what = "functions of the programs the sample dropped"
        said = (
            (f"more than {MAX_STAGES} programs", MAX_STAGES, len(self._too_many)),
            (f"larger than {MAX_BYTES >> 20} MiB", MAX_BYTES, len(self._too_large)),
            ("the search failed or ran out of time", int(timing.SAMPLEHOOKS_BUDGET), len(self._failed)),
            ("the trace ended before they were read", None, len(self._pending)),
            ("their records were too long, too many or could not be read", None, getattr(self._candidates, "unread", 0)),
        )
        return [{"what": what, "why": why, "limit": limit, "count": count}
                for why, limit, count in said if count]
