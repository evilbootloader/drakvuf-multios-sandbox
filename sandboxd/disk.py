"""How much of Dom0's disk the analyses take.

The sample decides how fast its trace grows -- 29 MiB/s from one clone,
measured 2026-12-24 -- and the tenant how long it runs, and the results of a
run that did not end in an upload stay on this host. A full root filesystem
stops every analysis and Dom0 with them. So a run is ended when its files pass
their limit (`RunWatch`), no job is taken without room for one, and the oldest
kept results go (`Results`). The clones' own volumes are watched the same way
(`pool_free`). The numbers are in config.py.
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import config, naming

log = logging.getLogger(__name__)

#: A run's trace, until postprocessing has split it
TRACE_LOG = "trace.log"
#: Seconds between two looks at a run's files, and between two sums of all of
#: its directory, which may hold thousands.
POLL = 1.0
SUM_EVERY = 5.0
#: Seconds for `lvs`, and the percentage of its metadata at which a pool is full
POOL_TIMEOUT = 20.0
POOL_METADATA_MAX = 90.0
#: Seconds between two log lines saying that no job is taken for want of room
SAY_EVERY = 600.0
#: Seconds between two looks for kept results that are too old, on a host that
#: runs no job, whose end is the other time they are looked for
RECLAIM_EVERY = 3600.0


@dataclass(frozen=True)
class Limits:
    """Bytes, and days. 0 is no limit."""

    trace: int = config.TRACE_MAX_MIB << 20
    capture: int = config.CAPTURE_MAX_MIB << 20
    job: int = config.JOB_MAX_MIB << 20
    free: int = config.MIN_FREE_MIB << 20
    pool: int = config.MIN_FREE_POOL_MIB << 20
    kept: int = config.KEPT_RESULTS_MAX_MIB << 20
    kept_days: int = config.KEPT_RESULTS_MAX_DAYS

    @property
    def run_free(self) -> int:
        """What a run leaves free beside the room its trace needs once more:
        postprocessing splits it into files of its own before it goes."""
        return self.free // 3


def used(directory: Path) -> int:
    """Bytes on disk of the files under `directory`; no link is followed.

    Not what they say they hold: a sparse file fills nothing here. It is what
    READS whole files that has to look at that size, and each does for itself
    (`stages._collect`, `Dropped` in cape_plugin/modules.py, pack_dirs)."""
    total, left = 0, [directory]
    while left:
        try:
            with os.scandir(left.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        left.append(entry.path)
                    else:
                        total += entry.stat(follow_symlinks=False).st_blocks * 512
        except OSError:
            continue        # gone meanwhile
    return total


def free(directory: Path) -> int:
    """Bytes free where `directory` is, or will be."""
    while not directory.exists():
        directory = directory.parent
    return shutil.disk_usage(directory).free


def pool_free(runner, vg: str) -> int | None:
    """Bytes free in the thin pool of `vg`, the fullest if there are more. None
    when it can't be told: a job is not refused for that."""
    try:
        got = runner.run(["lvs", "--noheadings", "--nosuffix", "--units", "b", "--separator", ",",
                          "--select", "segtype=thin-pool", "-o", "lv_size,data_percent,metadata_percent", vg],
                         timeout=POOL_TIMEOUT, what="lvs, the thin pool")
        if not got.ok:
            return None
        left = []
        for line in got.stdout.splitlines():
            if line.strip():
                size, data, metadata = (float(x) for x in line.split(","))
                # A pool without room for its metadata is as full as one without room for data
                left.append(0 if metadata > POOL_METADATA_MAX else int(size * (100 - data) / 100))
        return min(left, default=None)
    except (ValueError, OSError):
        return None


def size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


class Results:
    """The results directories of this host. One per daemon."""

    def __init__(self, root: Path, limits: Limits, pool=lambda: None, *, asked_for: bool = False) -> None:
        """`asked_for`: the kept results are there because the operator set
        SANDBOXD_KEEP_RESULTS. They go by the total and the age, which are
        the operator's as well, and not for the room of the next job."""
        self._root = root
        self._pool = pool
        self._limits = limits
        self._asked_for = asked_for
        self._reclaim_due = 0.0
        # Held while a directory is removed, so that no job begins in it
        self._lock = threading.Lock()
        self._held: set[str] = set()
        self._said = -SAY_EVERY

    def hold(self, job_id: str) -> None:
        """This job's directory is not to be removed: from before it runs to
        after its upload."""
        with self._lock:
            self._held.add(job_id)

    def release(self, job_id: str) -> None:
        with self._lock:
            self._held.discard(job_id)

    def outstanding(self, other_than: str = "") -> int:
        """Bytes the jobs that run have still to write once their traces are
        over: each trace again, as the files postprocessing makes of it before
        it goes. Two runs that each saw the same free space filled the disk
        together. Counted whole while that goes on, so at most twice."""
        with self._lock:
            jobs = self._held - {other_than}
        return sum(size_of(self._root / job_id / TRACE_LOG) for job_id in jobs)

    def room(self) -> bool:
        """Whether there is room for one more job.

        The oldest kept results go for it when no job runs, whose end would
        make some, and when they are enough: the queue would stand still until
        an operator came."""
        if time.monotonic() >= self._reclaim_due:
            self.reclaim()
        left = free(self._root) - self.outstanding()
        why = ("SANDBOXD_KEEP_RESULTS is set, so no kept result is removed for it" if self._asked_for
               else "A job that runs has files there too" if self._held
               else "The kept results are not enough to make it")
        if left < self._limits.free and not self._asked_for and not self._held:
            self.reclaim(self._limits.free - left)
            left = free(self._root)
        if left < self._limits.free:
            return self._no_room(
                "%d MiB are free under %s beside what the running jobs need, and a job needs %d "
                "(SANDBOXD_MIN_FREE_MIB). %s. What is there: du -sh %s/*",
                left >> 20, self._root, self._limits.free >> 20, why, self._root)
        left = self._pool() if self._limits.pool else None
        if left is not None and left < self._limits.pool:
            return self._no_room(
                "the clones' thin pool has %d MiB free, or no room for metadata, and a job needs %d "
                "(SANDBOXD_MIN_FREE_POOL_MIB). What is there: lvs -a", left >> 20, self._limits.pool >> 20)
        return True

    def _no_room(self, why: str, *args) -> bool:
        if time.monotonic() - self._said >= SAY_EVERY:
            self._said = time.monotonic()
            log.error("no job is taken: " + why, *args)
        return False

    def reclaim(self, short: int = 0) -> list[str]:
        """Remove the kept results that are too old, and then the oldest until
        the rest are within the total: the names of what went. Never raises.

        `short`: bytes the next job is short of. The oldest go for those as
        well, unless all of them together are not that much."""
        self._reclaim_due = time.monotonic() + RECLAIM_EVERY
        try:
            return self._reclaim(short)
        except Exception:  # noqa: BLE001 - old results must not end the daemon
            log.exception("the kept results under %s could not be looked through", self._root)
            return []

    def _reclaim(self, short: int) -> list[str]:
        if not self._root.is_dir():
            return []
        with self._lock:
            held = set(self._held)
        kept = []
        for path in self._root.iterdir():
            # Nothing but a job's own directory: whatever else is there is
            # the operator's
            try:
                naming.job_id_admissible(path.name)
            except ValueError:
                continue
            if path.name not in held and path.is_dir() and not path.is_symlink():
                kept.append((path.stat().st_mtime, path.name, used(path)))
        total = sum(size for _, _, size in kept)
        if short > total:
            short = 0
        gone = []
        for changed, name, size in sorted(kept):
            days = (time.time() - changed) / 86400
            if self._limits.kept_days and days > self._limits.kept_days:
                why = f"{days:.0f} days old, over SANDBOXD_KEPT_MAX_DAYS={self._limits.kept_days}"
            elif self._limits.kept and total > self._limits.kept:
                why = (f"the oldest of {total >> 20} MiB kept, over "
                       f"SANDBOXD_KEPT_MAX_MIB={self._limits.kept >> 20}")
            elif short > 0:
                why = "the oldest kept, and the disk had no room for the next job (SANDBOXD_MIN_FREE_MIB)"
            else:
                break
            with self._lock:
                if name in self._held:
                    continue
                try:
                    shutil.rmtree(self._root / name)
                except OSError as exc:
                    log.error("could not remove the kept results of job %s: %s", name, exc)
                    continue
            log.warning("removed the kept results of job %s (%d MiB): %s", name, size >> 20, why)
            total -= size
            short -= size
            gone.append(name)
        return gone


class RunWatch:
    """Ends the trace, or the capture, of the run whose files pass a limit.

    What was recorded by then is kept and analysed: DRAKVUF is asked to
    finish, as at the end of its time. `stop()` gives what was cut, for the
    report's `incomplete` list."""

    def __init__(self, job_dir: Path, limits: Limits, trace_log: Path, capture_file: Path, capture,
                 pool=lambda: None, others=lambda: 0) -> None:
        """`others`: bytes of the free space that are spoken for by other runs
        (`Results.outstanding`)."""
        self._others = others
        self._pool = pool
        self._pool_left: int | None = None
        self._dir = job_dir
        self._limits = limits
        self._trace_log = trace_log
        self._capture_file = capture_file
        self._capture = capture
        self._trace = None
        self._asked_at: int | None = None       # the trace's size when it was asked to end
        self._sum = 0
        self._sum_due = 0.0
        self._cut: list[dict] = []
        self._over = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name="run-watch")
        self._thread.start()

    def trace(self, child) -> None:
        """DRAKVUF has started."""
        self._trace = child

    @property
    def ended_the_trace(self) -> bool:
        """It was asked to end, which `stop()` will say."""
        return self._asked_at is not None

    def stop(self) -> list[dict]:
        self._over.set()
        self._thread.join()
        if self._capture is not None and not self._capture.running():
            # Whoever calls this ends it afterwards. Unsaid, the run looks like one of a sample that sent nothing
            capture, self._capture = self._capture, None
            self._ended("the packet capture", f"tcpdump ended by itself (exit {capture.stop().returncode}): "
                        "the traffic after that, or all of it, is not in it", None)
        return self._cut

    def _run(self) -> None:
        while not self._over.wait(POLL):
            try:
                self._look()
            except Exception:  # noqa: BLE001 - the next look may work
                log.exception("the size of the run in %s could not be looked at", self._dir)

    def _look(self) -> None:
        if self._capture is not None and 0 < self._limits.capture < size_of(self._capture_file):
            capture, self._capture = self._capture, None
            capture.stop()
            self._ended("the packet capture", "it was ended at its size limit; later traffic is not in it",
                        self._limits.capture)
        trace = self._trace
        if trace is None or not trace.running():
            return
        size = size_of(self._trace_log)
        left = free(self._dir) - self._others()
        if time.monotonic() >= self._sum_due:
            self._pool_left = self._pool() if self._limits.pool else None
            self._sum, self._sum_due = used(self._dir), time.monotonic() + SUM_EVERY
        if self._asked_at is not None:
            # Asked, and it goes on: not for as long as it likes. The sample
            # runs, and writes to its volume, until DRAKVUF has ended.
            if (size - self._asked_at > max(self._limits.trace // 4, 64 << 20)
                    or self._limits.run_free and left < self._limits.run_free // 2 + size
                    or self._pool_left is not None and self._pool_left < self._limits.pool // 4):
                log.error("the trace in %s goes on after it was asked to end: killed", self._dir)
                trace.stop(grace=0)
            return
        if 0 < self._limits.trace < size:
            why, limit = "it was ended at its size limit", self._limits.trace
        elif 0 < self._limits.job < self._sum:
            why, limit = "it was ended: the files of the run passed their limit together", self._limits.job
        elif self._limits.run_free and left < self._limits.run_free + size:
            why, limit = "it was ended: the analysis host's disk was nearly full", None
        elif self._pool_left is not None and self._pool_left < self._limits.pool // 2:
            why, limit = "it was ended: the volumes of the analysis machines were nearly full", None
        else:
            return
        self._asked_at = size
        trace.interrupt()
        self._ended("the trace", why, limit)

    def _ended(self, what: str, why: str, limit: int | None) -> None:
        log.warning("%s of the run in %s: %s (%s bytes)", what, self._dir, why, limit)
        self._cut.append({"what": what, "why": why, "limit": limit, "count": None, "recording": True})
