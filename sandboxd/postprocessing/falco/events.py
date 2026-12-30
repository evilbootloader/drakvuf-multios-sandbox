"""Falco-shaped events from DRAKVUF's per-plugin logs.

Falco's rules look at exit events: the syscall, its arguments and result, and
the state of the process and file descriptor at that moment. DRAKVUF writes
those pieces to different logs, so this reads them, sorts them by `EventUID`
(one counter across every plugin) and replays them through a small state
machine:

- `procmon.log` gives the processes: the ones running at start, clones, execs
  (from a return hook on `begin_new_exec`, so every exec record is a
  successful exec) and exits. Every process is tracked, not only the sample's,
  because a rule asks about ancestors.
- `syscall.log` gives each call's arguments at entry, and `sysret.log` its
  result, paired by thread and syscall number.
- `filetracer.log` writes a second reading of the same path under the same
  `EventUID`; it wins, because the syscall plugin's reading is sometimes wrong,
  and it has the directory a relative one starts in. Which file a name is, and
  a process's working directory, are `..linux_paths`' to say, for this as for
  the signatures and the Summary.
- `libmon.log` gives library calls, which are events of their own source, and
  -- only when sysret is off -- the result of the syscall a libc wrapper made.

What the trace does not say is `UNKNOWN`, not a guess: a result without
sysret, a file descriptor opened before the trace, a working directory never
seen, a string that was not in memory when it was read (the engine then prints
its address). `condition` turns those into undetermined matches rather than alerts.
"""
from __future__ import annotations

import heapq
import logging
import pathlib
import re
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

from ...guests import STATIC_HOOKS, TargetOs
from ..drakvuf_records import DRAKVUF_STRING_ARG, environment, read_record, unescape_drakvuf
from ..forkmap import ForkMap
from ..linux_paths import OPENS, STATE_CALLS, Paths, open_flags
from ..process_tree import _ended_for_this_exec, cloned_pid
from . import linux
from .condition import UNKNOWN

logger = logging.getLogger(__name__)

MAX_FDS_PER_PROCESS = 4096


class FdInfo:
    __slots__ = ("name", "nameraw", "typechar", "type", "flags", "cloexec",
                 "l4proto", "sip", "sport", "cip", "cport", "lip", "lport",
                 "rip", "rport", "connected", "family", "name_changed")

    def __init__(self, name=UNKNOWN, nameraw=UNKNOWN, typechar="f", type_="file",
                 flags=0, cloexec=False) -> None:
        self.name = name
        self.nameraw = nameraw
        self.typechar = typechar
        self.type = type_
        self.flags = flags
        self.cloexec = cloexec
        # Socket endpoints, filled when a plugin reported them (unixsocketmon)
        self.l4proto = None
        self.sip = self.sport = self.cip = self.cport = None
        self.lip = self.lport = self.rip = self.rport = None
        self.connected = None
        self.family = None
        # Falco's fd.name_changed: set for a socket whose destination came with
        # the message (an unconnected sendto); otherwise name against nameraw
        self.name_changed = None

    def copy(self, cloexec: Optional[bool] = None) -> "FdInfo":
        new = FdInfo.__new__(FdInfo)
        for slot in FdInfo.__slots__:
            setattr(new, slot, getattr(self, slot))
        if cloexec is not None:
            new.cloexec = cloexec
        return new


class FdTable:
    """A process's open files. `complete` is False when it may hold
    descriptors the trace never saw opened -- anything inherited from before
    the trace -- so a lookup that misses is UNKNOWN, not "not open"."""
    __slots__ = ("fds", "complete")

    def __init__(self, complete: bool) -> None:
        self.fds = ForkMap()            # fd -> FdInfo
        self.complete = complete

    def get(self, fd):
        if not isinstance(fd, int):
            return UNKNOWN
        info = self.fds.get(fd)
        if info is None:
            return None if self.complete else UNKNOWN
        return info

    def set(self, fd: int, info: FdInfo) -> None:
        if fd in self.fds or len(self.fds) < MAX_FDS_PER_PROCESS:
            self.fds[fd] = info
        else:
            self.complete = False

    def pop(self, fd) -> None:
        if isinstance(fd, int):
            self.fds.pop(fd, None)

    def copy(self) -> "FdTable":
        new = FdTable(self.complete)
        new.fds = self.fds.fork()
        return new


class Proc:
    """`since` tells the processes apart that had one number: when this one
    got it, 0 for the first. `ts_to` and `ended_as` are its end, by the names
    process_tree has for them."""
    __slots__ = ("pid", "ppid", "comm", "exepath", "exe", "args", "env", "uid", "pgid", "start", "memfd", "fds", "exec_seen",
                 "since", "ts_to", "ended_as")

    def __init__(self, pid: int, ppid, comm=UNKNOWN, exepath=UNKNOWN, uid=UNKNOWN) -> None:
        self.pid = pid
        self.ppid = ppid
        self.comm = comm
        self.exepath = exepath
        self.exe = UNKNOWN            # argv[0]
        self.args = UNKNOWN           # argv[1:], space-joined, as Falco's proc.args
        self.env = UNKNOWN            # `NAME=value` of the variables procmon printed
        self.uid = uid
        self.pgid = UNKNOWN
        self.start = UNKNOWN
        self.memfd = UNKNOWN
        self.fds = FdTable(complete=False)
        self.exec_seen = False
        self.since = 0.0
        self.ts_to = self.ended_as = None

    def fork(self, pid: int, ts: float, share_files: bool) -> "Proc":
        child = Proc.__new__(Proc)
        for slot in Proc.__slots__:
            setattr(child, slot, getattr(self, slot))
        child.pid, child.ppid, child.start = pid, self.pid, ts
        child.fds = self.fds if share_files else self.fds.copy()
        child.exec_seen = False
        child.since, child.ts_to, child.ended_as = ts, None, None
        return child


class Event:
    __slots__ = ("source", "type", "num", "time", "tid", "pid", "proc", "procs",
                 "cwd", "comm", "uid", "rawres", "args", "fd", "fdnum", "api", "buffer")

    def __init__(self, source: str, type_: str, num: int, time: float, tid, pid: int,
                 proc: Proc, procs: Dict[int, Proc], cwd: Optional[str]) -> None:
        self.source = source
        self.type = type_
        self.num = num
        self.time = time
        self.tid = tid
        self.pid = pid
        self.proc = proc
        self.procs = procs
        self.cwd = UNKNOWN if cwd is None else cwd      # the thread's, which may have its own
        self.comm = proc.comm
        self.uid = proc.uid
        self.rawres = UNKNOWN
        self.args: Dict[str, object] = {}
        self.fd = None
        self.fdnum = None
        self.api = None
        self.buffer = None


@dataclass
class TraceConfig:
    # Environment variables procmon prints: its default filter
    # (`src/plugins/procmon/linux.cpp`, `configure_filter`) unless DRAKVUF was
    # given `--procmon-filter-file`. A variable outside it is unknown.
    env_filter: FrozenSet[str] = frozenset({"LD_PRELOAD", "PWD", "OLDPWD"})
    users: Dict[int, str] = field(default_factory=lambda: {0: "root"})
    # How far out of `EventUID` order a record may sit in its own log and
    # still be replayed in order (`Trace._records`). DRAKVUF assigns the UID
    # and prints the record under two different locks, so under
    # `--parallel-events` records land a few lines swapped. MEASURED on Dom0,
    # 2026-11-03, job 88b44209 (a 20-minute Windows trace): syscall.log had
    # 50 822 of 4 719 048 records out of place, the worst by 110 UIDs;
    # sysret.log 18 006 of 4 700 309, worst 80; procmon and filetracer a
    # handful, worst 2. So the disorder is real and small; 4096 is 37 times
    # the worst seen. This is the whole of what the merge holds per log, so
    # it is also the memory bound. A record further out than this is
    # replayed late, not lost -- nothing here ever drops a record.
    reorder_window: int = 4096


@dataclass
class TraceStats:
    records: Dict[str, int] = field(default_factory=dict)
    events: Dict[str, int] = field(default_factory=dict)
    sysret: bool = False
    procmon: bool = False
    libmon: bool = False
    unpaired: int = 0          # syscall entries whose result never came
    results_from_libmon: int = 0


# What the engine prints of a string argument it could not read, its address,
# and what it puts behind one it could read only in part (drakvuf_read_ascii_str)
_ADDRESS = re.compile(r"0x0*[1-9a-fA-F][0-9a-fA-F]*")
_REST_UNREAD = " [rest unreadable by DRAKVUF]"


def _unread(text: object) -> bool:
    return isinstance(text, str) and (_ADDRESS.fullmatch(text) is not None or text.endswith(_REST_UNREAD))


@lru_cache(maxsize=1)
def _libmon_strings() -> Dict[str, FrozenSet[str]]:
    """{function: its arguments that are strings}, by the hook list: a number
    printed for one of them is the address of a string nobody could read."""
    out = {}
    for line in STATIC_HOOKS[TargetOs.UBUNTU].read_text(encoding="utf-8").splitlines():
        fields = line.split(",")
        if len(fields) > 2 and not line.startswith("#"):
            out[fields[1]] = frozenset(f.partition(":")[0] for f in fields[2:] if f.strip().endswith(":lpcstr"))
    return out


def parse_libmon_arguments(args: Iterable[str], function: object = None) -> Tuple[Dict[str, object], List[object]]:
    """`["Path=0x7f:\\"/tmp/x\\"", "Flags=0x0"]` -> by name and by position."""
    strings = _libmon_strings().get(function, frozenset()) if isinstance(function, str) else frozenset()
    by_name, by_pos = {}, []
    for arg in args or ():
        if not isinstance(arg, str):
            continue
        name, sep, value = arg.partition("=")
        if not sep:
            by_pos.append(arg)
            continue
        m = DRAKVUF_STRING_ARG.match(value)
        parsed = unescape_drakvuf(m.group(1)) if m else linux.parse_int(value, 64)
        if parsed is None:
            parsed = value
        elif m is None and parsed and name in strings:
            parsed = UNKNOWN
        by_name[name] = parsed
        by_pos.append(parsed)
    return by_name, by_pos


def _basename(path: object) -> object:
    if not isinstance(path, str) or not path:
        return UNKNOWN
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def socket_info(rec: dict) -> FdInfo:
    """A socket's fd entry from the endpoints unixsocketmon reported.

    `Type` AF_INET/AF_INET6/AF_LOCAL, `Protocol` TCP/UDP,
    `LocalIp`/`LocalPort`/`RemoteIp`/`RemotePort` or `LocalPath`/`RemotePath`,
    `Connected`. Outbound: the guest is the client, so Falco's cip/sip are the
    local and remote ends.
    """
    proto = str(rec.get("Protocol") or "")
    family = rec.get("Type")
    info = FdInfo(name="", nameraw="")
    if family == "AF_LOCAL":
        info.typechar, info.type = "u", "unix"
        info.name = info.nameraw = rec.get("RemotePath") or rec.get("LocalPath") or ""
    else:
        v6 = family == "AF_INET6"
        info.typechar, info.type = ("6", "ipv6") if v6 else ("4", "ipv4")
        low = proto.lower()
        info.l4proto = "tcp" if low.startswith("tcp") else "udp" if low.startswith("udp") else None
        info.lip, info.lport = rec.get("LocalIp"), rec.get("LocalPort")
        info.rip, info.rport = rec.get("RemoteIp"), rec.get("RemotePort")
        info.cip, info.cport, info.sip, info.sport = info.lip, info.lport, info.rip, info.rport
        if info.rip:
            local = f"{info.lip}:{info.lport}" if info.lip and info.lport else "0.0.0.0:0"
            info.name = info.nameraw = f"{local}->{info.rip}:{info.rport}"
    if "Connected" in rec:
        info.connected = bool(rec["Connected"])
        info.name_changed = not info.connected and bool(rec.get("RemoteIp") or rec.get("RemotePath"))
    return info


def _uid(raw) -> int:
    return raw if isinstance(raw, int) else UNKNOWN


@dataclass
class _Pending:
    type: str
    nr: object
    uid: int
    time: float
    tid: object
    pid: int
    proc: Proc
    comm: object
    user: object
    args: Dict[str, object]
    files: Dict[str, str]           # which files its names are (linux_paths)
    kernel: Optional[dict]          # filetracer's record of the call
    # A unixsocketmon record of this call: its socket's endpoints
    endpoints: Optional[dict] = None


def _read_jsonl(path: pathlib.Path, keep) -> Iterator[dict]:
    with path.open("rb") as f:
        for line in f:
            rec, _ = read_record(line)
            if rec is not None and keep(rec):
                yield rec


def _event_uid(rec: dict) -> int:
    raw = rec.get("EventUID")
    if isinstance(raw, str):
        try:
            return int(raw, 16)
        except ValueError:
            return -1
    return raw if isinstance(raw, int) else -1


def injected_pids(analysis_dir: pathlib.Path) -> List[int]:
    """The processes DRAKVUF started: the sample, by `-i/-e` injection.

    Every successful injection with a process, not exactly one as capa's
    `get_malware_processes` insists: a benchmark that writes its workload with
    `--write-file` adds a WriteFile entry, which names no process.
    """
    path = analysis_dir / "inject.log"
    if not path.exists():
        return []
    out = []
    for rec in _read_jsonl(path, lambda r: True):
        pid = rec.get("InjectedPid")
        if rec.get("Status") == "Success" and isinstance(pid, int) and pid > 0:
            out.append(pid)
    return out


def sample_scope(analysis_dir: pathlib.Path) -> Set[int]:
    """The injected processes and every descendant, by PID.

    Built from procmon's clones when procmon ran, otherwise from the PPID
    every syscall record carries -- so a job without procmon still has a scope,
    just without exec rules to evaluate in it.
    """
    roots = injected_pids(analysis_dir)
    if not roots:
        return set()
    children: Dict[int, Set[int]] = {}
    procmon = analysis_dir / "procmon.log"
    if procmon.exists():
        for rec in _read_jsonl(procmon, lambda r: r.get("Method") == "kernel_clone"):
            if "CLONE_THREAD" in str(rec.get("Flags", "")):
                continue
            parent, child = rec.get("PID"), cloned_pid(rec)
            if isinstance(parent, int) and isinstance(child, int):
                children.setdefault(parent, set()).add(child)
    syscalls = analysis_dir / "syscall.log"
    if not children and syscalls.exists():
        pairs = re.compile(rb'"PID":\s*(\d+),\s*"PPID":\s*(\d+)')
        with syscalls.open("rb") as f:
            for line in f:
                m = pairs.search(line)
                if m:
                    children.setdefault(int(m.group(2)), set()).add(int(m.group(1)))
    scope, todo = set(), list(roots)
    while todo:
        pid = todo.pop()
        if pid in scope:
            continue
        scope.add(pid)
        todo.extend(children.get(pid, ()))
    return scope


# The order of two records under the same EventUID, which is also the order
# of the streams in the merge: a filetracer reading of a path precedes the
# syscall it belongs to, procmon's clone precedes the child's own records,
# and inject (UID -1 by construction) precedes everything.
_KIND_RANK = {"procmon": 0, "inject": 1, "filetracer": 2, "syscall": 3,
              "sysret": 4, "libmon": 5, "unixsocketmon": 6}


def _windowed(stream: Iterable[tuple], window: int) -> Iterator[tuple]:
    """`stream`, in key order, for a stream that is in key order except for
    records at most `window` positions out of place. A bounded heap re-sorts
    those exactly and never holds more than `window` records; a record
    further out than that is yielded late, after its turn, never dropped."""
    heap: list = []
    seq = 0
    for item in stream:
        heapq.heappush(heap, (item[0], item[1], seq, item))
        seq += 1
        if len(heap) > window:
            yield heapq.heappop(heap)[3]
    while heap:
        yield heapq.heappop(heap)[3]


class Trace:
    """Replays a job directory's logs as Falco events, in EventUID order.

    **Streamed, not loaded** (2026-11-03). Until then every in-scope record
    of every log was read into one list and sorted, which on a 20-minute
    trace was most of the 6.7 GiB the daemon held when the kernel killed it
    (TROUBLESHOOTING, "`sandboxd` disappears after a long trace"). Now each
    log is a generator, a k-way merge (`heapq.merge`) interleaves them by
    EventUID, and what exists at any moment is one record per log plus the
    reorder window -- the engine consumes each event and lets it go. Every
    line is still read; nothing is sampled or capped.
    """

    def __init__(self, analysis_dir: pathlib.Path, config: TraceConfig,
                 syscall_types: Optional[Set[str]], libmon_types: Optional[Set[str]],
                 scope: Optional[Set[int]]) -> None:
        self.dir = analysis_dir
        self.config = config
        # Types a rule asks about (None: every type), and the ones read anyway
        # because they change the state the fields read.
        self.syscall_emit = syscall_types
        self.libmon_emit = libmon_types
        self.scope = scope
        self.procs: Dict[int, Proc] = {}
        self.paths = Paths()
        self.pending: Dict[object, _Pending] = {}
        self.exec_type: Dict[object, str] = {}
        self.stats = TraceStats()
        self.sysret = (analysis_dir / "sysret.log").exists()
        self.stats.sysret = self.sysret
        self.stats.procmon = (analysis_dir / "procmon.log").exists()
        self.stats.libmon = (analysis_dir / "libmon.log").exists()
        self.socket_endpoints = (analysis_dir / "unixsocketmon.log").exists()
        # filetracer's reading of a path, keyed by the EventUID of the
        # syscall it belongs to. The merge delivers it just before that
        # syscall (`_KIND_RANK`), so this holds a handful of records; the
        # deque evicts the oldest past `reorder_window`, which bounds it when
        # a syscall record never comes (a type the rules do not ask about).
        self.filetracer: Dict[int, dict] = {}
        self._filetracer_order: deque = deque()

    # -- reading --------------------------------------------------------------

    def _in_scope(self, rec: dict) -> bool:
        return self.scope is None or rec.get("PID") in self.scope

    def _wanted_syscall(self, t: object) -> bool:
        return (t in linux.STATE_EVENTS or t in STATE_CALLS or self.syscall_emit is None
                or t in self.syscall_emit)

    def _sources(self) -> List[Tuple[str, pathlib.Path, object, Optional[int]]]:
        """(kind, path, keep, fixed uid) per log, in `_KIND_RANK` order."""
        backfill: Set[str] = set()
        if not self.sysret:
            for names in linux.LIBC_EQUIVALENTS.values():
                backfill.update(names)

        def keep_syscall(r: dict) -> bool:
            return self._in_scope(r) and self._wanted_syscall(r.get("Method"))

        def keep_libmon(r: dict) -> bool:
            if r.get("Event") != "api_called" or not self._in_scope(r):
                return False
            m = r.get("Method")
            return (self.libmon_emit is None or m in self.libmon_emit or m in backfill)

        def keep_filetracer(r: dict) -> bool:
            return self._in_scope(r) and self._wanted_syscall(r.get("Syscall"))

        return [
            ("procmon", self.dir / "procmon.log", lambda r: True, None),
            ("inject", self.dir / "inject.log", lambda r: True, -1),
            ("filetracer", self.dir / "filetracer.log", keep_filetracer, None),
            ("syscall", self.dir / "syscall.log", keep_syscall, None),
            ("sysret", self.dir / "sysret.log", keep_syscall, None),
            ("libmon", self.dir / "libmon.log", keep_libmon, None),
            ("unixsocketmon", self.dir / "unixsocketmon.log", self._in_scope, None),
        ]

    def _tagged(self, kind: str, path: pathlib.Path, keep,
                fixed_uid: Optional[int]) -> Iterator[Tuple[int, int, str, dict]]:
        rank = _KIND_RANK[kind]
        for rec in _read_jsonl(path, keep):
            uid = fixed_uid if fixed_uid is not None else _event_uid(rec)
            yield (uid, rank, kind, rec)

    def _records(self) -> Iterator[Tuple[int, int, str, dict]]:
        """Every in-scope record of every log, by EventUID, one at a time."""
        streams = [
            _windowed(self._tagged(kind, path, keep, uid), self.config.reorder_window)
            for kind, path, keep, uid in self._sources() if path.exists()
        ]
        # Ties -- the same UID and rank -- keep stream order, which is
        # `_sources` order, and within one stream file order.
        return heapq.merge(*streams, key=lambda item: (item[0], item[1]))

    def _remember_path(self, uid: int, rec: dict) -> None:
        self.filetracer[uid] = rec
        self._filetracer_order.append(uid)
        while len(self._filetracer_order) > self.config.reorder_window:
            self.filetracer.pop(self._filetracer_order.popleft(), None)

    def __iter__(self) -> Iterator[Event]:
        counts = self.stats.records
        for uid, _, kind, rec in self._records():
            counts[kind] = counts.get(kind, 0) + 1
            if kind == "procmon":
                yield from self._procmon(rec)
            elif kind == "inject":
                self._inject(rec)
            elif kind == "filetracer":
                self._remember_path(uid, rec)
            elif kind == "syscall":
                yield from self._syscall(rec)
            elif kind == "sysret":
                yield from self._sysret(rec)
            elif kind == "libmon":
                yield from self._libmon(rec)
            elif kind == "unixsocketmon":
                p = self.pending.get(rec.get("TID"))
                if p is not None and p.type in _SOCKET_CALLS:
                    p.endpoints = rec
        for p in list(self.pending.values()):
            yield from self._finish(p, UNKNOWN)
        self.pending.clear()

    # -- processes ------------------------------------------------------------

    def _proc_for(self, rec: dict) -> Proc:
        pid = rec.get("PID")
        ppid = rec.get("PPID", UNKNOWN)
        proc = self.procs.get(pid)
        if proc is not None and proc.ts_to is not None and rec.get("TID") == pid:
            # The first thread of a process that has ended: another one has
            # its number, whose clone is printed later (a vfork child's)
            proc = self._after(proc, rec)
        if proc is None:
            name = rec.get("ProcessName")
            proc = Proc(pid, ppid,
                        comm=rec.get("ThreadName") or _basename(name),
                        exepath=name if isinstance(name, str) and name.startswith("/") else UNKNOWN,
                        uid=_uid(rec.get("UserId")))
            self.procs[pid] = proc
        elif isinstance(ppid, int) and ppid != proc.ppid:
            proc.ppid = ppid      # reparented, or first seen without one
        return proc

    def _after(self, ended: Proc, rec: dict) -> Proc:
        """The process that has the number of `ended` now."""
        ts, parent = float(rec.get("TimeStamp") or 0), self.procs.get(rec.get("PPID"))
        proc = parent.fork(ended.pid, ts, False) if parent is not None and parent is not ended else Proc(ended.pid, rec.get("PPID", UNKNOWN))
        proc.since = ts
        self.procs[ended.pid] = proc
        return proc

    def _inject(self, rec: dict) -> None:
        pid = rec.get("InjectedPid")
        if rec.get("Status") != "Success" or not isinstance(pid, int) or pid <= 0:
            return
        proc = self.procs.get(pid) or Proc(pid, UNKNOWN)
        self.procs[pid] = proc
        name = rec.get("ProcessName")
        if isinstance(name, str) and name:
            proc.exe = name
            proc.exepath = name
            proc.comm = _basename(name)[:15]
            proc.args = rec.get("Arguments") or ""

    def _procmon(self, rec: dict) -> Iterator[Event]:
        method = rec.get("Method")
        self.paths.procmon(rec)
        if "RunningProcess" in rec:
            pid, name = rec.get("PID"), rec.get("RunningProcess")
            if isinstance(pid, int) and pid not in self.procs:
                self.procs[pid] = Proc(
                    pid, rec.get("PPID", UNKNOWN),
                    comm=_basename(name)[:15] if isinstance(name, str) and name.startswith("/") else name,
                    exepath=name if isinstance(name, str) and name.startswith("/") else UNKNOWN)
            return
        if method == "kernel_clone":
            self._clone(rec)
        elif method == "do_execveat_common":
            yield from self._exec(rec)
        elif method == "do_exit" and rec.get("TID") == rec.get("PID"):
            # Kept for its children, whose records name it, until its number is another's
            proc = self.procs.get(rec.get("PID"))
            if proc is not None:
                proc.ts_to, proc.ended_as = rec.get("TimeStamp"), (rec.get("ProcessName"), rec.get("PPID"))

    def _clone(self, rec: dict) -> None:
        flags = str(rec.get("Flags", ""))
        child_pid = cloned_pid(rec)
        if "CLONE_THREAD" in flags or child_pid is None:
            return
        parent = self._proc_for(rec)
        ts = float(rec.get("TimeStamp") or 0)
        child = self.procs.get(child_pid)
        if child is None or child.ts_to is not None:
            self.procs[child_pid] = parent.fork(child_pid, ts, "CLONE_FILES" in flags)
            return
        if isinstance(child.ppid, int) and child.ppid != parent.pid and "CLONE_PARENT" not in flags:
            return      # another's, which runs: the number is the caller's namespace's (process_tree.parse_kernel_clone)
        # The child's own records came first: the clone record is printed when
        # the clone returns in the parent, which a vfork child outruns. Keep
        # what the child's records said and inherit only what they could not.
        child.ppid = parent.pid
        if child.start is UNKNOWN:
            child.start = ts
        if not child.exec_seen:
            for slot in ("exe", "args", "env", "pgid", "memfd"):
                if getattr(child, slot) is UNKNOWN:
                    setattr(child, slot, getattr(parent, slot))
        if not child.fds.fds and parent.fds.complete:
            child.fds = parent.fds.copy()

    def _exec(self, rec: dict) -> Iterator[Event]:
        proc = self.procs.get(rec.get("PID"))
        if proc is not None and proc.ts_to is not None and "CallerTID" in rec and _ended_for_this_exec(proc, rec):
            proc.ts_to = None       # another thread's exec ended the first one: the same process goes on
        proc = self._proc_for(rec)
        tid = rec.get("TID")
        cmd = rec.get("CommandLine")
        if isinstance(cmd, str) and cmd != "(null)":        # what is printed of one that could not be read
            argv0, _, rest = cmd.partition(" ")
            proc.exe, proc.args = argv0, rest
        else:
            proc.exe = proc.args = UNKNOWN
        filename = rec.get("FileName") or rec.get("ImagePathName")
        # The kernel names the task after the file passed to execve
        # (kbasename(bprm->filename)), truncated to TASK_COMM_LEN - 1.
        proc.comm = _basename(filename)[:15] if isinstance(filename, str) else UNKNOWN
        image = rec.get("ImagePathName")
        proc.exepath = image if isinstance(image, str) and image else UNKNOWN
        proc.env = environment(rec.get("Environment"), self.config.env_filter)
        euid = rec.get("euid", rec.get("UserId"))
        proc.uid = _uid(euid)
        proc.pgid = rec.get("PGID", UNKNOWN)
        proc.start = float(rec.get("TimeStamp") or 0)
        fdpath = str(rec.get("fdpath") or "")
        proc.memfd = "memfd:" in fdpath or (isinstance(image, str) and image.startswith("/memfd:"))
        proc.exec_seen = True
        for fd in [fd for fd, info in proc.fds.fds.items() if info.cloexec]:
            proc.fds.fds.pop(fd)
        exec_type = self.exec_type.pop(tid, "execve")
        # procmon is read for every process, for the ancestry; only the
        # sample's execs are events.
        if not self._in_scope(rec):
            return
        ev = Event("syscall", exec_type, _event_uid(rec), float(rec.get("TimeStamp") or 0), tid, proc.pid, proc, self.procs,
                   self.paths.cwd(proc.pid, tid))
        ev.rawres = 0
        self._count(ev)
        yield ev

    # -- syscalls -------------------------------------------------------------

    def _syscall(self, rec: dict) -> Iterator[Event]:
        tid = rec.get("TID")
        prev = self.pending.pop(tid, None)
        if prev is not None:
            yield from self._finish(prev, UNKNOWN)
        t = rec.get("Method")
        if t in ("execve", "execveat"):
            self.exec_type[tid] = t
            return
        proc = self._proc_for(rec)
        uid = _event_uid(rec)
        args = {k: v for k, v in rec.items() if k not in _COMMON_KEYS}
        # `pop`: the reading belongs to this one syscall and is not needed
        # again, so it leaves the window as soon as it has been used.
        ft = self.filetracer.pop(uid, None)
        if ft is not None and ft.get("Syscall") != t:
            ft = None
        files = self.paths.entered(proc.pid, tid, t, args, ft)
        if ft is not None:
            target = linux.FILETRACER_PATH_ARG.get(t)
            if target and isinstance(ft.get("FileName"), str):
                args[target] = ft["FileName"]
            if isinstance(ft.get("newpath"), str) and "newpath" in args:
                args["newpath"] = ft["newpath"]
            if t == "openat2":
                args.update((k, ft[k]) for k in ("how_flags", "how_mode") if k in ft)
        # A name in no record: not the text of its address, which every rule
        # on a path would compare and find false
        for _, name, kind in linux.EVENT_ARGS.get(t, ()):
            new = name in _NEW_NAMES
            if kind == "path" and _unread(args.get(name)) and not (
                    ft is not None and isinstance(ft.get("newpath" if new else "FileName"), str)):
                args[name] = UNKNOWN
                files.pop("newname" if new else "filename", None)
        p = _Pending(t, rec.get("Syscall"), uid, float(rec.get("TimeStamp") or 0), tid,
                     proc.pid, proc, rec.get("ThreadName") or proc.comm,
                     _uid(rec.get("UserId")), args, files, ft)
        if (self.sysret or (self.stats.libmon and t in linux.LIBC_EQUIVALENTS)
                or (self.socket_endpoints and t in _SOCKET_CALLS)):
            self.pending[tid] = p
        else:
            yield from self._finish(p, UNKNOWN)

    def _sysret(self, rec: dict) -> Iterator[Event]:
        tid = rec.get("TID")
        p = self.pending.get(tid)
        if p is None or p.nr != rec.get("Syscall"):
            return
        del self.pending[tid]
        ret = linux.parse_int(rec.get("Ret"), 64)
        yield from self._finish(p, ret if ret is not None else UNKNOWN)

    def _libmon(self, rec: dict) -> Iterator[Event]:
        tid = rec.get("TID")
        name = rec.get("Method")
        by_name, by_pos = parse_libmon_arguments(rec.get("Arguments"), name)
        ret = linux.parse_int(rec.get("ReturnValue"), 64) if "ReturnValue" in rec else UNKNOWN
        p = self.pending.get(tid)
        if p is not None and not self.sysret:
            del self.pending[tid]
            if name in linux.LIBC_EQUIVALENTS.get(p.type, ()) and self._same_path(p, by_name):
                self.stats.results_from_libmon += 1
                # libc reports failure as -1 and errno, which libmon does not
                # print: the call failed, with an errno nobody saw.
                yield from self._finish(p, -1 if isinstance(ret, int) and ret < 0 else ret)
            else:
                yield from self._finish(p, UNKNOWN)
        if self.libmon_emit is not None and name not in self.libmon_emit:
            return
        proc = self._proc_for(rec)
        ev = Event("libmon", name, _event_uid(rec), float(rec.get("TimeStamp") or 0),
                   tid, proc.pid, proc, self.procs, self.paths.cwd(proc.pid, tid))
        ev.uid = _uid(rec.get("UserId", proc.uid))
        ev.rawres = ret if ret is not None else UNKNOWN
        ev.api = {
            "name": name,
            "lib": rec.get("Library"),
            "from_module": rec.get("FromModule"),
            "called_from": rec.get("CalledFrom"),
            "args": by_name,
            "argv": by_pos,
        }
        self._count(ev)
        yield ev

    @staticmethod
    def _same_path(p: _Pending, libmon_args: Dict[str, object]) -> bool:
        ours = p.args.get("pathname", p.args.get("oldpath"))        # UNKNOWN where nobody could read it
        theirs = libmon_args.get("Path", libmon_args.get("From"))
        if not isinstance(ours, str) or not isinstance(theirs, str):
            return True
        return ours == theirs

    # -- results and state ----------------------------------------------------

    def _render(self, t: str, raw: Dict[str, object], files: Dict[str, str]) -> Tuple[Dict[str, object], Dict[str, int]]:
        rendered: Dict[str, object] = {}
        ints: Dict[str, int] = {}
        for falco_name, drak_name, kind in linux.EVENT_ARGS.get(t, ()):
            value = raw.get(drak_name)
            if value is None:
                rendered[falco_name] = UNKNOWN
                continue
            if kind == "path":
                value = value if isinstance(value, str) or value is UNKNOWN else str(value)
                rendered[falco_name] = self._path_argument(t, drak_name, value, files)
                continue
            n = linux.parse_int(value, 32 if kind in ("fd", "oflags", "mode", "af", "socktype", "uid", "nsflags") else 64)
            if n is None:
                rendered[falco_name] = UNKNOWN
                continue
            ints[falco_name] = n
            if kind == "oflags":
                rendered[falco_name] = linux.render_open_flags(n)
            elif kind == "mode":
                rendered[falco_name] = linux.render_mode(n)
            elif kind == "ptrace":
                rendered[falco_name] = linux.PTRACE_REQUESTS.get(n, str(n))
            elif kind == "af":
                rendered[falco_name] = linux.ADDRESS_FAMILIES.get(n, str(n))
            elif kind == "socktype":
                rendered[falco_name] = linux.render_socket_type(n)
            elif kind == "uid":
                rendered[falco_name] = self.config.users.get(n, UNKNOWN)
            elif kind == "bpfcmd":
                rendered[falco_name] = linux.BPF_COMMANDS.get(n, str(n))
            elif kind == "nsflags":
                rendered[falco_name] = linux.render_ns_flags(n)
            else:
                rendered[falco_name] = n
        return rendered, ints

    @staticmethod
    def _path_argument(t: str, name: str, value: object, files: Dict[str, str]) -> object:
        """A path argument as the file the kernel took it for, which is how
        Falco renders one: `../etc/shadow` hard-linked from /tmp is
        /etc/shadow. Where the directory is not known the text stays, for the
        rules on how a name ends, but a hard link's source is unknown: the
        rule on that one compares whole paths."""
        if name == "target" or t == "memfd_create":     # text to the kernel, not looked up
            return value
        path = files.get("newname" if name in _NEW_NAMES else "filename", value)
        if path is UNKNOWN:
            return UNKNOWN
        return UNKNOWN if not path.startswith("/") and t in ("link", "linkat") and name == "oldpath" else path

    def _finish(self, p: _Pending, res) -> Iterator[Event]:
        if res is UNKNOWN:
            self.stats.unpaired += 1 if self.sysret else 0
        t, proc = p.type, p.proc
        args, ints = self._render(t, p.args, p.files)
        fds = proc.fds
        ok = res is UNKNOWN or (isinstance(res, int) and res >= 0)
        fd_info, fd_num = None, None
        self.paths.returned(p.pid, p.tid, t, p.args, res if isinstance(res, int) else None, p.files, p.kernel)

        if t in OPENS:
            flags = open_flags(t, p.args, p.kernel)
            raw_path, path = p.args.get("pathname", p.args.get("filename")), p.files.get("filename", "")
            directory = bool((flags or 0) & linux.O_DIRECTORY)
            fd_info = FdInfo(name=path if path.startswith("/") else UNKNOWN,
                             nameraw=raw_path if isinstance(raw_path, str) else UNKNOWN,
                             typechar="d" if directory else "f",
                             type_="directory" if directory else "file",
                             flags=flags, cloexec=bool((flags or 0) & linux.O_CLOEXEC))
            if isinstance(res, int):
                fd_num = res if res >= 0 else -1
                if res >= 0:
                    fds.set(res, fd_info)
            else:
                fd_num = UNKNOWN
        elif t == "memfd_create":
            label = args.get("name", "")
            fd_info = FdInfo(name=UNKNOWN if label is UNKNOWN else f"memfd:{label}", typechar="m", type_="memfd")
            if isinstance(res, int) and res >= 0:
                fds.set(res, fd_info)
            fd_num = res
        elif t == "socket":
            domain = ints.get("domain")
            typechar, type_ = {linux.AF_INET: ("4", "ipv4"), linux.AF_INET6: ("6", "ipv6"),
                               linux.AF_UNIX: ("u", "unix"), linux.AF_NETLINK: ("n", "netlink"),
                               }.get(domain, ("s", "socket"))
            fd_info = FdInfo(name="", typechar=typechar, type_=type_,
                             cloexec=bool(ints.get("type", 0) & linux.SOCK_CLOEXEC))
            fd_info.family = domain
            stype = ints.get("type", 0) & 0xF
            fd_info.l4proto = {1: "tcp", 2: "udp"}.get(stype) if domain in (linux.AF_INET, linux.AF_INET6) else None
            if isinstance(res, int) and res >= 0:
                fds.set(res, fd_info)
            fd_num = res
        elif t in ("accept", "accept4"):
            listening = fds.get(ints.get("fd"))
            if isinstance(listening, FdInfo):
                fd_info = listening.copy(cloexec=bool(ints.get("flags", 0) & linux.SOCK_CLOEXEC))
                fd_info.name = UNKNOWN
            else:
                fd_info = UNKNOWN
            if isinstance(res, int) and res >= 0 and isinstance(fd_info, FdInfo):
                fds.set(res, fd_info)
            fd_num = res
        elif t in ("dup", "dup2", "dup3"):
            old = ints.get("oldfd")
            fd_info, fd_num = fds.get(old), old
            new = res if isinstance(res, int) and res >= 0 else (
                ints.get("newfd") if res is UNKNOWN and t != "dup" else None)
            if isinstance(new, int) and isinstance(fd_info, FdInfo):
                fds.set(new, fd_info.copy(cloexec=bool(ints.get("flags", 0) & linux.O_CLOEXEC)))
        elif t == "fcntl":
            if ints.get("cmd") in (linux.F_DUPFD, linux.F_DUPFD_CLOEXEC) and isinstance(res, int) and res >= 0:
                src = fds.get(ints.get("fd"))
                if isinstance(src, FdInfo):
                    fds.set(res, src.copy(cloexec=ints.get("cmd") == linux.F_DUPFD_CLOEXEC))
        elif t == "close":
            fd_info, fd_num = fds.get(ints.get("fd")), ints.get("fd")
            if ok:
                fds.pop(ints.get("fd"))
        elif t not in ("chdir", "fchdir"):
            which = linux.EVENT_FD.get(t)
            if which:
                n = ints.get(which)
                fd_info, fd_num = fds.get(n), n
            if p.endpoints is not None and isinstance(fd_num, int):
                # unixsocketmon saw this socket during the call: its endpoints
                # complete the fd entry, for this event and the ones after it
                seen = socket_info(p.endpoints)
                if isinstance(fd_info, FdInfo):
                    seen.cloexec = fd_info.cloexec
                if t == "connect" and (res is UNKNOWN or res == 0 or res == -115):   # EINPROGRESS
                    seen.connected = True
                fds.set(fd_num, seen)
                fd_info = seen

        if self.syscall_emit is not None and t not in self.syscall_emit:
            return
        ev = Event("syscall", t, p.uid, p.time, p.tid, p.pid, proc, self.procs, self.paths.cwd(p.pid, p.tid))
        ev.comm = p.comm
        ev.uid = p.user if p.user is not UNKNOWN else proc.uid
        ev.rawres = res
        ev.args = args
        ev.fd = fd_info
        ev.fdnum = fd_num
        self._count(ev)
        yield ev

    def _count(self, ev: Event) -> None:
        key = f"{ev.source}:{ev.type}"
        self.stats.events[key] = self.stats.events.get(key, 0) + 1


# The arguments that give a file its name, by the syscalls plugin's names
_NEW_NAMES = ("newpath", "linkpath")

# The calls unixsocketmon reports endpoints for, by thread, while they run
_SOCKET_CALLS = frozenset({"connect", "sendto", "sendmsg"})

# Keys every syscall record carries that are not the call's arguments
_COMMON_KEYS = frozenset({
    "Plugin", "TimeStamp", "PID", "PPID", "TID", "UserId", "ProcessName",
    "Method", "EventUID", "ThreadName", "Module", "vCPU", "CR3", "Syscall",
    "NArgs", "Type", "FromModule", "FromParentModule",
    # Where the syscall was made from (cape_plugin/syscall_origin.py)
    "Caller", "Bitness",
})