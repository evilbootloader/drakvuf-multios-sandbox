"""DRAKVUF's `trace.log` cut into CAPE's `logs/` layout: one file per process.

CAPE's `behavior.py` (`Processes`, `ParseProcessLog`) reads `logs/<pid>.bson`,
one file per monitored process whose first message (`__process__`) says which
process it is, and hands each process's calls out lazily -- re-reading the
file every time a consumer iterates them. DRAKVUF writes one interleaved
stream for every process on the guest instead. This module rewrites that
stream into the layout CAPE expects, `<out>/<seqid>.log`:

* line 1, a synthetic `{"Plugin": "__process__", ...}` built from the process
  tree, standing in for CAPE's `__process__` message;
* then that process's records, in EventUID order, with each `syscall` already
  merged with its `sysret` (`Ret`, `Info`).

Keyed by **seqid, not PID**: PIDs are reused within a trace, and the tree's
seqid is the one name for a process instance every other reader here uses.

Two passes over the file, both streamed. Pass 1 reads only the procmon and
inject lines (a substring test per line, no JSON) to build the tree and find
the sample; pass 2 parses, reorders, attributes, pairs and writes. What is
held at any moment is the reorder window, the syscalls still waiting for
their return, and the open file handles -- never the trace.
"""
from __future__ import annotations

import bisect
import heapq
import json
import logging
import posixpath
import re
import resource
import shlex
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union

import mslex
import orjson

from ....guests import TargetOs
from ...drakvuf_records import DRAKVUF_ADDRESSED_STRING, DRAKVUF_STRING_ARG, read_record, unescape_drakvuf, unescape_glib
from ...linux_paths import MOUNT_CALLS, OPENS, Paths, named_by, number, open_flags
from ...process_tree import (
    Process, ProcessTree, confirmed, on_disk, split_commandline, split_linux_commandline, tree_from_log,
)
from . import bits_jobs, wmi_calls
from .api_kernel import HANDLE_OWNER_KEYS, OBJECT_NAME_KEYS, VALUE_SERVICES, kernel_services
from .api_tables import canonical
from ... import linescan
from .launch import SHELL_SCRIPTS, is_handoff, launch_seqids
from .winpaths import FileNames, Volumes

log = logging.getLogger(__name__)

TRACE_LOG = "trace.log"

# The calls Windows procmon reports a new process at
CREATIONS = ("NtCreateUserProcess", "NtCreateProcessEx")
# ... and says what it was started with, when it begins to run. Not a call
START = "ProcessStart"

# The plugins `behaviour.JsonParser` turns into calls, with the order of two
# records under one EventUID -- falco's (`falco/events.py::_KIND_RANK`): a
# filetracer reading of a path precedes the syscall it belongs to, procmon's
# clone precedes the child's own records. Everything else in the trace
# (memdump, fileextractor, tlsmon, rootkitmon, inject) has no CAPE call shape
# and is skipped here; inject is read by pass 1, rootkitmon -- the kernel's,
# no process's -- from the aux log by the Anomaly module.
SOURCES: Dict[str, int] = {
    "procmon": 0, "filetracer": 1, "syscall": 2, "sysret": 3, "apimon": 4,
    "libmon": 5, "regmon": 6, "socketmon": 7, "unixsocketmon": 8, "cpuidmon": 9,
    # A process's own detections: the Anomaly module's (behaviour._parse_event)
    "ptracemon": 10, "debugmon": 11, "ebpfmon": 12,
}

# Records the calls do not include but CAPE's other modules read
# (cape_plugin/modules.py): set aside, whole and unfiltered, in
# `<out>/../aux/<plugin>.log` during the same pass. socketmon and
# unixsocketmon are both calls and, for the network module, records.
AUX_PLUGINS = frozenset(("fileextractor", "memdump", "tlsmon", "procdump2", "procdump",
                         "inject", "socketmon", "unixsocketmon", "rootkitmon"))
# And apimon's records of the functions a program gives BITS its jobs through,
# every process's (bits_jobs.py): `<out>/../aux/bits_jobs.log`
_BITS_RECORD = b'"' + bits_jobs.FUNCTIONS[0].encode()
# And what the engine says it could not do (engine_limits.py): the records of
# `<plugin>_fail` and `<plugin>_skip`, and those that begin with an `Event`,
# which are of no call: `<out>/../aux/engine_limits.log`
LIMITS_LOG = "engine_limits"
_LIMIT_EVENTS = re.compile(rb'\s*,\s*"Event":\s*"(?:not_tracked|calls_dropped)"')
# And who asked for the computer's name, for the answer (cape_analysis._guest_names):
# every process's, some dozen to some hundred in a trace: `<out>/../aux/guest_names.log`
NAMES_LOG = "guest_names"
_NAMES_RECORD = b'"GetComputerName'
# And which functions of the hook list were hooked: libmon's for every one, apimon's
# for those that waited for their code (hints_placed): `<out>/../aux/hook_placed.log`
PLACED_LOG = "hook_placed"
_PLACED_EVENT = re.compile(rb'\s*,\s*"Event":\s*"hook_placed"')

# 2026-11-03, job 88b44209: the worst EventUID out of place in a per-plugin
# log was 110; `falco/events.py::TraceConfig.reorder_window` has the numbers.
# A record further out is written late, never dropped.
REORDER_WINDOW = 4096

# Syscalls waiting for their sysret, per thread. Windows nests kernel-mode
# syscalls (a driver's Zw* call) inside a user one, so this is a stack; 32 is
# far past any nesting seen, and what overflows is written unpaired.
MAX_PENDING_PER_THREAD = 32

# Upper bound on per-process files open at once: `scope="all"` on an Android
# trace is hundreds of processes. The least recently written one is closed
# and reopened for append when its process logs again.
MAX_OPEN_FILES = 256

# The Plugin name of a raw line, without decoding it. DRAKVUF writes most
# lines compact but some spaced (`{ "Plugin": "apimon", ...`).
_PLUGIN = re.compile(rb'"Plugin":\s*"([A-Za-z0-9_]+)"')
# A sysret record anywhere in a stretch of the trace (linescan's flag)
_SYSRET_PLUGIN = rb'"Plugin":\s*"sysret"'
# A record's own PID and EventUID, read off the line without decoding it
# (_records_of). The first `"PID":` of a line is the record's key: a quote
# inside a string value is escaped, and `"DumpPID"` has no quote before `PID`.
_LINE_PID = re.compile(rb'"PID":\s*(\d+)')
_LINE_USER = re.compile(rb'"UserId":\s*(\d+)')
_LINE_TID = re.compile(rb'"TID":\s*(\d+)')
_LINE_UID = re.compile(rb'"EventUID":\s*(?:"(0x[0-9a-fA-F]+)"|(\d+))')
# How every record begins. A line that does not is the rest of a record cut
# by a raw newline inside one of its strings: regmon prints a REG_SZ as it
# is, and a JSON document stored in the registry is a value of twenty lines
# (6 records over 105 more lines in one Windows job, 2026-11-12). DRAKVUF
# escapes control characters since 2026-12-24, so this is for older traces.
_RECORD_START = re.compile(rb'\{\s*"Plugin"')
# Bytes of a cut record after its first line, at most; one longer than this is
# bad_json. A registry value is a megabyte by its documentation
MAX_CONTINUATION_BYTES = 8 << 20
# Ends tried of a cut record with lines after it that are not its own
JOIN_ATTEMPTS = 8


@dataclass
class SplitStats:
    lines: int = 0
    records: Counter = field(default_factory=Counter)   # kept, per plugin
    plugins: Counter = field(default_factory=Counter)   # every line, per plugin
    bad_json: int = 0          # dropped: not a JSON object
    joined: int = 0            # kept: a record cut over several lines, put together
    bad_utf8: int = 0          # kept: decoded with U+FFFD for the bad bytes
    bad_control: int = 0       # kept: a raw control character escaped first
    nodes_added: int = 0       # processes procmon never reported
    out_of_scope: int = 0
    # Of those, by seqid: the records of a process the sample took over from
    # before it did
    before_takeover: Counter = field(default_factory=Counter)
    merged: Counter = field(default_factory=Counter)    # folded into a syscall, per plugin
    syscalls_paired: int = 0
    syscalls_unpaired: int = 0
    kernel_syscalls_dropped: int = 0
    # Linux: names relative to a directory the trace does not say (linux_paths)
    names_unresolved: int = 0
    processes: int = 0


# -- helpers (falco/events.py has its own of the first two) --------------------

def _event_uid(rec: dict) -> int:
    raw = rec.get("EventUID")
    if isinstance(raw, str):
        try:
            return int(raw, 16)
        except ValueError:
            return -1
    return raw if isinstance(raw, int) else -1


def _windowed(stream: Iterable[tuple], window: int) -> Iterator[tuple]:
    """`stream` in key order, for a stream out of order by at most `window`
    positions; a record further out is yielded late, never dropped. The key
    is `item[:2]`; `seq` keeps equal keys in file order."""
    heap: list = []
    seq = 0
    for item in stream:
        heapq.heappush(heap, (item[0], item[1], seq, item))
        seq += 1
        if len(heap) > window:
            yield heapq.heappop(heap)[3]
    while heap:
        yield heapq.heappop(heap)[3]


def _compact(obj) -> bytes:
    try:
        return orjson.dumps(obj)
    except (TypeError, orjson.JSONEncodeError):
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8", "surrogatepass")


def _decode(line: bytes, stats: SplitStats) -> Optional[dict]:
    rec, mended = read_record(line)
    stats.bad_json += rec is None
    stats.bad_utf8 += mended == "utf8"
    stats.bad_control += mended == "control"
    return rec


# -- pass 1: the tree and the sample -----------------------------------------

@dataclass
class TracePrelude:
    tree: ProcessTree
    injected: List[Tuple[int, float]]   # (pid, inject TimeStamp)
    has_sysret: bool
    # (source PID, TimeStamp, target PID, how): one process making another
    # run code (_control_transfer, _WindowsEvidence, _LinuxEvidence)
    transfers: List[Tuple[int, float, int, str]] = field(default_factory=list)
    # (requester PID, when it asked, TimeStamp, new PID, how): a process a
    # broker started from a command the requester named (_WindowsEvidence)
    started_for: List[Tuple[int, float, float, int, str]] = field(default_factory=list)
    # The same where many may have asked (_LinuxEvidence): (PID, TimeStamp, the
    # files it wrote or the commands it gave), and what the guest started from
    # one, (file or command, TimeStamp, new PID, how). Apart, and not one entry
    # per pair: the sample chooses both numbers, and 2,300 of each were more
    # than the 3 GiB this child has (2026-12-26). A command: _LinuxEvidence._command.
    askers: List[Tuple[int, float, List[str]]] = field(default_factory=list)
    started_from: List[Tuple[str, float, int, str]] = field(default_factory=list)
    # (PID, TimeStamp, call): a thread of some process made to run, or
    # something put into one, through a handle nothing says whose it is -- a
    # transfer nobody can follow -- and a creation that names no process
    # (CREATIONS)
    unresolved: List[Tuple[int, float, str]] = field(default_factory=list)
    # (PID, TimeStamp, target PID, call): bytes written into another process
    # that nothing made executable -- data, or a return address: not followed
    remote_writes: List[Tuple[int, float, int, str]] = field(default_factory=list)
    # The package an APK job started (Android)
    package: Optional[str] = None
    # Injected PID -> the file DRAKVUF was told to start there (`-e`)
    injected_files: Dict[int, str] = field(default_factory=dict)
    # Every start DRAKVUF reported: (the file, the PID it was given or 0, TimeStamp)
    starts: List[Tuple[str, int, float]] = field(default_factory=list)
    # Of those the ones whose PID runs another program than the file, for the
    # report (_WindowsEvidence._other_than_named)
    misnamed: List[dict] = field(default_factory=list)
    # PID -> when it first opened a script of the shell's (.bat, .cmd) to read
    # it (Windows): cmd.exe runs one in itself
    scripts: Dict[int, float] = field(default_factory=dict)
    # `how` of a `started_from` or `started_for` that is a library loaded ->
    # (the file, the program that loaded it): for who reads the report by
    # its fields (follow_transfers), not by the words of `how`
    loaded: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    # Records of pass 1's readers that raised and were left out, uses of
    # files past what the readers keep (MAX_USES), and calls whose return
    # was not read because there were more than are kept (MAX_CALLS)
    unread: int = 0
    uses_past: int = 0
    calls_past: int = 0


# How one process makes another run its code: from then on the other runs
# the sample's, and is the sample's (follow_transfers).
# ptracemon (Linux): the target's registers set, its instruction pointer
# among them, for it to continue there; and its memory written. Until
# 2026-12-27 a write was none, as "bytes that run only once control is handed
# to them". On Linux nothing has to hand it over: the target is stopped while
# it is written, and the bytes at the instruction it stopped at, or a return
# address on its stack, run when it goes on. _LinuxEvidence has the other
# ways to write (process_vm_writev, /proc/<pid>/mem).
_PTRACE_TRANSFER = frozenset(("PTRACE_SETREGS", "PTRACE_SETREGSET", "PTRACE_POKEUSER",
                              "PTRACE_POKETEXT", "PTRACE_POKEDATA"))
# How a transfer ends that rests on no call that makes anything run: the
# sample's code is in the target, and what ran it is no record here
NO_TRIGGER = "no trigger seen"
# memdump (Windows): a remote thread, or a thread whose context was set,
# starting in the target's executable memory. The record names the target
# only where memdump prints one: `DumpPID` is the process the calling thread
# is attached to, which is the caller's own for a user-mode call -- all 309
# such records of three Windows jobs (2026-11-12) are the System process's,
# with DumpPID 4 -- so on those traces this rule finds nothing, and the
# calls themselves are what is read (_WindowsEvidence).
_MEMDUMP_TRANSFER = frozenset(("CreateRemoteThread heuristic", "SetThreadContext heuristic"))
# A line worth parsing for one: cheaper than parsing every line
_TRANSFER_HINTS = (b'"ptracemon"', b'heuristic"')


def _control_transfer(rec: dict) -> Optional[Tuple[int, int, str]]:
    """(source PID, target PID, how) when `rec` is memdump's of one process
    making another run code; None for anything else, a process's own
    included. ptracemon's records are _LinuxEvidence's: each is of a call
    being made, and whether it was made is its return's to say."""
    pid = rec.get("PID")
    if not isinstance(pid, int) or rec.get("Plugin") != "memdump" or rec.get("DumpReason") not in _MEMDUMP_TRANSFER:
        return None
    target = rec.get("TargetPID") if isinstance(rec.get("TargetPID"), int) else rec.get("DumpPID")
    if not isinstance(target, int) or target <= 0 or target == pid:
        return None
    return pid, target, f"memdump {rec['DumpReason']}"


def _hex(value) -> Optional[int]:
    try:
        return int(value, 16) if isinstance(value, str) else None
    except ValueError:
        return None


def _when(rec: dict) -> Optional[float]:
    """A record's TimeStamp, 0 for one that has none; None for one no time
    can be read from, which is a record not to go by."""
    try:
        return float(rec.get("TimeStamp") or 0)
    except (TypeError, ValueError):
        return None


def _refused(ret) -> Optional[bool]:
    """Whether what a Linux call returned -- its record's `Ret`, or that as
    a number -- is an error (-errno, as a 64-bit caller is given it and as a
    32-bit one is); None for what is no number."""
    value = ret if isinstance(ret, int) and not isinstance(ret, bool) else _hex(ret)
    if value is None:
        return None
    if value < 0:
        return value >= -4095
    return (1 << 64) - 4095 <= value < 1 << 64 or (1 << 32) - 4095 <= value < 1 << 32


def _nt_success(value) -> bool:
    status = _hex(value)
    return status is not None and status < 0x80000000


# How follow_transfers knows a hand-off to the shell among `started_for`
SHELL_HANDOFF = "the file of the `explorer.exe <file>` it ran"
# What a process was asked for through WMI, and what `how` is of one started so: whole, as
# others have a file's name in them
WMI_COMMANDS = ("the command of the `wmic process call create` it ran", "the command it gave WMI (Win32_Process.Create)")
STARTED_BY_WMI = frozenset(f"wmiprvse.exe started {command}" for command in WMI_COMMANDS)
# Where a Windows guest's own programs are (on_disk): never the sample's file by where it is
_WINDOWS_DIRS = ("\\windows\\", "\\program files\\", "\\program files (x86)\\", "\\programdata\\microsoft\\")
# The letter of the volume Windows runs from, on every guest image here (winpaths.Volumes)
_SYSTEM_DRIVE = "C:"
# Uses of files -- a process started with one, or mapping one to run -- kept
# by the readers of pass 1: the sample chooses how many files and how many
# processes. What is past this is not looked at, and how many were is said
# (TracePrelude.uses_past, `incomplete` in the report)
MAX_FILE_USES = 200_000
# Opens and writes kept until their returns are read (_LinuxEvidence._returns): the sample chooses how many. One past
# this counts as made, whatever the kernel answered, and how many were is said (TracePrelude.calls_past, `incomplete`)
MAX_RETURNS_KEPT = 200_000


def _words(command: str) -> Tuple[str, ...]:
    """A Windows command line as its words, lower case: what two spellings
    of one command -- quoted or not, any case -- share."""
    try:
        return tuple(w.lower() for w in mslex.split(command, check=False, like_cmd=False))
    except Exception:  # noqa: BLE001 - not a command line mslex can read: no match
        return ()


def _basename(path) -> str:
    return PureWindowsPath(str(path or "")).name.lower()


class _WindowsEvidence:
    """Windows control transfers, read from the calls of pass 1.

    **A thread of another process made to run** (`transfers`), each rule
    with the records it rests on (three Windows jobs, 2026-11-12):

    * a thread created in another process -- NtCreateThreadEx /
      NtCreateThread whose ProcessHandle is not the caller's own
      (CreateRemoteThread and RtlCreateUserThread end in it);
    * an APC queued to a thread of another process -- NtQueueApcThread[Ex,
      Ex2];
    * the context of a thread of another process set -- NtSetContextThread,
      or NtSetInformationThread(ThreadWow64Context) for a 32-bit thread.
      The set alone: where the thread then runs is decided, whichever of
      NtResumeThread, NtAlertResumeThread or NtResumeProcess lets it.

    The syscall plugin's record is the call (a direct syscall included); it
    carries a handle, not a PID. What a handle is open on comes from
    procmon, which prints the handle a process was given beside the PID it
    is of: NtOpenProcess (`ProcessHandle`, `ClientID`), NtOpenThread
    (`ThreadHandle`, `ClientID`, `UniqueThread`) and NtCreateUserProcess
    (`NewProcessHandle`/`NewPid`, `NewThreadHandle`/`NewTid`), until the
    process closes it (NtClose). apimon resolves a thread handle itself
    (`ProcessId=`, `ThreadId=` on NtQueueApcThread, NtResumeThread...), so
    its record of the same call names the target where no procmon record
    did -- and NtQueueApcThreadEx2's syscall record has no arguments at
    all. A call counts once it returned success (sysret), or as made in a
    trace without sysret.

    OpenThread names the thread alone (CLIENT_ID{0, tid}), and procmon then
    prints the opener as `ClientID` (procmon/win.cpp): in 86 of 99 records of
    one job (2026-12-24) the thread was another process's. Such a handle is
    of its `UniqueThread`, whose process is the one apimon resolves for the
    call made with it, else the one whose own procmon records that thread
    made (`_owner`).

    Whose a handle is the engine says itself since 2026-12-27 (`TargetPID`
    and `TargetTID` on the syscall's record, read from the caller's handle
    table: syscalls/win.cpp), so a handle that was duplicated, inherited or
    got from NtGetNextProcess or NtGetNextThread names its process as any
    other. In an older trace such a handle resolves to nothing. One the
    engine read nothing under (`TargetPID` null) is nobody's (_named).
    Where nothing says, the call is in `unresolved`, a
    thread's too -- until then a thread handle nothing resolved was left out
    without a word, as the caller's own CreateThread's mostly, which the
    engine's reading now tells apart.

    **The sample's code put into another process** (`transfers`, with
    NO_TRIGGER in their `how`; 2026-12-27). What makes a process run code
    that was put into it need be no call into that process at all: an entry
    of its thread pool's queues, a pointer in a table its own threads call
    through, a window message. So where no thread was seen made to run:

    * memory of another process written (NtWriteVirtualMemory) and made
      executable -- allocated so (NtAllocateVirtualMemory[Ex]), protected so
      (NtProtectVirtualMemory), or executable already where the bytes landed
      (`TargetExecutable`, the engine's reading of the page);
    * an executable section mapped into another process (NtMapViewOfSection[Ex]),
      an image among them whatever protection the call asks for; any other
      section where it is made executable afterwards.

    Each call counts once it returned success, or as made in a trace without
    sysret, and of each pair of processes the first and the last time are
    kept: what a process did in its own right before the sample was in it
    must not stand for what it does after. A write alone was every process
    creation (the launch's cmd.exe
    wrote twice into each child and resumed it once; csrss wrote four times),
    and a section mapped is csrss's and svchost's daily work (32..47 and 6 a
    job): none of those is a sample process writing into one outside its
    tree, which is all that follow_transfers takes from here. A write that
    nothing made executable is data and not followed: `remote_writes`.
    NtResumeThread runs nothing by itself. Where one of these came before a
    thread was made to run in the same target, `how` says so and the thread
    is the transfer.

    **A file the sample wrote, run by a process outside it** (`askers` and
    `started_from`, 2026-12-27; what _LinuxEvidence does for an exec). The
    sample asks a broker in ways no record carries -- a service set up in the
    registry, a task from XML, a COM server, a WMI consumer -- or leaves a
    library where a program of the guest's loads it: a hook's, a provider's,
    one found before the real one. The link is the file:

    * a process created with it for its program or as a word of its command
      line (`rundll32 x.dll,Entry` names x.dll);
    * a process mapping it as an image to run (NtCreateSection with SEC_IMAGE
      and a file: how the loader loads a DLL). SEC_IMAGE_NO_EXECUTE is a
      file looked at for its resources, as the shell does for an icon.

    Who wrote it is filetracer's: a file created or opened for writing, the
    new name of a rename or a link (_written_name, which says why not
    NtWriteFile). A file in one of Windows' own directories only as named on
    the volume Windows runs from (_on_its_volume). The sample's own file is
    one it need not have written: the file the launch handed to the shell, or
    DRAKVUF was told to start, is its first process's from that start on --
    a service or a task set up for it in the registry runs the sample again,
    and so does a document opened a second time. Not what is in the guest's
    own directories (_WINDOWS_DIRS): a sample that is `cmd.exe /c ...` does
    not make every shell its own.

    **A process a broker started for another** (`started_for`): the
    requester's own records name a command, and a broker then creates a
    process from exactly that command line -- compared as words, lower
    case. Linked, because each is an equality and no guess:

    * a service: CreateService[A|W] / ChangeServiceConfig[A|W]'s
      `lpBinaryPathName`, then services.exe;
    * a scheduled task: the `/TR` of a `schtasks.exe /Create` the requester
      started, then the Schedule service's svchost.exe (taskeng.exe and
      taskhostw.exe before it);
    * WMI: the CommandLine the requester gave Win32_Process.Create, through
      IWbemServices::ExecMethod (wmi_calls: PowerShell, a script's GetObject,
      a program's own call), or that of a `wmic.exe process call create` it
      started, then WmiPrvSE.exe;
    * BITS: the command of a job's SetNotifyCmdLine (bits_jobs), by COM or by
      `bitsadmin /SetNotifyCmdLine`, then the service's svchost.exe;
    * the shell: the file of an `explorer.exe <file>` the requester started,
      then explorer.exe creating a process whose command line has that file
      as one of its words -- the file itself, or the program it opens with.
      sandboxd's own launch of a sample with no command line is one
      (guests._windows_launch), and so is a sample leaving its tree this way.

    A process started with elevation (AppInfo's svchost) needs no link: its
    records name the requester as its parent and tree_from_log moves it
    there. Not linked, for want of a record naming the command: a task
    registered through ITaskService, and a ShellExecute handed to explorer or DllHost through COM by any other
    means than explorer.exe's own command line."""

    # (the argument holding the target's handle, whether it is a thread's)
    TRIGGERS = {
        "NtCreateThreadEx": ("ProcessHandle", False, "remote thread"),
        "NtCreateThread": ("ProcessHandle", False, "remote thread"),
        "NtQueueApcThread": ("ThreadHandle", True, "APC queued to a thread"),
        "NtQueueApcThreadEx": ("ThreadHandle", True, "APC queued to a thread"),
        "NtQueueApcThreadEx2": ("ThreadHandle", True, "APC queued to a thread"),
        "NtSetContextThread": ("ThreadHandle", True, "thread context set"),
        "NtSetInformationThread": ("ThreadHandle", True, "thread context set"),
    }
    THREAD_WOW64_CONTEXT = 0x1d
    # The caller's own process (-1) and thread (-2), as 64 and 32 bit values
    OWN = frozenset((0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFE))
    # PAGE_EXECUTE, _READ, _READWRITE, _WRITECOPY
    EXECUTABLE = 0xF0
    # (a broker's image name, what it was asked through)
    BROKERS = {
        "service": (frozenset(("services.exe",)), "the service binary it registered ({api})"),
        "task": (frozenset(("svchost.exe", "taskeng.exe", "taskhostw.exe")),
                 "the /TR command of the schtasks.exe it ran"),
        "wmi": (frozenset(("wmiprvse.exe",)), WMI_COMMANDS[0]),
        "bits": (frozenset(("svchost.exe",)), "the command it gave a BITS job (SetNotifyCmdLine)"),
        "shell": (frozenset(("explorer.exe",)), SHELL_HANDOFF),
    }
    SERVICE_APIS = frozenset(("CreateServiceA", "CreateServiceW", "ChangeServiceConfigA",
                              "ChangeServiceConfigW"))
    # What puts something into another process and runs nothing: (what it
    # is, the argument that says what the memory may do)
    PREPARES = {
        "NtWriteVirtualMemory": ("write", None),
        "NtAllocateVirtualMemory": ("executable", "Protect"),
        "NtAllocateVirtualMemoryEx": ("executable", "Protect"),
        "NtProtectVirtualMemory": ("executable", "NewProtectWin32"),
        "NtMapViewOfSection": ("section", "Win32Protect"),
        "NtMapViewOfSectionEx": ("section", "Win32Protect"),
    }
    # A file mapped as an image, to run: with SEC_NOCACHE it is
    # SEC_IMAGE_NO_EXECUTE, a file looked at and not run
    SECTIONS = frozenset(("NtCreateSection", "NtCreateSectionEx"))
    SEC_IMAGE, SEC_NOCACHE = 0x1000000, 0x10000000
    # The lines of PREPARES and SECTIONS: nearly all are a process's own
    # memory and its own libraries, and are told apart before they are parsed
    QUIET = (b"NtWriteVirtualMemory", b"NtAllocateVirtualMemory", b"NtProtectVirtualMemory",
             b"NtMapViewOfSection", b"NtCreateSection")
    # The call a line is of. Not any text in the line: a sample whose file is
    # named NtCreateSection.exe has that name in every record of its own,
    # and until the review of 2026-12-27 none of them was read
    _METHOD = re.compile(rb'"Method":\s*"([^"\\]*)"')
    _OWN_PROCESS = re.compile(rb'"ProcessHandle":\s*"0x(?:f{16}|f{8})"')
    _FAILED = re.compile(rb'"ReturnValue":\s*"0x[89a-fA-F][0-9a-fA-F]{7}"')
    # filetracer's records of a file given its content or its name
    WRITERS = (b"NtCreateFile", b"NtOpenFile", b"NtSetInformationFile")
    _NAMINGS = frozenset(("FileRenameInformation", "FileRenameInformationEx", "FileLinkInformation",
                          "FileLinkInformationEx"))
    _WRITE_ACCESS = ("FILE_WRITE_DATA", "FILE_APPEND_DATA", "GENERIC_WRITE", "GENERIC_ALL")
    # NtCreateFile's answer: FILE_CREATED, FILE_OVERWRITTEN (FILE_SUPERSEDED is 0, as nothing is)
    _MADE = frozenset((2, 3))
    # A word of a command line that names a file by its whole path
    _WHOLE_PATH = re.compile(r'\A"?(?:[a-z]:\\|\\\\\?\\|\\\?\?\\)', re.I)
    # The shell's records, for the script it opens (`_filetracer`): not the
    # script's name, which whoever packed it spells as he likes (`Run.Bat`)
    SHELL = b'cmd.exe"'
    CALLS = (b"NtCreateThread", b"NtQueueApcThread", b"NtSetContextThread", b"NtSetInformationThread",
             b'"NtClose"', b"CreateService", b"ChangeServiceConfig", _BITS_RECORD) + QUIET
    HINTS = CALLS + (SHELL,)
    # What every line with one of HINTS (or _TRANSFER_HINTS) has: most
    # lines fail these five tests and are spared the eleven
    COARSE = (b"Thread", b"Nt", b"Service", b"ptracemon", b"heuristic", _BITS_RECORD)
    PROCMON = (b'"NtOpenProcess"', b'"NtOpenThread"', b'"NtCreateUserProcess"', b'"ProcessStart"')
    _CLOSE = re.compile(rb'"PID":\s*(\d+),.*"Method":\s*"NtClose".*"Handle":\s*"(0x[0-9a-fA-F]+)"')

    def __init__(self):
        self.transfers: List[Tuple[int, float, int, str]] = []
        self.started_for: List[Tuple[int, float, float, int, str]] = []
        self.unresolved: List[Tuple[int, float, str]] = []
        self.has_sysret = False
        # (PID, handle) -> the PID the handle is open on
        self.handles: Dict[Tuple[int, int], int] = {}
        # (PID, handle) -> (TID, procmon line number): opened by thread alone
        self.by_thread: Dict[Tuple[int, int], Tuple[int, int]] = {}
        # TID -> [first, last procmon line, PID]: whose thread it was, when
        self.threads: Dict[int, List[list]] = {}
        self.procmon_lines = 0
        # PID of a process that has not begun to run -> (its creation, the
        # creator's PID, TimeStamp, the program and command line it was read with)
        self.starting: Dict[int, tuple] = {}
        self.finished = False
        # thread -> [call, TimeStamp, target PID or None, counted, by_thread's
        # answer for its handle]: entered; kept once counted, so apimon's
        # record of it is not a second call
        self.pending: Dict[Tuple[int, int], list] = {}
        # Returned calls on a handle opened by thread alone, for finish()
        self.deferred: List[Tuple[int, list]] = []
        # (source PID, target PID) -> what the source did to the target before
        self.prepared: Dict[Tuple[int, int], Set[str]] = {}
        # (requester PID, TimeStamp, kind, words, how)
        self.asked: List[Tuple[int, float, str, Tuple[str, ...], str]] = []
        self._wmi_asked: Set[Tuple[int, Tuple[str, ...]]] = set()      # of those, each once
        # thread -> [call, TimeStamp, target PID or None, what it is]: a call
        # of PREPARES or SECTIONS that has not returned (for a section, the
        # file in place of the target)
        self.entered: Dict[Tuple[int, int], list] = {}
        # thread -> whether the section it made last is an image, of a file not Windows' own
        self.image_made: Dict[Tuple[int, int], bool] = {}
        # (source PID, target PID) -> {what: [first TimeStamp, last, call]}
        self.remote: Dict[Tuple[int, int], Dict[str, list]] = {}
        # The same of calls that the program was told failed (_returned)
        self.told: Dict[Tuple[int, int], Dict[str, list]] = {}
        self.remote_writes: List[Tuple[int, float, int, str]] = []
        self.scripts: Dict[int, float] = {}         # TracePrelude.scripts
        # file -> {PID: [(TimeStamp, how, the program where it loaded it)]}: a
        # process started with the file, or mapping it as an image; the PID is
        # the one that then runs it. The first and the last time of each: a
        # library loaded in a loop is one use
        self.ran: Dict[str, Dict[int, List[Tuple[float, str, Optional[str]]]]] = {}
        self.uses = 0
        self.uses_past = 0
        # Names by drive, for whether a file is on the volume Windows runs from (finish)
        self.names = FileNames()
        self.system_known = False
        # (PID, TimeStamp, file): the process the shell started with the file
        # it was handed -- the sample's first, where the launch handed it
        self.handed: List[Tuple[int, float, str]] = []
        # (file, the creation's EventUID, TimeStamp, how): a process created
        # with the file. Which process, the tree says (finish)
        self.started: List[Tuple[str, int, float, str]] = []

    def wants(self, plugin: bytes, line: bytes) -> bool:
        if plugin == b"procmon":
            self._seen(line)
            return any(h in line for h in self.PROCMON)
        found = self._METHOD.search(line)
        method = found.group(1) if found is not None else b""
        if method == b"NtSetInformationThread" and b"0x1d" not in line:
            return plugin == b"sysret" and bool(self.pending)
        if method.startswith(self.QUIET):
            if plugin == b"syscall":
                return method.startswith(b"NtCreateSection") or self._OWN_PROCESS.search(line) is None
            if plugin == b"sysret":
                return bool(self.entered)
            if plugin == b"apimon":     # of the same call: nothing more, but that it failed where no sysret says so
                return bool(self.entered) and not self.has_sysret and self._FAILED.search(line) is not None
            return plugin == b"memdump"
        if plugin == b"filetracer":
            return method in (b"NtCreateFile", b"NtOpenFile")
        if self.SHELL in line and not any(h in line for h in self.CALLS + _TRANSFER_HINTS):
            return False
        return plugin in (b"syscall", b"sysret", b"apimon", b"memdump")

    def feed(self, plugin: bytes, line: bytes) -> None:
        found = self._METHOD.search(line) if b'"NtClose"' in line else None
        if found is not None and found.group(1) == b"NtClose":
            closed = self._CLOSE.search(line) if plugin == b"syscall" and (self.handles or self.by_thread) else None
            if closed:
                closed = (int(closed.group(1)), int(closed.group(2), 16))
                self.handles.pop(closed, None)
                self.by_thread.pop(closed, None)
            return
        rec, _ = read_record(line)
        if rec is None:
            return
        pid, ts = rec.get("PID"), _when(rec)
        if not isinstance(pid, int) or ts is None:
            return
        getattr(self, "_" + plugin.decode("ascii"))(rec, pid, ts)

    # -- what the records say ---------------------------------------------------

    def _procmon(self, rec: dict, pid: int, ts: float) -> None:
        method = rec.get("Method")
        if method == "NtCreateUserProcess":
            if not _nt_success(rec.get("Status")) or not isinstance(rec.get("NewPid"), int):
                return
            # NewPid is not the child's where the creator's outputs were
            # changed (process_tree.unidentified_creation); a handle of
            # another process put there is that process's all the same
            if rec["NewPid"] not in (0, pid):
                for name in ("NewProcessHandle", "NewThreadHandle"):
                    self._opened(pid, rec.get(name), rec["NewPid"])
            # What the creator's memory says is its word (process_tree)
            child = rec["ChildPid"] if isinstance(rec.get("ChildPid"), int) else None
            if child is not None:
                rec = {**rec, "NewPid": child, "ImagePathName": rec.get("ImagePathName") or rec.get("ChildImagePathName")}
            if isinstance(rec.get("ChildCommandLine"), str):
                rec["CommandLine"] = rec["ChildCommandLine"]
            if child is not None:
                self.starting[child] = (rec, pid, ts, self._ran(rec))
            self._created(rec, pid, ts)
        elif method == START:
            # Kept: a later record may have it where this one could not be
            # read, or another one (process_tree.parse_process_start_entry)
            made = self.starting.get(pid) if isinstance(rec.get("CommandLine"), str) else None
            if made is not None:
                # The program is the kernel's here, and the command line the
                # one it runs with: another than it was created with, maybe
                started = {**made[0], "ImagePathName": rec.get("ProcessName"), "CommandLine": rec["CommandLine"]}
                if self._ran(started) != made[3]:
                    self._created(started, made[1], made[2])
        elif method == "NtOpenThread" and rec.get("ClientID") == pid and isinstance(rec.get("UniqueThread"), int):
            handle = _hex(rec.get("ThreadHandle"))
            if handle:
                self.handles.pop((pid, handle), None)
                self.by_thread[(pid, handle)] = (rec["UniqueThread"], self.procmon_lines)
        elif method in ("NtOpenProcess", "NtOpenThread"):
            handle = rec.get("ProcessHandle" if method == "NtOpenProcess" else "ThreadHandle")
            if isinstance(rec.get("ClientID"), int):
                self._opened(pid, handle, rec["ClientID"])
            else:       # null: nobody could read whose it is, and it is not the one's it was before
                self.handles.pop((pid, _hex(handle)), None)
                self.by_thread.pop((pid, _hex(handle)), None)

    def _filetracer(self, rec: dict, pid: int, ts: float) -> None:
        """A script the shell opened to read it."""
        name, access = rec.get("FileName"), rec.get("DesiredAccess")
        if isinstance(name, str) and isinstance(access, str) and name.lower().endswith(SHELL_SCRIPTS) and (
                "GENERIC_READ" in access or "FILE_READ_DATA" in access) and _nt_success(rec.get("Status")):
            self.scripts.setdefault(pid, ts)

    def _opened(self, pid: int, handle, target: int) -> None:
        handle = _hex(handle)
        if handle:
            self.handles[(pid, handle)] = target
            self.by_thread.pop((pid, handle), None)

    def _seen(self, line: bytes) -> None:
        """Whose thread made this procmon record."""
        self.procmon_lines += 1
        pid, tid = _LINE_PID.search(line), _LINE_TID.search(line)
        if pid is None or tid is None:
            return
        pid, runs = int(pid.group(1)), self.threads.setdefault(int(tid.group(1)), [])
        if runs and runs[-1][2] == pid:
            runs[-1][1] = self.procmon_lines
        else:
            runs.append([self.procmon_lines, self.procmon_lines, pid])

    def _owner(self, tid: int, at: int) -> Optional[int]:
        """The PID of thread `tid` at procmon line `at`: the one its records
        on both sides name, or on the side that has any. TIDs are used again,
        so two different answers are none."""
        before = [run for run in self.threads.get(tid, ()) if run[0] <= at]
        after = [run for run in self.threads.get(tid, ()) if run[1] > at]
        pids = {run[2] for run in before[-1:] + after[:1]}
        return pids.pop() if len(pids) == 1 else None

    def _target(self, pid: int, handle) -> Optional[int]:
        """The PID `handle` is open on in `pid`: its own for the pseudo
        handles, None for a handle nothing here saw opened."""
        handle = _hex(handle)
        if handle is None:
            return None
        return pid if handle in self.OWN else self.handles.get((pid, handle))

    def _named(self, rec: dict, pid: int, argument: str) -> Tuple[Optional[int], bool]:
        """(the PID the handle in `argument` is open on, whether that is the
        engine's own reading): `TargetPID` where the record has the field,
        else what the handles procmon saw opened say.

        The engine reads the caller's handle table as the call comes in, and
        asks what kind of object the handle is open on. A null there is its
        answer: no process, or thread, the kernel would act on -- a handle
        closed, of another kind, or none the table has. The call is then
        listed as unresolved, and neither procmon's record of an older open
        nor memdump's or apimon's lookup, which do not ask the kind, stand
        against it: a handle procmon saw opened on explorer.exe and that was
        closed by a call it does not see (NtDuplicateObject closing its
        source) had explorer.exe followed for a thread the kernel refused,
        in a trace without returns, as a Windows one is. A guest whose
        structures the engine does not know has no field at all, as an older
        engine's record has none: there the handles seen opened are asked.

        A call whose handle another thread closed before it was done has a
        second record with a null and `HandleClosedBy`: what the kernel
        found under the number by then nobody knows, and that is unresolved
        too."""
        if "TargetPID" in rec:
            target = rec["TargetPID"]
            return (target if isinstance(target, int) and not isinstance(target, bool) else None), True
        return self._target(pid, rec.get(argument)), False

    def _memdump(self, rec: dict, pid: int, ts: float) -> None:
        target = rec.get("TargetPID")
        # (`DumpSize` 0 is a write of no bytes: the call's own record is left out for it, and this one of the
        # same call must not stand in its place)
        if rec.get("DumpReason") == "NtWriteVirtualMemory called" and isinstance(target, int) and not isinstance(
                target, bool) and target > 0 and target != pid and _hex(rec.get("DumpSize")) != 0:
            # The write itself, where the syscall's record has no reading of
            # the handle (an older engine's): memdump looks it up, and is
            # printed right after it. Not against the engine's reading (_named):
            # memdump's lookup takes whatever the handle is open on for a
            # process, and one with bit 31 set from the System process's table,
            # as the kernel does for its own callers. On a clone, 2026-12-27,
            # a write the kernel refused was in the report as one into
            # process 0
            thread = (pid, rec.get("TID"))
            entered = self.entered.get(thread)
            if entered is not None and (entered[4] is None or entered[0] != "NtWriteVirtualMemory"):
                self._returned(thread, None)        # of a call before this one
                entered = None
            if entered is None:
                # No record of the call yet: memdump's alone, until the
                # call's own comes (_syscall), if it does
                self.entered[thread] = ["NtWriteVirtualMemory", ts, target, "write", None]
            elif entered[0] == "NtWriteVirtualMemory" and entered[2] is None and entered[4] is False:
                entered[2] = target
            if entered is None or entered[4] is False:
                self.prepared.setdefault((pid, target), set()).add("NtWriteVirtualMemory")

    def names_nobody(self, rec: dict) -> bool:
        """Whether memdump's record `rec` of a thread made to run is of a
        call whose handle the engine read no process under: the kernel
        refuses that one, whatever memdump's own lookup came to (_named).
        The call's own record is the last of its thread before it."""
        entered = self.pending.get((rec.get("PID"), rec.get("TID")))
        return entered is not None and entered[6] and entered[2] is None

    def _prepares(self, rec: dict, pid: int, ts: float, method: str, memdumps: Optional[int] = None) -> Optional[list]:
        """The entry of a PREPARES or SECTIONS call worth waiting for the
        return of: into another process, or of a file to run. `memdumps` is
        the target memdump's record of the same call named, where that was
        printed before this one.

        [call, TimeStamp, target, what, whether the target is the engine's
        reading (None: memdump's record alone)]"""
        thread = (pid, rec.get("TID"))
        if method in self.SECTIONS:
            attributes, name = _hex(rec.get("AllocationAttributes")) or 0, rec.get("FileName")
            image = bool(attributes & self.SEC_IMAGE and not attributes & self.SEC_NOCACHE)
            file = on_disk(name) if isinstance(name, str) else ""
            self.image_made[thread] = image and not file.startswith(_WINDOWS_DIRS)
            return [method, ts, _basename(rec.get("ProcessName")), file, True] if image and file else None
        what, protection = self.PREPARES[method]
        target, read = self._named(rec, pid, "ProcessHandle")
        if target is None and not read:
            target = memdumps
        if target == pid:
            return None
        if protection is not None and not (_hex(rec.get(protection)) or 0) & self.EXECUTABLE:
            if what != "section":
                return None
            # A view of an image has the protection the image says, whatever
            # the call asks for. No record says which section a handle is, so
            # it is the one the thread made last. Any other view is data until
            # it is made executable: the bytes need no write into the other
            # process, for they go in through the caller's own view
            if not self.image_made.get(thread):
                what = "data"
        if self.PREPARES[method][0] == "section" and target is not None:
            self.prepared.setdefault((pid, target), set()).add(
                f"{'an executable' if what == 'section' else 'a'} section mapped ({method})")
        if what == "write":
            if _hex(rec.get("BufferSize")) == 0:
                return None     # nothing is written, whatever the engine says of the page the address is in
            if rec.get("TargetExecutable") == 1:
                what = "code"       # into memory that may run as it is
            elif rec.get("TargetExecutable") == 0:
                # Every page of it was there and none may run: what makes
                # it executable comes after it, or it is data
                what = "data"
            if target is not None:
                self.prepared.setdefault((pid, target), set()).add("NtWriteVirtualMemory")
            # A write of an older trace waits for memdump's record, which is
            # printed after this one and names the target. Without an entry
            # of its own, that record's stood for the thread's next write
            # (the third review of 2026-12-27)
            return [method, ts, target, what, read]
        # A handle of an older trace that nothing resolved is the caller's own
        # as likely as not. One the engine looked up is not the caller's: that
        # it tells apart
        return [method, ts, target, what, read] if target is not None or read else None

    def _returned(self, thread: Tuple[int, int], success: Optional[bool], told: Optional[str] = None) -> None:
        """What a PREPARES or SECTIONS call did, now that it returned;
        `success` None for one whose return no record has. `told`: what
        apimon saw it return to the program, a failure. That is read in the
        program, which can put any value there before it is: the call is
        followed as one whose return nobody has, and its `how` says it."""
        entered = self.entered.pop(thread, None)
        if entered is None or not (success if success is not None else not self.has_sysret):
            return
        method, ts, target, what, read = entered
        pid = thread[0]
        if method in self.SECTIONS:
            self._uses(what, pid, ts, f"{target} loaded as an image", target)
        elif target is None:
            if read:        # else a write of an older trace nothing named: the caller's own, as likely as not
                self.unresolved.append((pid, ts, method))
        else:
            calls = self.remote
            if told is not None:
                calls, method = self.told, f"{method}, which returned {told} to the program"
            calls.setdefault((pid, target), {}).setdefault(what, [ts, ts, method])[1] = ts

    def _syscall(self, rec: dict, pid: int, ts: float) -> None:
        method = rec.get("Method")
        if rec.get("PreviousMode") == "Kernel":
            return      # a driver's, in whatever process was current
        thread = (pid, rec.get("TID"))
        if method in self.PREPARES or method in self.SECTIONS:
            before = self.entered.get(thread)
            memdumps = None
            if before is not None and before[4] is None and before[0] == method:
                # memdump's record of this call, printed before the call's
                # own: one call, not one more whose return no record has. As
                # such it was counted as made in a trace without returns,
                # whatever this record says of its handle
                memdumps = self.entered.pop(thread)[2]
            else:
                self._returned(thread, None)        # one before it whose return no record has
            entered = self._prepares(rec, pid, ts, method, memdumps)
            if entered is not None:
                self.entered[thread] = entered
            return
        trigger = self.TRIGGERS.get(method)
        if trigger is None or (method == "NtSetInformationThread"
                               and _hex(rec.get("ThreadInformationClass")) != self.THREAD_WOW64_CONTEXT):
            return
        entered = self.pending.pop(thread, None)
        if entered is not None and (entered[5] or not self.has_sysret):
            self._made(pid, entered)      # returned and never named, or no sysret in this trace: as made
        # NtQueueApcThreadEx2 was printed without arguments until 2026-12-27: apimon names it
        target, read = self._named(rec, pid, trigger[0]) if trigger[0] in rec or "TargetPID" in rec else (None, False)
        opened = None if read else self.by_thread.get((pid, _hex(rec.get(trigger[0]))))
        # [call, TimeStamp, target, counted, by_thread's answer, returned success, the target is the engine's reading]
        self.pending[thread] = [method, ts, target, False, opened, False, read]

    def _sysret(self, rec: dict, pid: int, ts: float) -> None:
        self.has_sysret = True
        thread = (pid, rec.get("TID"))
        waiting = self.entered.get(thread)
        if waiting is not None and waiting[0] == rec.get("Method"):
            self._returned(thread, _nt_success(rec.get("Ret")))
            return
        entered = self.pending.get(thread)
        if entered is None or entered[0] != rec.get("Method"):
            return
        if not _nt_success(rec.get("Ret")):
            del self.pending[thread]
        elif entered[2] is not None or entered[4] is not None or entered[6] or not self.TRIGGERS[entered[0]][1]:
            self._made(pid, entered)
        else:
            # Returned, on a thread handle only apimon's record can resolve:
            # counted when that comes, and as unresolved when it never does
            entered[5] = True

    def _apimon(self, rec: dict, pid: int, ts: float) -> None:
        method = rec.get("Method")
        if rec.get("Event") != "api_called" or not isinstance(method, str):
            return
        given = [a.split("=", 1) for a in rec.get("Arguments") or () if isinstance(a, str) and "=" in a]
        arguments = dict(given)
        if method in bits_jobs.FUNCTIONS:
            self._asked_of_a_service(method, given, pid, ts)
            return
        if method in self.SERVICE_APIS:
            found = DRAKVUF_STRING_ARG.match(arguments.get("lpBinaryPathName", ""))
            words = _words(unescape_drakvuf(found.group(1))) if found else ()
            # A NULL handle is a service not created; ChangeServiceConfig returns a BOOL
            if words and _hex(rec.get("ReturnValue")):
                self.asked.append((pid, ts, "service", words,
                                   self.BROKERS["service"][1].format(api=method)))
            return
        if method.startswith("Zw"):
            method = "Nt" + method[2:]
        thread = (pid, rec.get("TID"))
        if method in self.PREPARES:
            entered = self.entered.get(thread)
            if entered is not None and entered[0] == method and not self.has_sysret:
                self._returned(thread, None, rec.get("ReturnValue"))
            return
        trigger = self.TRIGGERS.get(method)
        if trigger is None or (method == "NtSetInformationThread" and _hex(
                arguments.get("ThreadInformationClass")) != self.THREAD_WOW64_CONTEXT):
            return
        entered = self.pending.get(thread)
        if entered is not None and entered[0] == method:
            del self.pending[thread]
        else:
            # no syscall record of it: apimon's alone
            entered = [method, ts, None, False, self.by_thread.get((pid, _hex(arguments.get(trigger[0])))), False, False]
        if entered[3] or not _nt_success(rec.get("ReturnValue")):
            return
        if entered[2] is None and not entered[6] and re.fullmatch(r"[0-9]{1,10}", arguments.get("ProcessId", "")):
            entered[2] = int(arguments["ProcessId"])    # of the thread handle, resolved by apimon
        if entered[2] is None and not entered[6]:
            entered[2] = self._target(pid, arguments.get(trigger[0]))
        self._made(pid, entered)

    def _asked_of_a_service(self, function: str, given: List[List[str]], pid: int, ts: float) -> None:
        """What WMI is to start, and what a BITS job is to run when it is done.
        BITS gives CreateProcess the program and the parameters as they are,
        and the parameters are the whole command line."""
        texts = []
        for name, value in given:
            found = DRAKVUF_ADDRESSED_STRING.match(value)
            texts.append({"name": name, "value": unescape_drakvuf(found.group(1)) if found else value})
        wmi = wmi_calls.read(function, texts)
        if wmi is not None:
            words = _words(wmi_calls.started(*wmi))
            if any(words) and (pid, words) not in self._wmi_asked:
                self._wmi_asked.add((pid, words))
                self.asked.append((pid, ts, "wmi", words, WMI_COMMANDS[1]))
            return
        call = bits_jobs.read(function, texts)
        if call is None or not call[0].endswith("::SetNotifyCmdLine"):
            return
        command = {a["name"]: a["value"] for a in call[1]}
        words = _words(command.get("Parameters") or "") or _words(f'"{command.get("Program") or ""}"')
        if any(words):
            self.asked.append((pid, ts, "bits", words, self.BROKERS["bits"][1]))

    def _made(self, pid: int, entered: list) -> None:
        """Count a call that was made, once."""
        method, ts, target, counted, opened = entered[:5]
        if counted:
            return
        if target is None and opened is not None:
            if not self.finished:       # apimon's record may name it yet
                self.deferred.append((pid, entered))
                return
            target = self._owner(*opened)
        entered[3] = True
        if target is None:
            # Whoever's the handle is. A thread's was left out until 2026-12-27,
            # as the caller's own CreateThread's mostly: one taken with
            # NtGetNextThread, or duplicated, is another process's, and was
            # then in no part of the report
            self.unresolved.append((pid, ts, method))
            return
        if target <= 0 or target == pid:
            return
        how = f"{self.TRIGGERS[method][2]} ({method})"
        before = self.prepared.get((pid, target))
        if before:
            how += " after " + " and ".join(sorted(before))
        self.transfers.append((pid, ts, target, how))

    @staticmethod
    def _ran(rec: dict) -> Tuple[str, str]:
        return on_disk(rec.get("ImagePathName") or ""), rec.get("CommandLine") or ""

    def _created(self, rec: dict, pid: int, ts: float) -> None:
        """A creation: something a requester asks a broker through
        (schtasks.exe, wmic.exe), or a broker's answer to an earlier one."""
        try:
            args = [a.lower() for a in split_commandline(rec.get("CommandLine") or "")]
        except Exception:  # noqa: BLE001 - a command line nobody can split names nothing
            return
        image = _basename(rec.get("ImagePathName"))
        if image == "schtasks.exe" and "/create" in args and "/tr" in args[:-1]:
            words = _words(args[args.index("/tr") + 1])
            if words:
                self.asked.append((pid, ts, "task", words, self.BROKERS["task"][1]))
        elif image == "wmic.exe" and args[1:4] == ["process", "call", "create"] and len(args) > 4:
            words = _words(args[4])
            if words:
                self.asked.append((pid, ts, "wmi", words, self.BROKERS["wmi"][1]))
        elif is_handoff(rec.get("ImagePathName"), args):
            self.asked.append((pid, ts, "shell", (args[1],), self.BROKERS["shell"][1]))
            return      # the request itself, whoever's explorer.exe runs it
        broker = _basename(rec.get("ProcessName"))
        words = tuple(args)
        # The files this process is started with: its program, and what its
        # command line names by a whole path (`x.dll,Entry` names x.dll)
        files = {on_disk(rec.get("ImagePathName") or "")}
        for word in args[1:]:
            if self._WHOLE_PATH.match(word):
                files.update((on_disk(word), on_disk(word.rsplit(",", 1)[0])))
        for file in files - {""}:
            if len(self.started) < self.MAX_USES:
                self.started.append((file, _event_uid(rec), ts, f"{broker} started"))
            else:
                self.uses_past += 1
        for requester, asked_ts, kind, wanted, what in self.asked:
            # The shell opens a file with the program for it: the file is a
            # word of the command line, not the whole of it
            same = wanted[0] in words if kind == "shell" else wanted == words
            if broker in self.BROKERS[kind][0] and same and requester != pid:
                self.started_for.append((requester, asked_ts, ts, rec["NewPid"],
                                         f"{broker} started {what}"))
                if kind == "shell":
                    self.handed.append((rec["NewPid"], ts, on_disk(wanted[0])))
                break

    MAX_USES = MAX_FILE_USES

    def _uses(self, file: str, pid: int, ts: float, how: str, loader: Optional[str] = None) -> None:
        """Process `pid` runs `file` from `ts` on; `loader` is its program's
        name where it loaded the file as a library."""
        times = self.ran.setdefault(file, {}).setdefault(pid, [])
        if len(times) < 2:
            if self.uses >= self.MAX_USES:
                self.uses_past += 1
                return
            self.uses += 1
            times.append((ts, how, loader))
        else:
            times[1] = (ts, how, loader)

    # PIDs of processes that run the launched file, listed in the report
    MAX_OTHERS = 20

    def _other_than_named(self, trace: Path, prelude: TracePrelude, workers: Optional[int]) -> None:
        """Compare each process DRAKVUF was given for what it started with the
        file it started, and take the processes that run the file for the
        sample's too.

        The PID comes from a handle in explorer.exe's memory
        (win_shellexec.c), which a sample that is started directly can write
        to while ShellExecuteEx returns: it could name any process, and its
        own was then in no report. The launch through cmd.exe leaves no time
        for that, for the sample starts five seconds later.

        A difference is no proof of that. A document opens in the program for
        it, a script in its host, a shortcut names another program. So both
        are the report's, and it is told of the difference (`misnamed`) unless
        the process named the file on its command line or opened it."""
        by_pid = _instances(prelude.tree)
        for path, pid, ts in prelude.starts:
            file = on_disk(path)
            named = next((p for p in by_pid.get(pid, ()) if p.ts_to is None or p.ts_to >= ts), None)
            if named is not None and on_disk(named.image or named.procname or "") == file:
                continue
            # Windows' own program (the launch's shell, a script's host) runs for others too
            runs = [] if file.startswith(_WINDOWS_DIRS) else [
                p for p in prelude.tree.processes
                if on_disk(p.image or p.procname or "") == file and (p.ts_to is None or p.ts_to >= ts)]
            for p in runs:
                prelude.injected.append((p.pid, max(ts, p.ts_from or 0.0)))
                prelude.injected_files[p.pid] = path
            if not runs and (named is None or self._reads(named, file, trace, workers)):
                continue        # nobody to compare with, which the report says elsewhere, or a program that opened it
            prelude.misnamed.append({
                "file": path, "pid": pid or None, "program": named and named.procname, "count": len(runs),
                "others": [p.pid for p in runs[:self.MAX_OTHERS]]})

    @staticmethod
    def _reads(named: Process, file: str, trace: Path, workers: Optional[int]) -> bool:
        """Whether the process has `file` on its command line, or opened it."""
        if any(on_disk(word) == file for word in named.args):
            return True
        for kept, _ in linescan.matching(trace, [b"filetracer"], None, workers):
            for line in linescan.lines(kept):
                pid = _LINE_PID.search(line) if b"filetracer" in line else None
                if pid is None or int(pid.group(1)) != named.pid:
                    continue
                rec, _ = read_record(line)
                if rec is not None and rec.get("Plugin") == "filetracer" and on_disk(str(rec.get("FileName") or "")) == file:
                    return True
        return False

    def finish(self, trace: Path, prelude: TracePrelude, workers: Optional[int]) -> None:
        self.finished = True
        self._other_than_named(trace, prelude, workers)
        self.has_sysret = self.has_sysret or prelude.has_sysret
        for pid, entered in self.deferred:
            self._made(pid, entered)
        for (pid, _), entered in self.pending.items():
            if entered[5] or not self.has_sysret:
                self._made(pid, entered)
        self.pending.clear()
        for thread in list(self.entered):
            self._returned(thread, None)

        # The sample's code put into a process: the first time and the last.
        # Where a thread was made to run there afterwards, that is the
        # transfer and says how -- from the moment the code could run, for a
        # queue of the target's own may have run it long before: until
        # 2026-12-29 an APC queued later for nothing moved the moment the
        # process was the sample's, and what it did in between was left out
        # as "before the sample was in it". Whose the source was at each time
        # is follow_transfers' to ask: svchost writes into a service it hosts
        # and starts a thread there as itself, before the sample is in it
        threads: Dict[Tuple[int, int], List[Tuple[float, str]]] = {}
        for source, ts, target, how in self.transfers:
            threads.setdefault((source, target), []).append((ts, how))
        for source, target in dict.fromkeys((*self.remote, *self.told)):
            # One that worked goes before one the program was told failed
            found = {**self.told.get((source, target), {}), **self.remote.get((source, target), {})}
            started = sorted(threads.get((source, target), ()))
            after = started[-1][0] if started else float("-inf")
            ways: List[Tuple[Iterable[float], str]] = []
            if "section" in found:
                # Code from that call on, whatever is put there later: a view
                # made executable a second after it was taken for the only way
                # in, and what the target did in that second was left out
                ways.append((found["section"][:2], f"an executable section mapped into it ({found['section'][2]})"))
            if "code" in found:
                # What may run already needs no thread made to run it: from
                # the write on, whatever thread came later. With "only what
                # came after the last thread" a function of the shell's
                # written over, and an APC queued to it twenty seconds later
                # for nothing, left out what the shell did in between
                times, how = found["code"][:2], f"memory of it that may run written ({found['code'][2]})"
                after = float("-inf")
            elif "write" in found and "executable" in found:
                times = [max(found["write"][i], found["executable"][i]) for i in (0, 1)]
                how = f"memory of it written ({found['write'][2]}) and made executable ({found['executable'][2]})"
            elif "data" in found and "executable" in found and found["executable"][1] >= found["data"][0]:
                # Written where it could not run and made executable after
                # that. Not by what was made executable before: with the last
                # times of both taken together (until the second review of
                # 2026-12-27), memory a service host had allocated in its own
                # right made code of the plain data the sample wrote there
                times = [ts for ts in found["executable"][:2] if ts >= found["data"][0]]
                put = found["data"][2]
                how = (f"{'memory of it written' if put.startswith('NtWriteVirtualMemory') else 'a section mapped into it'} ({put}) "
                       f"and made executable ({found['executable'][2]})")
            elif ways:
                times, how = (), ""
            else:
                wrote = [found[kind] for kind in ("write", "data") if kind in found]
                if wrote:
                    times = {min(w[0] for w in wrote), max(w[1] for w in wrote)}
                    self.remote_writes += [(source, ts, target, wrote[0][2]) for ts in sorted(times) if ts > after]
                continue
            for times, how in (*ways, (times, how)):
                for ts in sorted(set(times)):
                    then = next((what for when, what in started if when >= ts), None) if ts <= after else None
                    self.transfers.append((source, ts, target, then or f"{how}: {NO_TRIGGER}"))
        prelude.remote_writes, prelude.scripts = self.remote_writes, self.scripts

        # The process a creation made is the tree's to say: NewPid is another
        # process's where the creator changed what the call returned
        # (process_tree.unidentified_creation), and explorer.exe would be
        # "started" with whatever the sample then ran
        made = {p.evtid_from: p.pid for p in prelude.tree.processes if p.evtid_from}
        for file, uid, ts, how in self.started:
            if uid in made:
                self._uses(file, made[uid], ts, how)

        # The sample's own file: its first process is who gave it, from its start on
        own: Dict[str, Tuple[int, float]] = {}
        for pid, ts, file in self.handed + [(pid, ts, on_disk(prelude.injected_files.get(pid, "")))
                                            for pid, ts in prelude.injected]:
            if file in self.ran and not file.startswith(_WINDOWS_DIRS) and ts <= own.get(file, (0, ts))[1]:
                own[file] = pid, ts
        # A file the sample wrote, run by a process outside it: who wrote each
        # file some process was started with or mapped to run
        volumes = Volumes(p.procname for p in prelude.tree.processes)
        self.names, self.system_known = FileNames(volumes), bool(volumes.letters)
        written = self._written(set(self.ran) - set(own), trace, workers)
        prelude.askers += [(who, when, [file]) for file, whos in written.items() for who, when in whos]
        prelude.askers += [(who, when, [file]) for file, (who, when) in own.items()]
        for files, what in ((written, "a file it wrote"), (own, "the sample's own file")):
            for file in files:
                for pid, times in self.ran[file].items():
                    for ts, how, loader in times:
                        reason = f"{how} {what} ({file})"
                        if loader is not None:
                            prelude.loaded[reason] = (file, loader)
                        prelude.started_from.append((file, ts, pid, reason))
        prelude.uses_past += self.uses_past

    def _written(self, files: Set[str], trace: Path, workers: Optional[int]) -> Dict[str, List[Tuple[int, float]]]:
        """file (on_disk) -> who gave it its content or its name, and when
        first (PID, TimeStamp): a second pass, over filetracer's records."""
        out: Dict[str, Dict[int, float]] = {}
        if not files:
            return {}
        for kept, _ in linescan.matching(trace, [b"filetracer"], None, workers):
            for line in linescan.lines(kept):
                if b"filetracer" not in line or not any(name in line for name in self.WRITERS):
                    continue
                rec, _ = read_record(line)
                if rec is None or rec.get("Plugin") != "filetracer" or not isinstance(rec.get("PID"), int):
                    continue
                name, ts = self._written_name(rec), _when(rec)
                file = on_disk(name) if name else ""
                if file in files and ts is not None and self._on_its_volume(name, file):
                    out.setdefault(file, {}).setdefault(rec["PID"], ts)
        return {file: sorted(who.items(), key=lambda w: w[1]) for file, who in out.items()}

    def _written_name(self, rec: dict) -> Optional[str]:
        """The file a filetracer record says was made, opened to be written,
        or given its name.

        Only a record that says the call was made. NtCreateFile's and
        NtOpenFile's have its status. NtWriteFile's has none -- it is printed
        as the call comes in -- so a write is known by the open that allowed
        it: until the review of 2026-12-27 a WriteFile on a handle of
        svchost.exe that is open for reading, which the kernel refuses, made
        the sample that file's writer, and every svchost.exe started
        afterwards the sample's. NtSetInformationFile's has none either, and
        Windows jobs run without sysret: a new name is taken where a refusal
        is not what to expect, outside Windows' own directories. Not seen, so:
        a file moved into one of those, and a write through a handle whose
        open the trace does not have (sample-scope.md section 8)."""
        method, name = rec.get("Method"), None
        if method == "NtSetInformationFile":
            operation = rec.get("Operation")
            name = rec.get("FileDst") if isinstance(operation, str) and operation in self._NAMINGS else None
            if isinstance(name, str) and on_disk(name).startswith(_WINDOWS_DIRS):
                name = None
        elif method in ("NtCreateFile", "NtOpenFile"):
            access, answer, name = rec.get("DesiredAccess"), rec.get("IoStatusBlock"), rec.get("FileName")
            made = (isinstance(answer, int) and answer in self._MADE) or (
                isinstance(access, str) and any(right in access for right in self._WRITE_ACCESS))
            if not made and isinstance(access, str) and "MAXIMUM_ALLOWED" in access and isinstance(name, str):
                # All the file allows the caller (printed by the engine since
                # 2026-12-27; before, such an open named no right, and what
                # was written through it had no writer). Writing, where a
                # refusal is not what to expect: outside Windows' own
                # directories, as for a new name. An open of kernel32.dll
                # that asks for this is let, and allows no write
                made = not on_disk(name).startswith(_WINDOWS_DIRS)
            # Any status of success: an open can be let with another than 0
            name = name if made and _nt_success(rec.get("Status")) else None
        return name if isinstance(name, str) and name else None

    def _on_its_volume(self, name: str, file: str) -> bool:
        """Whether `name`, as its record has it, can be `file` (on_disk)
        where that is in one of Windows' own directories: only on the volume
        Windows runs from. on_disk drops the volume, so a version.dll made
        under X:\\Windows\\System32 -- another volume, or a letter the sample
        gave a directory of its own (subst) -- was the system's version.dll,
        and every process that loaded that the sample's. A name by a device
        counts where the trace says which device that volume is (the running
        programs in \\Windows), or says it of none."""
        if not file.startswith(_WINDOWS_DIRS):
            return True
        by_drive = self.names.by_drive(name)
        if by_drive is None:
            return not self.system_known
        return by_drive[:2].upper() == _SYSTEM_DRIVE


# Where a guest's own programs are: never the sample's file by where it is
_SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib", "/system/", "/system_ext/", "/vendor/", "/product/", "/apex/")
# A program that runs the file it is given: `sh /tmp/x.sh`
_RUNS_A_FILE = re.compile(r"(?:ba|da|z|k)?sh|busybox|env|python[\d.]*|perl[\d.]*|php[\d.]*|ruby[\d.]*|node|lua[\d.]*|"
                          r"ld-linux.*|ld-musl.*|ld\.so.*")


class _LinuxEvidence:
    """Linux processes the guest started for the sample (`started_for`):
    asked over D-Bus (systemd-run, systemctl), by a unit, a crontab or an at
    job, PID 1 or a daemon forks them, and they are nobody's child of the
    sample's. ptracemon's records say who took a running process over
    (below); nothing says who asked for a new one, so the link is
    the file it runs. A process outside the sample is the sample's from the
    exec of

    * the sample's own file, as the injected process exec'd it;
    * a file a sample process wrote, or gave its name, before (filetracer);
    * exactly the command a sample process's `systemd-run` had for its last
      arguments, where procmon could read them -- `(null)` in the job this was
      seen in (2026-12-24), so it is the least of the three.

    A script given to an interpreter counts as the file run. Not linked: a
    program of the guest's named only in a crontab, a unit or an at job (its
    command is in the file, which the trace does not have), and a file
    exec'd by a relative name or a file descriptor. What the guest runs by
    itself runs from files the sample had no part in.

    **A library the sample wrote, loaded by a process outside it**
    (`started_from`, 2026-12-27): filetracer's `mmap` of a file with
    PROT_EXEC, or by glibc's loader (MAP_DENYWRITE), is how the dynamic linker
    and dlopen load one. A library named
    in /etc/ld.so.preload, a module of PAM or NSS, a shared object replaced
    on disk run in processes that never exec'd anything of the sample's. The
    process is the sample's from that mapping on. A trace of an engine from
    before has no such record, and nothing is followed by it.

    **A running process the sample wrote into** (`transfers`, 2026-12-27).
    ptracemon's records say who set a process's registers or wrote its memory
    with ptrace (_PTRACE_TRANSFER). Each is of the call being made, so it
    waits for the call's return, which the syscalls plugin has (`_ptraced`):
    a call the kernel refused -- the target not attached to, an address it
    has nothing at -- changed nothing in anybody, and counted as a transfer
    until 2026-12-27. The other two ways to write need no ptrace:

    * process_vm_writev into another process: the syscall's record, once it
      returned having written something; memdump's "Remote process memory
      write" where the trace has no syscall record of it;
    * /proc/<pid>/mem of another process written, or opened for writing.
      That file ignores what the pages allow, so the code the target is
      running can be replaced where it stands. Opened is enough: the bytes
      can go through io_uring, which filetracer does not see. filetracer's
      record of the open is of the call being made, and Linux refuses it to
      a process that may not ptrace the target, so it counts once it
      returned a descriptor (the syscalls plugin's sysret, each open's own:
      _returns) or a descriptor of that file is seen used -- by a record
      that has the descriptor, not one of stat or truncate, which carry the
      name the caller gave. One that returned an error is nothing, and one of
      which the trace has neither is in `unresolved`, as is one whose flags
      the engine could not read (openat2's). A write through a descriptor
      counts once it wrote.

    **What the kernel refused changed nothing**, here as there: a file is
    one the sample wrote where the open, the write or the rename returned
    without an error (`_written`). Until the review of 2026-12-27 the record
    of the call was enough, and an open of libc for writing, refused, made
    every process that mapped libc afterwards the sample's.

    The number in each names a thread. One that is no process's first is
    looked up among the trace's own records (`_owners`), as ptracemon's
    `TargetTID` is where its record names no process; one nobody's record
    has is in `unresolved`.

    Of each way one process got into another the first and the last time
    are kept: a payload goes in a word a call, and the last time is there
    for a writer that became the sample's only after its first."""

    HINTS = (b"process_vm_writev", b'/mem"', b'"mem"', b'"mmap', b'"ptrace"', b'mount"', b'"umount2"', b'"fsopen"', b'"open_tree',
             b'"symlink')
    COARSE = _TRANSFER_HINTS + HINTS
    _MEM = re.compile(r"/proc/([0-9]{1,10})/(?:task/[0-9]{1,10}/)?mem")
    _MAPS = frozenset(("mmap", "mmap2"))
    _NO_FILES = ("/dev/", "/proc/", "/sys/", "/memfd:", "/SYSV", "/anon_inode:")
    # The numbers looked up in one pass, two tests a line for each
    MAX_NUMBERS = 32
    # Mappings of the sample's libraries kept: it chooses how many processes load one
    MAX_USES = MAX_FILE_USES
    # Calls kept until their returns are read (_returns): opens of memory
    # files, writes through their descriptors, writes of files other
    # processes then ran. The sample chooses how many; of those past this an
    # open is in `unresolved` and a write counts as made
    MAX_CALLS = MAX_RETURNS_KEPT
    # Distinct file names looked for in one pass, each a test per line; for
    # more of them every filetracer line is read instead
    MAX_NEEDLES = 64
    # sendfile is none: its record names the file the bytes come from
    _WRITES = frozenset(("write", "pwrite64", "writev", "pwritev", "pwritev2", "splice", "copy_file_range",
                         "creat", "truncate", "ftruncate"))
    # Of those, the ones through a descriptor that put bytes where they say
    _DESCRIPTOR_WRITES = frozenset(("write", "pwrite64", "writev", "pwritev", "pwritev2", "splice", "copy_file_range"))
    # The calls whose record is of a descriptor, with the file's name as the
    # kernel has it. The engine prints `FileHandle` for every descriptor but
    # 0, so for that one the call is what tells (filetracer/linux.cpp)
    _BY_DESCRIPTOR = frozenset((
        "read", "pread64", "readv", "preadv", "preadv2", "write", "pwrite64", "writev", "pwritev", "pwritev2", "close",
        "lseek", "llseek", "_llseek", "fstat", "newfstat", "fstat64", "ftruncate", "ftruncate64", "fallocate", "fchmod",
        "fchown", "fchown32", "fsync", "fdatasync", "sendfile", "sendfile64", "copy_file_range", "splice"))
    # A descriptor opened with O_PATH allows no read and no write, whatever else its flags say
    O_PATH = 0o10000000
    _NAMES = frozenset(("rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat"))
    _OPENS = frozenset(("open", "openat", "openat2"))
    # The calls that give a file a second name (linux_paths), which /proc/<pid>/mem can have too
    _PLACES = MOUNT_CALLS | {"symlink", "symlinkat"}
    # A filetracer line of one of those, told before it is parsed: with the
    # libraries every process maps among the files asked about, every
    # filetracer line is looked at
    _WRITING = re.compile(rb'"Syscall":\s*"(?:' + b"|".join(
        name.encode() for name in sorted(_WRITES | _NAMES | _OPENS)) + rb')"')

    def __init__(self):
        self.transfers: List[Tuple[int, float, int, str]] = []
        self.started_for: List[Tuple[int, float, float, int, str]] = []
        self.unresolved: List[Tuple[int, float, str]] = []
        self.execs: List[Tuple[int, float, str, List[str]]] = []
        self.has_sysret = False
        # (PID, the number that names the target's thread, how, whether the
        # number is the target's own, as the engine read it) -> when first and
        # when last
        self.wrote: Dict[Tuple[int, int, str, bool], List[float]] = {}
        # thread -> (TimeStamp, number, how, whether the number is the target's
        # own, whether the syscalls plugin has the call): a ptrace call of
        # ptracemon's that has not returned
        self.ptracing: Dict[Tuple[int, int], Tuple[float, int, str, bool, bool]] = {}
        # Threads in a ptrace call the syscalls plugin recorded: it will say what it returned
        self.ptrace_entered: Set[Tuple[int, int]] = set()
        # thread -> (TimeStamp, the target's number): a process_vm_writev that has not returned
        self.writing: Dict[Tuple[int, int], Tuple[float, int]] = {}
        # (PID, number) of the process_vm_writev calls the syscalls plugin
        # recorded, and of memdump's records of one, with when first
        self.vm_calls: Set[Tuple[int, int]] = set()
        self.dumped: Dict[Tuple[int, int], float] = {}
        # (PID, number, how) of the ptrace and process_vm_writev calls whose
        # return should be in the trace and is not -> when first
        self.not_returned: Dict[Tuple[int, int, str], float] = {}
        # The files mapped to run from, by anyone
        self.mapped: Set[str] = set()
        # (PID, number) of the /proc/<number>/mem files a process got into ->
        # how, as it was first; and of those it opened, for writing as far as
        # the record says, and was not yet seen to use -> each open: (when,
        # the thread, the call, whether its flags were read)
        self.memory_files: Dict[Tuple[int, int], str] = {}
        self.opening: Dict[Tuple[int, int], List[Tuple[float, object, str, bool]]] = {}
        # Writes through a descriptor of one: (PID, the thread, when, the call, number)
        self.memory_writes: List[Tuple[int, object, float, str, int]] = []
        # How many of both are kept, and the opens past MAX_CALLS: (PID, number) -> when first
        self.calls = 0
        self.calls_past = 0
        self.opens_past: Dict[Tuple[int, int], float] = {}
        self.uses_past = 0
        # (PID, number) of those seen used whose flags no record has -> when opened
        self.flags_unread: Dict[Tuple[int, int], float] = {}
        # (PID, number) of those opened, too, for less than writing
        self.opened_for_less: Set[Tuple[int, int]] = set()
        # The links and mounts of the trace, and thread -> one that has not
        # returned: (call, the syscalls plugin's record, filetracer's, its files).
        # Of the guest as a whole: whose mount namespace one is in is not asked
        self.paths = Paths()
        self.placing: Dict[Tuple[int, int], Tuple[str, dict, dict, dict]] = {}
        self.mounted: Set[int] = set()      # whose memory file was mounted elsewhere
        self.mounted_over: Dict[str, Tuple[int, float]] = {}        # a place something else was put at -> who did, when

    def wants(self, plugin: bytes, line: bytes) -> bool:
        if plugin == b"procmon":
            return b'"do_execveat_common"' in line
        return plugin in (b"ptracemon", b"filetracer", b"syscall", b"sysret", b"memdump")

    def feed(self, plugin: bytes, line: bytes) -> None:
        rec, _ = read_record(line)
        if rec is None or not isinstance(rec.get("PID"), int):
            return
        pid, ts = rec["PID"], _when(rec)
        if ts is None:
            return
        call = rec.get("Syscall" if plugin == b"filetracer" else "Method")
        if plugin == b"procmon":
            if isinstance(rec.get("FileName"), str):
                command = rec.get("CommandLine")
                args = split_linux_commandline(command) if command not in (None, "(null)") else []
                self.execs.append((pid, ts, rec["FileName"], args))
        elif plugin == b"ptracemon":
            self._ptrace(rec, pid, ts)
        elif plugin != b"memdump" and isinstance(call, str) and call in self._PLACES:
            self._placed(plugin, call, rec, pid, ts)
        elif plugin == b"filetracer":
            self._file(rec, pid, ts)
        elif plugin == b"memdump":
            number = rec.get("TargetPID")
            if rec.get("DumpReason") == "Remote process memory write" and isinstance(number, int) and not isinstance(
                    number, bool) and number > 0:
                self.dumped.setdefault((pid, number), ts)
        elif rec.get("Method") == "process_vm_writev":
            self._vm_write(rec, pid, ts, plugin == b"sysret")
        elif rec.get("Method") == "ptrace":
            thread = (pid, rec.get("TID"))
            if plugin == b"sysret":
                self.has_sysret = True
                self._ptraced(thread, rec.get("Ret"))
            else:
                self._ptraced(thread, None)     # one before it whose return no record has
                self.ptrace_entered.add(thread)

    def _wrote(self, pid: int, number: int, how: str, ts: float, named: bool = False) -> None:
        times = self.wrote.setdefault((pid, number, how, named), [ts, ts])
        times[0], times[1] = min(times[0], ts), max(times[1], ts)

    @staticmethod
    def names_nobody(rec: dict) -> bool:
        return False        # memdump's records of a thread made to run are of Windows' calls

    def _ptrace(self, rec: dict, pid: int, ts: float) -> None:
        """ptracemon's record of a call, kept until the call returns where
        it sets registers or writes memory. The engine names the target's
        process where the number is its first thread's (`TargetPID`); any
        other thread's number is looked up later (`TargetTID`, _transfers)."""
        thread = (pid, rec.get("TID"))
        self._ptraced(thread, None)
        expected = thread in self.ptrace_entered
        self.ptrace_entered.discard(thread)
        if rec.get("Type") not in _PTRACE_TRANSFER:
            return
        how = f"ptrace {rec['Type']}"
        target, number = rec.get("TargetPID"), rec.get("TargetTID")
        if isinstance(target, int) and target > 0:
            self.ptracing[thread] = (ts, target, how, True, expected)
        elif isinstance(number, int) and number > 0:
            self.ptracing[thread] = (ts, number, how, False, expected)

    def _ptraced(self, thread: Tuple[int, int], ret) -> None:
        """The ptrace call `thread` was in returned `ret`: made, unless that
        is an error. None where no record has its return: made where none
        was to come (a trace without sysret, or without the syscalls plugin's
        record of this call); where one was and is missing nobody knows."""
        entered = self.ptracing.pop(thread, None)
        if entered is None:
            return
        ts, number, how, named, expected = entered
        if ret is None and expected and self.has_sysret:
            self.not_returned.setdefault((thread[0], number, how), ts)
        elif not _refused(ret):
            self._wrote(thread[0], number, how, ts, named)

    def _placed(self, plugin: bytes, call: str, rec: dict, pid: int, ts: float) -> None:
        """A link or a mount, once its call has returned; at once where no return is to come."""
        tid, ret = rec.get("TID"), None
        thread = (pid, tid)
        if plugin == b"sysret":
            entered, ret = self.placing.pop(thread, None), number(rec.get("Ret"), 64)
            if entered is None or entered[0] != call:
                return
            _, args, kernel, files = entered
        else:
            args, kernel = ({}, rec) if plugin == b"filetracer" else (rec, {})
            before = self.placing.get(thread)
            if before is not None and before[0] == call and args:
                kernel = before[2]              # filetracer's record of the same call
            files = self.paths.entered(pid, tid, call, args, kernel)
            if self.has_sysret:
                self.placing[thread] = (call, args, kernel, files)
                return
        self.paths.returned(pid, tid, call, args, ret, files, kernel)
        if call in ("mount", "move_mount"):
            # The file itself, in another place: what is written there goes by a name that says nothing
            point, there = next(reversed(self.paths.mounts.at.items()), ("", ""))
            if point and len(self.mounted_over) < self.paths.mounts.MAX_MOUNTS:
                self.mounted_over.setdefault(point, (pid, ts))
            there = self._MEM.fullmatch(there)
            if there is not None and int(there.group(1)) not in (pid, *self.mounted):
                self.mounted.add(int(there.group(1)))
                self.unresolved.append((pid, ts, f"{there.group()} mounted in another place"))

    def _memory_file(self, name: object, rec: dict) -> Optional[int]:
        """The number in the /proc/<number>/mem that `name` is, itself or by
        a link or a mount. (/proc/self/mem is the caller's own.)"""
        if not isinstance(name, str) or not name.endswith("mem"):
            return None
        found = self._MEM.fullmatch(name) or name.startswith("/") and self._MEM.fullmatch(
            self.paths.place(rec["PID"], rec.get("TID"), name))
        return int(found.group(1)) if found else None

    def _file(self, rec: dict, pid: int, ts: float) -> None:
        call, name = rec.get("Syscall"), rec.get("FileName")
        if not isinstance(call, str):
            return
        if call in self._MAPS:
            # A file of a directory: not a device, a memfd (`/memfd:x (deleted)`)
            # or anything else that two processes name alike and do not share
            if isinstance(name, str) and name.startswith("/") and not name.startswith(self._NO_FILES) and not name.endswith(
                    " (deleted)") and self._to_run(rec):
                self.mapped.add(posixpath.normpath(name))
            return
        opened = call in self._OPENS or call == "creat"
        # What a descriptor is open on the kernel names whole; what an open
        # was given is made whole by the directory its record says
        target = self._memory_file(named_by(rec) if opened else name, rec)
        if target is None:
            return
        key = pid, target
        if opened:
            # Every open, for each has its own return: until the review of
            # 2026-12-27 the first alone, and one that failed before one that
            # was let read as refused. Flags the engine could not read
            # (openat2's are in a struct of the caller's) may be for writing
            flags = open_flags(call, rec, rec)
            if flags is None or (flags & 3 and not flags & self.O_PATH):      # O_WRONLY, O_RDWR
                if self.calls < self.MAX_CALLS:
                    self.calls += 1
                    self.opening.setdefault(key, []).append((ts, rec.get("TID"), call, flags is not None))
                else:
                    self.calls_past += 1
                    if key in self.opens_past or len(self.opens_past) < self.MAX_CALLS:     # the sample's number too
                        self.opens_past.setdefault(key, ts)
            elif len(self.opened_for_less) < self.MAX_CALLS:
                self.opened_for_less.add(key)
            return
        # Through a descriptor: the open that gave it was made. Only a record
        # of a descriptor says so -- stat, truncate and their like carry the
        # name the caller gave, whatever the kernel made of it, and after a
        # refused open one of those was the target followed
        handle = rec.get("FileHandle")
        if call not in self._BY_DESCRIPTOR and (not isinstance(handle, int) or isinstance(handle, bool)):
            return
        # Which open gave it no record says: with one for reading, or with
        # O_PATH, which is let for anyone, the open for writing is judged by
        # its own return (_memory_calls). Until the third review of 2026-12-27
        # an open refused, one with O_PATH and a close were the target followed
        only = key not in self.opened_for_less
        opens = self.opening.pop(key, ()) if only else ()
        past = self.opens_past.pop(key, None) if only else None
        times = sorted(when for when, _, _, read in opens if read)
        if times or past is not None:
            # Opened and then written is one way in, said as what it was
            # first. The first time and the last: the opener can have become
            # the sample's between them. One past what is kept (MAX_CALLS)
            # is known to have been let by this record alone
            how = self.memory_files.setdefault(key, f"/proc/{key[1]}/mem opened for writing")
            for when in sorted({*times[:1], *times[-1:], *(() if past is None else (past,))}):
                self._wrote(*key, how, when)
        elif opens:
            self.flags_unread.setdefault(key, opens[0][0])
        if call in self._DESCRIPTOR_WRITES:
            if self.calls < self.MAX_CALLS:
                self.calls += 1
                self.memory_writes.append((pid, rec.get("TID"), ts, call, key[1]))
            else:
                self.calls_past += 1
                self._wrote(*key, self.memory_files.setdefault(key, f"/proc/{key[1]}/mem written"), ts)

    # What is said of an open of a memory file whose flags no record has
    FLAGS_UNREAD = "opened, for writing or not the trace does not say"

    @staticmethod
    def _to_run(rec: dict) -> bool:
        """Whether a mapping's record says PROT_EXEC, or MAP_DENYWRITE, which
        glibc's loader alone sets, on a library whose code need not be in the
        file; or says nothing of what the memory may do."""
        prot = number(rec.get("prot"), 64)
        return prot is None or bool(prot & 4) or bool((number(rec.get("flags"), 64) or 0) & 0x800)

    def _vm_write(self, rec: dict, pid: int, ts: float, returned: bool) -> None:
        thread = (pid, rec.get("TID"))
        entered = self.writing.pop(thread, None)
        if returned:
            self.has_sysret = True
            if entered is not None and _hex(rec.get("Ret")) and not _refused(rec.get("Ret")):      # bytes written
                self._wrote(pid, entered[1], "process_vm_writev", entered[0])
            return
        if entered is not None:
            self._vm_not_returned(pid, *entered)
        number = _hex(rec.get("pid"))
        if number and number < 1 << 31:
            self.vm_calls.add((pid, number))
            self.writing[thread] = (ts, number)

    def _vm_not_returned(self, pid: int, ts: float, number: int) -> None:
        if not self.has_sysret:         # as made
            self._wrote(pid, number, "process_vm_writev", ts)
        else:
            # Its thread was killed in it, or sits on a page that never
            # comes (userfaultfd): the pieces before that are written
            self.not_returned.setdefault((pid, number, "process_vm_writev"), ts)

    @staticmethod
    def _under(by_pid, number: int, pid: int, ts: float) -> bool:
        """Whether process `number` is `pid` or was started under it: what a
        debugger does to its child is no process taken over."""
        p = next((p for p in reversed(by_pid.get(number, ())) if (p.ts_from or 0) <= ts), None)
        for _ in range(64):
            if p is None or p.pid == pid:
                break
            p = p.parent
        return p is not None and p.pid == pid

    def _owners(self, numbers: Set[int], trace: Path, workers: Optional[int]) -> Dict[int, int]:
        """number -> the process it names, of the numbers the tree has no
        process for: the one whose records name it as their thread, or
        itself where records are of a process of that number (a trace
        without procmon has no tree to ask). One that two processes had is
        nobody's (a TID is given out again)."""
        if not numbers or len(numbers) > self.MAX_NUMBERS:
            return {}
        needles = [form % n for n in numbers for form in (b'"TID":%d,', b'"TID": %d,', b'"PID":%d,', b'"PID": %d,')]
        found: Dict[int, Set[int]] = {}
        for kept, _ in linescan.matching(trace, needles, None, workers):
            for line in linescan.lines(kept):
                pid, tid = _LINE_PID.search(line), _LINE_TID.search(line)
                if pid is None:
                    continue
                pid = int(pid.group(1))
                for number in {pid, int(tid.group(1)) if tid is not None else pid} & numbers:
                    found.setdefault(number, set()).add(pid)
        return {number: pids.pop() for number, pids in found.items() if len(pids) == 1}

    def _returns(self, calls: List[Tuple[int, object, float, str]], trace: Path,
                 workers: Optional[int]) -> List[Optional[int]]:
        """What each of `calls` -- (PID, TID, TimeStamp, the syscall) --
        returned, in their order, by the syscalls plugin's records; None for
        one whose return the trace does not have, which is all of them in a
        trace without sysret.

        A thread is in one call at a time: a call's return is the first of
        that syscall on its thread after it, unless the next of `calls` on
        that thread had begun by then -- that one returned with no record.
        Each return is one call's, taken as the trace has them: a pass of
        its own, made for a trace with such calls, over the lines of their
        threads, or over every return where the threads are many. (A search
        of all returns for each call, as this was until the review of
        2026-12-27, is quadratic, and the sample chooses how many.)"""
        out: List[Optional[int]] = [None] * len(calls)
        waiting: Dict[Tuple[int, int, str], deque] = {}
        for index, (pid, tid, ts, call) in sorted(enumerate(calls), key=lambda c: c[1][2]):
            if isinstance(tid, int) and not isinstance(tid, bool):
                queue = waiting.setdefault((pid, tid, call), deque())
                if queue and queue[-1][0] == ts:
                    queue[-1][1].append(index)      # a record printed twice is one call
                else:
                    queue.append((ts, [index]))
        if not waiting or not self.has_sysret:
            return out
        tids = {tid for _, tid, _ in waiting}
        needles = ([form % tid for tid in tids for form in (b'"TID":%d,', b'"TID": %d,')]
                   if len(tids) <= self.MAX_NUMBERS else [b'"sysret"'])
        wanted = re.compile(rb'"Method":\s*"(?:' + b"|".join(
            re.escape(call.encode()) for call in sorted({call for _, _, call in waiting})) + rb')"')
        for kept, _ in linescan.matching(trace, needles, None, workers):
            for line in linescan.lines(kept):
                if b"sysret" not in line or wanted.search(line) is None:
                    continue
                rec, _ = read_record(line)
                if rec is None or rec.get("Plugin") != "sysret":
                    continue
                pid, tid, call, ts, ret = rec.get("PID"), rec.get("TID"), rec.get("Method"), _when(rec), _hex(rec.get("Ret"))
                if not (isinstance(pid, int) and isinstance(tid, int) and isinstance(call, str)) or ts is None or ret is None:
                    continue
                queue = waiting.get((pid, tid, call))
                while queue and len(queue) > 1 and queue[1][0] <= ts:
                    queue.popleft()
                if queue and queue[0][0] <= ts:
                    for index in queue.popleft()[1]:
                        out[index] = ret
        return out

    def _memory_calls(self, trace: Path, workers: Optional[int]) -> Dict[Tuple[int, int], Tuple[float, str]]:
        """What became of the opens of memory files nothing was seen to use
        (`opening`) and of the writes through a descriptor of one
        (`memory_writes`), by what each returned. Those that were made are
        in `wrote`; returned is what stays unknown, (PID, number) -> (when,
        what to say of it)."""
        opens = [(key, *open_) for key, each in self.opening.items() for open_ in each]
        calls = [(pid, tid, ts, call) for (pid, _), ts, tid, call, _ in opens]
        calls += [(pid, tid, ts, call) for pid, tid, ts, call, _ in self.memory_writes]
        returned = self._returns(calls, trace, workers)
        unknown: Dict[Tuple[int, int], Tuple[float, str]] = {
            key: (ts, "opened for writing, not seen used") for key, ts in self.opens_past.items()}
        unknown.update((key, (ts, self.FLAGS_UNREAD)) for key, ts in self.flags_unread.items())
        let: Dict[Tuple[int, int], List[Tuple[float, bool]]] = {}
        for (key, ts, _, _, read), ret in zip(opens, returned):
            if ret is None:
                unknown.setdefault(key, (ts, "opened for writing, not seen used" if read else self.FLAGS_UNREAD))
            elif not _refused(ret):
                let.setdefault(key, []).append((ts, read))
        for key, times in let.items():
            unknown.pop(key, None)
            read = sorted(ts for ts, flags_read in times if flags_read)
            if read:
                # The first and the last that were let: one who opened it in
                # its own right and again once the sample was in it
                how = self.memory_files.setdefault(key, f"/proc/{key[1]}/mem opened for writing")
                for ts in sorted({read[0], read[-1]}):
                    self._wrote(*key, how, ts)
            else:       # a descriptor, and no record of what for
                unknown[key] = (min(times)[0], self.FLAGS_UNREAD)
        self.opening.clear()
        for (pid, _, ts, _, number), ret in zip(self.memory_writes, returned[len(opens):]):
            if not _refused(ret):       # it wrote, or no record has what it returned
                self._wrote(pid, number, self.memory_files.setdefault((pid, number), f"/proc/{number}/mem written"), ts)
        return unknown

    def _transfers(self, by_pid, trace: Path, workers: Optional[int]) -> None:
        """`wrote` as transfers, each number resolved to its process."""
        for (pid, _), (ts, number) in self.writing.items():
            self._vm_not_returned(pid, ts, number)
        for thread in list(self.ptracing):
            self._ptraced(thread, None)
        for (pid, number), ts in self.dumped.items():
            if (pid, number) not in self.vm_calls:
                self._wrote(pid, number, "process_vm_writev (memdump's record)", ts)
        unknown = self._memory_calls(trace, workers)
        owners = self._owners({number for _, number, _, named in self.wrote if not named and number not in by_pid}
                              | {number for _, number in unknown if number not in by_pid}
                              | {number for _, number, _ in self.not_returned if number not in by_pid}, trace, workers)
        found = []
        for (pid, number, how, named), times in self.wrote.items():
            target = number if named or number in by_pid else owners.get(number)
            if target is None:
                self.unresolved.append((pid, times[0], how))
            elif target != pid:
                found += [(pid, ts, target, how) for ts in sorted(set(times))]
        # A memory file opened for writing in a trace that has neither the
        # open's return nor the descriptor used: it may have been refused, and
        # if it was not, what was written went by a way the trace does not have
        for (pid, number), (ts, what) in unknown.items():
            if (number if number in by_pid else owners.get(number)) != pid and (pid, number) not in self.memory_files:
                self.unresolved.append((pid, ts, f"/proc/{number}/mem {what}"))
        for (pid, number, how), ts in self.not_returned.items():
            target = number if number in by_pid else owners.get(number, number)
            before = [times[0] for named in (True, False) for times in (self.wrote.get((pid, number, how, named)),) if times]
            if not self._under(by_pid, target, pid, ts) and not (before and min(before) <= ts):
                self.unresolved.append((pid, ts, f"{how} into {number}, its return not in the trace"))
        self.unresolved.sort(key=lambda u: u[1])
        self.transfers += sorted(found, key=lambda t: t[1])

    def _maps_of(self, files: Set[str], trace: Path, workers: Optional[int]) -> List[Tuple[int, float, str, str]]:
        """(PID, TimeStamp, file, the program's name) of each mapping of one
        of `files` to run from: the first and the last of each process."""
        uses: Dict[Tuple[str, int], List[Tuple[int, float, str, str]]] = {}
        if not files:
            return []
        names = {posixpath.basename(f) for f in files}
        plain = all(re.fullmatch(r"[\w. +,:@~-]+", name, re.ASCII) for name in names)
        needles = [name.encode() + b'"' for name in names] if plain and len(names) <= self.MAX_NEEDLES else [b'"mmap']
        for kept, _ in linescan.matching(trace, needles, None, workers):
            for line in linescan.lines(kept):
                if b'"mmap' not in line or b'"filetracer"' not in line:
                    continue
                rec, _ = read_record(line)
                if rec is None or not isinstance(rec.get("Syscall"), str) or rec["Syscall"] not in self._MAPS:
                    continue
                file, ts = posixpath.normpath(str(rec.get("FileName") or "")), _when(rec)
                if file not in files or ts is None or not isinstance(rec.get("PID"), int) or not self._to_run(rec):
                    continue
                use = (rec["PID"], ts, file, posixpath.basename(str(rec.get("ProcessName") or "")) or "a process")
                times = uses.setdefault((file, rec["PID"]), [])
                if len(times) < 2:
                    if len(uses) <= self.MAX_USES:
                        times.append(use)
                    else:
                        self.uses_past += 1
                else:
                    times[1] = use
        return sorted((use for times in uses.values() for use in times), key=lambda use: use[1])

    @staticmethod
    def _ran(path: str, args: List[str]) -> List[str]:
        """The files an exec runs: the program, and the script it is given."""
        out = [path]
        if _RUNS_A_FILE.fullmatch(posixpath.basename(path)):
            out += [a for a in args[1:] if not a.startswith("-")][:1]
        return [posixpath.normpath(p) for p in out if p.startswith("/") and not p.startswith("/proc/")]

    def finish(self, trace: Path, prelude: TracePrelude, workers: Optional[int]) -> None:
        roots, _ = sample_roots(prelude)
        own: Dict[str, Tuple[int, float]] = {}
        for pid, injected in prelude.injected:
            first = next(((ts, self._ran(path, args)) for p, ts, path, args in self.execs
                          if p == pid and ts >= injected), (0.0, []))
            own.update((f, (pid, first[0])) for f in first[1] if not f.startswith(_SYSTEM_DIRS))
        by_pid = _instances(prelude.tree)

        # The injected processes, what is found here to be the sample's too, and
        # all under them. Kept, not looked up from each exec: the sample chooses
        # how long a line of forks is and how many execs come at its end, and
        # 20,000 of each took a minute (2026-12-26).
        sample: Set[int] = set()
        # Likewise what they wrote or asked for, and since when
        since: Dict[str, float] = {}
        asked_by: Dict[int, List[Tuple[float, List[str]]]] = {}

        def asks(when: float, whats: List[str]) -> None:
            for what in whats:
                since[what] = min(when, since.get(what, when))

        def take(root: Process) -> None:
            todo = [root]
            while todo:
                p = todo.pop()
                if p.seqid not in sample:       # else all under it is in, too
                    sample.add(p.seqid)
                    todo += p.children
                    for when, whats in asked_by.get(p.seqid, ()):
                        asks(when, whats)

        def alive(pid: int, ts: float) -> Optional[Process]:
            return next((p for p in reversed(by_pid.get(pid, ())) if (p.ts_from or 0) <= ts), None)

        def is_sample(p: Optional[Process]) -> bool:
            return p is not None and p.seqid in sample

        for seqid in roots:
            take(prelude.tree.processes[seqid])

        def starter(node: Process) -> str:
            return (posixpath.basename(node.parent.procname) if node.parent is not None else "") or "the guest"

        self.has_sysret = self.has_sysret or prelude.has_sysret
        self._transfers(by_pid, trace, workers)

        # The execs of processes that are no descendants of the sample: (PID,
        # TimeStamp, the files run, the arguments, the process, None)
        outside = []
        for pid, ts, path, args in self.execs:
            node = alive(pid, ts)
            if node is not None and not is_sample(node):
                outside.append((pid, ts, self._ran(path, args), args, node, None))
        written = self._written(({f for _, _, files, _, _, _ in outside for f in files} | self.mapped) - set(own),
                                trace, workers)
        # And their mappings of a file to run from, of the files anybody
        # wrote and the sample's own: the last element is the program's name
        for pid, ts, file, program in self._maps_of((self.mapped & set(written)) | (self.mapped & set(own)), trace, workers):
            node = alive(pid, ts)
            if node is not None and not is_sample(node):
                outside.append((pid, ts, [file], [], node, program))
        outside.sort(key=lambda use: use[1])
        prelude.askers = [(who, when, [f]) for f, whos in written.items() for who, when in whos]
        prelude.askers += self._asked(args for _, _, _, args, node, _ in outside if args and starter(node) == "systemd")
        for who, when, whats in prelude.askers:
            p = alive(who, when)
            if p is not None:
                asked_by.setdefault(p.seqid, []).append((when, whats))
            if is_sample(p):
                asks(when, whats)
        known = {what for _, _, whats in prelude.askers for what in whats}
        for pid, ts, files, args, node, program in outside:
            if is_sample(node):
                continue        # it, or what it descends from, is linked already
            by = starter(node)
            # Whether who asked was the sample's by then is follow_transfers' to say
            if program is not None:
                self.started_for += [(*own[f], ts, pid, f"{program} loaded the sample's own file ({f})")
                                     for f in files if f in own]
                found = [(f, f"{program} loaded a library it wrote ({f})") for f in files]
                prelude.loaded.update((how, (f, program)) for f, how in found if f in known)
                prelude.loaded.update((f"{program} loaded the sample's own file ({f})", (f, program))
                                      for f in files if f in own)
            else:
                self.started_for += [(*own[f], ts, pid, f"{by} started the sample's own file ({f})")
                                     for f in files if f in own]
                found = [(f, f"{by} started a file it wrote ({f})") for f in files]
            if by == "systemd" and program is None:
                found.append((self._command(args),
                              f"{by} started the command of the systemd-run it ran ({' '.join(args)[:200]})"))
            found = [(what, how) for what, how in found if what in known]
            prelude.started_from += [(what, ts, pid, how) for what, how in found]
            if any(is_sample(alive(*own[f])) for f in files if f in own) or any(
                    since.get(what, float("inf")) <= ts for what, _ in found):
                take(node)

        prelude.uses_past += self.uses_past
        handed = self.calls_past
        prelude.calls_past += handed
        if prelude.package and prelude.injected:
            self._application(prelude, by_pid, trace, workers)
        prelude.calls_past += self.calls_past - handed

    # Android gives every installed application a uid from here on
    FIRST_APP_UID = 10_000

    def _application(self, prelude: TracePrelude, by_pid, trace: Path, workers: Optional[int]) -> None:
        """The processes of the APK a job started. `am start` only asks for
        it: zygote forks it, so it is nobody's child of the injected `am`. It
        is the zygote's child, under an application's uid, that opens the
        package's own data directory (no other application may) or whose main
        thread has the package's name, the last 15 characters of it, which
        the runtime sets; and every other child of zygote under that uid,
        its `:remote` processes. NOT RUN on a guest: there is none
        (2026-12-24)."""
        package = prelude.package
        asker, asked = prelude.injected[0]
        homes = tuple(f"{home}{package}/" for home in ("/data/data/", "/data/user/0/", "/data/user_de/0/"))
        thread = package[-15:]

        def forked(pid, ts) -> Optional[Process]:
            node = next((p for p in reversed(by_pid.get(pid, ())) if (p.ts_from or 0) <= ts), None)
            parent = node.parent if node is not None else None
            return node if parent is not None and posixpath.basename(parent.procname or "").startswith(
                ("app_process", "zygote", "usap")) and (parent.parent is None or parent.parent.pid == 1) else None

        # (uid, process) of zygote's children, in the order of their records
        seen: Dict[Tuple[int, int], Tuple[int, Process]] = {}
        uids: Set[int] = set()
        for kept, _ in linescan.matching(trace, [b'"UserId"'], None, workers):
            for line in linescan.lines(kept):
                uid, pid = _LINE_USER.search(line), _LINE_PID.search(line)
                if uid is None or pid is None or int(uid.group(1)) < self.FIRST_APP_UID:
                    continue
                key = int(uid.group(1)), int(pid.group(1))
                its = package.encode() in line or thread.encode() in line
                if key in seen and (key[0] in uids or not its):
                    continue
                rec, _ = read_record(line)
                if rec is None:
                    continue
                node = forked(key[1], float(rec.get("TimeStamp") or 0))
                if node is None:
                    continue
                seen[key] = key[0], node
                if str(rec.get("FileName") or "").startswith(homes) or (
                        rec.get("ThreadName") == thread and rec.get("TID") == key[1]):
                    uids.add(key[0])
        for uid, node in seen.values():
            if uid in uids:
                node.args = [package]       # what the runtime makes its command line
                self.started_for.append((asker, asked, max(node.ts_from or 0.0, asked), node.pid,
                                         f"zygote started the application {package} (uid {uid})"))

    @staticmethod
    def _command(args: List[str]) -> str:
        """One name for a command, which no file has."""
        return "\0".join(("", *args))

    @staticmethod
    def _ends(words: List[str]) -> Iterator[int]:
        """A key for each end of `words`, the shortest first, each made from
        the one before: a command has as many ends as words."""
        key = 0
        for word in reversed(words):
            key = hash((key, word))
            yield key

    def _asked(self, commands: Iterable[List[str]]) -> Iterator[Tuple[int, float, List[str]]]:
        """(PID, TimeStamp, which of `commands`) of each systemd-run that ends
        in one: its options come first, and it looks the program up in PATH."""
        by_end: Dict[int, List[str]] = {}
        for what, args in {self._command(args): args for args in commands}.items():
            for program in {args[0], posixpath.basename(args[0])}:
                *_, key = self._ends([program, *args[1:]])
                by_end.setdefault(key, []).append(what)
        for pid, ts, path, args in self.execs:
            if posixpath.basename(path) == "systemd-run":
                whats = [what for key in self._ends(args[1:]) for what in by_end.get(key, ())]
                if whats:
                    yield pid, ts, whats

    def _written(self, files: Set[str], trace: Path, workers: Optional[int]) -> Dict[str, List[Tuple[int, float]]]:
        """file -> who wrote it or gave it its name, and when first (PID,
        TimeStamp): a second pass, over the lines that have one of the names.
        filetracer's record is of the call being made, so each counts by
        what it returned (_returns): made, unless that is an error."""
        out: Dict[str, Dict[int, float]] = {}
        calls: List[Tuple[int, object, float, str]] = []
        # Calls with a second record, as the kernel took another name than the
        # first one has, and which of `calls` are those
        corrected: Set[Tuple[int, object, float, str]] = set()
        second: Set[int] = set()
        # The files each call may have written: one tuple for all the calls
        # that name the same ones. A list for each call was calls times
        # files, and a sample that opened a name a thousand mapped files end
        # in, a hundred thousand times, took the report's memory with it
        whose: List[Tuple[str, ...]] = []
        if not files:
            return {}
        # (PID, the files) -> when first: a name written by again adds nothing, however many files end in it
        first: Dict[Tuple[int, Tuple[str, ...]], float] = {}

        def made(pid: int, ts: float, named: Tuple[str, ...]) -> None:
            key = pid, named if len(named) == 1 else (id(named),)      # of several, one tuple each (_named_files)
            if ts < first.get(key, float("inf")):
                first[key] = ts
                for f in named:
                    who = out.setdefault(f, {})
                    who[pid] = min(ts, who.get(pid, ts))

        named_files = self._named_files(files)
        names = {posixpath.basename(f) for f in files}
        plain = all(re.fullmatch(r"[\w. +,:@~-]+", name, re.ASCII) for name in names)
        needles = ([name.encode() + b'"' for name in names] if plain and len(names) <= self.MAX_NEEDLES
                   else [b'"filetracer"'])
        for kept, _ in linescan.matching(trace, needles, None, workers):
            for line in linescan.lines(kept):
                if b'"filetracer"' not in line or self._WRITING.search(line) is None:
                    continue
                rec, _ = read_record(line)
                if rec is None:
                    continue
                name, ts = self._written_name(rec), _when(rec)
                if ts is None or not isinstance(rec.get("PID"), int):
                    continue
                corrects = "name_at_call" in rec or "newpath_at_call" in rec
                if corrects:
                    corrected.add((rec["PID"], rec.get("TID"), ts, rec.get("Syscall")))
                if name is None:
                    continue
                named = named_files(name) or (name.startswith("/") and named_files(self.paths.place(
                    rec["PID"], rec.get("TID"), name, last=rec["Syscall"] not in self._NAMES)))
                if not named:
                    continue
                if len(calls) < self.MAX_CALLS:
                    if corrects:
                        second.add(len(calls))
                    calls.append((rec["PID"], rec.get("TID"), ts, rec["Syscall"]))
                    whose.append(named)
                else:       # more than are kept for their returns: as made, and said (calls_past)
                    self.calls_past += 1
                    made(rec["PID"], ts, named)
        for i, (call, named, ret) in enumerate(zip(calls, whose, self._returns(calls, trace, workers))):
            pid, _, ts, _ = call
            if call in corrected and i not in second:
                continue                # of a name another thread had put there for the record
            if not _refused(ret):       # made, or no record has what it returned
                made(pid, ts, named)
        for point, (pid, ts) in self.mounted_over.items():
            for f in files:                 # a file mounted over this one is what is loaded by its name
                if f == point or f.startswith(point + "/"):
                    made(pid, ts, (f,))
        return {f: sorted(who.items(), key=lambda w: w[1]) for f, who in out.items()}

    def _written_name(self, rec: dict) -> Optional[str]:
        call = rec.get("Syscall")
        if not isinstance(call, str):
            return None
        if call in self._OPENS:
            flags = open_flags(call, rec, rec)
            # O_WRONLY, O_RDWR, and not O_PATH with them; not known, it may have been
            if flags is not None and (not flags & 3 or flags & self.O_PATH):
                return None
        elif call in self._NAMES:
            if not isinstance(rec.get("newpath"), str):
                return None
        elif call not in self._WRITES:
            return None
        return named_by(rec) or None

    @staticmethod
    def _named_files(files: Set[str]) -> Callable[[str], Tuple[str, ...]]:
        """What tells which of `files` a name (linux_paths.named_by) is. One
        whose directory the record does not say is every file that ends in
        it, but for the guest's own programs.

        The files that end in a name stand together where they are sorted
        from their ends, so a name is looked up and not compared with each:
        the sample chooses how many names it writes by and how many files it
        maps. Compared, with a limit on the comparisons in all, seven
        thousand cheap calls used the limit up and hid the library written
        after them (the third review of 2026-12-27). One tuple for each end,
        however it is spelled, and only for one that some file has."""
        ends = sorted(f[::-1] for f in files if not f.startswith(_SYSTEM_DIRS))
        known: Dict[str, Tuple[str, ...]] = {}

        def named(name: str) -> Tuple[str, ...]:
            if name.startswith("/"):
                return (name,) if name in files else ()
            end = ("/" + re.sub(r"\A(?:\.\./)+", "", posixpath.normpath(name)))[::-1]
            if end in known:
                return known[end]
            first = last = bisect.bisect_left(ends, end)
            while last < len(ends) and ends[last].startswith(end):
                last += 1
            if first == last:
                return ()
            return known.setdefault(end, tuple(f[::-1] for f in ends[first:last]))
        return named


# The reader of what one process makes another run, per guest
_EVIDENCE = {TargetOs.WINDOWS: _WindowsEvidence, TargetOs.UBUNTU: _LinuxEvidence, TargetOs.ANDROID: _LinuxEvidence}


def read_prelude(trace: Path, os_: TargetOs, workers: Optional[int] = None,
                 package: Optional[str] = None) -> TracePrelude:
    """The process tree from the trace's procmon lines, the injected PIDs,
    whether DRAKVUF ran with sysret, and every process making another run
    code. procmon lines go to `tree_from_log` in file order."""
    injected: List[Tuple[int, float]] = []
    injected_files: Dict[int, str] = {}
    starts: List[Tuple[str, int, float]] = []
    transfers: List[Tuple[int, float, int, str]] = []
    has_sysret = False
    unread = 0
    evidence = _EVIDENCE[os_]() if os_ in _EVIDENCE else None
    hints = _TRANSFER_HINTS + (evidence.HINTS if evidence is not None else ())
    coarse = evidence.COARSE if evidence is not None else _TRANSFER_HINTS
    # What a line this pass has a use for contains: the tests below, as the
    # workers of linescan make them. A sysret that is none of these says one
    # thing, that the trace has sysrets, which a stretch's flag says.
    needles = (b"procmon", b"inject") + tuple(hints)

    def procmon_lines() -> Iterator[str]:
        nonlocal has_sysret, unread
        for kept, sysrets in linescan.matching(trace, needles, _SYSRET_PLUGIN, workers):
            has_sysret = has_sysret or sysrets
            for line in linescan.lines(kept):
                hint = any(h in line for h in coarse) and any(h in line for h in hints)
                if b"procmon" not in line and b"inject" not in line and not hint and (
                        has_sysret or b"sysret" not in line):
                    continue
                m = _PLUGIN.search(line)
                plugin = m.group(1) if m else b""
                if evidence is not None and (hint or plugin == b"procmon"):
                    # One record is one record: what it holds is the guest's,
                    # and raised from here it took the tree and the whole
                    # report with it (tree_from_log reads this generator)
                    try:
                        evidence.has_sysret = evidence.has_sysret or has_sysret
                        if evidence.wants(plugin, line):
                            evidence.feed(plugin, line)
                    except MemoryError:
                        raise       # the child's limit, which postprocess.py answers
                    except Exception:  # noqa: BLE001
                        if not unread:
                            log.exception("record not read for what one process did to another: %s", line[:500])
                        unread += 1
                if plugin == b"sysret":
                    has_sysret = True
                elif plugin == b"procmon":
                    yield line.decode("utf-8", "replace")
                elif plugin == b"inject":
                    rec, _ = read_record(line)
                    if rec is None:
                        continue
                    pid = rec.get("InjectedPid")
                    if rec.get("Status") == "Success" and isinstance(pid, int) and isinstance(rec.get("ProcessName"), str):
                        starts.append((rec["ProcessName"], pid, float(rec.get("TimeStamp") or 0)))
                    if rec.get("Status") == "Success" and isinstance(pid, int) and pid > 0:
                        injected.append((pid, float(rec.get("TimeStamp") or 0)))
                        injected_files[pid] = str(rec.get("ProcessName") or "")
                elif hint and plugin == b"memdump":
                    rec, _ = read_record(line)
                    if rec is None:
                        continue
                    found = _control_transfer(rec)
                    if found and not (evidence is not None and evidence.names_nobody(rec)):
                        transfers.append((found[0], float(rec.get("TimeStamp") or 0), found[1], found[2]))

    tree = tree_from_log(procmon_lines(), os_)
    prelude = TracePrelude(tree, injected, has_sysret, transfers, package=package, injected_files=injected_files,
                           starts=starts, unread=unread)
    if evidence is not None:
        evidence.finish(trace, prelude, workers)
        prelude.transfers += evidence.transfers
        prelude.started_for, prelude.unresolved = evidence.started_for, evidence.unresolved
    # Creations whose process never said who it is (process_tree.identified)
    prelude.unresolved += [(entry["PID"], float(entry["TimeStamp"]), entry["Method"])
                           for entries in tree.unidentified.values() for entry in entries]
    return prelude


def _instances(tree: ProcessTree) -> Dict[int, List[Process]]:
    by_pid: Dict[int, List[Process]] = {}
    for p in tree.processes:
        by_pid.setdefault(p.pid, []).append(p)
    for nodes in by_pid.values():
        nodes.sort(key=lambda p: p.evtid_from or 0)
    return by_pid


def sample_roots(prelude: TracePrelude) -> Tuple[Set[int], Set[int]]:
    """(seqids of the injected processes the tree knows, injected PIDs it
    does not). For each injection, the instance of that PID that was not
    already dead when it happened -- the one DRAKVUF started or exec'd into."""
    by_pid = _instances(prelude.tree)
    found: Set[int] = set()
    missing: Set[int] = set()
    for pid, ts in prelude.injected:
        alive = [p for p in by_pid.get(pid, ()) if p.ts_to is None or p.ts_to >= ts]
        if alive:
            found.add(alive[0].seqid)
        else:
            missing.add(pid)
    return found, missing


def follow_transfers(prelude: TracePrelude, sample: Set[int], pending_roots: Set[int],
                     launcher: Optional[Set[int]] = None,
                     unresolved: Optional[List[Tuple[int, float, str]]] = None,
                     remote_writes: Optional[List[Tuple[int, float, int, str]]] = None,
                     into_own: Optional[List[dict]] = None) -> List[dict]:
    """Grow `sample` (seqids) by every process a sample process made run code
    (TracePrelude.transfers) or had a broker start (`started_for`,
    `started_from`), and what that one started from then on -- until no
    transfer adds one: the target may make another in turn.

    A process is the sample's from a point in time: the injected ones and
    their descendants always, a target from its transfer (`sample_since` of
    one that ran before it: explorer.exe did 21,517 of its 22,161 calls of a
    job before the sample was in it, 2026-12-24). Only a transfer
    after its source became the sample's counts -- explorer resuming a
    thread before the sample took it over is explorer's own. The target is
    the instance of its PID alive at the transfer; one the tree does not know
    yet joins `pending_roots`, the sample's at its first record (_Attributor),
    as an injected PID the tree does not know is (no procmon).

    `launcher` (seqids, launch.launch_seqids) are sandboxd's own launch:
    in the sample's tree and not the sample, so no source of a transfer --
    what the launch's shell does to another process is sandboxd's doing --
    until a sample process makes one of them run its code. That one is taken
    out of `launcher` and is a source from then on, as any target is. The
    shell creating the sample is no transfer at all (_WindowsEvidence); the
    shell handing it to explorer.exe is how the sample starts (is_launch).

    Returns what was followed, for the report: one entry per (source,
    target, how), the first; of several that wrote the file a process was
    started from, the first that was the sample's. `unresolved` is given the
    sample's share of TracePrelude.unresolved, and `remote_writes` its share
    of the writes into a process outside it that were not followed.

    An entry has `started` where the target was only started for the sample:
    it runs its own program, and no code of the sample's was put into it.

    A file the sample wrote and code it put somewhere with NO_TRIGGER take
    over only a process that is not the sample's already: a program that
    loads the library it unpacked, or writes into its own child, has done
    nothing to follow, and is not listed. `into_own` is given what of this
    was between two processes: a child that runs Windows' own program is not
    that any more with a library of the sample's in it."""
    by_pid = _instances(prelude.tree)
    pending_sample = set(pending_roots)     # injected, not in the tree: the sample's throughout
    launcher = launcher if launcher is not None else set()
    since: Dict[int, float] = {seqid: float("-inf") for seqid in sample if seqid not in launcher}

    def alive_at(pid: int, ts: float) -> Optional[Process]:
        alive = [p for p in by_pid.get(pid, ())
                 if (p.ts_from or 0) <= ts and (p.ts_to is None or p.ts_to >= ts)]
        return alive[-1] if alive else None

    def is_sample(pid: int, ts: float) -> bool:
        src = alive_at(pid, ts)
        if src is None:
            return pid in pending_sample
        return src.seqid in since and since[src.seqid] <= ts

    def is_own(target: Optional[Process], ts: float) -> bool:
        return target is not None and target.seqid in since and since[target.seqid] <= ts

    def is_launch(pid: int, ts: float, how: str) -> bool:
        """sandboxd's own launch handing the sample to the shell: the one
        thing a launcher does that makes a process the sample's."""
        src = alive_at(pid, ts)
        return how.endswith(SHELL_HANDOFF) and src is not None and src.seqid in launcher

    # (source PID, when the source acted, TimeStamp, target PID, how). A file or
    # a command is the target of who wrote or gave it, and the source of what
    # was started from it
    transfers = sorted([(src, ts, ts, target, how) for src, ts, target, how in prelude.transfers]
                       + list(prelude.started_for)
                       + [(who, when, when, whats, "") for who, when, whats in prelude.askers]
                       + [(what, ts, ts, target, how) for what, ts, target, how in prelude.started_from],
                       key=lambda t: t[2])
    started = set(prelude.started_for)
    # The first sample process that wrote or gave it: (when, PID)
    came_from: Dict[str, Tuple[float, int]] = {}
    followed: List[dict] = []
    listed: Set[Tuple[int, int, str]] = set()
    done: Set[Tuple[Union[int, str], float, int]] = set()
    changed = True
    while changed:
        changed = False
        for source, acted, ts, target_pid, how in transfers:
            if isinstance(target_pid, list):
                for what in target_pid if is_sample(source, acted) else ():
                    if acted < came_from.get(what, (float("inf"), 0))[0]:
                        came_from[what] = acted, source
                        changed = True
                continue
            src_pid = source
            if not isinstance(source, int):
                acted, src_pid = came_from.get(source, (float("inf"), 0))
                if acted > ts:
                    continue
            keys = {(source, ts, target_pid), (src_pid, ts, target_pid)}
            if keys & done or not (is_sample(src_pid, acted) or is_launch(src_pid, acted, how)):
                continue        # not the sample's then (a later round may find it was)
            done |= keys
            target = alive_at(target_pid, ts)
            if (source != src_pid or how.endswith(NO_TRIGGER)) and is_own(target, ts):
                src = alive_at(src_pid, acted)
                if (into_own is not None and src_pid != target_pid and (source == src_pid or how in prelude.loaded)
                        and (src_pid, target_pid, how) not in listed):
                    listed.add((src_pid, target_pid, how))
                    into_own.append({"pid": src_pid, "target_pid": target_pid, "time": ts, "how": how,
                                     "seqid": src and src.seqid, "target_seqid": target.seqid})
                continue        # the sample's own already: nothing was taken over
            if (src_pid, target_pid, how) not in listed:
                listed.add((src_pid, target_pid, how))
                src = alive_at(src_pid, acted)
                entry = {"pid": src_pid, "target_pid": target_pid, "time": ts, "how": how,
                         # Which processes, where a PID has been several; None: the tree has none
                         "seqid": src and src.seqid, "target_seqid": target and target.seqid}
                if how in prelude.loaded:
                    # The file and who loaded it, apart from the words: a
                    # file's name is the sample's to choose, and `how` has it
                    entry["library"], entry["loaded_by"] = prelude.loaded[how]
                elif how in STARTED_BY_WMI:
                    entry["started"], entry["broker"] = True, "wmi"
                elif source != src_pid or (src_pid, acted, ts, target_pid, how) in started or is_launch(src_pid, acted, how):
                    entry["started"] = True
                followed.append(entry)
            if target is None:
                pending_roots.add(target_pid)
                pending_sample.add(target_pid)
                changed = True
                continue
            for seqid, joined in _started_from(target, ts).items():
                if joined < since.get(seqid, float("inf")):
                    since[seqid] = joined
                    if seqid == target.seqid and ts > (target.ts_from or 0.0):
                        target.sample_since = joined
                        target.started_for_sample = source != src_pid or (src_pid, acted, ts, target_pid, how) in started
                    sample.add(seqid)
                    launcher.discard(seqid)
                    changed = True
    if unresolved is not None:
        unresolved += [u for u in prelude.unresolved if is_sample(u[0], u[1])]
    if remote_writes is not None:
        remote_writes += [w for w in prelude.remote_writes
                          if is_sample(w[0], w[1]) and not is_own(alive_at(w[2], w[1]), w[1])]
    return followed


def _started_from(root: Process, ts: float) -> Dict[int, float]:
    """`root`, the sample's from `ts`, and what it started at or after `ts`
    and everything under those, each from its start: a child started before
    the transfer never ran the sample's code."""
    out = {root.seqid: ts}
    todo = [c for c in (*root.children, *root.created) if (c.ts_from or 0) >= ts]
    while todo:
        p = todo.pop()
        if p.seqid in out or p.pid == 0:
            continue
        out[p.seqid] = max(ts, p.ts_from or 0)
        todo += p.children
        todo += p.created
    return out


def descendants(roots: Iterable[Process]) -> Set[int]:
    """Seqids of `roots` and everything under them, by the tree's own edges:
    a reused PID is a different node and does not drag its namesake in. What
    one of them created is under it too, whatever parent it gave the child
    (Process.creator): a payload started with explorer.exe for its parent left
    the report, and all it did with it (2026-12-24). Not a node with PID 0,
    which is made of records of processes that had no number yet
    (ProcessTree.not_yet_numbered)."""
    out: Set[int] = set()
    todo = list(roots)
    while todo:
        p = todo.pop()
        if p.seqid in out or p.pid == 0:
            continue
        out.add(p.seqid)
        todo += p.children
        todo += p.created
    return out


def _parent_in(sample: Set[int], p: Process) -> Optional[Process]:
    """The process `p` is shown and judged under: a sample process that
    created it, else its parent. The parent alone would put a child the sample
    made under the launch's shell, or under one the report does not have."""
    return p.creator if p.creator is not None and p.creator.seqid in sample else p.parent


# -- pass 2 -------------------------------------------------------------------

def _records(trace: Path, stats: SplitStats,
             aux_dir: Optional[Path] = None,
             skip_pids: Optional[frozenset] = None) -> Iterator[Tuple[int, int, dict]]:
    """(uid, rank, record) for every record of `SOURCES`, in file order.

    A record without a usable EventUID takes the previous record's key --
    its UID and its rank, or a lower-ranked plugin would sort ahead of the
    record it followed -- so it stays where DRAKVUF wrote it: apimon's
    `dll_loaded`/`dll_discovered` have none, and cpuidmon's is always `0x0`.

    **A record of a PID in `skip_pids` is counted and not decoded** (since
    2026-11-14). They are the PIDs every instance of which is outside the
    sample, when only the sample is wanted: the caller would attribute the
    record to one of them and drop it. On a 20-minute Windows trace that is
    98 of every 100 records (9.8 million lines, 0.2 million of the sample's),
    and decoding them was half of this pass. The record still gives the next
    one its key, so its PID and EventUID are read off the line. What is not
    known of a line never decoded: whether it was valid JSON and UTF-8
    (`bad_json`, `bad_utf8` count the sample's lines and the unknown PIDs')."""
    last_uid, last_rank = 0, 0
    aux: Dict[str, object] = {}
    try:
        yield from _records_of(trace, stats, aux_dir, aux, last_uid, last_rank, skip_pids)
    finally:
        for handle in aux.values():
            handle.close()


def _whole_lines(f, stats: SplitStats) -> Iterator[bytes]:
    """The lines of `f`, with a record cut over several lines (_RECORD_START)
    put together again -- the raw newlines stay in it, and _decode escapes
    them as it does any raw control character. A record ends where the next
    one begins: what its lines end with is the sample's to choose (`x }`,
    newline, in a registry value)."""
    first = None                # a record's first line, held until the next line is seen
    rest = bytearray()          # the lines since, which begin no record
    for line in f:
        stats.lines += 1
        if line.startswith(b'{"Plugin"') or _RECORD_START.match(line):
            if rest:
                yield from _joined(first, bytes(rest), stats)
                rest.clear()
            elif first is not None:
                yield first     # nearly every line: a whole record
            first = line
        elif first is None:
            yield line
        elif len(rest) + len(line) > MAX_CONTINUATION_BYTES:
            yield first         # no record is this long: each line as it was
            yield from rest.splitlines(keepends=True)
            yield line
            first = None
            rest.clear()
        else:
            rest += line
    if rest:
        yield from _joined(first, bytes(rest), stats)
    elif first is not None:
        yield first


def _joined(first: bytes, rest: bytes, stats: SplitStats) -> Iterator[bytes]:
    """A line that begins a record and the lines up to the next one: the
    record they make, and what is left of them. As they came where they make
    none: DRAKVUF was stopped in the middle of the record, or the first line
    is whole and the others are not the trace's."""
    if _decode(first, SplitStats()) is not None:
        ends = []
    else:
        # All of it, or up to one of the last `}` at the end of a line
        ends = [len(rest)]
        at = len(rest)
        while len(ends) <= JOIN_ATTEMPTS:
            at = max(rest.rfind(b"}\n", 0, at), rest.rfind(b"}\r\n", 0, at))
            if at < 0:
                break
            ends.append(rest.index(b"\n", at) + 1)
    for end in dict.fromkeys(ends):
        whole = first + rest[:end]
        if _decode(whole, SplitStats()) is not None:
            stats.joined += 1
            yield whole
            break
    else:
        yield first
        end = 0
    yield from rest[end:].splitlines(keepends=True)


def _line_uid(line: bytes) -> int:
    """_event_uid of a record not decoded."""
    m = _LINE_UID.search(line)
    if m is None:
        return -1
    return int(m.group(1), 16) if m.group(1) else int(m.group(2))


def _records_of(trace, stats, aux_dir, aux, last_uid, last_rank, skip_pids=None):
    with trace.open("rb") as f:
        for line in _whole_lines(f, stats):
            m = _PLUGIN.search(line)
            if m is None:
                continue
            plugin = m.group(1).decode("ascii")
            stats.plugins[plugin] += 1
            # What it says of itself first: in the log of an AUX plugin nobody looks for that, and
            # each of rootkitmon's is a kernel structure changed
            log_name = LIMITS_LOG if plugin.endswith(("_fail", "_skip")) or _LIMIT_EVENTS.match(line, m.end()) else (
                plugin if plugin in AUX_PLUGINS else
                bits_jobs.LOG if plugin == "apimon" and _BITS_RECORD in line else
                PLACED_LOG if _PLACED_EVENT.match(line, m.end()) else
                NAMES_LOG if plugin == "apimon" and _NAMES_RECORD in line else None)
            if aux_dir is not None and log_name:
                handle = aux.get(log_name)
                if handle is None:
                    aux_dir.mkdir(parents=True, exist_ok=True)
                    handle = aux[log_name] = (aux_dir / f"{log_name}.log").open("wb")
                handle.write(line if line.endswith(b"\n") else line + b"\n")
            rank = SOURCES.get(plugin)
            if rank is None:
                continue
            if skip_pids:
                m = _LINE_PID.search(line)
                if m is not None and int(m.group(1)) in skip_pids and b'"RunningProcess"' not in line:
                    uid = _line_uid(line)
                    if uid > 0 and plugin != "cpuidmon":
                        last_uid, last_rank = uid, rank
                    stats.records[plugin] += 1
                    stats.out_of_scope += 1
                    continue
            rec = _decode(line, stats)
            if rec is None:
                continue
            if "RunningProcess" in rec:
                continue   # the header says it; pass 1 built the node
            uid = _event_uid(rec)
            if uid <= 0 or plugin == "cpuidmon":
                uid, rank = last_uid, last_rank
            else:
                last_uid, last_rank = uid, rank
            stats.records[plugin] += 1
            yield uid, rank, rec


class _Attributor:
    """(PID, EventUID) -> the process instance it belongs to.

    The latest instance of that PID created at or before the EventUID; failing
    that, the earliest (a vfork child's exec is logged a UID before its
    clone). Where `ProcessTree.get_process_for_evtid` finds a process this
    agrees with it; where it finds none -- a record after the exit procmon
    saw, or a PID procmon never saw -- this still answers, and for an unseen
    PID adds the node, under the PPID the record names."""

    def __init__(self, tree: ProcessTree, sample: Set[int],
                 pending_roots: Set[int], stats: SplitStats):
        self.tree = tree
        self.by_pid = _instances(tree)
        self.sample = sample
        self.pending_roots = pending_roots
        self.stats = stats
        self.cache: Dict[int, Tuple[Process, Optional[int]]] = {}
        # Injected PIDs the tree did not know, and the seqids of the injected
        # processes: the report's sample itself (SplitResult.roots)
        self.injected: Set[int] = set()
        self.roots: Set[int] = set()

    def __call__(self, rec: dict, uid: int) -> Optional[Process]:
        pid = rec.get("PID")
        if not isinstance(pid, int):
            return None
        if pid == 0:
            child = self.tree.not_yet_numbered(rec, uid)
            if child is not None:
                rec["PID"] = child.pid
                return child
        elif pid in self.tree.unconfirmed:
            child = confirmed(self.tree, rec)
            if child is not None:       # a child that never exec'd: procmon had no record of it
                self.by_pid[pid] = sorted((*self.by_pid.get(pid, ()), child), key=lambda p: p.evtid_from or 0)
                self.cache.pop(pid, None)
                if child.parent is not None and child.parent.seqid in self.sample:
                    self.sample.add(child.seqid)
        cached = self.cache.get(pid)
        if cached is not None:
            proc, valid_until = cached
            if (valid_until is None or uid < valid_until) and uid >= (proc.evtid_from or 0):
                return proc
        nodes = self.by_pid.get(pid)
        if not nodes:
            return self._add(rec, pid, uid)
        proc = nodes[0]
        valid_until = nodes[1].evtid_from if len(nodes) > 1 else None
        for i, p in enumerate(nodes):
            if (p.evtid_from or 0) <= uid:
                proc = p
                valid_until = nodes[i + 1].evtid_from if i + 1 < len(nodes) else None
        self.cache[pid] = (proc, valid_until)
        return proc

    def _add(self, rec: dict, pid: int, uid: int) -> Process:
        ppid = rec.get("PPID") if isinstance(rec.get("PPID"), int) else 0
        parents = self.by_pid.get(ppid)
        parent = parents[-1] if parents else None
        proc = self.tree.add_process(
            pid=pid, ppid=ppid, evtid_from=uid,
            ts_from=float(rec.get("TimeStamp") or 0),
            procname=str(rec.get("ProcessName") or rec.get("RunningProcess") or ""),
            parent=parent)
        proc.by_procmon = False
        self.by_pid[pid] = [proc]
        self.cache[pid] = (proc, None)
        self.stats.nodes_added += 1
        # The sample, for a trace whose procmon never saw it (or that has no
        # procmon): the injected PID's first record makes it a root, and a
        # process that appears under a sample process is one too. PID 0 is
        # none: what no process created is known for is no process's.
        if pid == 0:
            return proc
        if pid in self.pending_roots or (parent is not None and parent.seqid in self.sample):
            if pid in self.injected:
                self.roots.add(proc.seqid)
            self.pending_roots.discard(pid)
            self.sample.add(proc.seqid)
        return proc


# What a sysret record carries that is not an output argument.
_SYSRET_KEYS = frozenset((
    "Plugin", "TimeStamp", "PID", "PPID", "TID", "UserId", "UserName", "ProcessName",
    "Method", "EventUID", "ThreadName", "Module", "vCPU", "CR3", "Syscall", "Ret", "Info",
    "Type",
))


class _SyscallPairer:
    """Merges each syscall with its sysret, and writes it at the return.

    CAPE's monitor logs a call when it returns, with its return value; this
    is that order. They pair by (PID, TID) and the `Syscall` number -- they
    share no EventUID. A thread's new user-mode syscall means everything it
    still has pending will never return (NtTerminateProcess on itself,
    NtContinue, an exit), so that is written unpaired then; Linux has no
    nesting at all. Without sysret in the trace each syscall goes out as it
    comes. Kernel-mode syscalls (Windows `PreviousMode: Kernel`: a driver's
    call, in whatever process happened to be current) are paired -- they
    must not take their parent's return -- and dropped unless asked for."""

    def __init__(self, has_sysret: bool, nested: bool, keep_kernel: bool, stats: SplitStats):
        self.has_sysret = has_sysret
        self.nested = nested
        self.keep_kernel = keep_kernel
        self.stats = stats
        self.pending: Dict[Tuple[int, int], List[Tuple[Process, dict]]] = {}

    def _out(self, proc: Process, rec: dict, paired: bool) -> Iterator[Tuple[Process, dict]]:
        if paired:
            self.stats.syscalls_paired += 1
        else:
            self.stats.syscalls_unpaired += 1
        if rec.get("PreviousMode") == "Kernel" and not self.keep_kernel:
            self.stats.kernel_syscalls_dropped += 1
            return
        yield proc, rec

    def feed(self, proc: Process, rec: dict) -> Iterator[Tuple[Process, dict]]:
        plugin = rec.get("Plugin")
        if plugin == "syscall":
            if not self.has_sysret:
                yield from self._out(proc, rec, False)
                return
            key = (rec.get("PID"), rec.get("TID"))
            stack = self.pending.setdefault(key, [])
            if stack and (not self.nested or rec.get("PreviousMode") != "Kernel"):
                for p, r in stack:
                    yield from self._out(p, r, False)
                stack.clear()
            stack.append((proc, rec))
            if len(stack) > MAX_PENDING_PER_THREAD:
                p, r = stack.pop(0)
                yield from self._out(p, r, False)
        elif plugin == "sysret":
            stack = self.pending.get((rec.get("PID"), rec.get("TID")))
            nr = rec.get("Syscall")
            if not stack:
                return
            for i in range(len(stack) - 1, -1, -1):
                p, r = stack[i]
                if r.get("Syscall") == nr:
                    del stack[i]
                    r["Ret"] = rec.get("Ret")
                    r["Info"] = rec.get("Info")
                    # A DRAKVUF that prints output arguments at return puts
                    # them on the sysret record, under the argument's name:
                    # they replace the entry-time pointers, and `Outputs`
                    # tells the parser which values are real.
                    outputs = [k for k in rec if k not in _SYSRET_KEYS]
                    if outputs:
                        for k in outputs:
                            r[k] = rec[k]
                        r["Outputs"] = outputs
                    yield from self._out(p, r, True)
                    return
        else:
            yield proc, rec

    def flush(self) -> Iterator[Tuple[Process, dict]]:
        for stack in self.pending.values():
            for p, r in stack:
                yield from self._out(p, r, False)
        self.pending.clear()


# What an attached copy of a kernel-side record leaves out: who and when,
# which the API record it is attached to already says. `Syscall` goes only
# as a number (the service's index); Linux filetracer's is its name.
_EVENT_KEYS = frozenset((
    "TimeStamp", "PID", "PPID", "TID", "UserId", "UserName", "ProcessName", "EventUID",
    "ThreadName", "vCPU", "CR3", "Module", "NArgs", "FromModule", "FromParentModule",
    "PreviousMode", "Resolved",
    # Where a Windows syscall was made from (syscall_origin)
    "Caller", "ParentCaller", "Bitness", "FromModuleCopy", "FromParentModuleCopy", "StubSyscall",
    "ParentCallTarget", "ParentCallTargetModule",
))


def _trimmed(rec: dict) -> dict:
    return {k: v for k, v in rec.items()
            if k not in _EVENT_KEYS and not k.startswith("_")
            and not (k == "Syscall" and not isinstance(v, str))
            and not (k == "Type" and isinstance(v, str) and not v.startswith("0x"))}

# The argument an API passes a registry value's name in (hooks.txt names
# them as Microsoft's prototypes do; `ValueName` is the Nt* services').
_VALUE_NAME_ARGUMENTS = ("lpValueName=", "ValueName=", "lpValue=", "pszValue=")


def _service_name(rec: dict):
    """The system service a kernel-side record is about. Linux filetracer
    hooks the syscall entry, so its Method is always `do_syscall_64` and the
    service is in `Syscall`, by name."""
    service = rec.get("Syscall")
    if rec.get("Plugin") == "filetracer" and isinstance(service, str):
        return service
    name = rec.get("Method")
    if isinstance(name, str) and name.startswith("Zw") and name[2:3].isupper():
        return "Nt" + name[2:]
    return name


def _kernel_view(rec: dict) -> List[dict]:
    """What an API record keeps of a kernel-side record of the same call:
    the plugin records that resolved something (regmon's key and data,
    filetracer's path, procmon's process), and of the syscall itself only a
    name it resolved, an output it returned, or whose the handle is that it
    was given. The syscall's arguments are the API's own, or a native layer's
    the API never named."""
    if rec.get("Plugin") != "syscall":
        return [_trimmed(rec)]
    out = [_trimmed(child) for child in rec.get("Resolved") or ()]
    own = {"Plugin": "syscall", "Method": rec.get("Method")}
    for name in OBJECT_NAME_KEYS:
        if isinstance(rec.get(name), str):
            own[name] = rec[name]
    own.update((name, rec[name]) for name in HANDLE_OWNER_KEYS if type(rec.get(name)) is int)
    outputs = rec.get("Outputs")
    if outputs:
        own["Outputs"] = outputs
        own.update((name, rec.get(name)) for name in outputs)
    if len(own) > 2:
        out.append(own)
    return out


def _value_name(rec: dict):
    """The registry value a kernel-side record names, lowercased; None when
    it names none."""
    for source in (rec, *(rec.get("Resolved") or ())):
        name = source.get("ValueName")
        if isinstance(name, str):
            return name.lower()
    return None


_HANDLE_ARGUMENTS = ("hProcess=", "hThread=")


def _api_handle(rec: dict) -> Optional[int]:
    """The process or thread handle an API record was given."""
    for arg in rec.get("Arguments") or ():
        if isinstance(arg, str) and arg.startswith(_HANDLE_ARGUMENTS):
            return number(arg.partition("=")[2], 64)
    return None


def _api_value_name(rec: dict):
    """The registry value an API record names, lowercased; None when its
    arguments name none."""
    for arg in rec.get("Arguments") or ():
        if isinstance(arg, str) and arg.startswith(_VALUE_NAME_ARGUMENTS):
            m = DRAKVUF_STRING_ARG.match(arg.partition("=")[2])
            return unescape_drakvuf(m.group(1)).lower() if m else None
    return None


class _CallMerger:
    """Gives each API record the kernel's side of the same call.

    One call reaches the trace several times. The syscall plugin reports the
    system service, with every argument as passed. regmon, filetracer and
    procmon report the same service from inside the kernel, with what a
    handle or an OBJECT_ATTRIBUTES resolves to: the key and the data, the
    file, the process. apimon (libmon on Linux) reports the API in user
    mode -- the ntdll stub of that service, and any Win32 function that was
    called to get there.

    Two kinds of call come out of this (behaviour.py). The **syscall** is
    the service: a regmon/filetracer/procmon record that arrives while the
    same service is pending on its thread is attached to it (`Resolved`) and
    not written on its own. The **API** call is what CAPE's signatures read,
    and what they read from it -- the full name of a registry value, the
    data it was set to, the command line of a process -- is on the kernel's
    side. So each API record is given the kernel-side records of its own
    call (`Kernel`), trimmed to what they resolved; nothing is dropped, and
    the syscall stays a call of its own.

    **Which records are an API's own.** An API record is written when the
    API returns, so its services are already behind it on the same thread:

    * a stub (`NtSetValueKey`) directly follows its service: the latest
      kernel-side record on the thread is it, or the stub has none. A WOW64
      process returns through two stubs, 64-bit ntdll's and then its own
      32-bit one; both are given the record.
    * a wrapper (`RegSetValueExW`, `CreateProcessInternalW`) returns some
      way after, past the stub and whatever else it called. Its services
      are listed in `api_kernel.KERNEL_SERVICES`; the nearest such record
      on the thread that no earlier call of the same API took is its own.
      A record naming a registry value is taken only by an API naming the
      same one, and one of a process's or a thread's handle by one given it.

    Linux: filetracer hooks the syscall entry and shares its EventUID; it is
    held until the syscall of that EventUID and attached to it, and libmon's
    record takes the syscall by `api_kernel.LIBC_SERVICES`. Each record that
    names a file gets `Paths`, the names as linux_paths resolves them, and an
    open its mode: here alone every process's calls pass in the order they
    were made."""

    # Kernel-side records remembered per thread, for a wrapper to look back
    # through. CreateProcessInternalW issues its NtCreateUserProcess some
    # eighty services before it returns.
    RECENT = 128

    def __init__(self, pairer: "_SyscallPairer", linux: bool, stats: SplitStats):
        self.pairer = pairer
        self.linux = linux
        self.stats = stats
        self.recent: Dict[tuple, deque] = {}                    # thread -> kernel-side records
        self.entry: Dict[tuple, Tuple[Process, dict]] = {}      # Linux filetracer
        self.protecting: Dict[tuple, Tuple[Process, dict]] = {}     # Windows: _was_protected
        self.paths = Paths(keep_init_root=True)

    def _remember(self, rec: dict) -> None:
        key = (rec.get("PID"), rec.get("TID"))
        recent = self.recent.get(key)
        if recent is None:
            recent = self.recent[key] = deque(maxlen=self.RECENT)
        recent.append(rec)

    # -- Linux: which file a name is (linux_paths) --------------------------------

    @staticmethod
    def _readings(rec: dict) -> Tuple[Optional[str], dict, dict]:
        """(call, the syscall plugin's record of it, filetracer's); {} for a
        reading there is none of."""
        if rec.get("Plugin") == "filetracer":
            call = rec.get("Syscall")       # none when hooked at a VFS function, whose paths are the kernel's
            return call if isinstance(call, str) else None, {}, rec
        return rec.get("Method"), rec, next(
            (r for r in rec.get("Resolved") or () if r.get("Plugin") == "filetracer"), {})

    def _entered(self, rec: dict) -> None:
        call, args, kernel = self._readings(rec)
        if isinstance(call, str):
            files = self.paths.entered(rec.get("PID"), rec.get("TID"), call, args, kernel)
            if call in OPENS:
                files["open_flags"] = open_flags(call, args, kernel)
                if call == "openat2" and number(kernel.get("how_mode")) is not None:
                    files["open_mode"] = number(kernel["how_mode"])     # in the struct too
            if files:
                # On filetracer's record where there is one: an API's copy of
                # it (_kernel_view) has them too
                (kernel or rec)["Paths"] = files

    def _returned(self, rec: dict) -> None:
        call, args, kernel = self._readings(rec)
        if isinstance(call, str):
            self.paths.returned(rec.get("PID"), rec.get("TID"), call, args, number(args.get("Ret"), 64),
                                (kernel or rec).get("Paths") or {}, kernel)

    def _alone(self, entry: Tuple[Process, dict]) -> Tuple[Process, dict]:
        """A filetracer record with no syscall record to join."""
        self._entered(entry[1])
        self._returned(entry[1])
        return entry

    @staticmethod
    def _corrects(rec: dict, previous: dict) -> bool:
        """The second filetracer record of one call, for a name that was
        another by the time the kernel copied it: what the first one names is
        no file of the call, and is in the second as `name_at_call`."""
        return (rec.get("EventUID") == previous.get("EventUID") and rec.get("Syscall") == previous.get("Syscall")
                and ("name_at_call" in rec or "newpath_at_call" in rec))

    def _attach(self, rec: dict) -> None:
        """Give API record `rec` its kernel-side records, as `Kernel`."""
        api = rec.get("Method")
        wanted, stub = kernel_services(api, self.linux)
        recent = self.recent.get((rec.get("PID"), rec.get("TID"))) if wanted else None
        if not recent:
            return
        # One record, one call of a given API: what a second RegSetValueExW
        # finds already taken was the first one's. The mark goes on the
        # remembered dict, which was serialised when it was written.
        claim = None if stub else canonical(api)
        value_name = handle = None
        if claim is not None and not VALUE_SERVICES.isdisjoint(wanted):
            value_name = _api_value_name(rec)
        elif claim is not None and not self.linux:
            handle = _api_handle(rec)
        found: List[dict] = []
        for i in range(len(recent) - 1, -1, -1):
            kernel = recent[i]
            mine = _service_name(kernel) in wanted and (
                claim is None or claim not in kernel.get("_claims", ()))
            if mine and value_name is not None:
                named = _value_name(kernel)
                mine = named is None or named == value_name
            if mine and handle is not None:
                given = number(kernel.get("ProcessHandle", kernel.get("ThreadHandle")), 64)
                mine = given is None or given == handle
            if mine:
                found.append(kernel)
                if kernel.get("Plugin") == "syscall":
                    break       # the service itself, and everything folded into it
            elif stub or found:
                break
        if not found:
            return
        view: List[dict] = []
        for kernel in found:
            if claim is not None:
                kernel.setdefault("_claims", set()).add(claim)
            view.extend(_kernel_view(kernel))
        if view:
            rec["Kernel"] = view

    @staticmethod
    def _was_protected(kernel: dict, rec: dict) -> None:
        """procmon's record of a call that makes an image's data executable is
        of the call being made. What the memory was before is in the record of
        ntdll's stub, the next one of the thread: none follows a call that went
        past ntdll."""
        if rec.get("Plugin") != "apimon" or rec.get("Event") != "api_called" or rec.get("Method") != kernel.get("Method"):
            return
        for argument in rec.get("Arguments") or ():
            if isinstance(argument, str) and argument.startswith("OldProtection="):
                kernel["OldProtection"] = argument.partition("=")[2]

    def feed(self, proc: Process, rec: dict) -> Iterator[Tuple[Process, dict]]:
        plugin = rec.get("Plugin")
        key = (rec.get("PID"), rec.get("TID"))

        held = self.protecting.pop(key, None) if self.protecting else None
        if held is not None:
            self._was_protected(held[1], rec)
            yield held

        if plugin in ("apimon", "libmon"):
            if rec.get("Event") == "api_called":
                self._attach(rec)
            yield proc, rec
            return

        if self.linux:
            if plugin == "filetracer":
                previous = self.entry.pop(key, None)
                if previous is not None and not self._corrects(rec, previous[1]):
                    self._remember(previous[1])
                    yield self._alone(previous)
                self.entry[key] = (proc, rec)
                return
            if plugin == "syscall":
                previous = self.entry.pop(key, None)
                if previous is not None:
                    if previous[1].get("EventUID") == rec.get("EventUID"):
                        rec.setdefault("Resolved", []).append(previous[1])
                        self.stats.merged["filetracer"] += 1
                    else:
                        self._remember(previous[1])
                        yield self._alone(previous)
                self._entered(rec)
            elif plugin == "procmon":
                self.paths.procmon(rec)
                if rec.get("Method") == "do_execveat_common":
                    cwd = self.paths.cwd(rec.get("PID"), rec.get("TID"))
                    if cwd:
                        rec["Paths"] = {"cwd": cwd}     # of the command line's relative names
        elif plugin in ("filetracer", "regmon", "procmon"):
            stack = self.pairer.pending.get(key)
            # Not into a kernel-mode syscall that will be dropped: the
            # record would go with it (conhost's creation, 2026-11-10).
            if (stack and stack[-1][1].get("Method") == rec.get("Method")
                    and (self.pairer.keep_kernel or stack[-1][1].get("PreviousMode") != "Kernel")):
                stack[-1][1].setdefault("Resolved", []).append(rec)
                self.stats.merged[plugin] += 1
                return
            # No syscall to join (a trace without the syscall plugin, a
            # service entered from the kernel): a kernel-side record in its
            # own right.
            self._remember(rec)
            if rec.get("MemUse") == "IMAGE_DATA":
                self.protecting[key] = (proc, rec)
                return

        for p, r in self.pairer.feed(proc, rec):
            if r.get("Plugin") == "syscall":
                self._remember(r)
                if self.linux:
                    self._returned(r)
            yield p, r

    def flush(self) -> Iterator[Tuple[Process, dict]]:
        for entry in self.entry.values():
            yield self._alone(entry)
        self.entry.clear()
        yield from self.protecting.values()
        self.protecting.clear()
        yield from self.pairer.flush()


def _header(proc: Process, os_: TargetOs, parent: Optional[Process]) -> dict:
    windows = os_ == TargetOs.WINDOWS
    name = PureWindowsPath(proc.procname).name if windows else posixpath.basename(proc.procname)
    try:
        # For the program that splits it, as it was: quoted for cmd.exe, which it is by default, every `%`, `!`, `&` and `>`
        # had a `^` in the report that the process never had
        cmdline = (mslex.join(proc.args, for_cmd=False) if windows else shlex.join(proc.args)) if proc.args else ""
    except Exception:  # noqa: BLE001 - a name mslex will not quote is still a name
        cmdline = " ".join(proc.args)
    claimed, replaced = proc.claimed_command, proc.replaced_command
    return {
        "Plugin": "__process__",
        "Seqid": proc.seqid,
        # The tree's own parent (_parent_in), which a reused PID cannot confuse:
        # what the report's process tree links by (behaviour.ProcessTree).
        # `PPID` stays the one Windows shows, the parent its creator named.
        "ParentSeqid": parent.seqid if parent is not None else None,
        "PID": proc.pid,
        "PPID": proc.ppid,
        "ProcessName": name or proc.procname,
        "ModulePath": proc.procname,
        "SampleSince": proc.sample_since,
        # The path its creator gave, where the kernel ran another file
        "ClaimedPath": proc.claimed,
        "CommandLine": cmdline,
        # What its creator's memory said, the one it was created with and did
        # not run with, and whether nobody could read its own
        # (process_tree.Process.command)
        "ClaimedCommandLine": unescape_glib(claimed) if claimed is not None else None,
        "CreatedCommandLine": unescape_glib(replaced) if replaced is not None else None,
        "CommandLineUnread": proc.command_unread,
        "TimeStamp": proc.ts_from or 0.0,
        # How it ended, as procmon saw it: the report's process facts
        "ExitTimeStamp": proc.ts_to,
        # Only of a process that ended: an NtTerminateProcess that ended
        # nothing leaves a status too (a NULL handle ends the caller's other
        # threads; procmon repeats the record while procdump2 holds the call)
        "ExitCode": proc.exit_code if proc.ts_to is not None else None,
        "ExitCodeStr": proc.exit_code_str if proc.ts_to is not None else None,
        "KilledBy": proc.killed_by if proc.ts_to is not None else None,
    }


class _Writers:
    """`<out>/<seqid>.log`, header first, with at most MAX_OPEN_FILES open."""

    def __init__(self, out_dir: Path, os_: TargetOs, sample: Set[int]):
        self.out_dir = out_dir
        self.os_ = os_
        self.sample = sample
        self.open: "OrderedDict[int, object]" = OrderedDict()
        self.started: Set[int] = set()
        # Retain headroom for trace, aux logs, compression, and plugin fds.
        # RLIM_INFINITY is -1 on Linux; do not treat it as a tiny limit.
        nofile = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        self.max_open = (MAX_OPEN_FILES if nofile == resource.RLIM_INFINITY
                         else min(MAX_OPEN_FILES, max(1, nofile - 64)))

    def write(self, proc: Process, rec: Optional[dict]) -> None:
        """`rec` into the log of `proc`; None only starts the log."""
        f = self.open.get(proc.seqid)
        if f is None:
            # Evict before opening: even a transient extra fd can exceed
            # RLIMIT_NOFILE when other postprocessing files are in use.
            if len(self.open) >= self.max_open:
                self.open.popitem(last=False)[1].close()
            f = (self.out_dir / f"{proc.seqid}.log").open("ab")
            if proc.seqid not in self.started:
                self.started.add(proc.seqid)
                f.write(_compact(_header(proc, self.os_, _parent_in(self.sample, proc))) + b"\n")
            self.open[proc.seqid] = f
        else:
            self.open.move_to_end(proc.seqid)
        if rec is not None:
            f.write(_compact(rec) + b"\n")

    def close(self) -> None:
        for f in self.open.values():
            f.close()
        self.open.clear()


@dataclass
class SplitResult:
    tree: ProcessTree
    sample: Set[int]                # seqids of the injected processes and descendants
    files: Dict[int, Path]          # seqid -> its log
    stats: SplitStats
    aux_dir: Optional[Path] = None  # <plugin>.log of AUX_PLUGINS
    # The control transfers that made a process the sample's (follow_transfers)
    followed: List[dict] = field(default_factory=list)
    # Code that a sample process put into another that was the sample's already
    into_own: List[dict] = field(default_factory=list)
    # seqids of the injected processes the tree knew (sample_roots): what
    # the report calls the sample itself, its descendants aside
    roots: Set[int] = field(default_factory=set)
    # seqids of sandboxd's own launch (launch.launch_seqids), which are in
    # `sample` and not the sample; and those of them a sample process made
    # run its code (follow_transfers), which are the sample's after all
    launcher: Set[int] = field(default_factory=set)
    launcher_followed: Set[int] = field(default_factory=set)
    # Threads the sample started through a process handle the trace never
    # saw opened, and processes it created that no record names: (PID,
    # TimeStamp, call), transfers nobody could follow
    unresolved: List[Tuple[int, float, str]] = field(default_factory=list)
    # Bytes the sample wrote into a process outside it that nothing made
    # executable: (PID, TimeStamp, target PID, call), not followed
    remote_writes: List[Tuple[int, float, int, str]] = field(default_factory=list)
    # Windows: the drive letters of the guest's volumes, and its users
    volumes: Volumes = field(default_factory=Volumes)
    # Records the readers of pass 1 could not use, uses of files past what
    # they keep, and calls counted as made without their return (TracePrelude)
    unread: int = 0
    uses_past: int = 0
    calls_past: int = 0
    # Starts whose PID runs another program than the file (TracePrelude)
    misnamed: List[dict] = field(default_factory=list)

    @property
    def sample_pids(self) -> Set[int]:
        return {self.tree.processes[s].pid for s in self.sample}

    @property
    def taken_over(self) -> Dict[int, float]:
        """PID -> when it became the sample's, of the processes that ran
        before (Process.sample_since)."""
        out: Dict[int, float] = {}
        for p in (self.tree.processes[s] for s in self.sample):
            out[p.pid] = min(p.sample_since or 0.0, out.get(p.pid, float("inf")))
        return {pid: since for pid, since in out.items() if since}

    @property
    def shared_pids(self) -> Dict[int, List[Tuple[float, Optional[float], str]]]:
        """PID -> (start, since when it is the sample's or None, program) of
        each process that had it, in order: of the PIDs the guest gave out
        again whose processes are not all the sample's, for the readers whose
        records hold a PID and nothing better (modules._Module)."""
        wanted = self.sample_pids
        had: Dict[int, List[Tuple[float, Optional[float], str]]] = {}
        for p in self.tree.processes:
            if p.pid in wanted:
                since = (p.sample_since or 0.0) if p.seqid in self.sample else None
                had.setdefault(p.pid, []).append((p.ts_from or 0.0, since, on_disk(p.procname)))
        return {pid: sorted(ps, key=lambda p: p[0]) for pid, ps in had.items()
                if len(ps) > 1 and any(since != 0.0 for _, since, _ in ps)}


def split_by_process(analysis_dir: Path, out_dir: Path, os_: TargetOs,
                     scope: str = "sample", kernel_syscalls: bool = False,
                     launch: Optional[Tuple[Optional[str], Optional[str], Optional[str]]] = None,
                     after_prelude: Optional[Callable[[], None]] = None,
                     package: Optional[str] = None) -> SplitResult:
    """Write `<out_dir>/<seqid>.log` for every process in `scope` ("sample":
    the injected processes and their descendants, and the processes they
    made run code (follow_transfers); "all": every process). The sample is
    worked out either way; capa looks at nothing else. `package`: the
    Android application the injected `am start` asked for.

    `launch` is (shell, delay, sample name) of sandboxd's own launch
    (launch.launch_seqids), when its processes are not to count as the
    sample: they then make no control transfer of the sample's. None for a
    guest whose launch leaves no shell behind (GuestPaths.shell_stays)."""
    if scope not in ("sample", "all"):
        raise ValueError(f"scope must be 'sample' or 'all', not {scope!r}")
    trace = analysis_dir / TRACE_LOG
    out_dir.mkdir(parents=True, exist_ok=True)
    prelude = read_prelude(trace, os_, package=package)
    # The first pass forks workers (linescan), which a caller with threads
    # must not: this is where it may start one.
    if after_prelude is not None:
        after_prelude()
    stats = SplitStats()

    found, pending_roots = sample_roots(prelude)
    injected_unseen = set(pending_roots)
    sample = descendants(prelude.tree.processes[s] for s in found)
    if not prelude.injected:
        log.warning("%s has no successful inject record: no sample processes", trace)
    # The injected processes that are the launch's shell, by what DRAKVUF was
    # told to start. A sample started directly, as some were until 2026-12-30,
    # is not one, whatever it is called.
    shells = {s for s in found if launch and launch[0]
              and on_disk(prelude.injected_files.get(prelude.tree.processes[s].pid, "")) == on_disk(launch[0])}
    launcher = launch_seqids(
        ({"seqid": p.seqid, "parent_seqid": h["ParentSeqid"], "module_path": h["ModulePath"],
          "process_name": h["ProcessName"],
          # The launch's creator is sandboxd: its word is good where the process's own could not be read
          "command_line": h["CommandLine"] or h["CommandLineUnread"] and h["ClaimedCommandLine"] or ""}
         for p, h in ((p, _header(p, os_, _parent_in(sample, p)))
                      for p in (prelude.tree.processes[s] for s in sorted(sample)))),
        *launch, shells, {s for s in shells if prelude.scripts.get(prelude.tree.processes[s].pid, -1.0)
                          >= prelude.tree.processes[s].ts_from}) if shells else set()
    launch_processes = set(launcher)
    unresolved: List[Tuple[int, float, str]] = []
    remote_writes: List[Tuple[int, float, int, str]] = []
    # A process the sample made run code runs the sample's: the sample's too
    into_own: List[dict] = []
    followed = follow_transfers(prelude, sample, pending_roots, launcher, unresolved, remote_writes, into_own)

    attribute = _Attributor(prelude.tree, sample, pending_roots, stats)
    # An injected PID the tree did not know is a root from its first record
    attribute.injected, attribute.roots = injected_unseen, set(found)
    pairer = _SyscallPairer(prelude.has_sysret, nested=os_ == TargetOs.WINDOWS,
                            keep_kernel=kernel_syscalls, stats=stats)
    merger = _CallMerger(pairer, linux=os_ != TargetOs.WINDOWS, stats=stats)
    writers = _Writers(out_dir, os_, sample)
    # What procmon saw created, by the creation's EventUID
    created = {p.evtid_from: p for p in prelude.tree.processes if p.evtid_from}

    def name_child(rec: dict, uid: int) -> None:
        """Give a creation the program and the command line the child runs,
        where its record names none or others: everything that reads a creation
        (the summary, the timeline, the signatures) reads this record."""
        if rec.get("Plugin") != "procmon" or rec.get("Method") not in CREATIONS:
            return
        given = {key: rec.pop(key, None) for key in ("ChildPid", "ChildImagePathName", "ChildCommandLine")}
        child = created.get(uid)
        if child is None:
            return
        # process_tree.name_by_kernel
        if child.image and (rec["Method"] == "NtCreateProcessEx" or child.claimed is not None):
            rec["KernelImagePath"] = child.image
        if isinstance(given["ChildPid"], int) and given["ChildPid"] != rec.get("NewPid"):
            rec["ChildPid"] = given["ChildPid"]
        if not rec.get("ImagePathName") and isinstance(given["ChildImagePathName"], str):
            rec["ImagePathName"] = given["ChildImagePathName"]
        # Where nobody could read the child's own, the creator's stays: a
        # signature that matches on its word is worth more than none, and
        # `incomplete` says whose word it is (cape_analysis)
        if child.command is not None:
            rec["CommandLine"] = child.command
            # Read from the process itself: over what apimon read (behaviour)
            if child.command_given is not None or child.command_run is not None:
                rec["OwnCommandLine"] = True
        for key, command in (("ClaimedCommandLine", child.claimed_command), ("CreatedCommandLine", child.replaced_command)):
            if command is not None:
                rec[key] = command

    # The running programs of the whole guest: the sample's may all be elsewhere than in \Windows
    volumes = Volumes(p.procname for p in prelude.tree.processes) if os_ == TargetOs.WINDOWS else None

    now = 0.0       # of the last record that had a time

    def in_scope(proc: Process, rec: dict) -> bool:
        nonlocal now
        if scope == "all":
            return True
        if proc.seqid not in sample:
            return False
        if proc.sample_since is None:
            return True
        try:
            now = float(rec["TimeStamp"])
        except (KeyError, TypeError, ValueError):
            pass
        return now >= proc.sample_since

    # PIDs no instance of which is the sample's or may become it: their
    # records are counted and not decoded (_records). A PID the tree does not
    # know is decoded -- its first record makes its node, under a sample
    # parent maybe -- and so is every record when all processes are wanted.
    skip_pids = None
    if scope == "sample":
        skip_pids = frozenset(
            pid for pid, nodes in attribute.by_pid.items()
            if pid not in pending_roots and not any(p.seqid in sample for p in nodes)
            and (pid != 0 or not prelude.tree.creations) and pid not in prelude.tree.unconfirmed)

    try:
        aux_dir = out_dir.parent / "aux"
        for uid, _, rec in _windowed(_records(trace, stats, aux_dir, skip_pids), REORDER_WINDOW):
            proc = attribute(rec, uid)
            if proc is None:
                continue
            if not in_scope(proc, rec):
                stats.out_of_scope += 1
                if proc.sample_since is not None:
                    # Its own, but the process is the sample's now: listed
                    stats.before_takeover[proc.seqid] += 1
                    if stats.before_takeover[proc.seqid] == 1:
                        writers.write(proc, None)
                continue
            if rec.get("Plugin") == "procmon" and rec.get("Method") == START:
                writers.write(proc, None)       # what it says is in the header, and no call was made
                continue
            name_child(rec, uid)
            if volumes is not None and rec.get("Plugin") == "filetracer":
                volumes.feed(rec)
            for p, r in merger.feed(proc, rec):
                writers.write(p, r)
        for p, r in merger.flush():
            writers.write(p, r)
        stats.names_unresolved = merger.paths.unknown
    finally:
        writers.close()

    files = {s: out_dir / f"{s}.log" for s in sorted(writers.started)}
    stats.processes = len(files)
    return SplitResult(prelude.tree, sample, files, stats, aux_dir, followed, into_own, attribute.roots,
                       launcher, launch_processes - launcher, unresolved, remote_writes, volumes or Volumes(),
                       prelude.unread, prelude.uses_past, prelude.calls_past, prelude.misnamed)