import json
import logging
import pathlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

import mslex

from ..guests import TargetOs
from .drakvuf_records import unescape_glib

logger = logging.getLogger(__name__)


@dataclass
class Process:
    seqid: int
    pid: int
    ppid: int  # This PPID may not be real and may not be an active process
    ts_from: float
    ts_to: Optional[float]
    evtid_from: Optional[int]
    evtid_to: Optional[int]
    exit_code: Optional[int]
    exit_code_str: Optional[str]
    killed_by: Optional[int]
    procname: str
    args: List[str]
    # The file the kernel runs it from, as the process's own records name it
    # (`ProcessName`), of a process Windows procmon saw created
    image: Optional[str] = None
    # What its creator called it, where that is another file (`name_by_kernel`)
    claimed: Optional[str] = None
    # Windows: its command line, as the records have it (g_strescape'd). In its
    # creator's memory after the call, "" where nothing could be read there;
    # in the process's own as the kernel made it, and as it began to run. None:
    # no record says. `args` are of the last of the three that is known, and
    # none when an engine that reads the process's own could not
    # (`command_unread`): the creator puts what it likes where its own was.
    command_by_creator: Optional[str] = None
    command_given: Optional[str] = None
    command_run: Optional[str] = None
    command_unread: bool = False
    # When a sample process made this one, which ran before, run its code
    # (trace_split.follow_transfers): what it did until then is its own
    sample_since: Optional[float] = None
    # It was not made to run the sample's code but started for it: until its
    # exec it was the guest's, and nothing of the sample is missing there
    started_for_sample: bool = False
    # procmon has a record of it, so it would have one of its end. False: only
    # other plugins' records name it (trace_split._Attributor)
    by_procmon: bool = True
    # Linux: the program and the parent's number in the record of its first
    # thread's exit (_ended_for_this_exec)
    ended_as: Optional[Tuple[Optional[str], Optional[int]]] = field(default=None, repr=False, compare=False)
    parent: Optional["Process"] = None
    children: List["Process"] = field(default_factory=list)
    # Windows: the process whose own record of the creation this is, and its
    # other end. Nothing moves these. The parent is what the creator NAMED
    # (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, NtCreateProcessEx's ParentProcess)
    # and what every record of the child then carries as its PPID.
    creator: Optional["Process"] = field(default=None, repr=False, compare=False)
    created: List["Process"] = field(default_factory=list, repr=False, compare=False)

    @property
    def command(self) -> Optional[str]:
        """The command line it is known to have, in the form of the records."""
        if self.command_unread:
            return None
        return next((c for c in (self.command_run, self.command_given, self.command_by_creator) if c is not None), None)

    @property
    def claimed_command(self) -> Optional[str]:
        """What its creator's memory said, where that is not what the kernel had
        copied from there, or nobody can tell."""
        own = self.command_given if self.command_given is not None else self.command_run
        if not self.command_by_creator or own is None and not self.command_unread:
            return None
        return None if own is not None and _same_command(own, self.command_by_creator) else self.command_by_creator

    @property
    def replaced_command(self) -> Optional[str]:
        """What the kernel gave it, where it began to run with another or with
        one that could not be read."""
        if self.command_given is None:
            return None
        if self.command_run is None:
            return self.command_given if self.command_unread else None
        return None if _same_command(self.command_given, self.command_run) else self.command_given

    def created_by(self, creator: Optional["Process"]) -> None:
        if creator is not None and creator is not self:
            self.creator = creator
            creator.created.append(self)

    def __str__(self) -> str:
        return f"{pathlib.PureWindowsPath(self.procname).name}(pid={self.pid}, seq={self.seqid}) {self.args}"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "seqid": self.seqid,
            "pid": self.pid,
            "ppid": self.ppid,
            "procname": self.procname,
            "args": self.args,
            "ts_from": self.ts_from,
            "ts_to": self.ts_to,
            "evtid_from": self.evtid_from,
            "evtid_to": self.evtid_to,
            "exit_code": self.exit_code,
            "exit_code_str": self.exit_code_str,
            "killed_by": self.killed_by,
        }

    def change_parent(self, new_parent: "Process") -> None:
        # The one place an edge of the tree moves, so the one place a loop
        # could be made: add_process links a node that has no children yet.
        # A loop leaves every process in it, and under it, with no root --
        # job 4d8c1c25 (2026-11-03) uploaded a report whose 340 processes
        # were all unreachable that way.
        ancestor: Optional[Process] = new_parent
        while ancestor is not None:
            if ancestor is self:
                logger.warning(
                    f"Not moving {self} under {new_parent}, which is its own descendant"
                )
                return
            ancestor = ancestor.parent
        if self.parent is not None:
            self.parent.children.remove(self)
        new_parent.children.append(self)
        self.parent = new_parent
        # What tree_from_log compares the next line's PPID against: anything
        # else makes every later line for this process read as another rebind.
        self.ppid = new_parent.pid


def _same_command(one: str, other: str) -> bool:
    return one.strip() == other.strip()


class ProcessTree:
    def __init__(self):
        self.processes: List[Process] = []
        # PID -> the last of them with it
        self._latest: Dict[int, Process] = {}
        # (creator's PID, TID of the new process's first thread) -> the
        # Windows creations whose record does not say which process they made
        # (`unidentified_creation`)
        self.unidentified: Dict[Tuple[int, Optional[int]], List[Dict[str, Any]]] = {}
        # NewTid -> its key above
        self.unidentified_thread: Dict[int, Tuple[int, Optional[int]]] = {}
        # PID -> a process Windows procmon saw created, until its first record
        self.unnamed: Dict[int, Process] = {}
        # A thread that created processes, by TID -> {the creation's EventUID:
        # the process, None for one that failed or names none (Windows)}
        self.creations: Dict[Any, Dict[int, Optional[Process]]] = {}
        # PID -> the record of a clone that returned it while another process
        # had it (`parse_kernel_clone`)
        self.unconfirmed: Dict[int, Dict[str, Any]] = {}
        # procmon records no parser here could apply: left out, and said
        self.unread = 0

    def add_process(
        self,
        pid: int,
        ppid: int,
        evtid_from: Optional[int],
        ts_from: float,
        procname: str,
        parent: Optional[Process],
        args: Optional[List[str]] = None,
    ) -> Process:
        """
        Add a new process to tree, assign sequential id and return Process object
        """
        process = Process(
            seqid=len(self.processes),
            pid=pid,
            ppid=ppid,
            ts_from=ts_from,
            ts_to=None,
            evtid_from=evtid_from,
            evtid_to=None,
            procname=procname,
            parent=parent,
            args=args or [],
            exit_code=None,
            exit_code_str=None,
            killed_by=None,
        )
        existing_process = self.get_process(pid)
        if existing_process is not None and existing_process.ts_to is None:
            # Found another process with the same PID
            # Let's assume it's no longer active, it may happen in parse_running_process_entry
            existing_process.evtid_to = evtid_from - 1
            existing_process.ts_to = ts_from

        self.processes.append(process)
        self._latest[pid] = process
        if parent:
            parent.children.append(process)
        return process

    def not_yet_numbered(self, entry: Dict[str, Any], evtid: int) -> Optional[Process]:
        """The process that `entry`, a record with PID 0, is of. Its creator
        works in the new address space before the kernel gives the process a
        PID: the record has 0 there, the creator's thread, and the name and
        the parent of the child (all 45 of two Windows runs, 2026-12-29, 2 to
        112 ms before the creation's own record). So it is the one this thread
        created next, where that has the same parent and image; None else, as
        for a creation that then failed."""
        made = self.creations.get(entry.get("TID")) if evtid > 0 else None
        after = min((e for e in made if e > evtid), default=None) if made else None
        process = made[after] if after is not None else None
        image = entry.get("ProcessName")
        if process is None or not isinstance(image, str):
            return None
        parents = {process.ppid, process.creator.pid if process.creator is not None else None}
        same = process.procname == "Unnamed" or on_disk(image) in (on_disk(process.procname), on_disk(process.claimed or ""))
        soon = process.ts_from - float(entry.get("TimeStamp") or 0) <= CREATED_WITHIN
        return process if same and soon and entry.get("PPID") in parents else None

    def get_process(self, pid: int) -> Optional[Process]:
        """
        Get last seen active process with given PID.
        """
        return self._latest.get(pid)

    def __str__(self):
        def print_tree_rec(depth: int, root: Process) -> str:
            res = "\t" * depth + str(root) + "\n"
            res += "".join([print_tree_rec(depth + 1, c) for c in root.children])
            return res

        roots = [p for p in self.processes if p.parent is None]
        subtrees = [print_tree_rec(0, r) for r in roots]
        return "\n".join(subtrees)

    def as_dict(self) -> List[Dict[str, Any]]:
        def tree_as_dict(root) -> Dict[str, Any]:
            subtrees = [tree_as_dict(c) for c in root.children]
            return {
                **root.as_dict(),
                "children": subtrees,
            }

        roots = [p for p in self.processes if p.parent is None]
        root_subtrees = [tree_as_dict(r) for r in roots]
        return root_subtrees


def parse_running_process_entry(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    # We assume here that running processes are enumerated in order of creation
    # (created by appending new entries to the end of EPROCESS linked list)
    parent = pstree.get_process(entry["PPID"])
    pstree.add_process(
        pid=entry["PID"],
        ppid=entry["PPID"],
        ts_from=0.0,
        evtid_from=0,
        procname=entry["RunningProcess"],
        parent=parent,
    )


def split_commandline(cmdline: str) -> [str]:
    # Windows procmon g_strescape's it (win.cpp). Not Python's unicode_escape:
    # that one reads the octal of each UTF-8 byte as a character of its own
    # and has escapes g_strescape never writes.
    cmdline = unescape_glib(cmdline)
    try:
        return mslex.split(cmdline, check=False, like_cmd=False)
    except Exception:
        # If we fail to parse cmdline, wrap it into list, so we don't
        # lose any information.
        logger.info("Failed to convert commandline to args")
        return [cmdline]


def _kernels_pid(entry: Dict[str, Any]) -> Optional[int]:
    """The PID of the process a creation made, where the engine took it from
    the kernel and not from the handle its creator has."""
    pid = entry.get("ChildPid")
    return pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None


def unidentified_creation(pstree: ProcessTree, entry: Dict[str, Any]) -> bool:
    """Whether a successful creation names no new process: its own creator, PID
    0, or a process that is running under another parent. procmon looks NewPid
    up from the handle in the creator's memory after the call, where another
    thread of it can have put anything: a zero reads as the creator itself (30
    of 30 creations, 2026-12-24). Taken at its word, that record ended the
    creator's node and everything it did from then on was nobody's; with a
    handle of explorer.exe it would make that one the sample's. It is kept
    aside until the child's own records say who it is (`identified`), which
    is also what settles a PID used again whose end nobody saw.

    An engine that has the process from the kernel (`ChildPid`) leaves no
    question."""
    if _kernels_pid(entry) is not None:
        return False
    if entry["NewPid"] not in (0, entry["PID"]):
        there = pstree.get_process(entry["NewPid"])
        if there is None or there.ts_to is not None or there.ppid == entry["PID"]:
            return False
    tid = entry.get("NewTid")
    key = (entry["PID"], tid if tid not in (0, entry.get("TID")) else None)
    pstree.unidentified.setdefault(key, []).append(entry)
    if key[1] is not None:
        pstree.unidentified_thread[key[1]] = key
    return True


def identified(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    """Add the process of an unidentified creation when `entry` is a record of
    it: made by the thread the creation started (NewTid), in a process whose
    parent is the creator, or in a process nobody knows yet where the creator
    named another parent; where NewTid was wiped too, by a process of that
    parent that nothing else accounts for. What is wiped and given another
    parent stays here: nothing in the trace says which process it is."""
    pid, ppid = entry.get("PID"), entry.get("PPID")
    known = pstree.get_process(pid)
    running = known is not None and known.ts_to is None
    key = (ppid, entry.get("TID"))
    if key not in pstree.unidentified:
        # A running process is never taken for the new one by its thread
        # alone: a handle of explorer.exe's thread would name explorer.exe
        key = pstree.unidentified_thread.get(entry.get("TID")) if not running else None
        if key is None or key[0] == pid:
            key = (ppid, None)
        if key not in pstree.unidentified:
            return
    if pid == ppid or running and (key[1] is None or known.ppid == ppid):
        return
    created = pstree.unidentified[key].pop(0)
    if not pstree.unidentified[key]:
        del pstree.unidentified[key]
        pstree.unidentified_thread.pop(key[1], None)
    if running:         # the PID's former process, whose end was not seen
        known.ts_to, known.evtid_to = float(created["TimeStamp"]), int(created["EventUID"], 16) - 1
    METHOD_PARSERS[TargetOs.WINDOWS][created["Method"]](pstree, {**created, "NewPid": pid})


# What names the volume in a Windows path: `\\??\\` or `\\\\?\\`, a drive letter,
# a device
_VOLUME = re.compile(r"\A(?:\\\\?\?\??\\)?(?:[a-z]:|\\device\\harddiskvolume\d+)?(?=\\)")
_SYSTEM_ROOT = re.compile(r"\A\\systemroot(?=\\)")
# Where a 32-bit creator's System32 is, and its name for the 64-bit one
_WOW64 = re.compile(r"\A\\windows\\(?:syswow64|sysnative)(?=\\)")


def on_disk(path: str) -> str:
    """A Windows path without its volume, one spelling for every form in which
    the same file is named by CreateProcess and by the kernel."""
    path = _VOLUME.sub("", path.strip(' "').replace("/", "\\").lower())
    return _WOW64.sub(r"\\windows\\system32", _SYSTEM_ROOT.sub(r"\\windows", path))


def name_by_kernel(process: Process, entry: Dict[str, Any]) -> None:
    """What `entry`, the process's own record, says it is run from: the file
    the kernel mapped. A process made from a section (NtCreateProcessEx) is
    named by nothing else. The record of NtCreateUserProcess does name one,
    and its command line, but procmon reads both from the creator's memory
    after the kernel did: payload.exe was reported as svchost.exe, or with no
    name at all (2026-12-24). Where the two are not the same file the kernel's
    is the name and the creator's is kept as `claimed`."""
    image = entry.get("ProcessName")
    if not isinstance(image, str) or "\\" not in image:
        return
    process.image = image
    if process.procname == "Unnamed":
        process.procname = image
    elif on_disk(process.procname) != on_disk(image):
        process.claimed, process.procname = process.procname, image


# How long before the record of a creation its own work can be, in seconds
CREATED_WITHIN = 5.0


def _creation(pstree: ProcessTree, entry: Dict[str, Any], process: Optional[Process] = None) -> None:
    pstree.creations.setdefault(entry.get("TID"), {})[int(entry["EventUID"], 16)] = process


def parse_nt_create_user_process_entry(
    pstree: ProcessTree, entry: Dict[str, Any]
) -> None:
    # NtCreateUserProcess method is used to create processes from Vista+.
    _creation(pstree, entry)
    if int(entry["Status"], 16) != 0 or unidentified_creation(pstree, entry):
        # Ignore unsuccessful entries.
        return
    process_pid = _kernels_pid(entry) or entry["NewPid"]
    process_ppid = entry["PID"]
    evtid = int(entry["EventUID"], 16)
    parent = pstree.get_process(process_ppid)
    if parent is None:
        # Parent must be alive at the process creation time, but who knows what happened
        logger.warning(
            f"Parent process not found at the process creation time (PID: {process_pid}, PPID: {process_ppid})"
        )

    pstree.unnamed[process_pid] = pstree.add_process(
        pid=process_pid,
        ppid=process_ppid,
        ts_from=float(entry["TimeStamp"]),
        evtid_from=evtid,
        # A creator that wiped its own copy of the name has given one all the same
        procname=entry["ImagePathName"] or entry.get("ChildImagePathName") or "",
        parent=parent,
    )
    process = pstree.unnamed[process_pid]
    process.created_by(parent)
    _creation(pstree, entry, process)
    process.command_by_creator = entry["CommandLine"]
    if "ChildCommandLine" in entry:         # an engine that reads the new process
        process.command_given = _text(entry["ChildCommandLine"])
        process.command_unread = process.command_given is None
    _set_args(process)


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


# What the kernel starts a console host with, and what is there once the handle
# it is to use exists in the new process (seen 2026-12-25 at each of 11, Windows
# 10). g_strescape'd, as in the records.
_CONSOLE_HOST = r"\\\\\?\?\\\\[a-z]:\\\\windows\\\\system32\\\\conhost\.exe 0x"
_CONSOLE_GIVEN = re.compile(_CONSOLE_HOST + "ffffffff( -forcev1)?", re.IGNORECASE)
_CONSOLE_RUN = re.compile(_CONSOLE_HOST + "[0-9a-f]{1,8}( -forcev1)?", re.IGNORECASE)


def _console_handle(process: Process, run: Optional[str]) -> bool:
    """Whether `run` is the console host's own command line with its handle put
    in, which Windows does to every one. Both texts are matched whole, so there
    is no room in either for anything a creator might want to hide."""
    return bool(run is not None and process.command_given is not None
                and on_disk(process.image or process.procname) == "\\windows\\system32\\conhost.exe"
                and _CONSOLE_GIVEN.fullmatch(process.command_given.strip()) and _CONSOLE_RUN.fullmatch(run.strip()))


def _set_args(process: Process) -> None:
    process.args = split_commandline(process.command) if process.command else []


def parse_process_start_entry(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    """procmon's record of what a process has for a command line as it begins to
    run, `CommandLine` null where it could not be read; a later record then has
    it, if a later try could. For a process made suspended this is after all
    its creator did to it, and for one made from a section (NtCreateProcessEx)
    it is the only one there is. The last one that has it counts: there is
    another only where some other thread ran before the main one, for which the
    creator can have put a command line there that is not the program's."""
    process = pstree.get_process(entry["PID"])
    run = _text(entry.get("CommandLine"))
    if process is None or (run is None and process.command_run is not None):
        return
    # The text it was made with stays: it is in every trace of before, and
    # signatures know a console host by its 0xffffffff (lolbas.py)
    process.command_run = process.command_given if _console_handle(process, run) else run
    process.command_unread = process.command_run is None
    _set_args(process)


def parse_nt_create_process_ex_entry(
    pstree: ProcessTree, entry: Dict[str, Any]
) -> None:
    # NtCreateProcessEx method was used to create processes up to Windows XP.
    _creation(pstree, entry)
    if int(entry["Status"], 16) != 0 or unidentified_creation(pstree, entry):
        # Ignore unsuccessful entries.
        return
    process_pid = entry["NewPid"]
    process_ppid = entry["PID"]
    evtid = int(entry["EventUID"], 16)
    parent = pstree.get_process(process_ppid)
    if parent is None:
        # Parent must be alive at the process creation time, but who knows what happened
        logger.warning(
            f"Parent process not found at the process creation time (PID: {process_pid}, PPID: {process_ppid})"
        )
    pstree.unnamed[process_pid] = pstree.add_process(
        pid=process_pid,
        ppid=process_ppid,
        ts_from=float(entry["TimeStamp"]),
        evtid_from=evtid,
        procname="Unnamed",
        parent=parent,
    )
    pstree.unnamed[process_pid].created_by(parent)
    _creation(pstree, entry, pstree.unnamed[process_pid])


def parse_mm_clean_process_address_space_entry(
    pstree: ProcessTree, entry: Dict[str, Any]
) -> None:
    pid = entry["ExitPid"]
    evtid = int(entry["EventUID"], 16)
    p = pstree.get_process(pid)
    if p is None:
        logger.warning(f"Process not found at the process exit time (PID: {pid})")
        return
    p.ts_to = float(entry["TimeStamp"])
    p.evtid_to = evtid


def parse_mm_terminate_process(pstree: ProcessTree, entry: Dict[str, Any]):
    pid = entry["ExitPid"]
    killer_pid = None
    if pid == 0:
        # Terminate self
        pid = entry["PID"]
    else:
        killer_pid = entry["PID"]
    p = pstree.get_process(pid)
    if p is None:
        logger.warning(
            f"Process not found at the process termination request (PID: {pid})"
        )
        return
    if killer_pid is not None:
        killer = pstree.get_process(killer_pid)
        if killer is None:
            # Upstream warned and then dereferenced `killer` anyway: one
            # NtTerminateProcess from a PID procmon never saw took the whole
            # process tree, and every plugin behind it, with it.
            logger.warning(
                f"Process not found at the NtTerminateProcess call time (PID: {killer_pid})"
            )
        else:
            p.killed_by = killer.seqid
    p.exit_code = int(entry["ExitStatus"], 16)
    p.exit_code_str = entry["ExitStatusStr"]


def parse_unknown_process_entry(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    process_pid = entry.get("PID")
    process_ppid = entry.get("PPID")
    parent = pstree.get_process(process_ppid)
    if parent is None:
        logger.warning(
            f"Parent process not found at the process creation time (PID: {process_pid}, PPID: {process_ppid})"
        )

    pstree.add_process(
        pid=process_pid,
        ppid=process_ppid,
        ts_from=0.0,
        evtid_from=0,
        procname=entry.get("ProcessName"),
        parent=parent,
    )

# --- Linux (procmon's linux.cpp; Ubuntu and Android alike) --------------------
#
# Windows procmon reports a process once, named, at NtCreateUserProcess. Linux
# reports it twice -- `kernel_clone` (a return hook, so NewPid is known, but
# the image is not) and `do_execveat_common` (image and argv) -- and under
# vfork NOT in that order: the parent is suspended until the child execs, so
# the child's execve is logged before the parent's clone returns
# (samples/procmon-linux.log, PID 2002). Each parser therefore tolerates the
# other having gone first: execve renames an existing live node instead of
# adding a second one, and clone leaves a node that execve already made.
#
# Both hooks are on kernel functions, not syscalls, so a thread is a clone
# too, with NewPid its TID, and a thread's exit is a do_exit. This is a tree
# of processes: CLONE_THREAD clones and do_exit lines with TID != PID are
# dropped. `killed_by` is never set on this side -- do_exit carries no killer;
# `send_signal` (TargetPID, SignalStr) is where one would come from.


def split_linux_commandline(cmdline: str) -> List[str]:
    # argv joined with single spaces and no quoting -- so this is the exact
    # inverse, short of an argument that itself held a space, which nothing
    # can recover. Not shlex: a lone quote is ordinary in an argument and a
    # parse error there. And nothing left to unescape: Linux procmon prints it
    # with fmt::Estr alone (linux.cpp), one JSON escape, which json.loads has
    # undone. A second one raised on `C:\Users`, `\N` or `PS1='\u@\h'`, and
    # with it went the whole report (2026-12-24).
    return cmdline.split(" ") if cmdline else []


# How long after its first thread's exit an exec by another thread of the
# process is that process going on, whatever else the two records say. The
# exit is a step of the exec itself: 1.8 to 4.3 ms lay between them on clones
# (2026-12-27)
EXEC_ENDS_FIRST_THREAD_WITHIN = 0.25


def _ended_for_this_exec(process: "Process", entry: Dict[str, Any]) -> bool:
    """Whether the exec `entry`, by a thread that is not its process's first,
    is of `process`, whose first thread's exit was read as its end.

    Within a moment of that exit it is. Later it is where the first thread
    left by itself and the others ran on (pthread_exit in main), and there
    the exec still names the program and the parent the exit did, or init
    where the parent ended in between. A number given out again is mostly
    another program's or another parent's; one that is neither is taken for
    the process that ended (sample-scope.md section 8). By the moment alone,
    until the third review of 2026-12-27, a sample whose main() had left
    was out of its own report from its next exec on."""
    try:
        since = float(entry["TimeStamp"]) - float(process.ts_to)
    except (KeyError, TypeError, ValueError):
        return False
    if since < 0:
        return False
    if since <= EXEC_ENDS_FIRST_THREAD_WITHIN:
        return True
    program, parent = process.ended_as or (None, None)
    return program is not None and entry.get("ProcessName") == program and entry.get("PPID") in (parent, 1)


def parse_do_execveat_common(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    process_pid = entry["PID"]
    process_ppid = entry["PPID"]
    # FileName is bprm->filename, the path execve was given -- for a script,
    # the script. ImagePathName, and the ProcessName every later line for this
    # PID carries, is the interpreter. DRAKVUF leaves FileName out where it
    # could not read it.
    procname = entry.get("FileName") or entry["ImagePathName"]
    args = split_linux_commandline(entry["CommandLine"])

    process = pstree.get_process(process_pid)
    if process is not None and process.ts_to is not None and "CallerTID" in entry and _ended_for_this_exec(process, entry):
        # A thread other than the first exec'd (procmon, since 2026-12-27). The
        # kernel ends the others for it, the first among them, and it goes on
        # under the process's number: that do_exit of the first thread was
        # read as the end of the process. The same process, still running.
        # Not every exec after such an end is (_ended_for_this_exec): a
        # number is given out again, and a child of cron's that ended came
        # back as the shell a vfork child of the sample's exec'd, whose own
        # clone is printed after its exec
        process.ts_to = process.evtid_to = process.exit_code = process.exit_code_str = None
    if process is not None and process.ts_to is None:
        # The node kernel_clone made, or a process exec'ing a second time:
        # the same process with a new image, from the same start.
        process.procname = procname
        process.args = args
        return

    evtid = int(entry["EventUID"], 16)
    parent = pstree.get_process(process_ppid)
    if parent is None:
        # Parent must be alive at the process creation time, but who knows what happened
        logger.warning(
            f"Parent process not found at the process creation time (PID: {process_pid}, PPID: {process_ppid})"
        )
    pstree.add_process(
        pid=process_pid,
        ppid=process_ppid,
        ts_from=float(entry["TimeStamp"]),
        evtid_from=evtid,
        procname=procname,
        parent=parent,
        args=args,
    )


# The largest PID Linux gives out (PID_MAX_LIMIT)
_PID_MAX = 1 << 22


def cloned_pid(entry: Dict[str, Any]) -> Optional[int]:
    """The number a clone returned; None for one that made nobody. procmon
    prints the register, so an error is a number near 2^64."""
    pid = entry.get("NewPid")
    return pid if isinstance(pid, int) and not isinstance(pid, bool) and 0 < pid <= _PID_MAX else None


def parse_kernel_clone(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    """A new process. The number is the one the caller's PID namespace has for
    it: a sample in one of its own chooses it (clone3's set_tid), and one that
    is a running daemon's outside ended the daemon here and made all it did
    from then on the sample's (until 2026-12-29). So where a process of that
    number runs, under another parent, the clone waits for a record of its
    child: that has the guest's own number for it, and its parent. In the
    trace of such a sample it never comes; its child is known by its own
    records, under the number it has."""
    if "CLONE_THREAD" in entry.get("Flags", ""):
        return
    if not isinstance(entry["NewPid"], int):
        raise TypeError("a clone's record without a number")    # counted (ProcessTree.unread)
    process_pid = cloned_pid(entry)
    if process_pid is None:
        return
    process = pstree.get_process(process_pid)
    if process is not None and process.ts_to is None:
        # vfork: the child's execve was logged first and made the node.
        if process.ppid != entry["PID"]:
            pstree.unconfirmed[process_pid] = entry
        return
    _add_clone(pstree, entry)


def confirmed(pstree: ProcessTree, entry: Dict[str, Any]) -> Optional[Process]:
    """The process of a clone that waited, when `entry` is a record of it: the
    one that had the number before has ended, and nobody saw it."""
    pid = entry.get("PID")
    clone = pstree.unconfirmed.get(pid)
    if clone is None:
        return None
    if entry.get("PPID") != clone.get("PPID" if "CLONE_PARENT" in clone.get("Flags", "") else "PID"):
        return None
    del pstree.unconfirmed[pid]
    return _add_clone(pstree, clone)


def _add_clone(pstree: ProcessTree, entry: Dict[str, Any]) -> Process:
    process_pid = entry["NewPid"]
    process_ppid = entry["PID"]
    evtid = int(entry["EventUID"], 16)
    parent = pstree.get_process(process_ppid)
    if parent is None:
        # Parent must be alive at the process creation time, but who knows what happened
        logger.warning(
            f"Parent process not found at the process creation time (PID: {process_pid}, PPID: {process_ppid})"
        )
    return pstree.add_process(
        pid=process_pid,
        ppid=process_ppid,
        ts_from=float(entry["TimeStamp"]),
        evtid_from=evtid,
        # A fork runs its parent's program, under its parent's command line,
        # until it execs: a daemon's second fork and a bot's workers never do.
        procname=parent.procname if parent is not None else "Unnamed",
        parent=parent,
        args=list(parent.args) if parent is not None and parent.args else None,
    )


def parse_do_exit(pstree: ProcessTree, entry: Dict[str, Any]) -> None:
    pid = entry["PID"]
    if entry.get("TID", pid) != pid:
        # A thread of the process exiting, not the process. (The leader
        # leaving by pthread_exit while the group lives on is the one case
        # this misreads, and it is rare enough to accept.)
        return
    p = pstree.get_process(pid)
    if p is None:
        logger.warning(f"Process not found at the process exit time (PID: {pid})")
        return
    # Linux has no MmCleanProcessAddressSpace; this is where the process ends.
    # It ran until now: a clone that returned its number did not mean this one
    pstree.unconfirmed.pop(pid, None)
    p.ts_to = float(entry["TimeStamp"])
    p.evtid_to = int(entry["EventUID"], 16)
    p.ended_as = entry.get("ProcessName"), entry.get("PPID")
    # An integer (fmt::Nval), where Windows' ExitStatus is a hex string.
    p.exit_code = int(entry["ExitStatus"])
    p.exit_code_str = entry["ExitStatusStr"]


# Which procmon Method builds what, per guest OS. Per-OS table rather than a
# branch in the loop: Android and Ubuntu are one row each pointing at one
# table, and a guest this does not know fails on the lookup instead of
# returning an empty tree.
_WINDOWS_METHOD_PARSERS: Dict[str, Callable[[ProcessTree, Dict[str, Any]], None]] = {
    # Process has been created after the analysis started.
    "NtCreateUserProcess": parse_nt_create_user_process_entry,
    "NtCreateProcessEx": parse_nt_create_process_ex_entry,
    # ... and begins to run.
    "ProcessStart": parse_process_start_entry,
    # Process has been terminated.
    "MmCleanProcessAddressSpace": parse_mm_clean_process_address_space_entry,
    "NtTerminateProcess": parse_mm_terminate_process,
}

_LINUX_METHOD_PARSERS: Dict[str, Callable[[ProcessTree, Dict[str, Any]], None]] = {
    "kernel_clone": parse_kernel_clone,
    "do_execveat_common": parse_do_execveat_common,
    "do_exit": parse_do_exit,
}

METHOD_PARSERS: Dict[TargetOs, Dict[str, Callable[[ProcessTree, Dict[str, Any]], None]]] = {
    TargetOs.WINDOWS: _WINDOWS_METHOD_PARSERS,
    TargetOs.UBUNTU: _LINUX_METHOD_PARSERS,
    TargetOs.ANDROID: _LINUX_METHOD_PARSERS,
}

# Whether a line naming another PPID for a live process moves it under that
# parent. On Windows a process's PPID does not change by itself: one that is
# not its creator's is the parent the creator named -- AppInfo the program that
# asked for an elevated one, a sample whatever hides its payload. The tree shows
# it, and `Process.creator` keeps who made it. On Linux it changes when the parent exits and init (or
# a subreaper) adopts the orphan -- the fork-and-exit every daemonizing bot and
# miner starts with -- or for a CLONE_PARENT child. There the tree keeps the
# process under the one kernel_clone saw create it, so the sample's daemon
# stays in the sample (job of 2026-11-11: the Mirai-family bot's PID 2033
# moved under systemd, and nothing it did was analysed).
REBIND_ON_PPID_CHANGE: Dict[TargetOs, bool] = {
    TargetOs.WINDOWS: True,
    TargetOs.UBUNTU: False,
    TargetOs.ANDROID: False,
}


def tree_from_log(file: TextIO, os_: TargetOs) -> ProcessTree:
    parsers = METHOD_PARSERS[os_]
    rebind = REBIND_ON_PPID_CHANGE[os_]
    pstree = ProcessTree()
    prev_line = None
    for line in file:
        try:
            if line == prev_line:
                # There is still some unfixed bug in drakvuf, that duplicates some entries.
                # Just ignore the duplicate.
                continue
            prev_line = line

            entry = json.loads(line)
            if "RunningProcess" in entry:
                # Process has been created before the analysis started.
                parse_running_process_entry(pstree, entry)
            elif "Method" in entry:
                if pstree.unidentified:
                    identified(pstree, entry)
                if pstree.unconfirmed:
                    confirmed(pstree, entry)
                created = pstree.unnamed.pop(entry.get("PID"), None)
                if created is not None:
                    name_by_kernel(created, entry)
                parser = parsers.get(entry["Method"])
                # A start is the process's own record like any other: whose
                # child it is is read from it first
                if parser is not None and parser is not parse_process_start_entry:
                    parser(pstree, entry)
                elif "PID" in entry and "PPID" in entry:
                    pid = entry["PID"]
                    ppid = entry["PPID"]
                    process = pstree.get_process(pid)
                    if process is None:
                        logger.warning(
                            f"Found log for process not yet in process tree: {entry}"
                        )
                        parse_unknown_process_entry(pstree, entry)
                    elif rebind and process.ts_to is None and process.ppid != ppid:
                        # Found elevated process: rebind to another parent
                        # (Windows only, REBIND_ON_PPID_CHANGE). change_parent
                        # refuses a move under a descendant: on Linux, before
                        # that table, every CPU's idle task is PID 0 and
                        # swapper/1 and up have PPID 1, so a signal sent from
                        # an idle CPU's interrupt read as swapper/0 moving
                        # under systemd.
                        new_parent = pstree.get_process(ppid)
                        if new_parent is not None:
                            process.change_parent(new_parent)
                    if parser is not None:
                        parser(pstree, entry)
        except json.JSONDecodeError as e:
            logger.warning(f"Line cannot be parsed as JSON\n{e}")
            continue
        except MemoryError:
            raise       # the child's limit, which postprocess.py answers
        except Exception:
            # One record is one record. Re-raised, it took the tree with it,
            # and every module behind the tree. What the record holds is the
            # guest's, so only the first is logged with its traceback.
            if not pstree.unread:
                logger.exception(f"procmon record not applied to the process tree: {line[:500]}")
            pstree.unread += 1
    return pstree
