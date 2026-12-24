"""Which file a name in a Linux system call is: one rule, for every reader of a trace.

The kernel looks a relative name up from a directory: the calling task's
working directory (fs->pwd), or, in the *at calls, the one a descriptor leads
to. The records have the name as the program passed it. Where it starts is
taken from, in this order:

1. what the kernel said at that very call: filetracer's `Cwd` for a name
   relative to AT_FDCWD, and `dirfd_path` (`olddirfd_path`, `newdirfd_path`)
   for one relative to a descriptor. A filetracer from before 2026-12-24
   prints no path of a descriptor;
2. what was said before, followed through the calls that change it: an earlier
   `Cwd`, chdir and fchdir; the open that made the descriptor, dup and close;
   a clone, which shares both (CLONE_FS, CLONE_FILES) or copies them; unshare,
   setns, pivot_root and exec;
3. nothing else. The directory is then unknown and the name is left relative,
   which is how a reader tells: it is no path. `unknown` counts them. Never
   the PWD of an exec's environment: that is text the program chose.

`Paths` is for one trace, fed in the order of EventUID: `entered` with each
system call, for its files, `returned` with its result, `procmon` with
procmon's records. trace_split does it for the signatures and the Summary,
falco.events for the Falco rules.

Limits: a name is put together, not looked up. A symbolic link inside one
(`/tmp/link/x`, `/proc/self/cwd/x`) is not followed, and an absolute name is
taken from the guest's root after a chroot too. The kernel's own paths, `Cwd`
and a descriptor's, have neither problem.
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, Optional

from .forkmap import ForkMap

AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
O_WRONLY, O_CREAT, O_TRUNC, O_CLOEXEC = 0o1, 0o100, 0o1000, 0o2000000
RESOLVE_IN_ROOT = 0x10
F_DUPFD, F_DUPFD_CLOEXEC = 0, 1030
CLONE_FS, CLONE_FILES, CLONE_NEWNS, CLONE_NEWUSER = 0x200, 0x400, 0x20000, 0x10000000

# The arguments a call's names are in, as DRAKVUF's syscall tables call them
# (drakvuf/src/plugins/syscalls/linux.h). A symlink's `target` is not among
# them: it is the text of the link, not a name to look up.
_NAME = ("pathname", "filename", "path")
_NEW_NAME = ("newpath", "linkpath")
# The calls filetracer prints a name for. The FileName of the others is the
# path the kernel has of a descriptor, or a memfd's label.
_NAMING = frozenset((
    "open", "creat", "openat", "openat2", "stat", "lstat", "oldstat", "stat64", "lstat64", "access", "truncate",
    "unlink", "rmdir", "mkdir", "chmod", "readlink", "chdir", "unlinkat", "mkdirat", "fchmodat", "faccessat",
    "readlinkat", "rename", "link", "renameat", "renameat2", "linkat"))
_SYMLINKS = frozenset(("symlink", "symlinkat"))
_MOUNTS = frozenset(("mount", "move_mount"))
OPENS = frozenset(("open", "openat", "openat2", "creat"))
_DUPS = frozenset(("dup", "dup2", "dup3"))
_FCNTLS = frozenset(("fcntl", "fcntl64"))
# The calls after which a name may start elsewhere: a reader that leaves
# calls out must not leave these out
STATE_CALLS = OPENS | _DUPS | _FCNTLS | {"chdir", "fchdir", "close", "unshare", "setns", "pivot_root"}

_PATH_TEXT = re.compile(r"^[\w./+\-@~ ,:#%()\[\]{}!^&']+$")


def number(value, bits: int = 32) -> Optional[int]:
    """An argument as the signed number of `bits` it is: the syscall plugin
    prints hex, filetracer decimal."""
    if isinstance(value, str):
        try:
            value = int(value, 16) if value[:2].lower() == "0x" else int(value)
        except ValueError:
            return None
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def open_flags(call: str, args: dict, kernel: Optional[dict] = None) -> Optional[int]:
    """The O_* bits of an open, by the syscall plugin's record or filetracer's;
    None when neither says, and then it may have been a write. openat2 has
    them in a struct in the process's memory: filetracer's `how_flags`, where
    it could read that. Its `flags`, before 2026-12-24, was the struct's
    ADDRESS."""
    kernel = kernel or {}
    if call == "creat":
        return O_CREAT | O_WRONLY | O_TRUNC
    if call == "openat2":
        return number(kernel.get("how_flags"), 64)
    return number(args.get("flags", kernel.get("flags")), 64)


def _absolute(path) -> Optional[str]:
    return path if isinstance(path, str) and path.startswith("/") else None


def _normal(path: str) -> str:
    # normpath keeps a leading `//`, which POSIX lets mean something else
    return "/" + posixpath.normpath(path).lstrip("/")


def _plausible(name: str) -> bool:
    """`name` reads as a file name. The syscall plugin of DRAKVUF up to
    9722578 read an x64 call's fourth argument at rcx: renameat's and linkat's
    `newpath` was the instructions after the `syscall`, glibc's `cmp rax,
    -4096`: "H=". Asked of that plugin's reading only; filetracer's is right."""
    return not name.startswith("0x") and _PATH_TEXT.match(name) is not None


def _said(kernel: Optional[dict], which: str) -> Optional[str]:
    """Where a name starts by filetracer's record of its call. `which` is the
    descriptor argument it goes by, "" in a call that has none."""
    if not kernel:
        return None
    if which and number(kernel.get(which)) != AT_FDCWD:
        return _absolute(kernel.get(which + "_path"))
    return _absolute(kernel.get("Cwd"))


def _put_together(name: str, start: Optional[str], kernel: Optional[dict]) -> str:
    if ((kernel and number(kernel.get("how_resolve"), 64)) or 0) & RESOLVE_IN_ROOT:
        # openat2: the directory is the root, for an absolute name and for `..`
        inside = _normal("/" + name)
        return _normal(start + inside) if start else inside.lstrip("/") or "."
    if name.startswith("/"):
        return _normal(name)
    return _normal(posixpath.join(start, name)) if start else name


def named_by(kernel: dict) -> str:
    """The file a filetracer record says its call opened or wrote, or gave its
    name to, by that record alone: for a reader that does not follow the
    trace. Relative when the record does not say from where."""
    name, which = kernel.get("newpath"), "newdirfd"
    if not isinstance(name, str) or not name:
        name, which = kernel.get("FileName"), "dirfd"
        if not isinstance(name, str) or not name:
            return ""
        if kernel.get("Syscall") not in _NAMING:
            return name
    return _put_together(name, _said(kernel, which if which in kernel else ""), kernel)


class _Fs:
    """fs_struct: the directory of the tasks that share it."""
    __slots__ = ("cwd",)

    def __init__(self, cwd: Optional[str] = None) -> None:
        self.cwd = cwd


class _Task:
    """A thread. `fds`: {descriptor: (path or None, closed at exec)}, one map
    for the tasks that share their descriptors."""
    __slots__ = ("fs", "fds", "cloned", "execed")

    def __init__(self, fs: _Fs, fds: ForkMap, cloned: bool) -> None:
        self.fs = fs
        self.fds = fds
        self.cloned = cloned        # its clone was seen: it began with what it was given
        self.execed = False


class Paths:
    def __init__(self) -> None:
        self.tasks: Dict[int, _Task] = {}
        self.unknown = 0            # names left relative

    def _task(self, pid, tid) -> _Task:
        task = self.tasks.get(tid)
        if task is None:
            main = self.tasks.get(pid)
            if main is None:
                main = self.tasks[pid] = _Task(_Fs(), ForkMap(), False)
            # A thread nobody saw made shares with its process, as
            # pthread_create has it
            task = main if tid == pid else _Task(main.fs, main.fds, False)
            self.tasks[tid] = task
        return task

    def cwd(self, pid, tid) -> Optional[str]:
        """The task's working directory, None when it is not known."""
        return self._task(pid, tid).fs.cwd

    @staticmethod
    def _of(task: _Task, fd: Optional[int]) -> Optional[str]:
        entry = task.fds.get(fd) if fd is not None and fd >= 0 else None
        return entry[0] if entry else None

    # -- a system call ------------------------------------------------------------

    def entered(self, pid, tid, call: str, args: dict, kernel: Optional[dict] = None) -> Dict[str, str]:
        """{"filename": ..., "newname": ...}: the files a call names, absolute
        where it is known what they are relative to; of a mount `cwd`, where a
        relative mount point starts. `args` is the syscall
        plugin's record, `kernel` filetracer's of the same call; one of them
        may be missing."""
        task = self._task(pid, tid)
        self._learn(task, call, kernel)
        kernel = kernel or {}
        out: Dict[str, str] = {}

        def goes_by(*names: str) -> str:
            return next((n for n in names if n in args or n in kernel), "")

        if call not in _SYMLINKS:
            name = kernel.get("FileName") if call in _NAMING else None
            if not isinstance(name, str):
                name = next((args[k] for k in ("oldpath", *_NAME) if isinstance(args.get(k), str)), "")
                if name.startswith("0x"):
                    name = ""               # an address DRAKVUF could not read
            which = goes_by("olddirfd", "dirfd", "dfd")
            if name:
                out["filename"] = self._file(task, name, which, args, kernel)
            elif call == "linkat" and self._empty_path(args, kernel, which):
                path = self._start(task, which, args, kernel)
                if path:
                    out["filename"] = path  # the descriptor is the file
        name = kernel.get("newpath")
        if not isinstance(name, str):
            name = next((args[k] for k in _NEW_NAME if isinstance(args.get(k), str)), "")
            name = name if _plausible(name) else ""
        if name:
            out["newname"] = self._file(task, name, goes_by("newdirfd"), args, kernel)
        if call in _MOUNTS:
            start = self._start(task, goes_by("to_dfd"), args, kernel)
            if start:
                out["cwd"] = start      # of the mount point; as an exec's
        return out

    def _start(self, task: _Task, which: str, args: dict, kernel: dict) -> Optional[str]:
        said = _said(kernel, which)
        if said is not None:
            return said
        fd = AT_FDCWD
        if which:
            fd = number(kernel.get(which, args.get(which)))
        return task.fs.cwd if fd == AT_FDCWD else self._of(task, fd)

    def _file(self, task: _Task, name: str, which: str, args: dict, kernel: dict) -> str:
        path = _put_together(name, self._start(task, which, args, kernel), kernel)
        self.unknown += not path.startswith("/")
        return path

    @staticmethod
    def _empty_path(args: dict, kernel: dict, which: str) -> bool:
        if "flags" in args:
            return bool((number(args["flags"]) or 0) & AT_EMPTY_PATH)
        return which + "_path" in kernel

    @staticmethod
    def _learn(task: _Task, call: str, kernel: Optional[dict]) -> None:
        """What filetracer's record says of the state, whatever its call does."""
        if not kernel:
            return
        cwd = _absolute(kernel.get("Cwd"))
        if cwd:
            task.fs.cwd = cwd
        for which in ("dirfd", "olddirfd", "newdirfd"):
            path, fd = _absolute(kernel.get(which + "_path")), number(kernel.get(which))
            if path and fd is not None and fd >= 0:
                before = task.fds.get(fd)
                task.fds[fd] = (path, bool(before and before[1]))
        if call not in _NAMING and call not in _SYMLINKS:
            fd, path = number(kernel.get("FileHandle")), _absolute(kernel.get("FileName"))
            # Not over what an open said: before 2026-11-13 this was the path
            # inside its file system, /4321 for /proc/4321
            if path and fd is not None and fd >= 0 and task.fds.get(fd) is None:
                task.fds[fd] = (path, False)

    def returned(self, pid, tid, call: str, args: dict, ret: Optional[int], files: Dict[str, str],
                 kernel: Optional[dict] = None) -> None:
        """What a call changed, once it is through. `files` is what `entered`
        said of it; `ret` None, a result the trace does not have, counts as
        done, as everywhere in the report."""
        if call not in STATE_CALLS or (ret is not None and ret < 0):
            return
        task, kernel = self._task(pid, tid), kernel or {}
        if call in OPENS:
            if ret is not None:
                flags = open_flags(call, args, kernel) or 0
                task.fds[ret] = (_absolute(files.get("filename")), bool(flags & O_CLOEXEC))
        elif call == "chdir":
            task.fs.cwd = _absolute(files.get("filename"))
        elif call == "fchdir":
            task.fs.cwd = _absolute(kernel.get("FileName")) or self._of(task, number(args.get("fd")))
        elif call == "close":
            fd = number(args.get("fd", kernel.get("FileHandle")))
            if fd is not None and fd >= 0:
                if task.cloned:
                    task.fds.pop(fd)
                else:
                    task.fds[fd] = (None, False)    # not to come back with the parent's (_clone)
        elif call in _DUPS or call in _FCNTLS:
            self._duplicated(task, call, args, ret)
        elif call == "unshare":
            flags = number(args.get("flags"), 64) or 0
            if flags & (CLONE_FS | CLONE_NEWNS | CLONE_NEWUSER):
                task.fs = _Fs(task.fs.cwd)
            if flags & CLONE_FILES:
                task.fds = task.fds.fork()
        elif call == "setns":
            if (number(args.get("nstype")) or CLONE_NEWNS) & CLONE_NEWNS:
                task.fs.cwd = None                  # the root of that namespace
        elif call == "pivot_root":
            for other in self.tasks.values():       # whoever was in the old root is in the new one
                other.fs.cwd = None

    def _duplicated(self, task: _Task, call: str, args: dict, ret: Optional[int]) -> None:
        old, new, cloexec = number(args.get("oldfd", args.get("fd"))), ret, False
        if call in _FCNTLS:
            command = number(args.get("cmd"))
            if command not in (F_DUPFD, F_DUPFD_CLOEXEC):
                return
            cloexec = command == F_DUPFD_CLOEXEC
        elif call != "dup":
            cloexec = bool((number(args.get("flags")) or 0) & O_CLOEXEC)
            if new is None:
                new = number(args.get("newfd"))
        if new is not None and new >= 0 and new != old:
            task.fds[new] = (self._of(task, old), cloexec)

    # -- processes ----------------------------------------------------------------

    def procmon(self, rec: dict) -> None:
        method, pid, tid = rec.get("Method"), rec.get("PID"), rec.get("TID")
        if method == "kernel_clone":
            if isinstance(rec.get("NewPid"), int):
                self._clone(self._task(pid, tid), rec["NewPid"], str(rec.get("Flags") or ""))
        elif method == "do_execveat_common":
            task = self._task(pid, tid)
            task.fds, task.execed = task.fds.fork(), True
            for fd, (_, cloexec) in task.fds.items():
                if cloexec:
                    task.fds.pop(fd)
            task.fs.cwd = _absolute(rec.get("Cwd")) or task.fs.cwd
        elif method == "do_exit":
            self.tasks.pop(tid, None)

    def _clone(self, parent: _Task, child: int, flags: str) -> None:
        early = self.tasks.get(child)
        if early is not None and early.cloned:
            early = None                    # an earlier task of that number
        fs = parent.fs if "CLONE_FS" in flags else _Fs(parent.fs.cwd)
        fds = parent.fds if "CLONE_FILES" in flags else parent.fds.fork()
        task = _Task(fs, fds, True)
        if early is not None and early.fds is not fds:
            # The child's records came first: procmon prints a clone when it
            # returns in the parent, which a vfork child outruns. What the
            # child did since is newer than what it was given.
            fs.cwd = early.fs.cwd or fs.cwd
            if early.execed:
                task.fds, task.execed = fds.fork(), True
                for fd, (_, cloexec) in task.fds.items():
                    if cloexec:
                        task.fds.pop(fd)
            for fd, entry in early.fds.items():
                task.fds[fd] = entry
        self.tasks[child] = task
