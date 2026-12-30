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

From there it is looked up as the kernel does it (`_look_up`), through what
makes one file go by two names: the symbolic links the trace shows being made,
/proc's own (`/proc/<pid>/root`, `cwd`, `fd/N`), a chroot, and the mounts that
show a part of the tree in another place: a bind mount, and procfs mounted
anywhere. Until 2026-12-29 all of that stayed text, and `/proc/self/root/etc/
shadow` was a file no rule knew. A name that goes on below something unknown
(the working directory of a process nobody saw) is relative, as in 3.

Limits. A link or a mount that was there before the trace is not known, and a
name through one stays as it is. In another PID namespace `/proc/<n>` has
another number for a process. A mount inside a mount namespace is that
namespace's; one made outside is not seen in there. A tree that is open and
mounted nowhere (open_tree, fsmount) has no path: the kernel's own for a file
in it starts at that tree. More links or mounts than MAX_NAMES and MAX_MOUNTS
are not kept, and counted in `unknown`.
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, List, Optional, Tuple

from .forkmap import ForkMap
from .process_tree import cloned_pid

AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
O_ACCMODE, O_WRONLY, O_CREAT, O_TRUNC, O_CLOEXEC = 0o3, 0o1, 0o100, 0o1000, 0o2000000
AT_SYMLINK_NOFOLLOW, AT_SYMLINK_FOLLOW, O_EXCL, O_NOFOLLOW = 0x100, 0x400, 0o200, 0o400000
RESOLVE_IN_ROOT = 0x10
MS_REMOUNT, MS_BIND, MS_MOVE, MS_SHARED, MS_OWN = 0x20, 0x1000, 0x2000, 0x100000, 0xE0000   # private, slave, unbindable
MS_MGC_VAL = 0xC0ED0000
RENAME_EXCHANGE = 2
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
_UNMOUNTS = frozenset(("umount", "umount2"))
# The calls that give a descriptor of a mount
_TREES = frozenset(("fsopen", "fsmount", "open_tree", "open_tree_attr"))
# The calls that move a mount, or make one
MOUNT_CALLS = _MOUNTS | _UNMOUNTS | _TREES
_RENAMES = frozenset(("rename", "renameat", "renameat2"))
_LINKS = frozenset(("link", "linkat"))
_REMOVES = frozenset(("unlink", "unlinkat", "rmdir"))
# The calls that take a link at the end of a name for the file itself
_LINK_ITSELF = _RENAMES | _REMOVES | _UNMOUNTS | {
    "link", "lstat", "oldlstat", "lstat64", "readlink", "readlinkat", "mkdir", "mkdirat", "mknod", "mknodat", "lchown",
    "lchown32", "lgetxattr", "lsetxattr", "llistxattr", "lremovexattr"}
OPENS = frozenset(("open", "openat", "openat2", "creat"))
_DUPS = frozenset(("dup", "dup2", "dup3"))
_FCNTLS = frozenset(("fcntl", "fcntl64"))
# The calls after which a name may start elsewhere: a reader that leaves
# calls out must not leave these out
STATE_CALLS = OPENS | _DUPS | _FCNTLS | MOUNT_CALLS | _SYMLINKS | _RENAMES | _LINKS | _REMOVES | {
    "chdir", "fchdir", "chroot", "close", "unshare", "setns", "pivot_root"}

# What of /proc leads somewhere else, by the names of a path
_PROC_LINK = re.compile(r"proc/(self|thread-self|[0-9]{1,10})/(?:task/([0-9]{1,10})/)?(?:(root|cwd)|fd/([0-9]{1,10}))")
_UNREAD = " [rest unreadable by DRAKVUF]"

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


def _names(path: str) -> List[str]:
    """The names of a path, last first: what is still to be gone through."""
    return [name for name in reversed(path.split("/")) if name and name != "."]


def _read(value) -> Optional[str]:
    """A string argument, None for one the engine could not read."""
    return value if isinstance(value, str) and not value.startswith("0x") and not value.endswith(_UNREAD) else None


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


def _in_root(kernel: Optional[dict]) -> bool:
    return bool(((kernel and number(kernel.get("how_resolve"), 64)) or 0) & RESOLVE_IN_ROOT)


def _put_together(name: str, start: Optional[str], kernel: Optional[dict]) -> str:
    if _in_root(kernel):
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
    """fs_struct: the directory and the root of the tasks that share it, None
    where it is not known."""
    __slots__ = ("cwd", "root")

    def __init__(self, cwd: Optional[str] = None, root: Optional[str] = "") -> None:
        self.cwd = cwd
        self.root = root        # "" for the guest's own


class _Mounts:
    """A mount namespace, for what is in two places. `at`: {mount point:
    what is there}, one map for the namespaces a mount is passed on between:
    a new one shares the old one's until it says otherwise (MS_PRIVATE,
    MS_SLAVE), as unshare(1), systemd and the container tools do at once."""
    MAX_MOUNTS, MAX_DEPTH = 256, 64
    __slots__ = ("at",)

    def __init__(self, at: Dict[str, str]) -> None:
        self.at = at

    def put(self, point: str, there: Optional[str]) -> bool:
        """`there` is now at `point`, None for something that is nowhere
        else; whatever was mounted below is out of reach. False when it could
        not be kept."""
        at = self.at
        for known in [k for k in at if k == point or k.startswith(point + "/")]:
            del at[known]
        if there is None or there == point:
            return True
        if point.count("/") > self.MAX_DEPTH:
            return False
        kept = len(at) < self.MAX_MOUNTS
        if not kept:
            del at[next(iter(at))]      # the oldest
        at[point] = there
        return kept


class _Links:
    """The symbolic links the trace shows being made, by where they are: a
    tree of names, so that a directory takes those in it along when it is
    renamed. A link has its text under "/", which is no name."""
    MAX_NAMES, TEXT = 1 << 16, 64           # of a link's text, each so many characters count as a name
    __slots__ = ("top", "count")

    def __init__(self) -> None:
        self.top: dict = {}
        self.count = 0          # of names ever put here: nothing is counted off again

    def put(self, path: str, node: dict) -> bool:
        *above, name = path[1:].split("/")
        place = self.top
        self.count += 1 + len(node.get("/", "")) // self.TEXT
        for part in above:
            if part not in place:
                self.count += 1
                if self.count > self.MAX_NAMES:
                    return False
                place[part] = {}
            place = place[part]
        if self.count > self.MAX_NAMES:
            return False
        place[name] = node
        return True

    def take(self, path: str) -> Optional[dict]:
        *above, name = path[1:].split("/")
        place = self.top
        for part in above:
            place = place.get(part)
            if place is None:
                return None
        return place.pop(name, None)

    def along(self, names: List[str]) -> List[Optional[dict]]:
        """The tree's top and what is at each of `names`, one below the other."""
        out: List[Optional[dict]] = [self.top]
        for name in names:
            out.append(out[-1].get(name) if out[-1] else None)
        return out


class _Task:
    """A thread. `fds`: {descriptor: (path or None, closed at exec)}, one map
    for the tasks that share their descriptors."""
    __slots__ = ("fs", "fds", "mounts", "cloned", "execed")

    def __init__(self, fs: _Fs, fds: ForkMap, mounts: _Mounts, cloned: bool) -> None:
        self.fs = fs
        self.fds = fds
        self.mounts = mounts
        self.cloned = cloned        # its clone was seen: it began with what it was given
        self.execed = False


class Paths:
    # Links gone through for one name, as the kernel has it, and names more than it has itself: a short name
    # can lead through forty links of four thousand characters each
    MAX_LINKS, MAX_STEPS = 40, 1000

    def __init__(self, keep_init_root: bool = False) -> None:
        self.tasks: Dict[int, _Task] = {}
        self.unknown = 0            # names left relative
        self.links = _Links()
        self.mounts = _Mounts({})   # of the tasks nobody saw leave it
        # /proc/1/root/... stays as it is in what is no read: by that spelling
        # the signature linux_container_escape knows a way out of a container
        self.keep_init_root = keep_init_root

    def _task(self, pid, tid) -> _Task:
        task = self.tasks.get(tid)
        if task is None:
            main = self.tasks.get(pid)
            if main is None:
                main = self.tasks[pid] = _Task(_Fs(), ForkMap(), self.mounts, False)
            # A thread nobody saw made shares with its process, as
            # pthread_create has it
            task = main if tid == pid else _Task(main.fs, main.fds, main.mounts, False)
            self.tasks[tid] = task
        return task

    def cwd(self, pid, tid) -> Optional[str]:
        """The task's working directory, None when it is not known."""
        return self._task(pid, tid).fs.cwd

    @staticmethod
    def _of(task: _Task, fd: Optional[int]) -> Optional[str]:
        entry = task.fds.get(fd) if fd is not None and fd >= 0 else None
        return entry[0] if entry else None

    # -- looking a name up --------------------------------------------------------

    def place(self, pid, tid, path: str, last: bool = True) -> str:
        """The file at `path`, absolute, for that task."""
        return self._look_up(self._task(pid, tid), pid, path, last)

    def _look_up(self, task: _Task, pid, path: str, last: bool = True, keep_init: bool = False, onto: bool = False) -> str:
        """The file at `path`, which starts at the guest's root: as given
        when nothing known is in the way, relative when the way goes through
        something that is not. `last`: a link at the end is followed too.
        `onto`: the place itself is meant, not what is mounted there."""
        mounts = task.mounts.at
        if not (self.links.top or mounts or "/proc/" in path or "/dev/fd/" in path):
            return _normal(path)
        rest = _names(path)
        steps, links = len(rest) + self.MAX_STEPS, self.MAX_LINKS
        done: List[str] = []
        nodes: List[Optional[dict]] = [self.links.top]
        through: List[Tuple[int, List[str]]] = []       # mount points gone through: how deep they led, and where they are
        while rest:
            steps -= 1
            if steps < 0:
                return rest[0]
            name = rest.pop()
            if name == "..":
                if through and len(done) == through[-1][0]:
                    done = through.pop()[1]
                    nodes = self.links.along(done)
                if done:
                    done.pop()
                    nodes.pop()
                continue
            node = nodes[-1]
            node = node.get(name) if node else None
            done.append(name)
            nodes.append(node)
            leads = None                                # a path from the guest's root, "" for one nobody knows
            if rest or last:
                if node and "/" in node:
                    leads = node["/"]
                    if leads.startswith("/") and task.fs.root != "":
                        leads = "" if task.fs.root is None else task.fs.root + leads
                elif len(done) > 2 and done[0] in ("proc", "dev"):
                    leads = self._magic(task, pid, "/".join(done), bool(rest), keep_init)
            if leads is not None:
                links -= 1
                if links < 0:
                    break                               # ELOOP: there is no such file
                if not leads:
                    return "/".join(reversed(rest)) if rest else _normal(path)
                rest += _names(leads)
                if leads.startswith("/"):
                    done, nodes, through = [], [self.links.top], []
                else:                                   # from the directory the link is in
                    done.pop()
                    nodes.pop()
            elif mounts and len(done) <= _Mounts.MAX_DEPTH and (rest or not onto):
                there = mounts.get("/" + "/".join(done))
                if there is not None:
                    point, done = done, _names(there)[::-1]
                    nodes = self.links.along(done)
                    through.append((len(done), point))
        else:
            return "/" + "/".join(done)
        return _normal(path)

    def _magic(self, task: _Task, pid, path: str, goes_on: bool, keep_init: bool) -> Optional[str]:
        """Where a link of /proc's own leads, "" when that is not known; None
        for what is none, and for a descriptor, which is no file as far as is
        known, at the end of a name."""
        found = _PROC_LINK.fullmatch("proc/self/" + path[4:] if path.startswith("dev/fd/") else path)
        if found is None:
            return None
        process, thread, what, fd = found.groups()
        number_ = thread or process
        owner = task if number_ == "thread-self" else self.tasks.get(pid if number_ == "self" else int(number_))
        if what == "root":
            if process == "1" and keep_init:
                return None
            root = owner.fs.root if owner is not None else ""
            return None if root is None and not goes_on else "" if root is None else root or "/"
        leads = None if owner is None else owner.fs.cwd if what else self._of(owner, int(fd))
        return leads or ("" if goes_on else None)

    # -- a system call ------------------------------------------------------------

    def entered(self, pid, tid, call: str, args: dict, kernel: Optional[dict] = None) -> Dict[str, str]:
        """{"filename": ..., "newname": ...}: the files a call names, absolute
        where it is known what they are relative to; of a mount `cwd`, where a
        relative mount point starts, and `point`, what the mount point is once
        its links are followed. `args` is the syscall
        plugin's record, `kernel` filetracer's of the same call; one of them
        may be missing."""
        task = self._task(pid, tid)
        self._learn(task, call, kernel)
        kernel = kernel or {}
        out: Dict[str, str] = {}
        flags = number(args.get("flags", args.get("flag", kernel.get("flags"))), 64) or 0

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
                reads = False
                if call in OPENS:
                    flags = open_flags(call, args, kernel) or 0
                    last = not (flags & O_NOFOLLOW or flags & O_CREAT and flags & O_EXCL)
                    reads = not flags & (O_ACCMODE | O_CREAT | O_TRUNC)
                elif call == "linkat":
                    last = bool(flags & AT_SYMLINK_FOLLOW)
                else:       # (fchmodat and faccessat have no flags, whatever is in that register)
                    last = call not in _LINK_ITSELF and (not flags & AT_SYMLINK_NOFOLLOW or call in _NAMING)
                out["filename"] = self._file(task, pid, name, which, args, kernel, last, reads)
            elif call == "linkat" and self._empty_path(args, kernel, which):
                path = self._start(task, which, args, kernel)
                if path:
                    out["filename"] = path  # the descriptor is the file
            elif task.mounts.at and call not in _NAMING and _absolute(kernel.get("FileName")):
                # The kernel's own path of a descriptor, which goes by the mount it was opened through
                path = self._look_up(task, pid, kernel["FileName"])
                if path != kernel["FileName"]:
                    out["filename"] = path
        name = kernel.get("newpath")
        if not isinstance(name, str):
            name = next((args[k] for k in _NEW_NAME if isinstance(args.get(k), str)), "")
            name = name if _plausible(name) else ""
        if name:
            out["newname"] = self._file(task, pid, name, goes_by("newdirfd"), args, kernel, False, False)
        if call in _MOUNTS:
            start = self._start(task, goes_by("to_dfd"), args, kernel)
            if start:
                out["cwd"] = start      # of the mount point; as an exec's
            target = _read(args.get("to_path", args.get("target"))) or ("." if call == "move_mount" else "")
            point = self._from(task, pid, target, start, last=True, onto=True) if target else ""
            if point.startswith("/"):
                out["point"] = point
        return out

    def _start(self, task: _Task, which: str, args: dict, kernel: dict) -> Optional[str]:
        said = _said(kernel, which)
        if said is not None:
            return said
        fd = AT_FDCWD
        if which:
            fd = number(kernel.get(which, args.get(which)))
        return task.fs.cwd if fd == AT_FDCWD else self._of(task, fd)

    def _file(self, task: _Task, pid, name: str, which: str, args: dict, kernel: dict, last: bool, reads: bool) -> str:
        path = self._from(task, pid, name, self._start(task, which, args, kernel), kernel, last,
                          self.keep_init_root and not reads)
        self.unknown += not path.startswith("/")
        return path

    def _from(self, task: _Task, pid, name: str, start: Optional[str], kernel: Optional[dict] = None, last: bool = True,
              keep_init: bool = False, onto: bool = False) -> str:
        """The file `name` is, looked up from `start`."""
        if _in_root(kernel):
            path = _put_together(name, start, kernel)
        elif not name.startswith("/"):      # joined and no more: `..` is the parent of where a link leads
            path = f"{start}/{name}" if start else name
        elif task.fs.root is None:
            path = name.strip("/") or "."
        else:                               # above a root there is only itself
            path = task.fs.root + _normal(name) if task.fs.root else name
        return self._look_up(task, pid, path, last, keep_init, onto) if path.startswith("/") else path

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
        if call in _SYMLINKS or call in _RENAMES or call in _LINKS or call in _REMOVES:
            self._named(call, args, files, kernel)
            return
        if call in MOUNT_CALLS:
            self._mounted(task, pid, call, args, ret, files)
            return
        if call in OPENS:
            if ret is not None:
                flags = open_flags(call, args, kernel) or 0
                task.fds[ret] = (_absolute(files.get("filename")), bool(flags & O_CLOEXEC))
        elif call == "chdir":
            task.fs.cwd = _absolute(files.get("filename"))
        elif call == "chroot":
            root = _absolute(files.get("filename"))
            task.fs.root = "" if root == "/" else root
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
                task.fs = _Fs(task.fs.cwd, task.fs.root)
            if flags & CLONE_NEWNS:
                task.mounts = _Mounts(dict(task.mounts.at) if flags & CLONE_NEWUSER else task.mounts.at)
            if flags & CLONE_FILES:
                task.fds = task.fds.fork()
        elif call == "setns":
            if (number(args.get("nstype")) or CLONE_NEWNS) & CLONE_NEWNS:
                task.fs.cwd = None                  # the root of that namespace
                task.fs.root, task.mounts = "", _Mounts({})
        elif call == "pivot_root":
            for other in self.tasks.values():       # whoever was in the old root is in the new one
                other.fs.cwd = None
            task.mounts.at = {}

    def _named(self, call: str, args: dict, files: Dict[str, str], kernel: dict) -> None:
        """The links a call made, moved or removed."""
        old, new = _absolute(files.get("filename")), _absolute(files.get("newname"))
        if call in _SYMLINKS:
            if new and new != "/":
                text = kernel.get("FileName", args.get("target"))
                self.unknown += not self.links.put(new, {"/": _read(text) or ""})
            return
        if not self.links.top:
            return
        moved = self.links.take(old) if old and old != "/" and call not in _LINKS else None
        if call in _REMOVES or not new or new == "/":
            return
        if call in _LINKS:          # a link has two names then, unless it was followed
            node = self.links.along(_names(old)[::-1])[-1] if old else None
            moved = {"/": node["/"]} if node and "/" in node else None
        replaced = self.links.take(new)
        if moved is not None:
            self.unknown += not self.links.put(new, moved)
        if replaced is not None and old and (number(args.get("flags")) or 0) & RENAME_EXCHANGE and call == "renameat2":
            self.links.put(old, replaced)

    def _mounted(self, task: _Task, pid, call: str, args: dict, ret: Optional[int], files: Dict[str, str]) -> None:
        """What a call mounted, moved or took away. `files["cwd"]` is where a
        relative mount point starts (`entered`)."""
        if call in _TREES:
            if ret is not None:
                there = ("/proc" if args.get("fs_name") == "proc" else None) if call == "fsopen" else (
                    self._of(task, number(args.get("fs_fd"))) if call == "fsmount" else _absolute(files.get("filename")))
                task.fds[ret] = (there, False)
            return
        start, flags = files.get("cwd") if call in _MOUNTS else task.fs.cwd, 0
        target, there = _read(args.get("to_path", args.get("target", args.get("name")))), None
        if call == "mount":
            flags = number(args.get("mountflags"), 64) or 0
            if flags & 0xFFFF0000 == MS_MGC_VAL:    # an old mount(8)'s, in the bits of MS_SLAVE and MS_PRIVATE
                flags &= 0xFFFF
            source = _read(args.get("source"))
            if flags & MS_REMOUNT or flags & MS_SHARED and not flags & MS_BIND:
                return
            if flags & MS_OWN and not flags & MS_BIND:
                task.mounts.at = dict(task.mounts.at)
                return
            if flags & (MS_BIND | MS_MOVE):
                there = self._from(task, pid, source, task.fs.cwd) if source else ""
            elif args.get("filesystemtype") == "proc":
                there = "/proc"
        elif call == "move_mount":
            fd, source = number(args.get("from_dfd")), _read(args.get("from_path"))
            of = task.fs.cwd if fd == AT_FDCWD else self._of(task, fd)
            there = self._from(task, pid, source, of) if source else of
            target = target or "."
        point = self._from(task, pid, target, start, last=True, onto=True) if target else ""
        if not point.startswith("/") or point == "/" or there is not None and not there.startswith("/"):
            self.unknown += point != "/"        # what is there, or where, nobody knows
            return
        if flags & MS_MOVE and source:
            task.mounts.put(self._from(task, pid, source, task.fs.cwd, onto=True), None)
        self.unknown += not task.mounts.put(point, there)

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
            child = cloned_pid(rec)
            if child is not None:
                self._clone(self._task(pid, tid), child, str(rec.get("Flags") or ""))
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
        fs = parent.fs if "CLONE_FS" in flags else _Fs(parent.fs.cwd, parent.fs.root)
        fds = parent.fds if "CLONE_FILES" in flags else parent.fds.fork()
        mounts = parent.mounts
        if "CLONE_NEWNS" in flags:
            mounts = _Mounts(dict(mounts.at) if "CLONE_NEWUSER" in flags else mounts.at)
        task = _Task(fs, fds, mounts, True)
        if early is not None and early.fds is not fds:
            # The child's records came first: procmon prints a clone when it
            # returns in the parent, which a vfork child outruns. What the
            # child did since is newer than what it was given.
            fs.cwd = early.fs.cwd or fs.cwd
            if early.mounts is not self.mounts:
                task.mounts = early.mounts
            if early.execed:
                task.fds, task.execed = fds.fork(), True
                for fd, (_, cloexec) in task.fds.items():
                    if cloexec:
                        task.fds.pop(fd)
            for fd, entry in early.fds.items():
                task.fds[fd] = entry
        self.tasks[child] = task
