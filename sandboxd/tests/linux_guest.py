"""A Linux guest for tests: it keeps what the kernel knows (each task's fs->pwd and descriptors) and writes the trace
DRAKVUF writes of it, so that a test can compare a report with the kernel's own answer.

The records are printed as these lines print them, not as an older fixture has them:
  filetracer  drakvuf/src/plugins/filetracer/linux.cpp, print_syscall_info (Syscall, ThreadName, FileName unless empty,
              Cwd unless empty, FileHandle unless 0, then the arguments by name, every one a string) and handle_syscall
              (which argument goes where; Cwd only for a non-empty relative name whose dirfd is AT_FDCWD, one for both
              ends of a rename)
  syscall     drakvuf/src/plugins/syscalls/linux.cpp, print_syscall (numbers in hex, strings as read)
  procmon     drakvuf/src/plugins/procmon/linux.cpp, print_info and map_to_str
`Guest(said=False)` is the engine from before 2026-12-24, which prints neither a descriptor's path (`dirfd_path`) nor an
exec's Cwd, and an exec's Environment as one string: the traces of those jobs are read again.
"""
from __future__ import annotations

import importlib
import json
import posixpath
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import (  # noqa: E402
    CapeConfigSection, PostprocessContext, PostprocessingConfig,
)

cape_analysis = importlib.import_module("sandboxd.postprocessing.plugins.cape_analysis")
COMMUNITY = ROOT / "sandboxd" / "data" / "cape-community"
AT_FDCWD = -100
O_WRONLY, O_CREAT, O_TRUNC, O_DIRECTORY = 0o1, 0o100, 0o1000, 0o200000
WRITE = O_WRONLY | O_CREAT | O_TRUNC
ENVS = [line for line in (ROOT / "sandboxd/data/procmon-envs.txt").read_text().splitlines() if line]
NR = {"read": 0, "write": 1, "open": 2, "close": 3, "stat": 4, "fcntl": 72, "chdir": 80, "fchdir": 81, "rename": 82,
      "mkdir": 83, "link": 86, "unlink": 87, "symlink": 88, "chmod": 90, "chown": 92, "chroot": 161, "splice": 275,
      "openat": 257, "mkdirat": 258, "mknodat": 259, "fchownat": 260, "unlinkat": 263, "renameat": 264, "linkat": 265,
      "symlinkat": 266, "fchmodat": 268, "renameat2": 316, "unshare": 272, "prctl": 157}


def environment(envp):
    """procmon's Environment of an exec before 2026-12-24: the value cut at a \\1 byte and its leading blanks and `=` gone,
    the first of a name kept, all joined with commas. Since then: the listed variables, each as it was given."""
    kept = {}
    for text in envp:
        key, sep, value = text.partition("=")
        value = value.lstrip("= ").split("\1")[0] if sep else ""
        if sep and key in ENVS:
            kept.setdefault(key, value)
    return ",".join(f"{k}={kept[k]}" for k in sorted(kept))


class Fs:
    """An fs_struct: shared by the tasks of a CLONE_FS clone."""

    def __init__(self, pwd):
        self.pwd = pwd


class Guest:
    def __init__(self, image="/home/u/s.elf", pid=100, cwd="/", env=None, said=True):
        self.said = said
        self.uid, self.pid, self.image = 0x10, pid, {pid: image}
        self.parent = {pid: 1}          # what every record prints as PPID: Falco's proc.p*, proc.a* follow it
        self.fs, self.files, self.comm = {pid: Fs(cwd)}, {pid: {}}, {pid: posixpath.basename(image)[:15]}
        self.links = {}                 # a symbolic link's path -> where it leads
        self.lines = []                 # bytes, one record each
        self.syscalls = True            # False: a trace without the syscall plugin
        self._raw({"Plugin": "inject", "TimeStamp": "1000.0", "Method": "ExecProc", "Status": "Success",
                   "ProcessName": "/usr/bin/sh", "InjectedPid": pid, "InjectedTid": pid})
        self._raw({"Plugin": "procmon", "PID": 1, "PPID": 0, "RunningProcess": "/usr/lib/systemd/systemd"})
        self._raw({"Plugin": "procmon", "PID": pid, "PPID": 1, "RunningProcess": "/usr/bin/dash"})
        self.execve(image, [image], env or [])

    # -- printing ---------------------------------------------------------------------------------------------------

    def _raw(self, record):
        # A byte that is no UTF-8, "\\udcff" here, goes out as it is: json-c does not look at it
        self.lines.append(json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogateescape"))

    def _record(self, plugin, on, method, tid=None, **extra):
        self._raw({"Plugin": plugin, "TimeStamp": f"{1000 + self.uid / 1000:.6f}", "PID": on, "PPID": self.parent.get(on, 1),
                   "TID": tid or on,
                   "UserId": 0, "ProcessName": self.image.get(on), "Method": method, "EventUID": hex(self.uid), **extra})

    def filetracer(self, call, on=None, name=None, cwd=None, handle=0, tid=None, **args):
        on = on or self.pid
        rec = {"Syscall": call, "ThreadName": self.comm[on]}
        if name:
            rec["FileName"] = name
        if cwd:
            rec["Cwd"] = cwd
        if handle:
            rec["FileHandle"] = handle
        rec.update((k, str(args[k])) for k in sorted(args) if args[k] is not None)
        self._record("filetracer", on, "do_syscall_64", tid, **rec)

    def syscall(self, call, ret=0, on=None, ft=None, tid=None, **args):
        """One system call: filetracer's record at the entry, the syscall plugin's under the same EventUID, the return."""
        on = on or self.pid
        self.uid += 1
        if ft is not None:
            self.filetracer(call, on, tid=tid, **ft)
        if not self.syscalls or call not in NR:
            return ret              # an x86-64 number past the table (332): the syscall plugin prints nothing
        shown = {k: hex(v & (0xFFFFFFFF if "fd" in k else 0xFFFFFFFFFFFFFFFF)) if isinstance(v, int) else v
                 for k, v in args.items()}
        self._record("syscall", on, call, tid, ThreadName=self.comm[on], Module="linux", vCPU=0, CR3="0x1c28000",
                     Syscall=NR[call], NArgs=len(args), Type="x64", **shown)
        self.uid += 1
        self._record("sysret", on, call, tid, Module="linux", vCPU=0, CR3="0x1c28000", Syscall=NR[call],
                     Ret=hex(ret & 0xFFFFFFFFFFFFFFFF), Info="")
        return ret

    # -- the kernel -------------------------------------------------------------------------------------------------

    def at(self, name, dirfd=AT_FDCWD, on=None):
        """The file the kernel takes `name` for."""
        on = on or self.pid
        start = self.fs[on].pwd if dirfd == AT_FDCWD else self.files[on][dirfd]
        path = posixpath.normpath(posixpath.join(start, name))
        for link, leads in self.links.items():
            if path == link or path.startswith(link + "/"):
                path = leads + path[len(link):]
        return path

    def _by_fd(self, on, **ends):
        """What filetracer prints of the descriptors names are relative to: `which`: (name, descriptor)."""
        return {f"{which}_path": self.files[on][fd] for which, (name, fd) in ends.items()
                if self.said and fd is not None and fd in self.files[on] and not (name or "").startswith("/")}

    def _from_cwd(self, on, *ends):
        """filetracer's Cwd for the (name, dirfd) of a call."""
        return self.fs[on].pwd if any(n and not n.startswith("/") and d == AT_FDCWD for n, d in ends) else None

    def execve(self, image, argv, envp, on=None):
        on = on or self.pid
        self.uid += 1
        env = [e for e in envp if e.partition("=")[0] in ENVS] if self.said else environment(envp)
        before = self.image.get(on)
        self.image[on], self.comm[on] = image, posixpath.basename(image)[:15]
        self._record("procmon", on, "do_execveat_common", ThreadName="sh", CommandLine=" ".join(argv), ImagePathName=image,
                     **({"Cwd": self.fs[on].pwd} if self.said else {}),
                     ouid=0, osuid=0, oeuid=0, suid=0, euid=0, **({"Environment": env} if env else {}), interp=image,
                     FileName=image, PGID=on)
        return before

    def clone(self, child, on=None, flags=(), record=True):
        on = on or self.pid
        self.fs[child] = self.fs[on] if "CLONE_FS" in flags else Fs(self.fs[on].pwd)
        self.files[child] = self.files[on] if "CLONE_FILES" in flags else dict(self.files[on])
        self.image[child], self.comm[child] = self.image[on], self.comm[on]
        self.parent[child] = on
        if record:
            self.clone_record(child, on, flags)

    def clone_record(self, child, on=None, flags=()):
        self.uid += 1
        self._record("procmon", on or self.pid, "kernel_clone", Flags=" | ".join(flags) or "(null)", Signal=17,
                     SignalStr="SIGCHLD", NewPid=child)

    def openat(self, name, flags=WRITE, dirfd=AT_FDCWD, on=None, call="openat", tid=None, failed=False):
        on = on or self.pid
        path = self.at(name, dirfd, on)
        fd = next(n for n in range(3, 99) if n not in self.files[on])
        if not failed:
            self.files[on][fd] = path
        cwd = self._from_cwd(on, (name, dirfd))
        ret = -13 if failed else fd
        if call == "open":
            self.syscall("open", ret, on, dict(name=name, cwd=cwd, flags=flags, mode=0o644), tid, pathname=name, flags=flags,
                         mode=0o644)
        else:
            self.syscall(call, ret, on, dict(name=name, cwd=cwd, dirfd=dirfd, flags=flags,
                                             **self._by_fd(on, dirfd=(name, dirfd))), tid, dirfd=dirfd,
                         pathname=name, flags=flags, mode=0o644)
        return fd

    def opendir(self, name, dirfd=AT_FDCWD, on=None, **how):
        return self.openat(name, O_DIRECTORY, dirfd, on, **how)

    def chdir(self, name, on=None, tid=None):
        on = on or self.pid
        cwd = self._from_cwd(on, (name, AT_FDCWD))
        self.syscall("chdir", 0, on, dict(name=name, cwd=cwd), tid, path=name)
        self.fs[on].pwd = self.at(name, on=on)

    def fchdir(self, fd, on=None):
        on = on or self.pid
        self.syscall("fchdir", 0, on, dict(name=self.files[on][fd], handle=fd), fd=fd)
        self.fs[on].pwd = self.files[on][fd]

    def by_fd(self, call, fd, on=None, **args):
        """write, close...: filetracer names the descriptor's file by the kernel's own path of it (f_path)."""
        on = on or self.pid
        self.syscall(call, args.get("count", 0), on, dict(name=self.files[on][fd], handle=fd, count=args.get("count")),
                     fd=fd, **args)
        if call == "close":
            del self.files[on][fd]

    def one(self, call, name, dirfd=None, on=None, ret=0, **more):
        """A call on one name: unlink, unlinkat, mkdir, chmod, stat..."""
        on = on or self.pid
        ft = dict(name=name, cwd=self._from_cwd(on, (name, AT_FDCWD if dirfd is None else dirfd)))
        if dirfd is None:
            self.syscall(call, ret, on, ft, pathname=name, **more)
        else:
            self.syscall(call, ret, on, dict(ft, dirfd=dirfd, **self._by_fd(on, dirfd=(name, dirfd))), dirfd=dirfd,
                         pathname=name, **more)

    def two(self, call, old, new, olddirfd=None, newdirfd=None, on=None, ret=0, **more):
        """rename, renameat2, link, linkat, symlink, symlinkat."""
        on = on or self.pid
        text = call.startswith("symlink")           # its first argument is no name to look up
        ends = [(new, AT_FDCWD if newdirfd is None else newdirfd)]
        if not text:
            ends.append((old, AT_FDCWD if olddirfd is None else olddirfd))
        ft = dict(name=old, cwd=self._from_cwd(on, *ends), newpath=new, olddirfd=None if text else olddirfd,
                  newdirfd=newdirfd, **self._by_fd(on, newdirfd=(new, newdirfd), **({} if text else {"olddirfd": (old, olddirfd)})))
        args = {} if olddirfd is None or text else {"olddirfd": olddirfd}
        args["target" if text else "oldpath"] = old
        if newdirfd is not None:
            args["newdirfd"] = newdirfd
        args["linkpath" if text else "newpath"] = new
        self.syscall(call, ret, on, ft, **args, **more)

    # -- the report -------------------------------------------------------------------------------------------------

    def write(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / "trace.log").open("wb") as f:
            for line in self.lines:
                f.write(line + b"\n")
        return directory

    def report(self, directory):
        """The whole of cape_analysis over the trace: behaviour, Summary, Falco, the signatures."""
        context = PostprocessContext(self.write(directory), PostprocessingConfig(), TargetOs.UBUNTU)
        results = cape_analysis.run_cape(context, CapeConfigSection(capa=False, community=COMMUNITY, compress_trace=False))
        assert results["statistics"]["signature_failures"] == []
        return results


def files_of(results, signature):
    """The files a matched signature names, or None when it did not match."""
    for found in results.get("signatures", []):
        if found["name"] == signature:
            return sorted({e[k] for e in found["data"] for k in ("file", "WriteFile", "DroppedFile", "device", "pinned", "executed")
                           if isinstance(e.get(k), str)})
    return None


def summary(results, kind):
    return results["behavior"]["summary"].get(kind) or []


def alerts(results):
    """{rule: [output]} of the Falco section."""
    out = {}
    for alert in results["falco"]["alerts"]:
        out.setdefault(alert["rule"], []).append(alert["output"])
    return out


def forget_signatures():
    """The loader's registry is process-wide (as the project's own fresh_loader fixture does)."""
    from sandboxd.postprocessing.plugins.cape_plugin import signatures as loader
    loader._loaded_from = None
    loader.list_plugins("signatures").clear()
    for name in [n for n in sys.modules if n.startswith("modules.signatures")]:
        del sys.modules[name]


@pytest.fixture(autouse=True)
def fresh_loader():
    """For a test module to import: the signatures' loader is as it was, after each test."""
    yield
    forget_signatures()
