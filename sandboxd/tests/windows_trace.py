"""A Windows trace.log as this fork of DRAKVUF prints it, for the scope tests.

Read off the printers, and compared with the one recorded Windows trace of the checkout (samples/trace-windows.log):
* every record's PID and PPID are the attached process's own, the PPID being EPROCESS.InheritedFromUniqueProcessId
  (jsonfmt.h get_common_data, win-processes.c win_get_process_ppid): the parent the CREATOR named, not the creator;
* ProcessName is the kernel's name of the image, `\\Device\\HarddiskVolume2\\...`;
* ImagePathName and CommandLine of NtCreateUserProcess are the creator's own strings, the command line g_strescape'd;
* the console host Windows itself starts has kernel handles (0xffffffff8...) and `\\??\\C:\\...\\conhost.exe 0xffffffff -ForceV1`;
* the inject record has the file `-e` named, and no arguments (win_utils.c print_win_injection_info).
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import sandboxd

ROOT = Path(sandboxd.__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sandboxd.guests import PATHS, TargetOs  # noqa: E402
from sandboxd.postprocessing.plugins.plugin_base import (  # noqa: E402
    CapeConfigSection, PostprocessContext, PostprocessingConfig,
)

cape_analysis = importlib.import_module("sandboxd.postprocessing.plugins.cape_analysis")

SHELL = PATHS[TargetOs.WINDOWS].shell
PING = "C:\\Windows\\System32\\PING.EXE"
CONHOST = "\\??\\C:\\Windows\\system32\\conhost.exe"
EXPLORER = "C:\\Windows\\explorer.exe"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"
SERVICES = "C:\\Windows\\System32\\services.exe"
DESKTOP = "C:\\Users\\user\\Desktop"
TEMP = "C:\\Users\\user\\AppData\\Local\\Temp"
WAIT = "-n 5 127.0.0.1"

USER_EXPLORER, APPINFO, SERVICES_PID, CMD, HOST, WAITING, HANDOFF, SAMPLE = 5076, 976, 832, 7208, 7300, 7312, 7340, 7404


def device(path: str) -> str:
    """The kernel's name of a file CreateProcess calls `path`."""
    path = path.removeprefix("\\??\\")
    return "\\Device\\HarddiskVolume2" + path[2:] if path[1:2] == ":" else path


def g_strescape(text: str) -> str:
    out = []
    for byte in text.encode():
        char = chr(byte)
        if char in '\\"':
            out.append("\\" + char)
        elif 0x20 <= byte < 0x7f:
            out.append(char)
        else:
            out.append(f"\\{byte:03o}")
    return "".join(out)


class Trace:
    def __init__(self, injected_file: str = SHELL, injected: int = CMD, injected_name: str | None = None):
        self.uid, self.records = 0x1000, []
        self.name, self.ppid = {}, {}
        self.records.append({"Plugin": "inject", "TimeStamp": "1789666632.622702", "Method": "ShellExec",
                             "Status": "Success", "ProcessName": injected_file, "Arguments": "",
                             "InjectedPid": injected, "InjectedTid": 0})
        for pid, ppid, path in ((4, 0, "System"), (SERVICES_PID, 696, SERVICES), (APPINFO, SERVICES_PID, SVCHOST),
                                (USER_EXPLORER, 5032, EXPLORER),
                                (injected, USER_EXPLORER, injected_name or injected_file)):
            self.running(pid, ppid, path)

    def running(self, pid, ppid, path):
        self.name[pid], self.ppid[pid] = device(path), ppid
        self.records.append({"Plugin": "procmon", "TimeStamp": "1789666632.652068", "PID": pid, "PPID": ppid,
                             "RunningProcess": device(path), "Bitness": 64})

    def add(self, plugin, pid, method, tid=None, **extra):
        self.uid += 1
        self.records.append({"Plugin": plugin, "TimeStamp": f"{1789666633 + (self.uid - 0x1000) / 10:.6f}", "PID": pid,
                             "PPID": self.ppid[pid], "TID": tid or pid + 4, "UserId": 1, "ProcessName": self.name[pid],
                             "Method": method, "EventUID": hex(self.uid), **extra})

    def create(self, by, new, image, command_line=None, parent=None, runs=None, kernel=False, wiped=""):
        """`by` creates `new`. `parent`: the process named with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, whose PID the
        kernel then keeps as the child's InheritedFromUniqueProcessId. `kernel`: made by the kernel for `by` (the
        console host). `wiped`: another thread of the creator zeroed the process handle ("process") or both handles
        ("both") before procmon read them, and a zero reads as the creator itself."""
        self.add("procmon", by, "NtCreateUserProcess", Status="0x0",
                 NewProcessHandle="0x0" if wiped else "0xffffffff800014f8" if kernel else "0x1a0",
                 NewPid=by if wiped else new,
                 NewThreadHandle="0x0" if wiped == "both" else "0xffffffff80002e2c" if kernel else "0x1a4",
                 NewTid=by + 4 if wiped == "both" else new + 4,
                 CommandLine=g_strescape(command_line if command_line is not None else f'"{image}"'),
                 ImagePathName=image, DllPath="", CWD="C:\\Users\\user\\", Bitness=64)
        self.name[new], self.ppid[new] = device(runs or image), parent or by

    def create_ex(self, by, new, image, parent=None):
        """NtCreateProcessEx: no name and no command line in the record, only the ParentProcess handle."""
        self.add("procmon", by, "NtCreateProcessEx", Status="0x0", ProcessHandle="0x2c0", DesiredAccess="0x1fffff",
                 ObjectAttributes="0x0", ParentProcess="0x1b8", Flags="0x4", SectionHandle="0x2b8", DebugPort="0x0",
                 ExceptionPort="0x0", JobMemberLevel=0, NewPid=new, Bitness=64)
        self.name[new], self.ppid[new] = device(image), parent or by
        self.add("syscall", by, "NtCreateThreadEx", Module="nt", vCPU=0, CR3="0x1", Syscall=194, NArgs=11,
                 PreviousMode="User", ThreadHandle="0x5ff8a0", ProcessHandle="0x2c0", StartRoutine="0x7ff6a0001000")
        self.add("sysret", by, "NtCreateThreadEx", Module="nt", vCPU=0, CR3="0x1", Syscall=194, Ret="0x0",
                 Info="STATUS_SUCCESS")

    def loads(self, pid):
        """What the loader of every new process does: a procmon record of a method the tree has no parser for."""
        self.add("procmon", pid, "NtProtectVirtualMemory", ProcessHandle="0xffffffffffffffff",
                 NewProtectWin32="PAGE_READWRITE")

    def sets(self, pid, name):
        """Behaviour with a name: the registry key `name`, in summary.write_keys when the process is the sample's."""
        self.add("regmon", pid, "NtSetValueKey", Key=f"\\REGISTRY\\MACHINE\\SOFTWARE\\{name}", ValueName="v", Value="01")

    def exits(self, pid, by=None):
        self.add("procmon", pid, "NtTerminateProcess", ExitPid=pid, ExitStatus="0x0", ExitStatusStr="STATUS_SUCCESS")
        self.add("procmon", by or pid, "MmCleanProcessAddressSpace", ExitPid=pid)

    # -- guests._windows_launch ------------------------------------------------------------------------------------

    def waits(self):
        """`cmd.exe /c PING.EXE -n 5 127.0.0.1 >nul & ...` up to the `&`."""
        self.create(CMD, HOST, CONHOST, f"{CONHOST} 0xffffffff -ForceV1", kernel=True)
        self.loads(HOST)
        self.create(CMD, WAITING, PING, f"{PING}  {WAIT}")
        self.loads(WAITING)
        self.sets(WAITING, "ByTheWait")
        self.sets(CMD, "ByTheShell")
        self.exits(WAITING)
        return self

    def launched(self, path, arguments):
        """... & "<sample>" <arguments>: the sample is cmd.exe's child."""
        self.waits()
        self.create(CMD, SAMPLE, path, f'"{path}" {arguments}')
        self.loads(SAMPLE)
        self.sets(SAMPLE, "ByTheSample")
        return self

    def handed_off(self, path):
        """... & explorer.exe "<sample>": the running shell starts it."""
        self.waits()
        self.create(CMD, HANDOFF, EXPLORER, f'{EXPLORER}  "{path}"')
        self.loads(HANDOFF)
        self.sets(HANDOFF, "ByTheHandOff")
        self.create(USER_EXPLORER, SAMPLE, path, f'"{path}" ')
        self.loads(SAMPLE)
        self.sets(SAMPLE, "ByTheSample")
        return self

    def run(self, tmp_path, sample=None, config=None, **cfg):
        job = tmp_path / "job"
        job.mkdir(parents=True)
        (job / "trace.log").write_text("".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n"
                                               for r in self.records), encoding="utf-8")
        file = None
        if sample is not None:
            file = tmp_path / sample
            file.write_bytes(b"MZ")
        cfg = {"capa": False, "signatures": False, "compress_trace": False, **cfg}
        return cape_analysis.run_cape(PostprocessContext(job, config or PostprocessingConfig(), TargetOs.WINDOWS),
                                      CapeConfigSection(**cfg), file)


def launchers(results):
    return sorted(p["process_id"] for p in results["behavior"]["processes"] if p.get("launcher"))


def reported(results):
    return sorted(p["process_id"] for p in results["behavior"]["processes"])


def written(results):
    """The names given to `sets` that reached the sample's behaviour."""
    return {str(key).split("\\SOFTWARE\\")[1].split("\\")[0] for key in results["behavior"]["summary"]["write_keys"]}
