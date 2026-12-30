"""DRAKVUF's Windows records as the engine prints them, for the tests of file and registry names.

Each builder names the C++ that prints its record; keys, order and spelling are those of real traces (jobs w2-paths-hidden and
w3-paths-control, 2026-12-04). A Windows job is traced with --disable-sysret (guests.py), so there is no `sysret` record unless a test
asks for one: whether a call worked is known from filetracer's `Status` and from apimon's `ReturnValue` alone.
"""
from __future__ import annotations

import gzip
import importlib
import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig

cape_analysis = importlib.import_module("sandboxd.postprocessing.plugins.cape_analysis")

VOLUME = "\\Device\\HarddiskVolume2"
USER = "\\Users\\u"
TEMP = USER + "\\AppData\\Local\\Temp"
ROAMING = USER + "\\AppData\\Roaming"
STARTUP = ROAMING + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
SAMPLE = USER + "\\Desktop\\sample.exe"
SHELL = VOLUME + "\\Windows\\System32\\cmd.exe"
PING = "C:\\Windows\\System32\\PING.EXE"
HKCU = "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001"
WRITE = ("FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE", "0x120116")
DELETE = ("FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE", "0x110080")
PLAIN = ("FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE", "0x60")
ON_CLOSE = ("FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE", "0x1060")
NR = {"NtReadFile": 6, "NtWriteFile": 8, "NtSetInformationFile": 39, "NtOpenFile": 51, "NtCreateFile": 85, "NtDeleteFile": 211,
      "NtSetValueKey": 96, "NtCreateKey": 29, "NtLoadKey": 272, "NtLoadKey2": 273, "NtLoadKey3": 274, "NtLoadKeyEx": 275,
      "NtRenameKey": 370, "NtReplaceKey": 374, "NtRestoreKey": 384, "NtQueryInformationToken": 33}


class Trace:
    """trace.log of one sample process, PID 100. `direct`: started without the launch's shell, as a sample is whose name cmd.exe
    cannot be given (guests._windows_launch), so that no process of the report runs from \\Windows."""

    def __init__(self, direct=False, sysret=False, image=SAMPLE):
        self.uid = 0x100
        self.sysret = sysret
        self.image = image
        shell = 100 if direct else 90
        self.records = [
            {"Plugin": "inject", "TimeStamp": "1000.0", "Method": "ShellExec", "Status": "Success",
             "ProcessName": "C:" + image if direct else "C:\\Windows\\System32\\cmd.exe", "Arguments": "", "InjectedPid": shell,
             "InjectedTid": 0},
            {"Plugin": "procmon", "TimeStamp": "1000.01", "PID": 4, "PPID": 0, "RunningProcess": "System", "Bitness": 64},
            {"Plugin": "procmon", "TimeStamp": "1000.01", "PID": 40, "PPID": 4,
             "RunningProcess": VOLUME + "\\Windows\\System32\\smss.exe", "Bitness": 64},
            {"Plugin": "procmon", "TimeStamp": "1000.01", "PID": 50, "PPID": 40, "RunningProcess": VOLUME + "\\Windows\\explorer.exe",
             "Bitness": 64}]
        if direct:
            self.records.append({"Plugin": "procmon", "TimeStamp": "1000.01", "PID": 100, "PPID": 50,
                                 "RunningProcess": VOLUME + image, "Bitness": 64})
        else:
            self.records.append({"Plugin": "procmon", "TimeStamp": "1000.01", "PID": 90, "PPID": 50, "RunningProcess": SHELL,
                                 "Bitness": 64})
            self._created(90, SHELL, 95, PING, f"{PING}  -n 5 127.0.0.1")
            self._created(90, SHELL, 100, "C:" + image, f'"C:{image}"')

    def _record(self, plugin, method, pid=100, ppid=90, name=None, **fields):
        self.uid += 1
        return {"Plugin": plugin, "TimeStamp": f"{1000 + self.uid / 1000:.6f}", "PID": pid, "PPID": ppid, "TID": 7, "UserId": 1,
                "ProcessName": name or VOLUME + self.image, "Method": method, "EventUID": hex(self.uid), **fields}

    def _created(self, pid, name, new_pid, image, command):
        """procmon's NtCreateUserProcess (procmon/win.cpp: the command line is g_strescape'd)."""
        self.records.append(self._record(
            "procmon", "NtCreateUserProcess", pid=pid, ppid=50, name=name, Status="0x0", NewProcessHandle="0x1154", NewPid=new_pid,
            NewThreadHandle="0x114c", NewTid=new_pid + 1, CommandLine=command.replace("\\", "\\\\").replace('"', '\\"'),
            ImagePathName=image))

    def service(self, method, arguments, resolved=None, ret="0x0"):
        """A system call: the syscall plugin's record (win_syscalls::print_syscall), then filetracer's or regmon's of the same
        call (`resolved`: (plugin, fields)), then, where returns are traced, the sysret (syscalls_base::print_sysret)."""
        self.records.append(self._record("syscall", method, Module="nt", vCPU=0, CR3="0x1a2b000", Syscall=NR[method],
                                         NArgs=len(arguments), PreviousMode="User", Bitness=None, Caller="0x7ffb10001234",
                                         FromModule="\\Windows\\System32\\ntdll.dll", **arguments))
        if resolved:
            self.records.append(self._record(resolved[0], method, **resolved[1]))
        if self.sysret:
            self.records.append(self._record("sysret", method, Module="nt", vCPU=0, CR3="0x1a2b000", Syscall=NR[method], Ret=ret,
                                             Info=""))
        return self

    def api(self, method, arguments, ret="0x0", module="KernelBase.dll"):
        """apimon's record at the call's return (apimon::usermode_print): `name=value` strings, a resolved name appended."""
        self.records.append(self._record("apimon", method, Event="api_called", CLSID=None, Caller="0x7ff6a0001234",
                                         ReturnValue=ret, FromModule=module, Arguments=list(arguments)))
        return self

    # -- the calls --------------------------------------------------------------------------------------------------------

    def create(self, name, access=WRITE, options=PLAIN, handle="0x1f4", ret="0x0", information=2):
        """NtCreateFile of `name`, an OBJECT_ATTRIBUTES' name as the caller gave it: win.cpp print_create_file_obj_info."""
        self.service("NtCreateFile",
                     {"FileHandle": "0x5ffd10", "DesiredAccess": access[1], "ObjectAttributes": "0x5ffd40", "FileName": name,
                      "IoStatusBlock": "0x5ffd20", "AllocationSize": "0x0", "FileAttributes": "0x80", "ShareAccess": "0x7",
                      "CreateDisposition": "0x5", "CreateOptions": options[1], "EaBuffer": "0x0", "EaLength": "0x0"},
                     ("filetracer", {"FileName": name, "FileHandle": handle if ret == "0x0" else "0x0",
                                     "ObjectAttributes": "OBJ_CASE_INSENSITIVE",
                                     "IoStatusBlock": information if ret == "0x0" else None,
                                     "DesiredAccess": access[0], "FileAttributes": "FILE_ATTRIBUTE_NORMAL",
                                     "ShareAccess": "FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE",
                                     "CreateDisposition": "FILE_OVERWRITE_IF", "CreateOptions": options[0], "Status": ret}), ret)
        return self.api("NtCreateFile", ["FileHandle=0x5ffd10", f"DesiredAccess={access[1]}", "ObjectAttributes=0x5ffd40",
                                         f"FileName={name}", "IoStatusBlock=0x5ffd20", "AllocationSize=0x0", "FileAttributes=0x80",
                                         "ShareAccess=0x7", "CreateDisposition=0x5", f"CreateOptions={options[1]}", "EaBuffer=0x0",
                                         "EaLength=0x0"], ret)

    def open(self, name, access=DELETE, options=ON_CLOSE, handle="0x1f8", ret="0x0"):
        """NtOpenFile: win.cpp print_open_file_obj_info."""
        self.service("NtOpenFile",
                     {"FileHandle": "0x5ffd10", "DesiredAccess": access[1], "ObjectAttributes": "0x5ffd40", "FileName": name,
                      "IoStatusBlock": "0x5ffd20", "ShareAccess": "0x7", "OpenOptions": options[1]},
                     ("filetracer", {"FileName": name, "FileHandle": handle if ret == "0x0" else "0x0",
                                     "ObjectAttributes": "OBJ_CASE_INSENSITIVE",
                                     "IoStatusBlock": 1 if ret == "0x0" else None, "DesiredAccess": access[0],
                                     "ShareAccess": "FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE",
                                     "OpenOptions": options[0], "Status": ret}), ret)
        return self.api("NtOpenFile", ["FileHandle=0x5ffd10", f"DesiredAccess={access[1]}", "ObjectAttributes=0x5ffd40",
                                       f"FileName={name}", "IoStatusBlock=0x5ffd20", "ShareAccess=0x7", f"OpenOptions={options[1]}"], ret)

    def io(self, method, name, handle="0x1f4", length="0x1000", buffer="hello"):
        """NtWriteFile or NtReadFile on a handle: win.cpp print_file_read_info, the name win_get_filename_from_handle gives."""
        self.service(method, {"FileHandle": handle, "FileName": name, "Event": "0x0", "ApcRoutine": "0x0", "ApcContext": "0x0",
                              "IoStatusBlock": "0x5ffd20", "Buffer": "0x1c0000", "Length": length, "ByteOffset": "0x0", "Key": "0x0"},
                     ("filetracer", {"FileName": name, "FileHandle": handle}))
        return self.api(method, [f"FileHandle={handle}", f"FileName={name}", "Event=0x0", "ApcRoutine=0x0", "ApcContext=0x0",
                                 "IoStatusBlock=0x5ffd20", f"Buffer=0x1c0000:{json.dumps(buffer)}", f"Length={length}",
                                 "ByteOffset=0x0", "Key=0x0"])

    def write(self, name, **kw):
        return self.io("NtWriteFile", name, **kw)

    def read(self, name, **kw):
        return self.io("NtReadFile", name, **kw)

    def set_information(self, info_class, fields, name, handle="0x1f4", ret="0x0"):
        """NtSetInformationFile; `fields`: filetracer's (None: it prints nothing for the class)."""
        self.service("NtSetInformationFile", {"FileHandle": handle, "FileName": name, "IoStatusBlock": "0x5ffd20",
                                              "FileInformation": "0x5ffd30", "Length": "0x80", "FileInformationClass": hex(info_class)},
                     ("filetracer", {**fields, "FileHandle": handle}) if fields else None, ret)
        return self.api("NtSetInformationFile", [f"FileHandle={handle}", f"FileName={name}", "IoStatusBlock=0x5ffd20",
                                                 "FileInformation=0x5ffd30", "Length=0x80", f"FileInformationClass={hex(info_class)}"], ret)

    def value_set(self, key, name, value, handle="0x204"):
        """NtSetValueKey of a REG_SZ: regmon.cpp print_registry_call_info."""
        return self.service("NtSetValueKey", {"KeyHandle": handle, "ValueName": name, "TitleIndex": "0x0", "Type": "0x1",
                                              "Data": "0x5ffd30", "DataSize": hex(2 * len(value) + 2)},
                            ("regmon", {"Key": key, "ValueName": name or "(Default)", "Value": value, "RegOptions": ""}))

    def ran(self, image):
        """A process of `image`, started by the sample."""
        self._created(100, VOLUME + self.image, 0x200 + self.uid, image, f'"{image}"')
        return self

    # -- the analysis -----------------------------------------------------------------------------------------------------

    def text(self):
        return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in self.records)

    def run(self, tmp_path, signatures=True, text=None, extracted=()):
        job = tmp_path / f"job{len(list(tmp_path.iterdir()))}"
        job.mkdir()
        (job / "trace.log").write_text(self.text() if text is None else text, newline="")
        self.job = job
        for n, name in enumerate(extracted, 1):
            # fileextractor's copy of a file and its sidecar
            (job / "extracted").mkdir(exist_ok=True)
            (job / "extracted" / f"file.{n:06}.mm").write_bytes(b"content %d" % n)
            (job / "extracted" / f"file.{n:06}.metadata").write_text(json.dumps(
                {"FileName": name, "PID": 100, "ProcessName": VOLUME + self.image, "SequenceNumber": n}))
        return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                                      CapeConfigSection(capa=False, signatures=signatures, compress_trace=False))


@pytest.fixture
def fresh_loader():
    """The signature loader's registry is process-wide (as in test_cape_signatures_linux)."""
    import sys

    from sandboxd.postprocessing.plugins.cape_plugin import signatures as loader
    yield
    loader._loaded_from = None
    loader.list_plugins("signatures").clear()
    for name in [n for n in sys.modules if n.startswith("modules.signatures")]:
        del sys.modules[name]


def matched(results):
    return {s["name"]: s for s in results.get("signatures", [])}


def summary(results):
    return results["behavior"]["summary"]


def events(results, *kinds):
    return [(e["event"], e["object"], e["data"]) for e in results["behavior"]["enhanced"] if not kinds or e["event"] in kinds]


def named(results, path):
    """The timeline's events that name `path`."""
    return [e for e in events(results) if path in e[2].values()]


def argument(trace, call, name, kernel=False):
    """Argument `name` of every `call` of the last run, from the call log the platform's viewer reads: apimon's call, which is
    what CAPE's signatures get, or the system call (`kernel`)."""
    with gzip.open(trace.job / cape_analysis.CALLS_LOG, "rt") as f:
        rows = [json.loads(line) for line in f]
    return [a["value"] for r in rows if r["api"] == call and r["kernel"] == kernel for a in r["arguments"] if a["name"] == name]
