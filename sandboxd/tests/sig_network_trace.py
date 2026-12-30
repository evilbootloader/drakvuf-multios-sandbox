"""A Windows run for the tests of the signatures on traffic, browsers and stolen credentials: windows_records' trace of a sample, with further
processes, calls as apimon prints them from this tree's hook list, processes that were opened, and a capture."""
from __future__ import annotations

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests import apimon_records, windows_records
from sandboxd.tests.test_pcap_limits import GUEST, write
from sandboxd.tests.windows_records import VOLUME, cape_analysis

LSASS = "C:\\Windows\\System32\\lsass.exe"


class Sample(windows_records.Trace):
    """PID 100 is the sample, on the Desktop unless `image` says where."""

    def __init__(self, image=windows_records.SAMPLE):
        super().__init__(direct=True, image=image)
        self.names = {100: VOLUME + image}
        self._pid = 100

    def process(self, pid, path, command=None, by=100):
        """`by` starts `path` as `pid`, which makes the calls that follow."""
        self._created(by, self.names[by], pid, path, command or f'"{path}"')
        self.names[pid] = VOLUME + path[2:]
        return self.by(pid)

    def by(self, pid):
        self._pid = pid
        return self

    def _record(self, plugin, method, pid=None, ppid=90, name=None, **fields):
        pid = self._pid if pid is None else pid
        return super()._record(plugin, method, pid=pid, ppid=ppid, name=name or self.names[pid], **fields)

    def call(self, api, ret=0, outputs=None, resolved=None, **given):
        """`api` as apimon prints it: apimon_records.called has how."""
        record = apimon_records.called(1, self._pid, api, ret=ret, outputs=outputs, resolved=resolved, **given)
        self.records.append(self._record("apimon", api, Event="api_called", CLSID=None, Caller="0x7ff6a0001234", FromModule="KernelBase.dll",
                                         ReturnValue=record["ReturnValue"], Arguments=record["Arguments"]))
        return self

    def key(self, name):
        """A registry key opened: regmon's record."""
        self.records.append(self._record("regmon", "NtOpenKeyEx", Key=name))
        return self

    def value(self, key, name, value):
        """A registry value set, as `value_set` of windows_records."""
        self.records.append(self._record("regmon", "NtSetValueKey", Key=key, ValueName=name, Value=value))
        return self

    def query(self, key, name):
        self.records.append(self._record("regmon", "NtQueryValueKey", Key=key, ValueName=name))
        return self

    def file(self, path, access="FILE_READ_DATA | SYNCHRONIZE", made=False, method="NtCreateFile"):
        """A file opened: filetracer's record. `made`: it was not there before."""
        self.records.append(self._record(
            "filetracer", method, FileName="\\??\\" + path, FileHandle="0x1f4", ObjectAttributes="OBJ_CASE_INSENSITIVE",
            IoStatusBlock=2 if made else 1, DesiredAccess=access, FileAttributes="FILE_ATTRIBUTE_NORMAL", ShareAccess="FILE_SHARE_READ",
            CreateDisposition="FILE_OPEN_IF" if made else "FILE_OPEN", CreateOptions="FILE_NON_DIRECTORY_FILE", Status="0x0"))
        return self

    def opened(self, pid, path, access, handle="0x2c0", status="0x0"):
        """A process opened: procmon's record (procmon/win.cpp, open_process_return_hook_cb)."""
        self.records.append(self._record(
            "procmon", "NtOpenProcess", Status=status, ProcessHandle=handle if status == "0x0" else "0x0", DesiredAccess=hex(access),
            ObjectAttributes="0x5ff930", ClientID=pid, ClientName=VOLUME + path[2:]))
        return self

    def service_call(self, method, number, **arguments):
        """A system call: the syscall plugin's record alone, as one that did not go through ntdll has."""
        self.records.append(self._record("syscall", method, Module="nt", vCPU=0, CR3="0x1a2b000", Syscall=number, NArgs=len(arguments),
                                         PreviousMode="User", Bitness=None, Caller="0x7ffb10001234", FromModule=None, **arguments))
        return self

    def dns(self, name):
        """A name asked of the resolver: socketmon's record."""
        self.records.append(self._record("socketmon", "DnsQuery_W", DnsName=name))
        return self

    def connected(self, ip, port):
        """A connection: socketmon's record."""
        self.records.append(self._record("socketmon", "TcpCreateAndConnectTcbComplete", Protocol="TCPv4", LocalIp=GUEST, LocalPort=40000,
                                         RemoteIp=ip, RemotePort=port, OwnerPID=self._pid))
        return self

    def results(self, tmp_path, *frames):
        """The report. `frames`: the capture's."""
        job = tmp_path / f"job{len(list(tmp_path.iterdir()))}"
        job.mkdir()
        self.job = job
        (job / "trace.log").write_text(self.text(), newline="")
        if frames:
            write(job / "capture.pcap", *frames)
        return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                                      CapeConfigSection(capa=False, compress_trace=False))

    def matched(self, tmp_path, *frames):
        """{name: signature} of what matches; none may raise."""
        results = self.results(tmp_path, *frames)
        assert results["statistics"]["signature_failures"] == [], results["statistics"]["signature_failures"]
        return windows_records.matched(results)
