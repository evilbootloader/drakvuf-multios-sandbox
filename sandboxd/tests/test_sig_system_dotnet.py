"""The utilities of the .NET Framework that a sample injects into, or copies: by their real folders, of 32 and of 64 bits."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_system_registry import WINDOWS, loader, set_value  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, Trace, matched

DOTNET = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\"
DOTNET32 = DOTNET.replace("64", "")
COPY = "C:\\Users\\u\\AppData\\Roaming\\x.exe"


def names(tmp_path, *records):
    matches, results = signed(tmp_path, *records)
    assert not results["statistics"]["signature_failures"]
    return matches


@pytest.mark.parametrize("folder", [DOTNET, DOTNET32], ids=["64", "32"])
def test_a_utility_of_dotnet_is_started_to_be_injected_into(tmp_path, folder):
    def started(command, flags, *before):
        return "spawns_dev_util" in names(tmp_path, *before, called(0x30, 130, "CreateProcessInternalW", ret=1, lpCommandLine=command, dwCreationFlags=flags))
    assert started(f'"{folder}RegAsm.exe"', 0x4)
    assert started(f"{folder}MSBuild.exe", 0x08000004)
    # An installer registers its assembly, without a window
    assert not started(f"{folder}RegAsm.exe /codebase C:\\x.dll", 0x08000000)
    assert not started("C:\\Windows\\System32\\notepad.exe", 0x4)
    copies = [called(0x20 + n, 130, "CopyFileExW", ret=1, lpExistingFileName=folder + "InstallUtil.exe", lpNewFileName=new)
              for n, new in enumerate((COPY, "C:\\Users\\u\\other.exe"))]
    assert started(COPY, 0x4, *copies)


@pytest.mark.parametrize("folder", [DOTNET, DOTNET32], ids=["64", "32"])
def test_a_utility_of_dotnet_is_copied_and_starts_with_windows(tmp_path, folder):
    def kept(*copies):
        trace = Trace(direct=True)
        for old, new in copies:
            trace.api("CopyFileExW", ['lpExistingFileName=0x1:"%s"' % old.replace("\\", "\\\\"), 'lpNewFileName=0x2:"%s"' % new.replace("\\", "\\\\")], ret="0x1")
        return "persists_dev_util" in matched(set_value(trace, HKCU + WINDOWS + "\\Run", "x", COPY).run(tmp_path))
    assert kept((folder + "RegAsm.exe", COPY))
    assert kept((folder + "RegAsm.exe", COPY), (folder + "RegSvcs.exe", "C:\\Users\\u\\other.exe"))
    assert not kept(("C:\\Users\\u\\setup.exe", COPY))
