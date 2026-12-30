"""The names a sample asks for when it looks for a virtual machine, an analysis tool or an antivirus match the patterns that name them, each as the
report lists it: a pattern that wants a backslash before a space, or two where a path has one, says nothing of any sample."""
from __future__ import annotations

import sys

import pytest

from sandboxd.postprocessing.plugins.cape_plugin import signatures as loader
from sandboxd.tests.windows_records import NR, VOLUME, Trace, fresh_loader, matched, summary  # noqa: F401 - a fixture

for _name, _number in {"NtOpenKey": 18, "NtQueryValueKey": 23, "NtQueryAttributesFile": 61, "NtShutdownSystem": 460, "NtRaiseHardError": 360,
                       "NtSetSystemPowerState": 442, "NtQueryDirectoryObject": 323, "NtOpenDirectoryObject": 88, "NtDelayExecution": 52}.items():
    NR.setdefault(_name, _number)

NOT_THERE = "0xc0000034"
HKLM = "\\REGISTRY\\MACHINE\\"
APP_PATHS = HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\App Paths\\"
RUN = HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN"


class Asks(Trace):
    """A sample that asks what is on the machine. The records are those of the recorded runs w-d3 and w-bits3 (2026-12-29): regmon names the key
    of an open whether it is there or not, filetracer the file of a GetFileAttributes with the status of the call."""

    def key(self, key):
        return self.service("NtOpenKey", {"KeyHandle": "0x5ffd10", "DesiredAccess": "0x20019", "ObjectAttributes": "0x5ffd40", "Key": key},
                            ("regmon", {"Key": key, "ValueName": None, "Value": None, "RegOptions": ""}))

    def value(self, key, name):
        """RegQueryValueEx: ntdll's call with what apimon resolves of it, and regmon's record. The data is in neither."""
        self.service("NtQueryValueKey", {"KeyHandle": "0x204", "ValueName": name, "KeyValueInformationClass": "0x2", "Length": "0x24"},
                     ("regmon", {"Key": key, "ValueName": name, "Value": None, "RegOptions": ""}))
        return self.api("NtQueryValueKey", ["KeyHandle=0x204", f"Key={key}", f'ValueName=0x5ffd30:"{name}"', "KeyValueInformationClass=0x2",
                                            "KeyValueInformation=0x5ffd60", "Length=0x24", "ResultLength=0x5ffd50"], module="KernelBase.dll")

    def file(self, path, ret=NOT_THERE):
        name = "\\??\\" + path
        self.service("NtQueryAttributesFile", {"ObjectAttributes": "0x5ffd40", "FileInformation": "0x5ffd60", "FileName": name},
                     ("filetracer", {"FileName": name, "ObjectAttributes": "OBJ_CASE_INSENSITIVE", **({"Status": ret} if ret != "0x0" else {})}), ret)
        return self.api("NtQueryAttributesFile", ["ObjectAttributes=0x5ffd40", f"FileName={name}", "FileInformation=0x5ffd60"], ret)


@pytest.fixture(scope="module")
def module_loader():
    """`fresh_loader`, for the tests of a module that share one run."""
    yield
    loader._loaded_from = None
    loader.list_plugins("signatures").clear()
    for name in [n for n in sys.modules if n.startswith("modules.signatures")]:
        del sys.modules[name]


def signature_class(name):
    """After a run: the loaded class."""
    return next(s for s in loader.list_plugins("signatures") if s.name == name)


KEYS = [("antianalysis_detectreg", APP_PATHS + "Wireshark.exe"), ("antianalysis_detectreg", APP_PATHS + "Fiddler.exe"),
        ("antianalysis_detectreg", APP_PATHS + "Fiddler2.exe"), ("antianalysis_detectreg", HKLM + "SOFTWARE\\XK72 Ltd folder"),
        *(("antiav_detectreg", HKLM + "SOFTWARE\\" + n) for n in (
            "AVAST Software\\Avast", "Data Fellows\\F-Secure", "Doctor Web", "G Data", "MICROSOFT\\Microsoft Antimalware", "Network Associates\\TVD",
            "Panda Software", "WOW6432NODE\\Zone Labs\\ZoneAlarm")),
        ("antiav_detectreg", APP_PATHS + "mbam.exe"), ("antiav_detectreg", HKLM + "SYSTEM\\CONTROLSET001\\SERVICES\\avast! Antivirus"),
        ("antivm_vbox_keys", HKLM + "SOFTWARE\\Oracle\\VirtualBox Guest Additions"),
        ("antivm_vbox_keys", HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\UNINSTALL\\Oracle VM VirtualBox Guest Additions"),
        ("antivm_vmware_keys", HKLM + "SOFTWARE\\VMware, Inc.\\VMware Tools"), ("antivm_vmware_keys", HKLM + "SOFTWARE\\WOW6432NODE\\VMware, Inc.\\VMware Tools"),
        ("antivm_vmware_keys", HKLM + "SOFTWARE\\MICROSOFT\\ESENT\\PROCESS\\vmtoolsd")]
VALUES = [*(("antiav_detectreg", RUN, n) for n in ("Trend Micro Titanium", "Trend Micro Client Framework", "Sophos AutoUpdate Monitor",
                                                   "emsisoft anti-malware", "G Data AntiVirus Tray Application", "V3 Application", "Baidu Antivirus")),
          ("recon_fingerprint", HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION", "ProductId"),
          ("recon_fingerprint", HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION", "DigitalProductId"),
          ("recon_fingerprint", HKLM + "SOFTWARE\\MICROSOFT\\Internet Explorer\\Registration", "ProductId")]
DRIVERS = "C:\\Windows\\System32\\drivers\\"
FILES = [("antianalysis_detectfile", "C:\\Program Files\\Wireshark"), ("antianalysis_detectfile", "C:\\Program Files (x86)\\Fiddler2\\Fiddler.exe"),
         ("antianalysis_detectfile", "C:\\Program Files (x86)\\FFDec"), ("antianalysis_detectfile", "C:\\Virus Analysis"),
         ("antiav_detectfile", DRIVERS + "kl1.sys"), ("antiav_detectfile", DRIVERS + "tmactmon.sys"), ("antiav_detectfile", DRIVERS + "tmcomm.sys"),
         ("antiav_detectfile", DRIVERS + "tmevtmgr.sys"), ("antiav_detectfile", DRIVERS + "TMEBC32.sys"), ("antiav_detectfile", DRIVERS + "tmtdi.sys"),
         ("antivm_vbox_files", DRIVERS + "vboxdrv.sys"), ("antivm_vbox_files", "C:\\Program Files\\Oracle\\VirtualBox Guest Additions\\uninst.exe"),
         ("antivm_vmware_files", "C:\\Program Files\\VMware\\VMware Tools"), ("antivm_vmware_files", "D:\\VMware Tools\\TPAutoConnSvc.exe"),
         ("antivm_vmware_files", "D:\\VMware Tools\\TPAutoConnSvc.exe.dll")]
ASKED = [(s, "keys", k) for s, k in KEYS] + [(s, "read_keys", f"{k}\\{v}") for s, k, v in VALUES] + [(s, "files", f) for s, f in FILES]


@pytest.fixture(scope="module")
def asked(tmp_path_factory, module_loader):
    trace = Asks(direct=True)
    for _, key in KEYS:
        trace.key(key)
    for _, key, name in VALUES:
        trace.value(key, name)
    for _, path in FILES:
        trace.file(path)
    return trace.run(tmp_path_factory.mktemp("asked"))


def test_a_sample_that_asks_for_them_all_has_each_signature(asked):
    assert {s for s, _, _ in ASKED} <= set(matched(asked)) and not asked["statistics"]["signature_failures"]


@pytest.mark.parametrize("name, which, what", ASKED, ids=lambda v: v.rpartition("\\")[2] if isinstance(v, str) else None)
def test_each_name_is_enough_by_itself(asked, name, which, what):
    listed = [x for x in summary(asked)[which] if x.lower().endswith(what.lower().removeprefix("\\registry\\machine\\"))]
    assert len(listed) == 1
    alone = {"behavior": {"summary": {which: listed, **({"keys": listed} if which == "read_keys" else {})}}}
    assert signature_class(name)(alone).run()


ORDINARY_KEYS = [HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\App Paths\\chrome.exe", HKLM + "SOFTWARE\\Oracle\\JavaSoft",
                 HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\UNINSTALL\\Git_is1", HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION",
                 HKLM + "SYSTEM\\CONTROLSET001\\SERVICES\\BITS", HKLM + "SOFTWARE\\MICROSOFT\\ESENT\\PROCESS\\setup"]


def test_control_an_installer_that_asks_for_its_own_names_has_none(tmp_path, fresh_loader):  # noqa: F811
    trace = Asks(direct=True)
    for key in ORDINARY_KEYS:
        trace.key(key)
    trace.value(HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION", "CurrentBuildNumber").value(RUN, "OneDrive")
    for path in ("C:\\Program Files\\Git\\git.exe", "C:\\Windows\\System32\\drivers\\ndis.sys", "C:\\Program Files\\Oracle\\Java\\bin\\java.exe"):
        trace.file(path)
    assert not {s for s, _, _ in ASKED} & set(matched(trace.run(tmp_path)))


CACHE = "\\Users\\u\\AppData\\Local\\Microsoft\\Windows\\"


@pytest.mark.parametrize("folder", ("Temporary Internet Files\\Content.IE5", "INetCache\\IE"))
@pytest.mark.parametrize("deleted, found", ((12, True), (3, False)))
def test_a_cleared_browser_cache_is_reported_and_a_few_downloads_taken_back_are_not(tmp_path, fresh_loader, folder, deleted, found):  # noqa: F811
    trace = Trace(direct=True)
    for n in range(deleted):
        trace.open(f"{VOLUME}{CACHE}{folder}\\A1B2C3D4\\page[{n}].htm")
    assert ("stealth_webhistory" in matched(trace.run(tmp_path))) is found
