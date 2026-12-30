"""What a signature compares as it is has the form the report gives it: one backslash where the name has one. And a look at the services, the disk,
the recent files or the installed programs, which ordinary programs have too, is no more than severity 1."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import HKLM, Asks, module_loader  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import VOLUME, matched

SERVICES = HKLM + "SYSTEM\\CONTROLSET001\\SERVICES"
RECENT = "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Recent"
UNINSTALL = HKLM + "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\UNINSTALL\\"


class Calls(Asks):
    def enumerates(self, api, key, module="advapi32.dll"):
        """RegEnumKeyExW and RegEnumKeyW of w-bits3: apimon names the key the handle is open on."""
        if api == "NtEnumerateKey":
            return self.api(api, ["KeyHandle=0x204", f"Key={key}", "Index=0x0", "KeyInformationClass=0x0", "KeyInformation=0x5ffd60", "Length=0x120",
                                  "ResultLength=0x5ffd50"], module="KernelBase.dll")
        return self.api(api, ["hKey=0x204", f"Key={key}", "dwIndex=0x0", "lpName=0x5ffd60", "lpcchName=0x40", "lpReserved=0x0", "lpClass=0x0",
                              "lpcchClass=0x0", "lpftLastWriteTime=0x0"], module=module)

    def ioctl(self, code, handle="0x1f4"):
        return self.api("DeviceIoControl", [f"hDevice={handle}", f"dwIoControlCode={code}", "lpInBuffer=0x5ffd60", "nInBufferSize=0xc",
                                            "lpOutBuffer=0x5ffe60", "nOutBufferSize=0x400", "lpBytesReturned=0x5ffd50", "lpOverlapped=0x0"], ret="0x1")

    def finds(self, api, name):
        rest = ["lpFindFileData=0x5ffd60"] if "Ex" not in api else ["fInfoLevelId=0x0", "lpFindFileData=0x5ffd60", "fSearchOp=0x0", "lpSearchFilter=0x0",
                                                                     "dwAdditionalFlags=0x0"]
        return self.api(api, [f'lpFileName=0x5ffd30:"{_escaped(name)}"', *rest], ret="0x29cbb3b0570", module="sample.exe")

    def window(self, api, class_name=None, title=None):
        names = ("lpszClass", "lpszWindow") if "Ex" in api and api.startswith("Find") else ("lpClassName", "lpWindowName")
        arguments = [f'{n}=0x5ffd30:"{_escaped(v)}"' if v else f"{n}=0x0" for n, v in zip(names, (class_name, title))]
        return self.api(api, arguments, ret="0x0", module="user32.dll")


def _escaped(text):
    """printers/utils.cpp::escape_str."""
    return text.replace("\\", "\\\\")


def found(trace, tmp_path, name):
    return matched(trace.run(tmp_path)).get(name)


@pytest.mark.parametrize("api", ("RegEnumKeyExW", "RegEnumKeyExA", "RegEnumKeyW", "NtEnumerateKey"))
def test_a_list_of_the_services_out_of_the_registry_is_reported_as_no_more_than_that(tmp_path, module_loader, api):  # noqa: F811
    assert found(Calls(direct=True).enumerates(api, SERVICES), tmp_path, "antivm_generic_services")["severity"] == 1


def test_control_the_keys_of_one_service_are_no_list_of_them(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True).enumerates("RegEnumKeyExW", SERVICES + "\\BITS").enumerates("RegEnumKeyExW", HKLM + "SOFTWARE\\Vendor\\Services")
    assert not found(trace.key(SERVICES), tmp_path, "antivm_generic_services")


@pytest.mark.parametrize("name, disk", (("\\??\\PhysicalDrive0", True), ("\\??\\PhysicalDrive1", True), ("\\Device\\Harddisk0\\DR0", True),
                                        ("\\??\\Scsi0:", True), (VOLUME, False), (VOLUME + "\\Users\\u\\a.txt", False), ("\\??\\C:", False)))
def test_a_question_to_the_disk_is_one_by_the_disks_own_name_too(tmp_path, module_loader, name, disk):  # noqa: F811
    assert bool(found(Calls(direct=True).create(name).ioctl("0x2d1400"), tmp_path, "antivm_generic_disk")) is disk


def test_the_number_of_a_closed_handle_of_the_disk_is_not_the_disk(tmp_path, module_loader):  # noqa: F811
    """The volume, asked for its length as any copy program does. NtClose is not among the hooks."""
    trace = Calls(direct=True).create("\\??\\PhysicalDrive0").create("\\??\\C:").ioctl("0x7405c")
    assert not found(trace, tmp_path, "antivm_generic_disk")


FOLDERS = {"SHGetFolderPathW": ["hwnd=0x0", "csidl=0x8", "hToken=0x0", "dwFlags=0x0", "pszPath=0x5ffd60"],
           "SHGetFolderPathA": ["hwnd=0x0", "csidl=0x8008", "hToken=0x0", "dwFlags=0x0", "pszPath=0x5ffd60"],
           "SHGetKnownFolderPath": ['rfid="AE50C081-EBD2-438A-8655-8A092E34987A"', "dwFlags=0x0", "hToken=0x0", "ppszPath=0x5ffd60"]}


@pytest.mark.parametrize("asks, lists", (("SHGetFolderPathW", "FindFirstFileExW"), ("SHGetFolderPathA", "FindFirstFileA"),
                                         ("SHGetKnownFolderPath", "FindFirstFileW")))
def test_a_list_of_the_recent_files_is_reported(tmp_path, module_loader, asks, lists):  # noqa: F811
    trace = Calls(direct=True).api(asks, FOLDERS[asks], module="sample.exe").finds(lists, RECENT + "\\*")
    assert found(trace, tmp_path, "detect_virtualization_via_recent_files")["severity"] == 1


def test_control_a_program_that_looks_for_its_own_link_among_them_does_not_list_them(tmp_path, module_loader):  # noqa: F811
    trace = Calls(direct=True).api("SHGetFolderPathW", FOLDERS["SHGetFolderPathW"]).finds("FindFirstFileExW", RECENT + "\\report.lnk")
    trace.finds("FindFirstFileExW", "C:\\Program Files\\App\\*")
    assert not found(trace, tmp_path, "detect_virtualization_via_recent_files")


@pytest.mark.parametrize("api, class_name, title", (
    ("FindWindowW", "OLLYDBG", None), ("FindWindowA", None, "C:\\Program Files\\Wireshark\\dumpcap.exe"), ("FindWindowW", None, "C:\\wireshark\\dumpcap.exe"),
    ("FindWindowW", None, "C:\\Python27\\python.exe"), ("FindWindowExW", None, "C:\\strawberry\\perl\\bin\\perl.exe"),
    ("FindWindowExA", None, "start.bat - C:\\Manual\\auto.bat")))
def test_a_window_of_a_tool_is_found_by_its_title_too_and_the_title_is_shown(tmp_path, module_loader, api, class_name, title):  # noqa: F811
    assert {"window": class_name or title} in found(Calls(direct=True).window(api, class_name, title), tmp_path, "antidebug_windows")["data"]


def test_control_the_console_of_any_program_looks_for_no_debugger(tmp_path, module_loader):  # noqa: F811
    """What conhost.exe did in all of the recorded runs of harmless console programs, each of which had this signature."""
    trace = Calls(direct=True).window("CreateWindowExW", "ConsoleWindowClass", "C:\\Users\\u\\Desktop\\d.exe").window("FindWindowW", "Shell_TrayWnd")
    assert not found(trace, tmp_path, "antidebug_windows")


@pytest.mark.parametrize("programs, listed", (("7-Zip Git_is1 Mozilla {90160000-008C} Steam".split(), True), (("App_is1", "App"), False)))
def test_who_asks_for_the_name_of_every_program_collects_them_and_an_installer_that_asks_for_its_own_does_not(
        tmp_path, module_loader, programs, listed):  # noqa: F811
    trace = Calls(direct=True)
    for name in programs:
        trace.value(UNINSTALL + name, "DisplayName").value(UNINSTALL + name, "UninstallString")
    got = found(trace, tmp_path, "recon_programs")
    assert ({d["Program"] for d in got["data"] if "Program" in d} == set(programs) and got["severity"] == 1) if listed else not got


SCSI = "HARDWARE\\DEVICEMAP\\{}\\{} PORT {}\\{} BUS 0\\TARGET ID 0\\LOGICAL UNIT ID 0"


@pytest.mark.parametrize("root, port, written", (("0x80000002", 0, "Scsi"), ("0xffffffff80000002", 0, "Scsi"), ("0x80000002", 0, "scsi"), ("0xffffffff80000002", 2, "SCSI")))
def test_the_disks_name_is_read_in_a_program_of_either_width_and_in_any_letter_case(tmp_path, module_loader, root, port, written):  # noqa: F811
    trace = Calls(direct=True)
    trace.api("RegOpenKeyExW", [f"hKey={root}", f'lpSubKey=0x5ffd30:"{_escaped(SCSI.format(written, written, port, written))}"', "ulOptions=0x0", "samDesired=0x20019",
                                "phkResult=0x204"], module="sample.exe")
    trace.api("RegQueryValueExW", ["hKey=0x204", f"Key={HKLM}{SCSI.format('SCSI', 'SCSI', port, 'SCSI')}", 'lpValueName=0x5ffd30:"Identifier"', "lpReserved=0x0",
                                   "lpType=0x0", "lpData=0x5ffd60", "lpcbData=0x40"], module="sample.exe")
    assert found(trace, tmp_path, "antivm_generic_scsi")


def test_control_another_value_of_the_same_key_is_not_its_name(tmp_path, module_loader):  # noqa: F811
    key = HKLM + SCSI.format("SCSI", "SCSI", 0, "SCSI")
    trace = Calls(direct=True).value(key, "Type").value(HKLM + "HARDWARE\\DEVICEMAP\\SERIALCOMM", "Identifier")
    assert not found(trace, tmp_path, "antivm_generic_scsi")


@pytest.mark.parametrize("values, severity", (((("WINDOWS NT\\CURRENTVERSION", "ProductId"),), 1), ((("WINDOWS NT\\CURRENTVERSION", "DigitalProductId"),), 1),
                                              ((("WINDOWS NT\\CURRENTVERSION", "ProductId"), ("CRYPTOGRAPHY", "MachineGuid")), 3)))
def test_the_number_of_the_product_alone_is_a_weak_sign_and_hides_no_other(tmp_path, module_loader, values, severity):  # noqa: F811
    trace = Calls(direct=True)
    for key, name in values:
        trace.value(HKLM + "SOFTWARE\\MICROSOFT\\" + key, name)
    assert found(trace, tmp_path, "recon_fingerprint")["severity"] == severity
