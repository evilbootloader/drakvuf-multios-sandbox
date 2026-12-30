"""Signatures that compare a key, a file or a program's path as text, and not with a regular expression: by its real name, and an exemption by the
program's own file."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_system_registry import DLL, HKLM, MS, NT, POLICIES, SYSTEM, loader, set_value  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, ROAMING, VOLUME, Trace, matched

LSA = SYSTEM + "\\Control\\Lsa"
TYPELIB = HKLM + "\\SOFTWARE\\Classes\\TypeLib\\{3FF1AAB8-F3D8-11D4-825D-00104B3646C0}\\1.0\\0\\win64"
AMSI = HKCU + "_Classes\\CLSID\\{FDB00E52-A214-4AA1-8FBA-4357BB0072EC}\\InprocServer32"
CPLS = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cpls"
AUTODIAL = SYSTEM + "\\Services\\WinSock2\\Parameters"
SCENARIO = SYSTEM + "\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"
FAKE = ("\\Users\\Public\\Program Files\\x.exe", "\\Users\\u\\Windows\\System32\\svchost.exe", "\\Users\\u\\windows\\microsoft.net\\x.exe",
        "\\Users\\u\\ikernel.exe")


def run(tmp_path, trace):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


# signature, key, value, what a sample writes, what an ordinary program or Windows does
WRITES = [
    ("pendingfilerenameoperations_Operations", SYSTEM + "\\Control\\Session Manager", "AllowProtectedRenames", 1, 0),
    ("disable_driver_via_hvcidisallowedimages", SYSTEM + "\\Control\\CI\\Config", "HVCIDisallowedImages", "WdFilter.SYS", ""),
    ("disable_driver_via_blocklist", SYSTEM + "\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable", 0, 1),
    ("disable_hypervisor_protected_code_integrity", SCENARIO, "Enabled", 0, 1),
    ("disable_hypervisor_protected_code_integrity", SYSTEM + "\\Control\\DeviceGuard", "HypervisorEnforcedCodeIntegrity", 0, 1),
    ("add_windows_defender_exclusions", POLICIES + "\\Windows Defender\\Exclusions\\Extensions", ".EXE", 0, None),
    ("add_windows_defender_exclusions", MS + "\\Windows Defender\\Exclusions\\Extensions", "ps1", "0", None),
    ("persistence_via_autodial_dll_registry", AUTODIAL, "AutodialDLL", "C:\\Users\\u\\rasadhlp.dll", "C:\\Windows\\System32\\rasadhlp.dll"),
    ("dll_hijacking_via_waas_medic_svc_com_typelib", TYPELIB, "", "C:\\Users\\u\\xWaaSMedicPS.DLL", "C:\\Windows\\System32\\WaaSMedicPS.dll"),
    ("amsi_bypass_via_com_registry", AMSI, "", DLL, None),
    ("load_dll_via_control_panel", HKCU + CPLS, "x", DLL, 1),
    ("load_dll_via_control_panel", HKLM + CPLS.replace("Software", "SOFTWARE\\WOW6432Node"), "x", "C:\\Windows\\Temp\\x.cpl", ""),
]


@pytest.mark.parametrize("signature, key, name, bad, good", WRITES, ids=lambda v: str(v).rsplit("\\", 1)[-1])
def test_a_written_value_is_found_by_the_real_name_of_its_key(tmp_path, signature, key, name, bad, good):
    """Through NtSetValueKey: what KernelBase calls for RegSetValueEx, of which reg.exe and most of Windows' own programs leave no other trace."""
    found = run(tmp_path, set_value(Trace(direct=True), key, name, bad))[signature]
    assert found["severity"] == 3 and found["confidence"] == 100
    if good is not None:
        assert signature not in run(tmp_path, set_value(Trace(direct=True), key, name, good))


@pytest.mark.parametrize("image", FAKE)
def test_a_program_in_a_folder_that_is_called_like_a_trusted_one_is_not_left_out(tmp_path, image):
    trace = Trace(direct=True, image=image)
    for _, key, name, bad, _ in WRITES:
        set_value(trace, key, name, bad)
    reads(trace, NT + "\\Winlogon", "DefaultPassword")
    trace.create("\\??\\C:" + ROAMING + "\\Microsoft\\Protect\\CREDHIST")
    trace._created(100, VOLUME + image, 300, "C:\\x\\chrome.exe", "chrome.exe --headless --dump-dom http://ip-api.com/json")
    trace.api("CreateProcessInternalW", ["lpApplicationName=0x0", 'lpCommandLine=0x1:"chrome.exe --headless --dump-dom http://ip-api.com/json"',
                                         "dwCreationFlags=0x0"], ret="0x1")
    found = run(tmp_path, trace)
    assert {row[0] for row in WRITES} - set(found) == set()
    assert {"access_auto_logons_via_registry", "credential_access_via_windows_credential_history",
            "potential_location_discovery_via_unusual_process"} <= set(found)


def test_what_regedit_imports_is_what_the_sample_wants(tmp_path):
    trace = Trace(direct=True, image="\\Windows\\regedit.exe")
    assert "disable_hypervisor_protected_code_integrity" in run(tmp_path, set_value(trace, SCENARIO, "Enabled", 0))


def reads(trace, key, name):
    return trace.api("NtQueryValueKey", ["KeyHandle=0xb0", f"Key={key}", f'ValueName=0x5ffd50:"{name}"', "KeyValueInformationClass=0x2",
                                         "KeyValueInformation=0x5ffd60", "Length=0x90", "ResultLength=0x5ffd70"])


def test_a_program_that_registers_its_own_control_panel_is_a_weak_sign(tmp_path):
    """As the installers of sound and graphics drivers do. The category `bypass` alone makes a report malicious above 70 (scoring.py)."""
    trace = set_value(Trace(direct=True), HKLM + CPLS, "Sound", "C:\\Program Files\\Realtek\\RtkCpl.cpl")
    found = run(tmp_path, trace)["load_dll_via_control_panel"]
    assert (found["severity"], found["confidence"]) == (1, 60)
    # One of its own beside it is still seen
    assert run(tmp_path, set_value(trace, HKLM + CPLS, "x", DLL))["load_dll_via_control_panel"]["severity"] == 3


def test_the_stored_logon_password_is_read_and_not_only_written(tmp_path):
    assert "access_auto_logons_via_registry" in run(tmp_path, reads(Trace(direct=True), NT + "\\Winlogon", "DefaultPassword"))
    # What every logon script and installer asks for beside it
    assert "access_auto_logons_via_registry" not in run(tmp_path, reads(Trace(direct=True), NT + "\\Winlogon", "DefaultUserName"))
    powershell = Trace(direct=True, image="\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    assert "access_auto_logons_via_registry" in run(tmp_path, reads(powershell, NT + "\\Winlogon", "DefaultPassword"))


@pytest.mark.parametrize("key, there", [("JD", True), ("Skew1", True), ("GBG", True), ("Data", True), ("SspiCache", False), ("FipsAlgorithmPolicy", False)])
def test_the_four_keys_the_boot_key_is_made_of(tmp_path, key, there):
    """Their classes are read, which are no values: every program that uses TLS opens keys beside them."""
    trace = Trace(direct=True).api("NtOpenKeyEx", ["KeyHandle=0x5ffd10", "DesiredAccess=0x20019", "ObjectAttributes=0x5ffd40", f"Key={LSA}\\{key}",
                                                   "OpenOptions=0x0"])
    assert ("access_boot_key_via_registry" in run(tmp_path, trace)) == there


def test_a_program_of_the_guest_may_read_the_history_of_passwords(tmp_path):
    name, signature = "\\??\\C:" + ROAMING + "\\Microsoft\\Protect\\CREDHIST", "credential_access_via_windows_credential_history"
    assert signature in run(tmp_path, Trace(direct=True).create(name))
    assert signature not in run(tmp_path, Trace(direct=True, image="\\Program Files\\Backup\\backup.exe").create(name))
    # robocopy.exe copies what it is told to
    assert signature in run(tmp_path, Trace(direct=True, image="\\Windows\\System32\\Robocopy.exe").create(name))


def test_the_ownership_of_a_file_of_windows_is_taken(tmp_path):
    def command(line):
        trace = Trace(direct=True)
        trace._created(100, VOLUME + trace.image, 300, "C:\\Windows\\System32\\takeown.exe", line)
        return run(tmp_path, trace).get("file_ownership_takeover")
    for path in ("C:\\Windows\\System32\\x.dll", "D:\\Windows\\SysWOW64\\x.dll", "C:/Windows/notepad.exe"):
        assert command(f"takeown /f {path}")["severity"] == 3
    assert command("takeown /f C:\\Users\\u\\old.txt") is None


def test_the_pipe_that_switched_windows_file_protection_off(tmp_path):
    trace = Trace(direct=True).write("\\Device\\NamedPipe\\sfcapi")
    found = run(tmp_path, trace.write(VOLUME + "\\Windows\\System32\\x.dll"))["disables_wfp"]
    assert found["data"][-1] == {"Likely to allow modification of": "C:\\Windows\\System32\\x.dll"}
    assert "disables_wfp" not in run(tmp_path, Trace(direct=True).write("\\Device\\NamedPipe\\x").write(VOLUME + "\\Windows\\System32\\x.dll"))
