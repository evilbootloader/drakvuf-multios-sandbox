"""Policies are looked for where Windows reads them, for the user and for the machine, and by the value that takes something away."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_system_registry import HKLM, MS, POLICIES, SYSTEM, WINDOWS, found, loader, set_value  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, VOLUME, Trace, matched

EXPLORER, POLICY_SYSTEM = WINDOWS + "\\Policies\\Explorer", WINDOWS + "\\Policies\\System"
OF_WINDOWS = "\\Software\\Policies\\Microsoft\\Windows"
SHELL_LOG = OF_WINDOWS + "\\PowerShell\\ScriptBlockLogging"
LOGGER = SYSTEM + "\\Control\\WMI\\Autologger"
EPP = HKLM + "\\SOFTWARE\\Classes\\*\\shellex\\ContextMenuHandlers\\EPP"

# signature, key below the hive, value, what takes it away, what gives it back
BOTH_HIVES = [
    ("disables_context_menus", EXPLORER, "NoTrayContextMenu", 1, 0),
    ("disables_context_menus", OF_WINDOWS + "\\Explorer", "DisableContextMenusInStart", 1, 0),
    ("disables_cpl_disable", POLICY_SYSTEM, "NoDispCPL", 1, 0),
    *(("disables_power_options", EXPLORER, name, 1, 0) for name in ("NoClose", "StartMenuLogOff", "NoLogoff")),
    *(("disables_power_options", POLICY_SYSTEM, name, 1, 0) for name in ("DisableChangePassword", "DisableLockWorkstation")),
    ("disables_startmenu_search", EXPLORER, "NoSearchFilesInStartMenu", 1, 0),
    ("removes_networking_icon", EXPLORER, "HideSCANetwork", 1, 0),
    ("removes_pinned_programs", OF_WINDOWS + "\\Explorer", "TaskbarNoPinnedList", 1, 0),
    ("removes_security_maintenance_icon", EXPLORER, "HideSCAHealth", 1, 0),
    ("removes_startmenu_defaults", EXPLORER, "NoSMMyDocs", 1, 0),
    ("removes_username_startmenu", EXPLORER, "NoUserNameInStartMenu", 1, 0),
    ("tampers_powershell_logging", SHELL_LOG, "EnableScriptBlockLogging", 0, 1),
    ("tampers_powershell_logging", OF_WINDOWS + "\\PowerShell\\Transcription", "EnableTranscripting", 0, 1),
]
ONE_KEY = [
    ("disables_event_logging", LOGGER + "\\EventLog-System", "Start", 0, 1),
    ("disables_event_logging", LOGGER + "\\EventLog-Application\\{11111111-2222-3333-4444-555555555555}", "Enabled", 0, 1),
    ("disables_windows_defender_logging", LOGGER + "\\DefenderApiLogger", "Start", 0, 1),
    ("removes_windows_defender_contextmenu", EPP, "", "", "{09A47860-11B0-4DA5-AFA5-26D86198A780}"),
    ("persistence_rdp_shadowing", POLICIES + "\\Windows NT\\Terminal Services", "Shadow", 2, 1),
]
CASES = [(signature, hive + key, *rest) for signature, key, *rest in BOTH_HIVES for hive in (HKCU, HKLM)] + ONE_KEY


@pytest.mark.parametrize("signature, key, name, off, on", CASES, ids=lambda v: str(v)[-40:].rsplit("\\", 1)[-1])
def test_a_policy_is_found_in_the_hive_it_is_written_to(tmp_path, signature, key, name, off, on):
    assert signature in found(tmp_path, (key, name, on), (key, name, off), (key, name, on))


def test_a_policy_for_the_machine_alone_does_not_make_a_report_malicious(tmp_path):
    """Nor does one for the machine beside it take anything from the user's."""
    kiosk = [(HKLM + EXPLORER, "NoClose", 1), (HKLM + EXPLORER, "HideSCAHealth", 1), (HKCU + EXPLORER, "NoClose", 0)]
    names = ("disables_power_options", "removes_security_maintenance_icon")
    matches = found(tmp_path, *kiosk)
    assert [matches[name]["confidence"] for name in names] == [60, 60]
    matches = found(tmp_path, *kiosk, (HKCU + EXPLORER, "NoLogoff", 1))
    assert matches[names[0]]["confidence"] == 100


def test_control_policies_given_back_and_what_is_written_beside_them(tmp_path):
    """Logging switched on by an administrator, a provider an installer registers, the shell's execution policy, Remote Desktop's own settings."""
    matches = found(tmp_path, *((key, name, on) for _, key, name, _, on in CASES),
                    (HKLM + OF_WINDOWS + "\\PowerShell", "ExecutionPolicy", "RemoteSigned"), (HKLM + OF_WINDOWS + "\\PowerShell", "EnableScripts", 1),
                    (LOGGER + "\\EventLog-Application\\{11111111-2222-3333-4444-555555555555}", "EnableLevel", 0),
                    (POLICIES + "\\Windows NT\\Terminal Services", "MaxIdleTime", 900000), (HKCU + EXPLORER, "NoDriveTypeAutoRun", 255))
    assert set(matches) & {row[0] for row in CASES} == set()


def test_the_scan_entry_of_defender_is_deleted(tmp_path):
    """regmon.cpp prints a deletion with the key alone."""
    trace = Trace(direct=True)
    trace.records.append(trace._record("regmon", "NtDeleteKey", Key=EPP))
    assert "removes_windows_defender_contextmenu" in matched(trace.run(tmp_path))


@pytest.mark.parametrize("mode", ["Minimal", "Network"])
def test_a_service_that_starts_in_safe_mode(tmp_path, mode):
    assert "persistence_safeboot" in found(tmp_path, (SYSTEM + "\\Control\\SafeBoot\\" + mode + "\\x", "", "Service"))


def test_defender_is_taken_out_with_dism(tmp_path):
    def command(line):
        trace = Trace(direct=True)
        trace._created(100, VOLUME + trace.image, 300, "C:\\Windows\\System32\\Dism.exe", line)
        return "disables_windows_defender_dism" in matched(trace.run(tmp_path))
    assert command("Dism /online /Disable-Feature /FeatureName:Windows-Defender /Remove /NoRestart")
    assert command('Dism /online /Disable-Feature /FeatureName:"Windows-Defender-Gui"')
    assert not command("Dism /online /Disable-Feature /FeatureName:SMB1Protocol")
    assert not command("Dism /online /Enable-Feature /FeatureName:Windows-Defender")


def test_a_registry_that_is_only_read_switches_nothing_off(tmp_path):
    trace = Trace(direct=True)
    for _, key, name, _, _ in CASES:
        trace.api("NtQueryValueKey", ["KeyHandle=0xb0", f"Key={key}", f'ValueName=0x5ffd50:"{name}"', "KeyValueInformationClass=0x2",
                                      "KeyValueInformation=0x5ffd60", "Length=0x90", "ResultLength=0x5ffd70"])
    assert set(matched(trace.run(tmp_path))) & {row[0] for row in CASES} == set()


@pytest.mark.parametrize("signature, key, name, data", [
    ("disables_auto_app_termination", POLICIES + "\\Windows\\System", "AllowBlockingAppsAtShutdown", 1),
    ("disables_appv_virtualization", POLICIES + "\\AppV\\Client\\Virtualization", "EnableDynamicVirtualization", 0),
    ("disables_power_options", SYSTEM + "\\Control\\Power", "CsEnabled", 0),
    ("disables_restore_default_state", POLICIES + "\\Windows\\WinRE", "DisableSetup", 1),
    ("modify_oem_information", MS + "\\Windows\\CurrentVersion\\OEMInformation", "Manufacturer", "x"),
    ("modify_oem_information", HKLM + POLICY_SYSTEM, "legalnoticecaption", "x"),
    ("disables_context_menus", HKCU + EXPLORER, "NoTrayContextMenu", 1),
], ids=lambda v: str(v)[-30:].rsplit("\\", 1)[-1])
def test_control_patterns_that_were_right(tmp_path, signature, key, name, data):
    """never4.py doubts them: regular expressions that reach the check through a variable."""
    assert signature in found(tmp_path, (key, name, data))
