"""The signatures on settings, protections and autostart keys match the key as the report names it, and look at what was written to it."""
from __future__ import annotations

import pytest

from sandboxd.tests.windows_records import HKCU, Trace, fresh_loader, matched, summary

HKLM = "\\REGISTRY\\MACHINE"
MS = HKLM + "\\SOFTWARE\\Microsoft"
WINDOWS = "\\Software\\Microsoft\\Windows\\CurrentVersion"
NT = MS + "\\Windows NT\\CurrentVersion"
POLICIES = HKLM + "\\SOFTWARE\\Policies\\Microsoft"
SYSTEM = HKLM + "\\SYSTEM\\ControlSet001"
INTERNET, IE = HKCU + WINDOWS + "\\Internet Settings", HKCU + "\\Software\\Microsoft\\Internet Explorer\\Main"
CENTER = MS + "\\Security Center"
PROFILES = SYSTEM + "\\Services\\SharedAccess\\Parameters\\FirewallPolicy"
DLL = "C:\\Users\\u\\x.dll"


@pytest.fixture(scope="module", autouse=True)
def loader():
    """fresh_loader once for the file: to load the signatures takes longer than a run."""
    yield from fresh_loader.__wrapped__()


def set_value(trace, key, name, data, through_the_api=True):
    """A value written, as a trace has it (job w-probe3, 2026-12-30): the system call, regmon's record of it, and apimon's at its end. A number is
    a REG_DWORD, bytes a REG_BINARY, which regmon prints as bytes both."""
    kind = {int: "0x4", bytes: "0x3"}.get(type(data), "0x1")
    raw = data.to_bytes(4, "little") if isinstance(data, int) else data
    size = hex(2 * len(data) + 2 if isinstance(data, str) else len(raw))
    trace.service("NtSetValueKey", {"KeyHandle": "0xb0", "ValueName": name, "TitleIndex": "0x0", "Type": kind, "Data": "0x5ffd30", "DataSize": size},
                  ("regmon", {"Key": key, "ValueName": name or "(Default)", "Value": data if isinstance(data, str) else raw.hex(" "), "RegOptions": ""}))
    if through_the_api:
        trace.api("NtSetValueKey", ["KeyHandle=0xb0", f"Key={key}", f'ValueName=0x5ffd50:"{name}"', "TitleIndex=0x0", f"Type={kind}",
                                    "Data=0x5ffd30", f"DataSize={size}"])
    return trace


def found(tmp_path, *writes, **kw):
    trace = Trace(direct=True)
    for write in writes:
        set_value(trace, *write, **kw)
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


# signature, key, value, what a sample writes, what leaves the protection on
PROTECTIONS = [
    *(("disables_browser_warn", INTERNET, name, 0, 1) for name in (
        "WarnOnBadCertRecving", "WarnOnBadCertSending", "WarnOnHTTPSToHTTPRedirect", "WarnOnZoneCrossing", "WarnOnPostRedirect")),
    ("disables_browser_warn", INTERNET, "IEHardenIENoWarn", 1, 0),
    ("disables_browser_warn", IE, "NoProtectedModeBanner", 1, 0),
    ("disables_system_restore", NT + "\\SystemRestore", "DisableSR", 1, 0),
    ("disables_system_restore", POLICIES + "\\Windows NT\\SystemRestore", "DisableSR", 1, 0),
    ("disables_system_restore", POLICIES + "\\Windows NT\\SystemRestore", "DisableConfig", 1, 0),
    ("disables_wer", MS + "\\Windows\\Windows Error Reporting", "Disabled", 1, 0),
    ("disables_windows_file_protection", NT + "\\Winlogon", "SFCDisable", 0xFFFFFF9D, 0),
    ("disables_windows_file_protection", NT + "\\Winlogon", "SFCScan", 0, 1),
    ("disables_windowsupdate", POLICIES + "\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate", 1, 0),
    ("disables_windowsupdate", POLICIES + "\\Windows\\WindowsUpdate\\AU", "AUOptions", 1, 4),
    ("disables_windowsupdate", MS + "\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update", "AUOptions", 1, 4),
    ("modify_security_center_warnings", CENTER, "AntiVirusDisableNotify", 1, 0),
    ("modify_security_center_warnings", POLICIES + "\\Windows NT\\Security Center", "FirewallOverride", 1, 0),
    ("disables_smartscreen", MS + "\\Windows\\CurrentVersion\\Explorer", "SmartScreenEnabled", "Off", "RequireAdmin"),
    ("disables_smartscreen", HKCU + WINDOWS + "\\AppHost", "EnableWebContentEvaluation", 0, 1),
    ("disables_smartscreen", POLICIES + "\\MicrosoftEdge\\PhishingFilter", "EnabledV9", 0, 1),
    ("disables_windows_defender", POLICIES + "\\Windows Defender", "DisableAntiSpyware", 1, 0),
    ("disables_windows_defender", MS + "\\Windows Defender", "DisableAntiVirus", 1, 0),
    ("disables_windows_defender", POLICIES + "\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", 1, 0),
    ("disables_windows_defender", MS + "\\Windows Defender\\Features", "TamperProtection", 4, 5),
    ("disables_windows_defender", POLICIES + "\\Windows Defender\\Spynet", "SubmitSamplesConsent", 2, 1),
    ("disables_windows_defender", POLICIES + "\\Windows Defender\\Spynet", "SpynetReporting", 0, 2),
    ("disables_windows_defender", POLICIES + "\\Windows Defender\\Threats\\ThreatSeverityDefaultAction", "5", "6", "2"),
    ("disables_windows_defender", SYSTEM + "\\Services\\WinDefend", "Start", 4, 2),
    ("disables_security", MS + "\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", 0, 1),
    *(("disables_security", CENTER, name, 1, 0) for name in (
        "AntiVirusOverride", "AntiVirusDisableNotify", "FirewallDisableNotify", "FirewallOverride", "UpdatesDisableNotify", "UacDisableNotify")),
    ("disables_security", PROFILES + "\\StandardProfile", "EnableFirewall", 0, 1),
    ("disables_security", PROFILES + "\\PublicProfile", "EnableFirewall", 0, 1),
    ("disables_security", PROFILES + "\\DomainProfile", "DisableNotifications", 1, 0),
    ("disables_security", PROFILES + "\\StandardProfile", "DoNotAllowExceptions", 0, 1),
    ("disables_security", POLICIES + "\\Windows Defender", "DisableAntiSpyware", 1, 0),
    ("disables_security", HKCU + WINDOWS + "\\Notifications\\Settings\\Windows.Defender.SecurityCenter", "Enabled", 0, 1),
    ("disables_security", POLICIES + "\\Windows\\System", "EnableSmartScreen", 0, 1),
    ("tampers_etw", MS + "\\.NETFramework", "ETWEnabled", 0, 1),
    ("tampers_etw", HKCU + "\\Environment", "COMPlus_ETWEnabled", "0", "1"),
    ("tampers_etw", SYSTEM + "\\Control\\Session Manager\\Environment", "COMPlus_ETWEnabled", "0", "1"),
]


@pytest.mark.parametrize("signature, key, name, off, on", PROTECTIONS, ids=lambda v: str(v).rsplit("\\", 1)[-1])
def test_a_protection_is_switched_off_by_the_value_that_does_it(tmp_path, signature, key, name, off, on):  # noqa: F811
    """The kernel has the name of a key that is there in capitals. No harmless write before it or after it takes the match back."""
    matches = found(tmp_path, (key.upper(), name, on), (key.upper(), name, off), (key.upper(), name, on))
    assert signature in matches
    listed = [list(row.values())[0] for row in matches[signature]["data"]]
    assert not listed or listed[0].endswith("\\" + name)


def test_control_the_same_values_put_right_are_no_protection_switched_off(tmp_path):
    """What a script writes that undoes the damage."""
    assert set(found(tmp_path, *((key, name, on) for _, key, name, _, on in PROTECTIONS))) & {row[0] for row in PROTECTIONS} == set()


def test_a_harmless_write_through_the_api_hides_none_made_past_it(tmp_path):
    key = POLICIES + "\\Windows Defender"
    trace = set_value(Trace(direct=True), key, "DisableAntiSpyware", 0)
    set_value(trace, key, "DisableAntiSpyware", 1, through_the_api=False)
    assert "disables_windows_defender" in matched(trace.run(tmp_path))


def test_a_value_that_could_not_be_read_counts_as_written(tmp_path):
    trace = Trace(direct=True)
    trace.service("NtSetValueKey", {"KeyHandle": "0xb0", "ValueName": "DisableSR"},
                  ("regmon", {"Key": NT + "\\SystemRestore", "ValueName": "DisableSR", "Value": None, "Unread": "Value", "RegOptions": ""}))
    assert "disables_system_restore" in matched(trace.run(tmp_path))
    # Other data put there by another thread during the call
    trace = Trace(direct=True)
    trace.service("NtSetValueKey", {"KeyHandle": "0xb0", "ValueName": "DisableSR"},
                  ("regmon", {"Key": NT + "\\SystemRestore", "ValueName": "DisableSR", "Value": "00 00 00 00", "ValueAtEntry": "01 00 00 00",
                              "RegOptions": ""}))
    assert "disables_system_restore" in matched(trace.run(tmp_path))


def test_an_exclusion_is_one_whatever_the_excluded_file_is_called(tmp_path):
    for kind, name in (("Paths", "C:\\Users\\u\\disable.exe"), ("Processes", "x.exe"), ("Extensions", ".exe")):
        assert "disables_windows_defender" in found(tmp_path, (POLICIES + "\\Windows Defender\\Exclusions\\" + kind, name, 0))


def test_control_a_script_that_hardens_windows_takes_no_protection_away(tmp_path):
    """Settings of Microsoft's security baseline. The keys are made first."""
    defender = POLICIES + "\\Windows Defender"
    writes = [(defender, "PUAProtection", 1), (defender, "DisableRoutinelyTakingAction", 0), (defender + "\\MpEngine", "MpCloudBlockLevel", 2),
              (defender + "\\Real-Time Protection", "DisableBehaviorMonitoring", 0),
              (defender + "\\Spynet", "SpynetReporting", 2), (defender + "\\Spynet", "SubmitSamplesConsent", 1),
              (defender + "\\Windows Defender Exploit Guard\\ASR\\Rules", "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "1"),
              (defender + "\\Windows Defender Exploit Guard\\Network Protection", "EnableNetworkProtection", 1),
              (POLICIES + "\\Windows\\System", "EnableSmartScreen", 1), (POLICIES + "\\Windows\\System", "ShellSmartScreenLevel", "Block"),
              (MS + "\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin", 2),
              (POLICIES + "\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate", 0), (POLICIES + "\\Windows\\WindowsUpdate\\AU", "AUOptions", 4),
              (NT + "\\Winlogon", "CachedLogonsCount", "4")]
    trace = Trace(direct=True)
    for key, name, data in writes:
        trace.service("NtCreateKey", {"KeyHandle": "0x5ffd10", "DesiredAccess": "0x2001f", "ObjectAttributes": "0x5ffd40", "Disposition": "0x1"},
                      ("regmon", {"Key": key, "RegOptions": ""}))
        set_value(trace, key, name, data)
    results = trace.run(tmp_path)
    assert len(summary(results)["write_keys"]) > len(writes)
    # (modify_uac_prompt: ConsentPromptBehaviorAdmin, whatever is written to it, as before)
    assert set(matched(results)) & {row[0] for row in PROTECTIONS} == set()


# signature, key, value, what is written there
AUTOSTART = [
    *(("persistence_autorun", NT + key, name, DLL) for key, name in (
        ("\\Winlogon", "Shell"), ("\\Winlogon", "Userinit"), ("\\Winlogon\\Notify\\x", "DllName"), ("\\Windows", "AppInit_DLLs"),
        ("\\Image File Execution Options\\sethc.exe", "Debugger"))),
    ("persistence_autorun", HKCU + "\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell", "explorer.exe, x.exe"),
    ("persistence_autorun", MS + "\\Active Setup\\Installed Components\\{11111111-2222-3333-4444-555555555555}", "StubPath", DLL),
    ("persistence_autorun", SYSTEM + "\\Control\\Session Manager\\AppCertDlls", "x", DLL),
    ("persistence_autorun", HKCU + "\\Software\\Microsoft\\Command Processor", "AutoRun", DLL),
    *(("persistence_bootexecute", SYSTEM + "\\Control\\Session Manager", name, "autocheck x") for name in (
        "BootExecute", "SetupExecute", "Execute", "S0InitialCommand")),
    ("persistence_shim_database", NT + "\\AppCompatFlags\\Custom\\putty.exe", "{11111111-2222-3333-4444-555555555555}.sdb", b"\1\2\3\4\5\6\7\x08"),
    ("persistence_shim_database", NT + "\\AppCompatFlags\\InstalledSDB\\{11111111-2222-3333-4444-555555555555}", "DatabasePath", "C:\\x.sdb"),
    ("uac_bypass_fodhelper", HKCU + "_Classes\\ms-settings\\shell\\open\\command", "", "C:\\Users\\u\\x.exe"),
    ("uac_bypass_fodhelper", HKCU + "_Classes\\ms-settings\\shell\\open\\command", "DelegateExecute", ""),
    ("modify_desktop_wallpaper", HKCU + "\\Control Panel\\Desktop", "Wallpaper", "C:\\Users\\u\\note.bmp"),
    ("modify_desktop_wallpaper", HKCU + "\\Software\\Microsoft\\Internet Explorer\\Desktop\\General", "Wallpaper", "C:\\Users\\u\\note.bmp"),
]


@pytest.mark.parametrize("signature, key, name, data", AUTOSTART, ids=lambda v: str(v).rsplit("\\", 1)[-1])
def test_an_autostart_key_is_found_by_its_real_name(tmp_path, signature, key, name, data):  # noqa: F811
    assert signature in found(tmp_path, (key, name, data))


def test_a_shim_database_is_found_where_it_is_put(tmp_path):
    for name in ("Custom\\Custom64\\{1}.sdb", "Custom\\{1}.sdb", "CustomSDB\\{1}.sdb"):
        trace = Trace(direct=True).create("\\??\\C:\\Windows\\AppPatch\\" + name).write("\\Device\\HarddiskVolume2\\Windows\\AppPatch\\" + name)
        assert "persistence_shim_database" in matched(trace.run(tmp_path))
    trace = Trace(direct=True).create("\\??\\C:\\Program Files\\App\\Custom\\x.sdb").write("\\Device\\HarddiskVolume2\\Program Files\\App\\Custom\\x.sdb")
    assert "persistence_shim_database" not in matched(trace.run(tmp_path))


def test_control_what_an_installer_and_windows_write_beside_those_keys(tmp_path):
    component = HKCU + "\\Software\\Microsoft\\Active Setup\\Installed Components\\{89820200-ECBD-11cf-8B85-00AA005B4340}"
    matches = found(tmp_path, (component, "Version", "11,0,22621,1"), (component, "Locale", "*"),
                    (NT + "\\Winlogon", "LastLogOffEndTimePerfCounter", 5), (NT + "\\Image File Execution Options\\app.exe", "UseLargePages", 1),
                    (SYSTEM + "\\Control\\Session Manager", "PendingFileRenameOperations", "\\??\\C:\\x"),
                    (HKCU + "\\Software\\Microsoft\\Command Processor", "EnableExtensions", 1),
                    (IE, "IE9TourShown", 1), (CENTER + "\\Monitoring\\SomeAntivirus", "DisableMonitoring", 1),
                    (HKCU + "\\Control Panel\\Desktop", "ScreenSaveTimeOut", "900"), (NT + "\\AppCompatFlags\\Layers", "C:\\app.exe", "~ HIGHDPIAWARE"))
    assert set(matches) & {row[0] for row in (*AUTOSTART, *PROTECTIONS)} == set()


def test_what_a_company_s_script_sets_too_counts_as_much_as_when_an_attacker_does(tmp_path):
    """scoring.py takes `ransomware` and `banker` for malicious above 70, and nobody can see from the value who wrote it."""
    matches = found(tmp_path, (HKCU + "\\Control Panel\\Desktop", "Wallpaper", "C:\\Windows\\Web\\corp.jpg"), (INTERNET, "WarnOnZoneCrossing", 0),
                    (POLICIES + "\\Windows NT\\SystemRestore", "DisableSR", 1))
    for name in ("modify_desktop_wallpaper", "disables_browser_warn", "disables_system_restore"):
        assert matches[name]["confidence"] == 100


def test_a_check_whether_uac_is_on_is_a_read_of_its_value(tmp_path):
    key = MS + "\\Windows\\CurrentVersion\\Policies\\System"
    trace = Trace(direct=True)
    trace.api("NtQueryValueKey", ["KeyHandle=0xb0", f"Key={key}", 'ValueName=0x5ffd50:"EnableLUA"', "KeyValueInformationClass=0x2",
                                  "KeyValueInformation=0x5ffd60", "Length=0x90", "ResultLength=0x5ffd70"])
    match = matched(trace.run(tmp_path))["checks_uac_status"]
    # An installer looks as well
    assert match["severity"] == 1
    # To switch it off is another signature's
    assert "checks_uac_status" not in found(tmp_path, (key, "EnableLUA", 0))
