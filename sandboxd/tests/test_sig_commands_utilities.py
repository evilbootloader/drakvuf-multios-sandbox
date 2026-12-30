"""The signatures on Windows' own command line programs: which program a command starts, not which letters are in it."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import CMD, DESKTOP, SAMPLE, TEMP, Trace, api, creates, matched, report
from sandboxd.tests.test_sig_commands_lolbas import commands
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SYSTEM = "C:\\Windows\\System32\\"


# --- copies and moves ------------------------------------------------------------------------------------------------------

def copies(tmp_path, *pairs):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    for old, new in pairs:
        api(trace, SAMPLE, "CopyFileExW", f"lpExistingFileName={old}", f"lpNewFileName={new}", "lpProgressRoutine=0x0", "lpData=0x0", "pbCancel=0x0",
            "dwCopyFlags=0x0")
    return set(matched(report(trace, tmp_path))) & {"alters_windows_utility", "overwrites_accessibility_utility"}


def test_a_later_harmless_copy_does_not_clear_the_match(tmp_path):
    assert copies(tmp_path, (SYSTEM + "CertReq.exe", SYSTEM + "Sethc.exe"), (SYSTEM + "WScript.exe", TEMP + "\\a.exe"),
                  (TEMP + "\\a.txt", TEMP + "\\b.txt")) == {"alters_windows_utility", "overwrites_accessibility_utility"}


def test_control_programs_whose_names_only_end_so(tmp_path):
    """What an installer puts in its place."""
    assert not copies(tmp_path, *((f"{TEMP}\\{name}", f"C:\\Program Files\\App\\{name}") for name in ("dotnet.exe", "csc.exe", "format.exe", "kiosk.exe")))


# --- which program ---------------------------------------------------------------------------------------------------------

STARTED = {
    "uses_windows_utilities_appcmd": f'"{SYSTEM}inetsrv\\APPCMD.exe" install module /name:a /image:C:\\x\\a.dll',
    "uses_windows_utilities_csvde_ldifde": "LDIFDE -f C:\\x\\a.ldf",
    "uses_windows_utilities_dsquery": f'"{SYSTEM}DSQuery.exe" user -limit 0',
    "uses_windows_utilities_finger": f'"{SYSTEM}finger.exe" a@x.example',
    "uses_windows_utilities_nltest": 'cmd /c "nltest /dclist:x"',
    "uses_windows_utilities_ntdsutil": "cmd.exe /cntds^util \"ac i ntds\" ifm",
    "uses_windows_utilities_cipher": "cipher /W:C:\\",
    "multiple_explorer_instances": 'C:\\Windows\\EXPLORER.exe /root,"C:\\x\\a.exe"',
    "system_info_discovery_cmd": "net  config workstation",
    "system_user_discovery_cmd": f'"{SYSTEM}WHOAMI.EXE" /all',
    "system_account_discovery_cmd": "net1.exe  localgroup administrators",
    "system_currently_loggedin_user_cmd": "quser",
    "domain_enumeration_commands": 'net  group "domain admins" /domain',
    "suspicious_command_tools": 'VSSADMIN list shadows "Internet Explorer"',
}


def test_a_program_is_found_however_it_is_written(tmp_path):
    found = commands(tmp_path, *STARTED.values())
    assert not {name: found.get(name) for name, line in STARTED.items() if line not in found.get(name, ())}


def test_control_the_same_words_as_arguments(tmp_path):
    """Substrings of other words, and names of files: `net ` in Internet, `cipher ` in an option, `del ` in model."""
    found = commands(
        tmp_path, "openssl.exe enc -cipher aes-256-cbc -in C:\\x\\model a.txt", f"cipher /e {DESKTOP}\\taxes", "appcmd.exe list site",
        '"C:\\Program Files\\App\\update.exe" --channel internet --keyword accord --prototype set', "explorer.exe /select,C:\\x\\root\\a.txt",
        "notepad.exe C:\\notes\\finger nltest.txt", "C:\\Program^ Files\\App\\router.exe --url https://x.internet/domain --user a")
    assert not (set(STARTED) | {"uses_windows_utilities"}) & set(found)


@pytest.mark.parametrize("image, found", [("ScreenConnect.Service.exe", True), ("ScreenConnect.WindowsClient.exe", False)])
def test_the_server_of_screenconnect_starts_a_shell(tmp_path, image, found):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    path = "C:\\Program Files (x86)\\ScreenConnect\\" + image
    trace.create(SAMPLE, 7500, path, f'"{path}"')
    trace.loads(7500)
    creates(trace, 7500, "cmd.exe /c whoami")
    assert ("potential_WebShell_Via_ScreenConnectServer" in matched(report(trace, tmp_path))) is found

def test_boot_settings_changed_by_a_process_that_only_the_kernel_saw(tmp_path):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    for n, line in enumerate(('BCDEdit.exe  /set {default}  "recoveryenabled"  No', "bcdedit /set {default} bootstatuspolicy ignoreallfailures")):
        trace.create(SAMPLE, 7500 + 8 * n, SYSTEM + "bcdedit.exe", line)
        trace.loads(7500 + 8 * n)
    found = matched(report(trace, tmp_path))["bcdedit_command"]
    assert {key for entry in found["data"] for key in entry} >= {"disables_system_recovery", "ignorefailures"}
    assert "driver_testsigning" not in str(found["data"])


@pytest.mark.parametrize("line, found", [("netsh  wlan  show  networks", True), ("net  view /all", True), ("netsh wlan show drivers", False)])
def test_a_look_at_the_network(tmp_path, line, found):
    assert ("system_network_discovery_cmd" in commands(tmp_path, line)) is found

# --- what an ordinary batch file adds --------------------------------------------------------------------------------------

def batch(tmp_path, *lines):
    """{signature: (severity, commands)} of a script: it runs in the shell of sandboxd's launch, which waited with ping before."""
    trace = Trace().waits()
    for n, line in enumerate(lines):
        image = SYSTEM + line.split()[0].upper() + ".EXE"
        creates(trace, CMD, line, image)
        trace.create(CMD, 7500 + 8 * n, image, line)
        trace.loads(7500 + 8 * n)
    found = matched(report(trace, tmp_path, "a.bat", b"@echo off\r\n"))
    return {name: (s["severity"], [e["command"] for e in s["data"] if "command" in e]) for name, s in found.items()}


def test_the_wait_of_the_launch_is_no_command_of_the_script(tmp_path):
    found = batch(tmp_path, "whoami /all")
    assert "suspicious_ping_use" not in found
    severity, seen = found["uses_windows_utilities"]
    assert (severity, sorted(seen)) == (2, [SYSTEM + "WHOAMI.EXE whoami /all", "whoami /all"])


@pytest.mark.parametrize("line", ("ping -n 9 127.0.0.1", "ping 127.0.0.1 /N 300", "ping 127.0.0.1 -n 3000000000"))
def test_a_wait_with_ping(tmp_path, line):
    assert batch(tmp_path, line)["suspicious_ping_use"][0] == 2


def test_an_administrators_batch_file_is_what_an_attackers_is(tmp_path):
    """Nobody can see from the commands who wrote them, so none counts for less because an administrator uses it."""
    found = batch(tmp_path, "net use Z: \\\\srv\\share", "xcopy C:\\a Z:\\a /s /y", "sc query spooler", "ipconfig /all", "reg query HKLM\\Software\\App", "ping -n 4 srv", "findstr /n shipping C:\\a\\orders.txt")
    assert all("findstr" not in line for line in found["suspicious_ping_use"][1])
    assert {name: s[0] for name, s in found.items() if s[1] and s[0] > 1} == {
        "system_network_discovery_cmd": 3, "uses_windows_utilities": 2, "uses_windows_utilities_xcopy": 2, "suspicious_ping_use": 2}


@pytest.mark.parametrize("share", ("https://files.example/x", "\\\\files.example@SSL\\DavWWWRoot\\x", "\\\\files.example@8080\\x", "\\\\files.example\\davwwwroot"))
def test_a_share_over_the_web_is_not_a_share_of_the_office(tmp_path, share):
    assert batch(tmp_path, f"net use Z: {share}")["mount_copy_to_webdav_share"][0] == 2


def test_control_other_uses_of_net(tmp_path):
    found = batch(tmp_path, "net use Z: \\\\srv\\share /user:corp\\u", "net user", "net start spooler", "net use Z: /delete")
    assert "mount_copy_to_webdav_share" not in found
