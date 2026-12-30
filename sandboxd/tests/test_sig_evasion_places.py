"""A signature looks for a name where a report has it: a share behind its server, padding inside a command, an object's name from its first character."""
from __future__ import annotations

import time

import pytest

from sandboxd.tests.test_sig_evasion_patterns import HKLM, Asks, module_loader, signature_class  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import HKCU, VOLUME, matched

MUP = "\\Device\\Mup\\"
POLICY = "\\SYSVOL\\corp.example\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\MACHINE\\Preferences\\Groups\\Groups.xml"


def found(trace, tmp_path):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return set(matched(results))


@pytest.mark.parametrize("name", (MUP + "dc1" + POLICY, MUP + ";LanmanRedirector\\;Z:000000000003e7a1\\dc1" + POLICY, "\\??\\UNC\\dc1" + POLICY,
                                  MUP + "dc1\\sysvol\\corp.example\\scripts\\logon.bat"))
def test_the_policies_of_a_domain_are_read_from_its_controllers_share(tmp_path, module_loader, name):  # noqa: F811
    assert {"accesses_sysvol", "writes_sysvol"} & found(Asks(direct=True).read(name), tmp_path) == {"accesses_sysvol"}


def test_a_file_put_there_is_a_write(tmp_path, module_loader):  # noqa: F811
    assert "writes_sysvol" in found(Asks(direct=True).write(MUP + "dc1\\SYSVOL\\corp.example\\scripts\\logon.bat"), tmp_path)


@pytest.mark.parametrize("name", (MUP + "files\\public\\Policies\\travel.docx", MUP + "files\\backup\\sysvol\\a\\policies\\x.txt",
                                  VOLUME + "\\Users\\u\\sysvol\\a\\scripts\\b.bat"))
def test_control_another_share_or_a_folder_of_that_name_is_no_domains(tmp_path, module_loader, name):  # noqa: F811
    assert not {"accesses_sysvol", "writes_sysvol"} & found(Asks(direct=True).read(name).write(name), tmp_path)


@pytest.mark.parametrize("name, ping", (("\\Device\\Mailslot\\NET\\NETLOGON", True), (MUP + "CORP\\MAILSLOT\\NET\\NETLOGON", True),
                                        ("\\Device\\Mailslot\\own", False)))
def test_a_controller_is_looked_for_by_its_mailslot(tmp_path, module_loader, name, ping):  # noqa: F811
    assert ("accesses_mailslot" in found(Asks(direct=True).write(name), tmp_path)) is ping


def runs(command):
    trace = Asks(direct=True)
    trace._created(100, VOLUME + trace.image, 300, "C:\\Windows\\System32\\cmd.exe", command)
    return trace


@pytest.mark.parametrize("command", ("cmd.exe /c" + " " * 260 + "payload.exe", "cmd.exe" + "\t" * 80 + "/c payload.exe", "cmd.exe " + "\r\n" * 100 + "/c payload.exe"))
def test_a_command_that_is_padded_out_of_sight(tmp_path, module_loader, command):  # noqa: F811
    assert "antiav_whitespace" in found(runs(command), tmp_path)


@pytest.mark.parametrize("command", ("cmd.exe /c msiexec /i a.msi" + " " * 24 + "/qn", "powershell.exe -Command \"if ($a) {\n\n" + " " * 40 + "Get-Date }\"",
                                     "cmd.exe /c echo a" + " " * 100))
def test_control_an_indented_command_is_none(tmp_path, module_loader, command):  # noqa: F811
    assert "antiav_whitespace" not in found(runs(command), tmp_path)


def test_a_long_command_of_spaces_takes_no_time(tmp_path, module_loader):  # noqa: F811
    found(runs("cmd.exe /c a"), tmp_path)
    signature, command = signature_class("antiav_whitespace"), "a" + (" " * 63 + "b") * 8000 + " " * 500_000
    began = time.monotonic()
    assert not signature({"behavior": {"summary": {"executed_commands": [command]}}}).run()
    assert time.monotonic() - began < 2


POLICIES = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"


@pytest.mark.parametrize("key, name, hides", ((HKCU + POLICIES, "TaskbarNoNotification", True), (HKLM + POLICIES[1:], "TaskbarNoNotification", True),
                                              (HKCU + POLICIES, "HideSCAHealth", True), (HKCU + POLICIES, "NoDriveTypeAutoRun", False)))
def test_the_notifications_are_hidden_by_the_value_windows_reads(tmp_path, module_loader, key, name, hides):  # noqa: F811
    assert ("stealth_hide_notifications" in found(Asks(direct=True).value_set(key, name, "1"), tmp_path)) is hides


@pytest.mark.parametrize("directory, sandboxie", (("\\Sandbox\\u\\DefaultBox", True), ("\\sandbox", True), ("\\Sandboxes", False), ("\\KnownDlls", False),
                                                  ("\\Sessions\\1\\BaseNamedObjects", False)))
def test_the_directory_of_sandboxie_is_asked_for(tmp_path, module_loader, directory, sandboxie):  # noqa: F811
    """apimon's record of w-d3: the object's name is an argument of its own, as the caller gave it."""
    trace = Asks(direct=True).api("NtOpenDirectoryObject", ["DirectoryHandle=0x0", "DesiredAccess=0x3", "ObjectAttributes=0x6c9b19edb0", f"ObjectName={directory}"],
                                  ret="0xc0000034", module="sample.exe")
    assert ("antisandbox_sboxie_objects" in found(trace, tmp_path)) is sandboxie
