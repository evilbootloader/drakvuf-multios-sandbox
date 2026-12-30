"""The commands and files of tools that steal Windows credentials are matched as the report writes them."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import WRITE, fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SYSTEM = "C:\\Windows\\System32\\"
OURS = {"mimikatz_modules", "registry_credential_dumping", "kerberos_credential_access_via_rubeus", "dump_lsa_via_windows_error_reporting"}
TOOL = "C:\\Users\\u\\Desktop\\t.exe"


@pytest.mark.parametrize("image, command, signature", [
    (TOOL, "t.exe privilege::debug sekurlsa::logonpasswords exit", "mimikatz_modules"),
    (TOOL, 't.exe "LSADUMP::SAM"', "mimikatz_modules"),
    (SYSTEM + "reg.exe", "reg save HKLM\\SAM C:\\Users\\Public\\s", "registry_credential_dumping"),
    (SYSTEM + "reg.exe", '"C:\\Windows\\System32\\reg.exe"  save hkey_local_machine\\system s.hiv /y', "registry_credential_dumping"),
    (SYSTEM + "cmd.exe", 'cmd /c "reg.exe save hklm\\security"', "registry_credential_dumping"),
    ("C:\\Users\\u\\Desktop\\Rubeus.exe", "Rubeus.exe kerberoast /nowrap", "kerberos_credential_access_via_rubeus"),
    (TOOL, "t.exe asktgt /user:admin /rc4:00", "kerberos_credential_access_via_rubeus"),
])
def test_a_tool_is_known_by_its_command(tmp_path, image, command, signature):
    assert OURS & set(Sample().process(300, image, command).matched(tmp_path)) == {signature}


@pytest.mark.parametrize("image, command", [
    (SYSTEM + "reg.exe", "reg save HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dhcp dhcp.hiv"),
    (SYSTEM + "reg.exe", "reg save HKLM\\SOFTWARE\\Vendor save-system.hiv"),
    (SYSTEM + "reg.exe", "reg query HKLM\\SAM"),
    (TOOL, "t.exe Parser::Token::next"),
    (TOOL, "t.exe hash /password:x"),
    (TOOL, "t.exe C:\\docs\\kerberoast.txt"),
])
def test_an_administrators_command_is_not_one(tmp_path, image, command):
    assert not OURS & set(Sample().process(300, image, command).matched(tmp_path))


@pytest.mark.parametrize("name, dumped", [("lsass_628.dmp", True), ("Lsass.exe.628.DMP", True), ("app.exe.628.dmp", False), ("lsass_628.txt", False)])
def test_a_dump_of_lsass_by_the_systems_crash_reporter(tmp_path, name, dumped):
    trace = Sample().process(300, SYSTEM + "WerFault.exe").create("\\??\\C:\\Users\\Public\\" + name, WRITE)
    assert ("dump_lsa_via_windows_error_reporting" in trace.matched(tmp_path)) is dumped
