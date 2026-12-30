"""The signatures on PowerShell and cmd.exe: what a sample writes in one command does not end the search in the others, and is found as it is written."""
from __future__ import annotations

import base64
import sys
import time

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection
from sandboxd.tests.test_sig_commands_lolbas import commands
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

SCRIPT = base64.b64encode("Start-Sleep 1".encode("utf-16-le")).decode()


def test_base64_that_is_none_does_not_end_the_search(tmp_path):
    """AAAA is a character and a half, and é is in no alphabet of base64."""
    real = f"powershell -nop -w hidden -enc {SCRIPT}"
    found = commands(tmp_path, real, "powershell -e AAAA", "powershell -e é", "powershell -c [Convert]::FromBase64String('AAAA')")
    assert real in found["powershell_command_suspicious"]


def test_a_renamed_powershell_that_decodes_a_string(tmp_path):
    lines = ["C:\\x\\ps.exe -c [Convert]::FromBase64String('QUJD')", "C:\\x\\ps.exe -e AAAA", f"C:\\x\\ps.exe -e {SCRIPT}"]
    found = commands(tmp_path, *lines)
    assert set(lines) <= set(found["powershell_renamed"])


def test_control_an_option_that_only_begins_so(tmp_path):
    assert "powershell_renamed" not in commands(tmp_path, "app.exe -encoding utf8", "app.exe /e file", "app.exe -e word")


def test_words_in_base64_are_found_as_they_are_written(tmp_path):
    word = base64.b64encode(b"bypass").decode()
    line = f"powershell -c $a='{word}'"
    assert word == "YnlwYXNz" and commands(tmp_path, line)["powershell_command_suspicious"] == [line]


def test_control_ordinary_words_are_no_reversed_command(tmp_path):
    assert "powershell_reversed" not in commands(tmp_path, "app.exe send e-mail", "coupon-setup.exe /install")


SWITCHES = {
    "cmd /v:on /c set a=1": {"cmdline_switches", "cmdline_terminate"},
    '"C:\\Windows\\System32\\CMD.exe" /q/V/C"echo a"': {"cmdline_switches", "cmdline_terminate"},
    "cmd.exe /r whoami": {"cmdline_terminate"},
    "cmd /v:off /k prompt": set(),
    "cmd /k C:\\Users\\Vic\\a.cmd /verbose /c": set(),
    "C:\\cmdtools\\app.exe /verbose /config C:\\Vault": set(),
}


@pytest.mark.parametrize("line", SWITCHES)
def test_the_switches_of_the_shell_in_either_letter_case(tmp_path, line):
    assert set(commands(tmp_path, line)) & {"cmdline_switches", "cmdline_terminate"} == SWITCHES[line]


@pytest.mark.parametrize("text", ["$" * 32000, "=" * 32000, "frombase64string('" * 1800, "cmd " + "/v" * 16000, "cmd" + " " * 32000 + "x"],
                         ids=["dollars", "equal signs", "base64", "switches", "blanks"])
def test_the_time_does_not_grow_with_the_square_of_the_text(text):
    load_signatures(CapeConfigSection().community)
    cmdline_anomaly, powershell_command = (sys.modules["modules.signatures.windows." + name] for name in ("cmdline_anomaly", "powershell_command"))
    results = {"behavior": {"summary": {"executed_commands": ["powershell " + text, text]}}}
    began = time.process_time()
    for module, names in ((powershell_command, ("PowershellCommandSuspicious", "PowershellRenamed", "PowershellReversed", "PowershellVariableObfuscation")),
                          (cmdline_anomaly, ("CmdlineSwitches", "CmdlineTerminate", "PowershellRenamedCommandLine"))):
        for name in names:
            signature = getattr(module, name)(results)
            signature.run()
    assert time.process_time() - began < 1
