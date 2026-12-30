"""The signatures on PowerShell and cmd.exe: what a sample writes in one command does not end the search in the others, and is found as it is written."""
from __future__ import annotations

import base64
import time

import pytest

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
