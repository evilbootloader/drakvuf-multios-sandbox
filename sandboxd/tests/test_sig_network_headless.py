"""A browser started unseen to read its passwords is known by who had it started, wherever that program lies and whatever it is called."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

NAME = "browser_credential_theft_headless"
CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
HEADLESS = f'"{CHROME}" --headless --disable-logging --user-data-dir=C:\\x'


def starts(trace, command=HEADLESS, by=100):
    """The browser, which reads something of its own, as the one who has it started did."""
    trace.by(by).file("C:\\Windows\\win.ini")
    return trace.process(300, CHROME, command, by=by).file("C:\\Windows\\win.ini")


@pytest.mark.parametrize("image", ["\\Users\\u\\Desktop\\sample.exe", "\\Users\\u\\AppData\\Local\\Temp\\setup.exe", "\\Tools\\xsetup.exe"])
def test_by_the_sample(tmp_path, image):
    found = starts(Sample(image=image)).matched(tmp_path)[NAME]
    assert {"suspicious_parent": "C:" + image} in found["data"]


def test_through_a_shell(tmp_path):
    trace = Sample().process(200, "C:\\Windows\\System32\\cmd.exe", "cmd /c start chrome")
    trace.by(100).file("C:\\Windows\\win.ini")
    assert NAME in starts(trace, by=200).matched(tmp_path)


def test_a_browser_somebody_can_see_is_not(tmp_path):
    assert NAME not in starts(Sample(), f'"{CHROME}" https://www.example.com/').matched(tmp_path)


def test_an_installed_updater_is_none(tmp_path):
    assert NAME not in starts(Sample(image="\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe")).matched(tmp_path)