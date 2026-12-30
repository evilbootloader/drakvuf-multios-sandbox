"""An automatic proxy script is seen whoever sets it and by whatever call, with the address that was set."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import HKCU, fresh_loader, matched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

NAME = "sets_autoconfig_url"
KEY = HKCU + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
EVIL = "http://evil.example/p.pac"
PROFILE = "\\Users\\u\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\ab12cd34.default-release\\"
OURS = 'user_pref("network.proxy.autoconfig_url", "%s");' % EVIL


def evidence(trace, tmp_path):
    found = trace.matched(tmp_path).get(NAME)
    return found and [d for d in found["data"] if "type" not in d]


def sets(trace, value):
    """RegSetValueExW: the kernel's record of it, then ntdll's call, which has the text only where the two are joined."""
    trace.value(KEY, "AutoConfigURL", value)
    trace.records[-1]["ValueName"] = "AutoConfigURL"
    record = trace.records.pop()
    trace.call("NtSetValueKey", KeyHandle=0x204, ValueName="AutoConfigURL", Type=1, Data=0x5FFD30, DataSize=2 * len(value) + 2)
    trace.records.insert(-1, record)
    return trace


@pytest.mark.parametrize("path, found", [
    ("C:\\Users\\u\\Desktop\\chrome.exe", True), ("C:\\Program Files\\Java\\jre\\bin\\java.exe", True),
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", False)])
def test_by_whom(tmp_path, path, found):
    assert (evidence(Sample().process(300, path).value(KEY, "AutoConfigURL", EVIL), tmp_path) is not None) is found


def test_the_value_that_was_set(tmp_path):
    assert evidence(sets(Sample(), EVIL), tmp_path) == [{"InternetSettings": EVIL}]


def test_a_script_taken_away_is_no_hijack(tmp_path):
    assert evidence(sets(Sample(), ""), tmp_path) is None


@pytest.mark.parametrize("text, shown", [
    ('user_pref("a", "benign"); ' + OURS, EVIL), ("(x) " + OURS, EVIL), (OURS.replace('"', "'"), EVIL),
    ("network.proxy.autoconfig_url", "c:" + PROFILE.lower() + "user.js")])
def test_the_setting_of_firefox_and_not_the_first_one_of_the_file(tmp_path, text, shown):
    trace = Sample().write("\\??\\C:" + PROFILE + "user.js", buffer=text)
    assert evidence(trace, tmp_path) == [{"MozillaSettings": shown}]


def test_another_setting_is_none(tmp_path):
    assert evidence(Sample().write("\\??\\C:" + PROFILE + "prefs.js", buffer='user_pref("a", "b");'), tmp_path) is None
