"""What a sample sets for the browsers is seen by the name the registry gives it, and what ordinary programs set is not called an attack."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import HKCU, fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

MACHINE = "\\REGISTRY\\MACHINE\\SOFTWARE"
SETTINGS = HKCU + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
IE = HKCU + "\\Software\\Microsoft\\Internet Explorer"
CLASS = "{8dcb7100-df86-4384-8842-8fa844297b3f}"
OURS = {"modify_proxy", "browser_security", "browser_startpage", "browser_helper_object", "browser_addon"}


@pytest.mark.parametrize("key, name, signature", [
    (SETTINGS, "ProxyServer", "modify_proxy"),
    (SETTINGS, "ProxyOverride", "modify_proxy"),
    (SETTINGS + "\\Zones\\3", "1400", "browser_security"),
    (SETTINGS + "\\ZoneMap\\Domains\\c2.example", "*", "browser_security"),
    (SETTINGS + "\\ZoneMap", "IEHarden", "browser_security"),
    (SETTINGS, "CertificateRevocation", "browser_security"),
    (IE + "\\PhishingFilter", "EnabledV9", "browser_security"),
    (IE + "\\Main\\FeatureControl\\FEATURE_LOCALMACHINE_LOCKDOWN", "sample.exe", "browser_security"),
    (IE + "\\Main", "Start Page", "browser_startpage"),
    (MACHINE + "\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects\\" + CLASS, "NoExplorer", "browser_helper_object"),
    (MACHINE + "\\WOW6432Node\\Microsoft\\Internet Explorer\\Toolbar", CLASS, "browser_addon"),
    (MACHINE + "\\Google\\Chrome\\Extensions\\abcdefghijklmnop", "update_url", "browser_addon"),
    (MACHINE + "\\Microsoft\\Edge\\Extensions\\abcdefghijklmnop", "update_url", "browser_addon"),
])
def test_a_setting_that_is_changed_is_reported(tmp_path, key, name, signature):
    assert OURS & set(Sample().value(key, name, "x").matched(tmp_path)) == {signature}


@pytest.mark.parametrize("key, name", [
    # WinINet, in every program that uses it
    (SETTINGS, "ProxyEnable"), (SETTINGS + "\\ZoneMap", "ProxyBypass"), (SETTINGS + "\\ZoneMap", "IntranetName"),
    (SETTINGS + "\\Wpad\\{3F0C5D1B-0000-0000-0000-000000000000}", "WpadDecision"),
    # a program whose window shows a page
    (IE + "\\Main\\FeatureControl\\FEATURE_BROWSER_EMULATION", "app.exe"),
    # Explorer's places of its own bars
    (IE + "\\Toolbar", "Locked"), (IE + "\\Toolbar\\ShellBrowser", "ITBar7Layout"),
])
def test_what_windows_and_ordinary_programs_set_is_not(tmp_path, key, name):
    assert not OURS & set(Sample().value(key, name, "x").matched(tmp_path))


def test_a_change_an_installer_makes_too_is_no_verdict(tmp_path):
    """A helper object and an extension come with Office, Java and password managers."""
    found = Sample().value(MACHINE + "\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects\\" + CLASS, "NoExplorer", "1") \
        .value(MACHINE + "\\Google\\Chrome\\Extensions\\abcdefghijklmnop", "update_url", "x").matched(tmp_path)
    assert {name: s["severity"] for name, s in found.items() if name in OURS} == {"browser_helper_object": 1, "browser_addon": 1}
