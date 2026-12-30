"""A browser started with an extension from a folder is seen however the switch is written."""
from __future__ import annotations

import pytest

from sandboxd.tests.sig_network_trace import Sample
from sandboxd.tests.windows_records import fresh_loader  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("fresh_loader")

CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"


@pytest.mark.parametrize("arguments, found", [
    ("--load-extension=C:\\x", True), ("-load-extension=C:\\x", True), ("/Load-Extension=C:\\x", True), ('"--load-extension=C:\\x y"', True),
    ("https://help.example/load-extension=how", False), ("--disable-extensions", False)])
def test_the_switch(tmp_path, arguments, found):
    trace = Sample().process(300, CHROME, f'"{CHROME}" {arguments}')
    assert ("chromium_browser_extension_directory" in trace.matched(tmp_path)) is found
