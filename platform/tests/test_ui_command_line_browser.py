"""The command line's three notes on the job page, in Chromium: they can be seen,
nothing in them runs, and a long one makes the page no wider."""

from __future__ import annotations

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright is not installed; the page in a browser is UNVERIFIED")

from test_ui_browser import _seed_report, seed, server, strict_page  # noqa: E402,F401 - fixtures
from test_ui_claims_browser import fits, shot  # noqa: E402
from test_ui_command_line import HOSTILE, OWN, SAID, document  # noqa: E402

LONG = "cmd.exe /c rem " + "W" * 9000


@pytest.mark.parametrize("name, what, chip, seen", (
    ("claimed", {"claimed_command_line": SAID}, "another command line claimed", "Windows had given the process another"),
    ("replaced", {"created_command_line": SAID}, "command line replaced before it ran", "which reads the one above"),
    ("unread", {"own": "", "command_line_unread": True, "claimed_command_line": SAID}, "command line not known", "which nothing confirms"),
    ("long", {"own": LONG, "created_command_line": LONG + "1", "claimed_command_line": LONG + "2"},
     "command line replaced before it ran", "Windows had given the process another"),
    ("hostile", {"own": HOSTILE, "created_command_line": HOSTILE, "claimed_command_line": HOSTILE},
     "command line replaced before it ran", "Windows had given the process another")))
def test_what_is_known_of_the_command_line_can_be_seen(strict_page, server, seed, name, what, chip, seen):  # noqa: F811
    page, job = strict_page, seed("invoice.exe", target_os="windows")
    _seed_report(job, document(**{"own": OWN, **what}))
    page.set_viewport_size({"width": 1100, "height": 900})
    page.goto(f"{server}/ui/jobs/{job}?tab=behaviour")
    line = page.locator("li#proc-11 > .pline")
    assert line.locator(".chip", has_text=chip).is_visible()
    line.locator(".xbtn").click()
    panel = page.locator("#x-proc-11 .pp")
    panel.wait_for()
    assert panel.get_by_text(seen).is_visible()
    shot(page, f"command-line-{name}")
    assert fits(page) and page.fired == [] and page.evaluate("window.__xss") is False
