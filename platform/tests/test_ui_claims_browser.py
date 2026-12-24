"""`claimed_path` and `network.services` on the job page, in Chromium: both can be
seen, their panels open, nothing in them runs and nothing makes the page wider."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright is not installed; the page in a browser is UNVERIFIED")

from test_ui_browser import HOSTILE, _seed_report, seed, server, strict_page  # noqa: E402,F401 - fixtures
from test_ui_claims import BITS, CLAIMED, UPDATE, document  # noqa: E402


def shot(page, name: str) -> None:
    """Kept only where the caller asks for it: SHOTS=directory."""
    if os.environ.get("SHOTS"):
        page.screenshot(path=str(Path(os.environ["SHOTS"]) / f"{name}.png"), full_page=True)


def fits(page) -> bool:
    return page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")


def test_both_are_on_the_page(strict_page, server, seed):  # noqa: F811
    page, job = strict_page, seed("invoice.exe", target_os="windows")
    _seed_report(job, document(claimed=CLAIMED, services=[UPDATE, BITS]))

    page.goto(f"{server}/ui/jobs/{job}?tab=behaviour")
    line = page.locator("li#proc-11 > .pline")
    chip = line.locator(".chip", has_text="started as svchost.exe")
    assert chip.is_visible() and chip.get_attribute("title") == CLAIMED
    line.locator(".xbtn").click()
    panel = page.locator("#x-proc-11 .pp")
    panel.wait_for()
    assert panel.get_by_text(CLAIMED, exact=True).is_visible() and panel.get_by_text("may be a disguise").is_visible()
    assert fits(page)
    shot(page, "claimed")

    page.goto(f"{server}/ui/jobs/{job}?tab=network")
    section = page.locator("section", has=page.get_by_role("heading", name="Connections by Windows services"))
    rows = section.locator("tr.xr")
    assert rows.count() == 2 and "BITS (PID 730)" in rows.nth(0).inner_text() and "may be the sample's" in rows.nth(0).inner_text()
    opened = page.locator("#x-svc-0")
    assert not opened.is_visible()
    rows.nth(0).locator(".xbtn").click()
    assert opened.is_visible() and "GET http://cdn.example/file.bin" in opened.inner_text()
    assert "nothing in the trace says which program" in opened.inner_text()
    assert fits(page) and page.fired == []
    shot(page, "services")


@pytest.mark.parametrize("name", [*HOSTILE, "W" * 5000, "\u202e" + "txt.exe" * 40])
def test_the_samples_text_does_not_run_and_does_not_widen_the_page(strict_page, server, seed, name):  # noqa: F811
    page, job = strict_page, seed("x.exe", target_os="windows")
    entry = {**BITS, "service": name, "host": name, "user_agent": name, "note": name, "requests": [{"method": name, "uri": name}]}
    _seed_report(job, document(claimed=name, services=[entry]))
    page.set_viewport_size({"width": 1100, "height": 800})
    for tab, button, panel in (("behaviour", "li#proc-11 > .pline .xbtn", "#x-proc-11 .pp"), ("network", "tr[data-x='svc-0'] .xbtn", "#x-svc-0 dl")):
        page.goto(f"{server}/ui/jobs/{job}?tab={tab}")
        page.locator(button).click()
        page.locator(panel).wait_for()
        assert page.fired == [] and page.evaluate("window.__xss") is False
        assert page.locator("script:not([src])").count() == 0 and page.locator("img[onerror], svg[onload]").count() == 0
        assert fits(page), tab
