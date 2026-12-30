"""The account page in a real browser against the real application: the second factor on, and off again.

Named so that it runs after `test_telegram_channel.py`: a started playwright leaves a running event loop in the main thread,
and that file calls asyncio.run.
"""

from __future__ import annotations

import pyotp
import pytest
from test_second_factor_on import bot, link, MINE, no_poller  # noqa: F401
from test_totp import PASSWORD, account, configured  # noqa: F401

pytest.importorskip("playwright.sync_api")

from test_ui_left_behind import base, signed_in  # noqa: E402, F401


def visible(page, *ids) -> list[bool]:
    return [page.locator(f"#{i}").is_visible() for i in ids]


@pytest.mark.parametrize("asked", [False, True], ids=["no bot", "bot"])
def test_the_page_turns_it_on_and_off(signed_in, base, conn, bot, account, asked):  # noqa: F811
    page, owner = signed_in, account[1]
    link(conn, owner, MINE)
    if asked:
        bot.on()
    page.goto(f"{base}/ui/account")
    page.fill("#enrol-password", PASSWORD)
    page.click("#totp-start")
    page.wait_for_selector("#totp-secret-row", state="visible")
    assert visible(page, "telegram-row") == [asked] and len(bot.sent) == asked
    secret = page.text_content("#totp-secret")

    page.fill("#confirm-code", pyotp.TOTP(secret).now())
    if asked:
        page.fill("#telegram-code", "not-the-code")
        page.click("#totp-confirm-form button")
        page.wait_for_selector("#result .danger:has-text('Telegram')")
        page.fill("#telegram-code", bot.code())
    page.click("#totp-confirm-form button")
    page.wait_for_selector("#recovery-list li")
    codes = page.locator("#recovery-list li").all_text_contents()
    assert "is ON" in page.text_content("#totp-state")

    page.fill("#disable-password", PASSWORD)
    page.fill("#disable-code", "000000")
    page.click("#totp-disable-form button")
    page.wait_for_selector("#result .danger:has-text('incorrect code')")
    page.fill("#disable-code", codes[0])
    page.click("#totp-disable-form button")
    page.wait_for_selector("#totp-start-form", state="visible")
    assert "is OFF" in page.text_content("#totp-state") and visible(page, "totp-disable-form", "recovery-regen-form") == [False, False]
    assert conn.execute("SELECT totp_secret FROM tenant_credentials WHERE owner = %s", (owner,)).fetchone()[0] is None
