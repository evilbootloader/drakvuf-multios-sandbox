"""What the Telegram channel writes to the log, and how much one sender gets of it (audit of 2026-12-28)."""

from __future__ import annotations

import asyncio
import dataclasses
import logging

import httpx
import pytest
from test_telegram import _tg_id, configured  # noqa: F401

from sandbox_platform import telegram, throttle

TOKEN = "test-bot-token"        # what `configured` sets


@pytest.fixture(autouse=True)
def no_poller(monkeypatch):
    """With a token the application asks Telegram by itself, and would answer beside the test."""
    monkeypatch.setattr(telegram, "start", lambda: None)


@pytest.fixture
def api(monkeypatch):
    """The real httpx, with this in place of the network: answers[method] is a status or an exception."""
    answers, calls = {}, []

    def handle_request(self, request):
        assert TOKEN in str(request.url)        # the control: this is where the token is
        method = request.url.path.rsplit("/", 1)[1]
        calls.append(method)
        answer = answers.get(method, 200)
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer, json=answers.get("body", {}), request=request)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_request)
    return answers, calls


@pytest.mark.parametrize("answer, says", [(403, "HTTP 403"), (httpx.ConnectError("no route"), "ConnectError"),
                                          (200, None)], ids=["refused", "unreachable", "delivered"])
def test_the_log_never_has_the_bots_token(api, caplog, answer, says):
    """Whoever reads the log could otherwise write in the bot's name, and read the codes it sends."""
    caplog.set_level(logging.DEBUG)
    api[0].update(sendMessage=answer, getUpdates=answer)
    telegram.send_message(1, "hello")

    async def one_pass():
        task = asyncio.create_task(telegram._loop())
        while "getUpdates" not in api[1]:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    asyncio.run(one_pass())
    text = "\n".join(caplog.handler.format(r) for r in caplog.records)
    assert TOKEN not in text
    assert says is None or text.count(says) >= 2, text      # but what went wrong is there, for both calls


# --- /start --------------------------------------------------------------------------------------------------------

def start(tg, n):
    return {"update_id": n, "message": {"from": {"id": tg}, "text": "/start"}}


def test_one_sender_cannot_keep_the_bot_from_everybody_else(client, conn, api, monkeypatch):
    """client: poll_once takes its connections from the application's pool."""
    monkeypatch.setattr(throttle, "settings", dataclasses.replace(throttle.settings, attempts_per_window=3))
    loud, other = _tg_id(), _tg_id()
    api[0]["body"] = {"ok": True, "result": [start(loud, n) for n in range(20)] + [start(other, 20)]}
    api[1].clear()
    offset, _ = telegram.poll_once(0)
    assert offset == 21 and api[1].count("sendMessage") == 3 + 1
    codes = dict(conn.execute("SELECT i.telegram_user_id, count(*) FROM verification_tokens v JOIN identities i ON i.id = v.owner"
                              " WHERE i.telegram_user_id = ANY(%s) GROUP BY 1", ([loud, other],)).fetchall())
    assert codes == {loud: 3, other: 1}


def test_the_answer_is_sent_when_the_transaction_is_over(client, conn, api, monkeypatch):
    """Telegram may take half a minute, and the code has to exist when it arrives."""
    tg, seen = _tg_id(), []
    api[0]["body"] = {"ok": True, "result": [start(tg, 1)]}
    monkeypatch.setattr(telegram, "send_message", lambda *a: seen.append(
        conn.execute("SELECT count(*) FROM identities WHERE telegram_user_id = %s", (tg,)).fetchone()[0]))
    telegram.poll_once(0)
    assert seen == [1]
