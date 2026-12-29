"""What the Telegram channel writes to the log, and how much one sender gets of it (audit of 2026-12-28)."""

from __future__ import annotations

import asyncio
import logging

import httpx
import pytest
from test_telegram import configured  # noqa: F401

from sandbox_platform import telegram

TOKEN = "test-bot-token"        # what `configured` sets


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
