"""How much a Telegram account learns from signing up (audit run 2, finding 08).

A successful signup cannot be made to look like a refused one, so whoever holds a good code learns whether an address is
registered. /start hands codes out for nothing. What is bounded is how many of one account's codes get such an answer.
"""

from __future__ import annotations

import threading

import pytest
from test_telegram import PASSWORD, _addr, _post, _start, _tg_id, configured, sent  # noqa: F401 - fixtures

from sandbox_platform import credentials, telegram


def start(conn, sent, tg) -> str | None:
    """Press /start as `tg`: the code, or None when the bot sent none."""
    telegram.handle_update(conn, {"message": {"from": {"id": tg}, "text": "/start"}})
    text = sent[-1][1]
    return text.split("\n")[2].strip() if "signup code" in text else None


def signup(client, email, code):
    return _post(client, "signup", {"email": email, "password": PASSWORD, "code": code})


def held(conn, email) -> bool:
    return conn.execute("SELECT count(*) FROM identities WHERE lower(email) = lower(%s)", (email,)).fetchone()[0] == 1


@pytest.fixture(autouse=True)
def no_poller(monkeypatch):
    """`configured` names a bot token, with which the application would start asking Telegram."""
    monkeypatch.setattr(telegram, "start", lambda: None)


@pytest.fixture
def taken(client, conn, sent) -> str:
    email = _addr()
    assert signup(client, email, _start(client, conn, sent)[1]).status_code == 204
    return email


def test_the_first_signup_of_an_account_works(client, conn, sent, taken):
    """The control, and what everybody does: /start, perhaps twice, then once with the code."""
    tg, email = _tg_id(), _addr()
    start(conn, sent, tg)
    assert signup(client, email, start(conn, sent, tg)).status_code == 204 and held(conn, email)


def test_an_account_gets_one_answer_about_an_address(client, conn, sent, taken):
    """Codes fetched beforehand are good for 15 minutes, so the bound is where they are spent."""
    tg, free = _tg_id(), _addr()
    codes = [start(conn, sent, tg) for _ in range(3)]
    first = signup(client, taken, codes[0])
    assert first.status_code == 400
    second = signup(client, free, codes[1])
    assert (second.status_code, second.json()) == (400, first.json()) and not held(conn, free)
    assert signup(client, taken, codes[2]).status_code == 400


def test_the_bot_says_so_and_sends_no_code(client, conn, sent, taken):
    tg = _tg_id()
    signup(client, taken, start(conn, sent, tg))
    assert start(conn, sent, tg) is None
    assert "already been used to sign up" in sent[-1][1] and "operator" in sent[-1][1]
    # The same words after a signup that worked: the message is no second oracle
    refused, tg = sent[-1][1], _tg_id()
    assert signup(client, _addr(), start(conn, sent, tg)).status_code == 204
    assert start(conn, sent, tg) is None and sent[-1][1] == refused


def test_two_codes_at_the_same_moment_are_one_answer(client, conn, sent, taken):
    tg, addresses = _tg_id(), [_addr() for _ in range(4)]
    codes, answers = [start(conn, sent, tg) for _ in addresses], []
    threads = [threading.Thread(target=lambda e=e, c=c: answers.append(signup(client, e, c).status_code))
               for e, c in zip(addresses, codes)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(answers) == [204, 400, 400, 400] and sum(held(conn, e) for e in addresses) == 1
    assert conn.execute("SELECT signup_attempts FROM identities WHERE telegram_user_id = %s", (tg,)).fetchone()[0] == 1


def test_a_bad_code_or_a_short_password_costs_nothing(client, conn, sent, taken):
    tg, email = _tg_id(), _addr()
    code = start(conn, sent, tg)
    assert signup(client, email, "nonsense").status_code == 400
    assert _post(client, "signup", {"email": email, "password": "short", "code": code}).status_code == 422
    assert signup(client, email, code).status_code == 204


def test_a_busy_server_does_not_tell_either(client, conn, sent, taken, monkeypatch):
    """With every hash slot in use, a free address was answered 503 and a taken one 400, and the 503 cost neither the
    code nor the attempt: it is undone with the transaction."""
    def busy(_):
        raise credentials.HashCapacityExceeded("busy")
    tg, free = _tg_id(), _addr()
    code = start(conn, sent, tg)
    with monkeypatch.context() as m:
        m.setattr(credentials, "hash_password", busy)
        assert [signup(client, email, code).status_code for email in (taken, free)] == [503, 503]
    assert signup(client, free, code).status_code == 204


def test_a_deployment_may_allow_more(client, conn, sent, taken, monkeypatch):
    import dataclasses

    from sandbox_platform.routers import auth as auth_router
    for module in (auth_router, telegram):
        monkeypatch.setattr(module, "settings", dataclasses.replace(module.settings, max_signup_attempts=2))
    tg, email = _tg_id(), _addr()
    assert signup(client, taken, start(conn, sent, tg)).status_code == 400
    assert signup(client, email, start(conn, sent, tg)).status_code == 204
    assert start(conn, sent, tg) is None
