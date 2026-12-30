"""That the second factor is turned on with the owner's word from Telegram, where that can be had (the owner's decision of
2026-12-29).

Whoever held a session and the password turned it on with an authenticator of their own, and a new password does not remove
one. Registration is closed in all of these, as on the deployment, and the network is replaced below the real httpx.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
from types import SimpleNamespace

import httpx
import pyotp
import pytest
from conftest import credentialed_identity_id
from test_session_races import NEW, cookies, reset
from test_totp import PASSWORD, _get, _login, _post, account, configured  # noqa: F401
from test_ui_scripts import ACCOUNT, pytestmark as needs_node, run

from sandbox_platform import credentials, telegram
from sandbox_platform.config import settings

TOKEN, MINE, OTHERS = "123:the-bots-token", 4_600_000_011, 4_600_000_012


@pytest.fixture(autouse=True)
def no_poller(monkeypatch):
    """With a token the application asks Telegram for messages by itself. Nothing here is an answer to one."""
    monkeypatch.setattr(telegram, "start", lambda: None)
    assert not settings.registration_open


@pytest.fixture
def bot(conn, monkeypatch):
    """bot.on() gives the deployment a token. What is sent is in bot.sent, with the codes that existed by then; bot.answer
    is a status or an exception."""
    bot = SimpleNamespace(sent=[], existed=[], answer=200, meanwhile=lambda: None)

    def handle_request(self, request):
        assert request.url.path == f"/bot{TOKEN}/sendMessage"
        bot.sent.append(json.loads(request.content))
        bot.existed.append(conn.execute("SELECT count(*) FROM verification_tokens WHERE token_hash = %s",
                                        (credentials.hash_refresh_token(bot.code()),)).fetchone()[0])
        bot.meanwhile()
        if isinstance(bot.answer, Exception):
            raise bot.answer
        return httpx.Response(bot.answer, json={"ok": bot.answer == 200}, request=request)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_request)
    bot.code = lambda: re.search(r"page:\n\n(\S+)\n", bot.sent[-1]["text"]).group(1)
    bot.on = lambda: monkeypatch.setattr(telegram, "settings", dataclasses.replace(telegram.settings, telegram_bot_token=TOKEN))
    return bot


def link(conn, owner, telegram_id):
    conn.execute("UPDATE identities SET telegram_user_id = NULL WHERE telegram_user_id = %s", (telegram_id,))
    conn.execute("UPDATE identities SET telegram_user_id = %s WHERE id = %s", (telegram_id, owner))


@pytest.fixture
def me(client, conn, account):  # noqa: F811
    """Somebody with a session of the account and its password: the owner, or a thief of both."""
    email, owner = account
    me = SimpleNamespace(owner=owner, session=None)

    def sign_in(password=PASSWORD):
        me.session = {"sandbox_access": cookies(_login(client, email, password))["sandbox_access"]}
        client.cookies.clear()

    def confirm(secret, telegram_code=None, totp=None):
        body = {"code": totp or pyotp.TOTP(secret).now()}
        if telegram_code is not None:
            body["telegram_code"] = telegram_code
        r = _post(client, "totp/confirm", body, cookies=me.session)
        client.cookies.clear()
        return r
    me.sign_in, me.confirm = sign_in, confirm
    me.enrol = lambda password=PASSWORD: _post(client, "totp/enrol", {"password": password}, cookies=me.session)
    me.status = lambda: _get(client, "totp/status", cookies=me.session).json()
    me.row = lambda: conn.execute("SELECT totp_secret, totp_confirmed_at IS NOT NULL FROM tenant_credentials WHERE owner = %s",
                                  (owner,)).fetchone()
    sign_in()
    return me


@pytest.fixture
def asked(conn, bot, me):
    """The bot runs and the account has a Telegram account."""
    bot.on()
    link(conn, me.owner, MINE)
    return me


# --- where nobody can be asked ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("token, linked", [(False, False), (False, True), (True, False)],
                         ids=["no bot, no link", "no bot", "no link"])
def test_where_no_code_can_be_sent_the_password_is_enough(conn, bot, me, token, linked):
    if token:
        bot.on()
    if linked:
        link(conn, me.owner, MINE)
    r = me.enrol()
    assert r.status_code == 200 and not r.json().get("needs_telegram_code") and not me.status().get("needs_telegram_code")
    r = me.confirm(r.json()["secret"])
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == credentials.RECOVERY_CODE_COUNT
    assert me.row()[1] and bot.sent == []


# --- where they can --------------------------------------------------------------------------------------------------

def test_the_code_that_was_sent_turns_it_on(bot, asked):
    assert asked.status()["needs_telegram_code"] is True
    r = asked.enrol()
    assert r.status_code == 200 and r.json()["needs_telegram_code"] is True
    # One message, to the linked account, when the code was already there for everybody to see
    assert [m["chat_id"] for m in bot.sent] == [MINE] and bot.existed == [1]
    assert "being turned on" in bot.sent[0]["text"] and "change your password" in bot.sent[0]["text"]
    assert bot.code() not in r.text and not asked.row()[1]
    r = asked.confirm(r.json()["secret"], bot.code())
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == credentials.RECOVERY_CODE_COUNT
    assert asked.row()[1] and len(bot.sent) == 1


def somebody_elses(conn, bot, me):
    other = credentialed_identity_id(conn.cursor(), "somebody-else@example.test")
    link(conn, other, OTHERS)
    return telegram.mint_code(conn, other, "totp_enrolment", OTHERS)


def expired(conn, bot, me):
    code = telegram.mint_code(conn, me.owner, "totp_enrolment", MINE)
    conn.execute("UPDATE verification_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = %s",
                 (credentials.hash_refresh_token(code),))
    return code


def used(conn, bot, me):
    code = telegram.mint_code(conn, me.owner, "totp_enrolment", MINE)
    assert telegram.redeem_code(conn, code, "totp_enrolment") == me.owner
    return code


@pytest.mark.parametrize("wrong", [
    None, lambda *_: "", lambda *_: "not-a-code", somebody_elses, expired, used,
    lambda conn, bot, me: telegram.mint_code(conn, me.owner, "password_reset", MINE),
    lambda conn, bot, me: telegram.mint_code(conn, me.owner, "telegram_linking", MINE),
    lambda conn, bot, me: telegram.mint_code(conn, me.owner, "totp_enrolment", OTHERS),
], ids=["none", "empty", "wrong", "another account's", "expired", "used", "of a reset", "of a signup", "sent to another chat"])
def test_nothing_else_does(conn, bot, asked, wrong):
    secret = asked.enrol().json()["secret"]
    code = wrong and wrong(conn, bot, asked)
    r = asked.confirm(secret, code)
    assert not asked.row()[1], "turned on without the owner's word"
    assert r.status_code == 400 and "Telegram" in r.json()["detail"] and "recovery_codes" not in r.text
    assert conn.execute("SELECT count(*) FROM mfa_recovery_codes WHERE owner = %s", (asked.owner,)).fetchone()[0] == 0
    if wrong is somebody_elses:     # and it is still theirs to use
        assert telegram.redeem_code(conn, code, "totp_enrolment") not in (None, asked.owner)
    # It was that code, and nothing else about the request
    assert asked.confirm(secret, bot.code()).status_code == 200


@pytest.mark.parametrize("late", ["bot", "link"])
def test_an_enrolment_begun_when_nobody_could_be_asked_ends_at_the_question(conn, bot, me, late):
    link(conn, me.owner, MINE) if late == "bot" else bot.on()
    secret = me.enrol().json()["secret"]
    assert bot.sent == []
    bot.on() if late == "bot" else link(conn, me.owner, MINE)
    r = me.confirm(secret)
    assert not me.row()[1] and r.status_code == 400 and "start again" in r.json()["detail"]
    assert me.status() == {"credentialed": True, "enabled": False, "enrolling": True, "needs_telegram_code": True}
    secret = me.enrol().json()["secret"]
    assert me.confirm(secret, bot.code()).status_code == 200


def test_a_typing_error_in_the_other_code_does_not_cost_this_one(bot, asked):
    secret = asked.enrol().json()["secret"]
    assert asked.confirm(secret, bot.code(), totp="abcdef").status_code == 401 and not asked.row()[1]
    assert asked.confirm(secret, bot.code()).status_code == 200


# --- the message ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer", [403, httpx.ConnectError(f"no route to /bot{TOKEN}/"), httpx.ReadTimeout("slow")],
                         ids=["refused", "unreachable", "slow"])
def test_a_message_that_was_not_taken_changes_nothing_and_says_so(bot, asked, caplog, answer):
    caplog.set_level(logging.DEBUG)
    bot.answer = answer
    r = asked.enrol()
    assert r.status_code == 503 and "nothing was changed" in r.json()["detail"] and "secret" not in r.json()
    assert asked.row() == (None, False)
    # With an enrolment under way it is that one which is left, with its own code, and not the one of the lost message
    bot.answer = 200
    begun, good = asked.enrol().json()["secret"], bot.code()
    bot.answer = answer
    r = asked.enrol()
    assert r.status_code == 503 and asked.row() == (begun, False)
    assert asked.confirm(begun, bot.code()).status_code == 400
    assert asked.confirm(begun, good).status_code == 200
    log = "\n".join(caplog.handler.format(rec) for rec in caplog.records)
    assert "could not deliver" in log and TOKEN not in log
    for secret in (TOKEN, str(MINE), "Error", "Timeout", "403", "httpx"):
        assert secret not in r.text


def test_a_reset_while_the_message_is_on_its_way_is_not_undone(client, conn, bot, asked):
    """The enrolment there was before went with the old password, and is not put back."""
    asked.enrol()
    bot.meanwhile, bot.answer = lambda: reset(client, conn, asked.owner), 403
    assert asked.enrol().status_code == 503
    assert asked.row() == (None, False)


def test_a_wrong_password_sends_nothing(bot, asked):
    assert asked.enrol("not the password").status_code == 401 and bot.sent == []


def test_an_hour_has_five_messages_and_a_new_password_begins_again(client, conn, bot, asked):
    """Whoever has the password could otherwise fill the owner's chat, or keep them from it by using the messages up."""
    bot.answer = 403
    assert asked.enrol().status_code == 503         # not one of the five: it was not taken
    bot.answer = 200
    assert [asked.enrol().status_code for _ in range(5)] == [200] * 5
    before = asked.row()
    r = asked.enrol()
    assert r.status_code == 429 and "hour" in r.json()["detail"]
    assert len(bot.sent) == 6 and asked.row() == before
    assert asked.confirm(before[0], "not-a-code").status_code == 400       # the limit is no way around it
    reset(client, conn, asked.owner)
    asked.sign_in(NEW)
    secret = asked.enrol(NEW).json()["secret"]
    assert asked.confirm(secret, bot.code()).status_code == 200


# --- the page -------------------------------------------------------------------------------------------------------

@needs_node
@pytest.mark.parametrize("enrolling", [False, True], ids=["from the start", "after a reload"])
def test_the_page_asks_for_the_code_when_the_server_says_so(enrolling):
    out = run("account.js", f"""
        for (const id of ["totp-start-form", "totp-enrol", "telegram-row"]) $(id).hidden = true;
        answers = {{ "GET {ACCOUNT}status": [200, {{ credentialed: true, enabled: false, enrolling: {json.dumps(enrolling)}, needs_telegram_code: true }}],
          "POST {ACCOUNT}enrol": [[503, {{ detail: "could not be sent" }}], [429, {{ detail: "wait an hour" }}], [429, {{ detail: "too many attempts" }}],
                                  [200, {{ secret: "KEY", uri: "otpauth://totp/x", needs_telegram_code: true }}]],
          "POST {ACCOUNT}confirm": [[400, {{ detail: "the code from Telegram" }}], [401, {{ detail: "invalid credentials" }}],
                                    [200, {{ recovery_codes: ["a-b-c"] }}]] }};
        """, """
        const said = () => $("result").children.at(-1).textContent;
        const go = async (form) => { $(form).fire("submit"); await settle(); return said(); };
        const reloaded = [$("totp-enrol").hidden, $("telegram-row").hidden];
        const refused = [];
        for (let i = 0; i < 3; i++) refused.push(await go("totp-start-form"));
        const still = [$("totp-enrol").hidden, $("totp-secret").textContent];
        const started = await go("totp-start-form");
        const shown = [$("telegram-row").hidden, $("telegram-code").required];
        $("confirm-code").value = "123456"; $("telegram-code").value = " from-telegram ";
        const answered = [await go("totp-confirm-form"), await go("totp-confirm-form")];
        await go("totp-confirm-form");
        print({ reloaded, refused, still, started, shown, answered, on: $("totp-state").textContent,
                sent: calls.filter((c) => c[1].endsWith("confirm")).map((c) => c[2]) });
        """)
    assert out["reloaded"] == ([False, False] if enrolling else [True, True])
    assert out["refused"] == ["could not be sent", "wait an hour", "Too many attempts. Wait a few minutes and try again."]
    assert out["still"] == [not enrolling, ""]          # it does not go on without the code
    assert "Telegram" in out["started"] and out["shown"] == [False, True]
    assert out["answered"] == ["the code from Telegram", "The code from the authenticator was not accepted."]
    assert out["on"] == "Two-factor authentication is ON." and out["sent"] == [{"code": "123456", "telegram_code": "from-telegram"}] * 3
