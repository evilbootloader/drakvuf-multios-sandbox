"""`create_user.py --set-password` and the Telegram account that can undo it. Finding 19 of 2026-12-24.

Signup takes an address on trust, so whoever claimed it first may not be who the operator hands it to.
"""

from __future__ import annotations

import io
import os
import sys

import create_user
import pytest
from conftest import DSN, credentialed_identity_id
from test_telegram import PASSWORD, _addr, _post, _start, _tg_id, configured, sent  # noqa: F401

HANDED_OVER = "what the operator hands over"


@pytest.fixture
def operator(monkeypatch, capsys):
    """operator(*argv): (exit code or message, what it printed)."""
    def run(*argv):
        assert os.environ["DATABASE_URL"] == DSN and "sandbox_platform_test" in DSN
        monkeypatch.setattr(sys, "argv", ["create_user.py", *argv, "--password-stdin"])
        monkeypatch.setattr(sys, "stdin", io.StringIO(HANDED_OVER + "\n"))
        capsys.readouterr()
        try:
            code = create_user.main()
        except SystemExit as exc:
            code = exc.code
        return code, capsys.readouterr().out
    return run


@pytest.fixture
def claimed(client, conn, sent):
    """An address a stranger signed up with: (address, the stranger's Telegram id)."""
    tg, code = _start(client, conn, sent)
    address = _addr()
    assert _post(client, "signup", {"email": address, "password": PASSWORD, "code": code}).status_code == 204
    return address, tg


def login(client, address, password):
    return _post(client, "login", {"email": address, "password": password}, ip="203.0.113.77").status_code


def linked(conn, address):
    return conn.execute("SELECT telegram_user_id FROM identities WHERE lower(email) = %s", (address,)).fetchone()[0]


def reset_code(client, sent, address):
    """(who got it, the code) of a reset asked for by address, or None when nobody did."""
    n = len(sent)
    assert _post(client, "reset/request", {"email": address}, ip="203.0.113.78").status_code == 204
    return (sent[-1][0], sent[-1][1].split("\n")[2].strip()) if len(sent) > n else None


def test_a_linked_account_is_named_and_nothing_changes_until_the_operator_says(client, conn, operator, claimed):
    address, tg = claimed
    said, _ = operator(address, "--set-password")
    assert str(tg) in str(said) and all(o in said for o in ("--telegram-id", "--unlink-telegram", "--keep-telegram"))
    assert login(client, address, PASSWORD) == 204 and login(client, address, HANDED_OVER) == 401


@pytest.mark.parametrize("how", ["--unlink-telegram", "--telegram-id"])
def test_a_stranger_who_claimed_the_address_cannot_take_it_back(client, conn, sent, operator, claimed, how):
    address, stranger = claimed
    to, early = reset_code(client, sent, address)       # a code from before, not used yet
    assert to == stranger
    owner = _tg_id()
    code, out = operator(address, "--set-password", how, *([str(owner)] if how == "--telegram-id" else []))
    assert code == 0 and f"no longer linked to {stranger}" in out
    assert linked(conn, address) == (owner if how == "--telegram-id" else None)
    assert _post(client, "reset/confirm", {"code": early, "password": "the stranger's next one"}, ip="203.0.113.79").status_code == 400
    late = reset_code(client, sent, address)
    assert late is None if how == "--unlink-telegram" else late[0] == owner
    assert login(client, address, HANDED_OVER) == 204


def test_the_owners_own_account_can_be_kept(client, conn, sent, operator, claimed):
    address, tg = claimed
    code, out = operator(address, "--set-password", "--keep-telegram")
    assert code == 0 and f"telegram linked {tg}" in out
    assert linked(conn, address) == tg and reset_code(client, sent, address)[0] == tg


def test_an_account_without_telegram_needs_no_new_option(client, conn, operator):
    address = _addr()
    with conn.cursor() as cur:
        credentialed_identity_id(cur, address)
    code, out = operator(address, "--set-password")
    assert code == 0 and "telegram linked no" in out
    assert login(client, address, HANDED_OVER) == 204


@pytest.mark.parametrize("argv", [("--keep-telegram",), ("--unlink-telegram",), ("--set-password", "--keep-telegram", "--unlink-telegram"),
                                  ("--set-password", "--telegram-id", "5", "--keep-telegram")])
def test_options_that_contradict_each_other_are_refused(operator, argv):
    assert operator(_addr(), *argv)[0] == 2
