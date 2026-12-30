"""The account lock (hearthd 0.135, docs/login.md "Locking an account"): where its abilities land in the command tree, and a
locked account's answer reaching the person -- on a refresh too, where a dead refresh token would otherwise read "signed
out"."""

import pytest

from hearth_cli import abilities
from hearth_cli.client import ApiError, Session


def test_the_lock_abilities_have_their_words():
    by_id = {c.ability["id"]: c.words for c in abilities.commands(abilities.shipped_index())}
    assert by_id["lock-account"] == ("lock",)
    assert by_id["lock-by-link"] == ("unlock", "lock-link")
    assert by_id["unlock-send-code"] == ("unlock", "code")
    assert by_id["unlock-with-code"] == ("unlock", "with-code")
    assert by_id["unlock-request"] == ("unlock", "request")
    assert by_id["admin-lock-account"] == ("admin", "accounts", "lock")
    assert by_id["admin-unlock-account"] == ("admin", "accounts", "unlock")
    assert by_id["admin-unlock-requests"] == ("admin", "accounts", "unlock-requests")
    assert by_id["admin-unlock-request-answer"] == ("admin", "accounts", "unlock-request")


class _Client:
    def __init__(self, error):
        self.error = error

    def request(self, *a, **kw):
        raise self.error


def _session(error):
    s = Session.__new__(Session)
    s.tokens = {"token": "t" * 48, "refresh_token": "r" * 48}
    s.client = _Client(error)
    s.name = "example.com"
    return s


def test_a_locked_refresh_says_why():
    words = "Your account is locked. ssh to ops1 and run: sudo hearth account unlock root@example.com"
    s = _session(ApiError(403, words, {"error": words, "locked": True}))
    with pytest.raises(ApiError) as e:
        s._refresh()
    assert e.value.message == words, "the line, and nothing else"


def test_another_dead_refresh_is_still_none():
    s = _session(ApiError(401, "that refresh token is not valid any more: sign in again", {"error": "that refresh token is not valid any more: sign in again"}))
    assert s._refresh() is None
