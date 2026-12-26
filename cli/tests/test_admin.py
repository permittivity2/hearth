"""The admin step-up: the code asked for once an hour, the admin token stored and reused, a wrong code, a missing
factor, an expired admin token, and today's server without the step-up."""

import re

from hearth_cli import cli, store


def test_admin_ability_steps_up_once_and_reuses_the_token(admin_signed_in, run, secrets):
    api = admin_signed_in
    secrets.append("123456")
    code, out, err = run("admin", "fleet", "show")
    assert code == 0, err
    assert secrets.prompts == ["authenticator code (or a recovery code; `mail` to have one mailed): "]
    paths = [(r[0], r[1]) for r in api.log]
    assert ("POST", "/api/v1/auth/admin-token") in paths
    step = [r for r in api.log if r[1] == "/api/v1/auth/admin-token"][0]
    assert step[3] == {"code": "123456"} and step[2]["Authorization"].startswith("Bearer session-")
    fleet = [r for r in api.log if r[1] == "/api/v1/admin/fleet"][-1]
    assert fleet[2]["Authorization"].startswith("Bearer admin-")
    tokens = store.load_tokens("example.com")
    assert tokens["admin_token"].startswith("admin-") and tokens["admin_expires_at"]
    assert re.search(r"^by +bob@example.com$", out, re.M)
    # the second admin command asks nothing
    code, out, err = run("admin", "fleet", "show")
    assert code == 0 and len(secrets.prompts) == 1
    code, out, err = run("admin", "status")
    assert code == 0 and "minutes left" in out


def test_a_recovery_code_is_sent_as_one(admin_signed_in, run, secrets):
    secrets.append("rc00-aaaa-bbbb")
    code, out, err = run("admin", "fleet", "show")
    assert code == 0, err
    step = [r for r in admin_signed_in.log if r[1] == "/api/v1/auth/admin-token"][0]
    assert step[3] == {"recovery_code": "rc00-aaaa-bbbb"}


def test_a_wrong_code_is_relayed(admin_signed_in, run, secrets):
    secrets.append("000000")
    code, out, err = run("admin", "fleet", "show")
    assert code == 1 and err.strip() == "hearth-cli: that code is not right"
    assert store.load_tokens("example.com").get("admin_token") is None


def test_without_a_factor_the_cli_says_to_enrol(admin_signed_in, run, secrets):
    admin_signed_in.factor["bob@example.com"] = {"enrolled": False, "recovery": []}
    secrets.append("123456")
    code, out, err = run("admin", "fleet", "show")
    assert code == 1
    assert "needs a second factor" in err and "hearth-cli 2fa enrol" in err


def test_an_expired_admin_token_steps_up_again(admin_signed_in, run, secrets):
    api = admin_signed_in
    secrets.extend(["123456", "123456"])
    assert run("admin", "fleet", "show")[0] == 0
    # the server ended the admin token (its hour by its clock): the next call gets 401 and steps up once more
    tokens = store.load_tokens("example.com")
    del api.tokens[tokens["admin_token"]]
    code, out, err = run("admin", "fleet", "show")
    assert code == 0, err
    assert len(secrets.prompts) == 2
    assert store.load_tokens("example.com")["admin_token"] != tokens["admin_token"]
    # one past its hour here is not even tried
    tokens = store.load_tokens("example.com")
    tokens["admin_expires_at"] = "2020-01-01T00:00:00Z"
    store.save_tokens("example.com", tokens)
    secrets.append("123456")
    assert run("admin", "fleet", "show")[0] == 0
    assert len(secrets.prompts) == 3


def test_no_terminal_for_the_code_is_said_in_words(admin_signed_in, run, monkeypatch):
    from hearth_cli import cli
    monkeypatch.setattr(cli, "ask_code", lambda: None)
    code, out, err = run("admin", "fleet", "show")
    assert code == 1 and "needs the authenticator code" in err


def test_admin_status_before_any_step_up(admin_signed_in, run):
    code, out, err = run("admin", "status")
    assert code == 0 and "no admin token" in out and "authenticator code" in out


def test_a_plain_account_with_a_stale_admin_tree_is_refused_by_the_server(signed_in, run, secrets):
    """ann's own index has no admin group; a cache from the days she was an administrator would: the server refuses."""
    from hearth_cli import abilities
    from conftest import STEP_UP_ABILITIES
    index = store.load_index("example.com")
    index["abilities"] += [a for a in abilities.shipped_index()["abilities"] if a["id"] == "fleet"] + STEP_UP_ABILITIES
    store.save_index("example.com", index)
    secrets.append("123456")
    code, out, err = run("admin", "fleet", "show")
    assert code == 1 and err.strip() == "hearth-cli: needs the admin role"


def test_todays_server_without_the_step_up(api_today, run, secrets):
    """A hearthd whose index has no /auth/admin-token: no code is asked for, the sign-in token is sent, the 403 relayed."""
    secrets.append("bob-password-1")
    code, out, err = run("login", "--api", api_today.url, "bob@example.com")
    assert code == 0, err
    code, out, err = run("admin", "fleet", "show")
    assert code == 1
    assert err.strip() == "hearth-cli: needs an admin token"
    assert secrets.prompts == ["password for bob@example.com: "], "no code was asked for"
    assert not any(r[1] == "/api/v1/auth/admin-token" for r in api_today.log)
    code, out, err = run("admin", "status")
    assert code == 0 and "no step-up" in out


def test_the_step_up_with_a_mailed_code(admin_signed_in, run, secrets, monkeypatch):
    """`mail` at the code prompt: a code and an approve link go to the recovery address, the code is typed, the admin token
    comes; the next admin command asks nothing."""
    api = admin_signed_in
    api.factor["bob@example.com"].update(mail=True, recovery_email="bob.backup@example.net", confirmed=True)
    secrets.append("mail")
    monkeypatch.setattr(cli, "ask_mail_code", lambda to: "1234567890")
    code, out, err = run("admin", "fleet", "show")
    assert code == 0, err
    steps = [r[3] for r in api.log if r[1] == "/api/v1/auth/admin-token"]
    assert steps == [{"send": "mail"}, {"code": "1234567890"}]
    assert "a code was mailed to a***@example.net" in err
    assert api.mailed == [("step-up", "bob@example.com", "1234567890"), ("used", "bob@example.com", "1234567890")]
    assert store.load_tokens("example.com")["admin_token"].startswith("admin-")
    code, out, err = run("admin", "fleet", "show")
    assert code == 0 and len(secrets.prompts) == 1


def test_the_step_up_waits_for_the_mails_approval(admin_signed_in, run, secrets, monkeypatch):
    api = admin_signed_in
    api.factor["bob@example.com"].update(mail=True, recovery_email="bob.backup@example.net", confirmed=True)
    secrets.append("mail")
    monkeypatch.setattr(cli, "ask_mail_code", lambda to: "")
    monkeypatch.setattr(cli, "SLEEP", lambda s: None)
    api.auto_approve = True
    code, out, err = run("admin", "fleet", "show")
    assert code == 0, err
    assert "waiting for the mail's Approve button" in err
    steps = [r[3] for r in api.log if r[1] == "/api/v1/auth/admin-token"]
    assert steps == [{"send": "mail"}, {}], "the approval found by the poll, then the token on an empty body"
    assert any(r[:2] == ("GET", "/api/v1/auth/second-factor") for r in api.log)
