"""Sign in, the files it writes, whoami, logout, the refresh on a 401 and a dead refresh."""

import base64
import json
import os
import stat

from hearth_cli import cli, store


def _nodev(body):
    """A sign-in's body without the device it names (every sign-in sends it: docs/notifications.md)."""
    return {k: v for k, v in body.items() if k != "device"}


def test_login_sends_basic_and_keeps_the_tokens_private(api, run, secrets):
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert "signed in as ann@example.com on example.com" in out
    # the password went as HTTP Basic, nothing on the command line, nothing on stdout
    method, path, headers, body, _ = next(r for r in api.log if r[1] == "/api/v1/auth/login")
    assert headers["Authorization"] == "Basic " + base64.b64encode(b"ann@example.com:ann-password-1").decode()
    # the body names this box as a device of the realm: its uuid derived from the box's seed and the realm (docs/notifications.md)
    assert set(body) == {"device"} and body["device"]["kind"] == "cli" and body["device"]["uuid"] == store.device_uuid("example.com")
    assert "ann-password-1" not in out and "xxxx" not in out
    assert secrets.prompts == ["password for ann@example.com: "]
    # the profile, named after the base domain, with the API's address; the tokens apart, 0600
    cfg = store.load_config()
    assert cfg["current"] == "example.com"
    assert cfg["profiles"]["example.com"] == {"api": api.url, "email": "ann@example.com", "ca": None, "device_uuid": body["device"]["uuid"]}
    tokens = store.load_tokens("example.com")
    assert tokens["token"].startswith("session-") and tokens["refresh_token"].startswith("refresh-")
    for path in (store.config_dir() / "config.yml", store.tokens_path("example.com")):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, path
    assert stat.S_IMODE(os.stat(store.config_dir()).st_mode) == 0o700
    # the index was fetched with the new token, right after the sign-in, and cached for the tree: ann's view, no admin abilities
    index_call = [r for r in api.log if r[1] == "/api/v1"][0]
    assert index_call[2]["Authorization"] == "Bearer " + tokens["token"]
    cached = store.load_index("example.com")
    assert cached["hearthd"] == "9.9.9-fake" and not any(a["who"] == "admin" for a in cached["abilities"])
    assert "abilities in the tree" in out


def test_login_json_never_prints_a_token(api, run, secrets):
    secrets.append("ann-password-1")
    code, out, err = run("-j", "login", "--api", api.url, "ann@example.com")
    assert code == 0
    data = json.loads(out)
    assert data["ok"] is True and data["email"] == "ann@example.com" and data["profile"] == "example.com"
    assert "token" not in data and "session-" not in out


def test_login_profile_from_the_api_host_and_explicit_profile(api, run, secrets):
    secrets.append("bob-password-1")
    code, out, err = run("-p", "lab", "login", "--api", api.url, "bob@example.com")
    assert code == 0, err
    assert store.current_profile() == "lab" and store.profile("lab")["email"] == "bob@example.com"


def test_login_takes_profile_after_the_command_too(api, run, secrets):
    secrets.append("ann-password-1")
    code, out, err = run("login", "--profile", "lab", "--api", api.url, "--ca", "", "ann@example.com")
    assert code == 0, err
    assert store.current_profile() == "lab" and store.profile("lab")["api"] == api.url and store.load_tokens("lab")


def test_wrong_password_is_the_servers_words_on_stderr(api, run, secrets):
    secrets.append("nope")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 1
    assert err.strip() == "hearth-cli: that email and password do not match an active account"
    assert out == ""
    assert store.load_tokens("example.com") is None


def test_throttle_says_how_long_to_wait(api, run, secrets):
    secrets.append("x")
    code, out, err = run("login", "--api", api.url, "slow@example.com")
    assert code == 1 and "wait 900 seconds" in err


def test_missing_ca_file_is_refused_before_any_call(api, run, secrets):
    code, out, err = run("login", "--api", api.url, "--ca", "/nonexistent/ca.crt", "ann@example.com")
    assert code == 1 and "no such file" in err
    assert not api.log


def test_whoami_and_logout(signed_in, run):
    api = signed_in
    code, out, err = run("whoami")
    assert code == 0, err
    assert "email         ann@example.com" in out and "kind          session" in out
    code, out, err = run("logout")
    assert code == 0 and "signed out of example.com" in out
    assert store.load_tokens("example.com") is None
    assert any(r[0] == "POST" and r[1] == "/api/v1/auth/logout" for r in api.log)
    code, out, err = run("whoami")
    assert code == 1 and "not signed in: hearth-cli login" in err


def test_user_agent_names_hearth_cli(signed_in, run):
    run("whoami")
    headers = [r[2] for r in signed_in.log if r[1] == "/api/v1/auth/introspect"][0]
    assert headers["User-Agent"].startswith("hearth-cli/")


def test_a_401_is_refreshed_once_and_the_call_retried(signed_in, run):
    api = signed_in
    before = store.load_tokens("example.com")
    api.expire_next_bearer = True
    code, out, err = run("whoami")
    assert code == 0, err
    paths = [r[1] for r in api.log]
    i = paths.index("/api/v1/auth/introspect")
    assert paths[i + 1] == "/api/v1/auth/refresh" and paths[i + 2] == "/api/v1/auth/introspect"
    after = store.load_tokens("example.com")
    assert after["token"] != before["token"] and after["refresh_token"] != before["refresh_token"], "the new pair is saved"
    assert before["refresh_token"] in api.spent_refresh


def test_a_dead_refresh_says_signed_out(signed_in, run):
    api = signed_in
    tokens = store.load_tokens("example.com")
    del api.tokens[tokens["token"]]
    api.refresh.pop(tokens["refresh_token"])
    code, out, err = run("whoami")
    assert code == 1
    assert err.strip() == "hearth-cli: signed out: hearth-cli login"
    assert store.load_tokens("example.com") is None


def test_no_profile_in_use_says_what_to_do(run):
    code, out, err = run("whoami")
    assert code == 1 and "no profile is in use" in err and "hearth-cli login" in err


def test_before_a_sign_in_only_the_built_ins_exist(run, api, secrets):
    """No profile: the help says to sign in; a realm command is not there yet, with the same hint."""
    import pytest
    with pytest.raises(SystemExit) as e:
        run("--help")
    assert e.value.code == 0
    with pytest.raises(SystemExit) as e:
        run("blocks", "list")
    assert e.value.code == 2
    # a profile whose index is gone (never fetched): the same, until a sign-in
    secrets.append("ann-password-1")
    assert run("login", "--api", api.url, "ann@example.com")[0] == 0
    (store.cache_dir() / "example.com.json").unlink()
    with pytest.raises(SystemExit) as e:
        run("blocks", "list")
    assert e.value.code == 2
    assert run("whoami")[0] == 0, "the built-ins work"
    assert run("update")[0] == 0, "update fetches the index with the token"
    assert run("blocks", "list")[0] == 0, "and the tree is back"


def test_an_administrators_tree_has_the_admin_group_a_plain_accounts_not(admin_signed_in, run, api, secrets):
    import pytest
    assert run("admin", "status")[0] == 0
    secrets.append("ann-password-1")
    assert run("-p", "ann", "login", "--api", api.url, "ann@example.com")[0] == 0
    assert not any(a["who"] == "admin" for a in store.load_index("ann")["abilities"])
    with pytest.raises(SystemExit) as e:
        run("-p", "ann", "admin", "status")
    assert e.value.code == 2, "ann's tree has no admin group: the server never listed those abilities to her"


# ---- the second factor at the sign-in (identity 013): a code at the prompt, a mailed code, the approval waited for, a trusted device

def test_login_with_an_authenticator_asks_for_the_code(api, run, secrets):
    api.factor["ann@example.com"] = {"enrolled": True, "recovery": ["rc00-aaaa-bbbb"]}
    secrets.extend(["ann-password-1", "123 456"])
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert secrets.prompts == ["password for ann@example.com: ", "authenticator code, or a recovery code: "]
    first = next(r for r in api.log if r[1] == "/api/v1/auth/login")
    assert _nodev(first[3]) == {}, "no trusted-device token yet"
    step = next(r for r in api.log if r[1] == "/api/v1/auth/login/second-factor")
    assert step[3] == {"attempt": step[3]["attempt"], "code": "123456", "device": first[3]["device"]} and step[3]["attempt"].startswith("attempt-")
    assert store.load_tokens("example.com")["token"].startswith("session-") and "signed in as ann@example.com" in out
    assert store.load_browser("example.com") is None
    # a wrong code is the server's words, and nothing is kept
    secrets.extend(["ann-password-1", "000000"])
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 1 and err.strip() == "hearth-cli: that code is not right"


def test_login_with_the_mail_factor_alone_mails_a_code_and_takes_it(api, run, secrets, monkeypatch):
    api.factor["ann@example.com"] = {"enrolled": False, "recovery": [], "mail": True, "recovery_email": "ann.backup@example.net", "confirmed": True}
    secrets.append("ann-password-1")
    monkeypatch.setattr(cli, "read_code_or_wait", lambda prompt: "1234567890")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert "a code was mailed to a***@example.net" in err, "said on stderr, not in the JSON-able output"
    steps = [r for r in api.log if r[1] == "/api/v1/auth/login/second-factor"]
    assert [s[3].get("send") for s in steps] == ["mail", None] and steps[1][3]["code"] == "1234567890"
    assert api.mailed == [("login", "ann@example.com", "1234567890")]
    assert store.load_tokens("example.com")["token"].startswith("session-")


def test_login_mail_waits_for_the_approval_and_trusts_the_device(api, run, secrets, monkeypatch):
    api.factor["ann@example.com"] = {"enrolled": True, "recovery": [], "mail": True, "recovery_email": "ann.backup@example.net", "confirmed": True}
    secrets.append("ann-password-1")
    monkeypatch.setattr(cli, "read_code_or_wait", lambda prompt: "")     # Enter: wait for the mail's Approve button
    monkeypatch.setattr(cli, "SLEEP", lambda s: None)
    api.auto_approve = True
    code, out, err = run("login", "--api", api.url, "--mail", "--trust", "ann@example.com")
    assert code == 0, err
    assert secrets.prompts == ["password for ann@example.com: "], "--mail: no code asked for"
    assert "waiting for the mail's Approve button" in err
    steps = [r for r in api.log if r[1] == "/api/v1/auth/login/second-factor"]
    assert steps[0][3].get("send") == "mail" and steps[-1][3].get("trust") is True and "code" not in steps[-1][3]
    browser = store.load_browser("example.com")
    assert browser and browser.startswith("browser-") and browser not in out and browser not in err
    assert stat.S_IMODE(os.stat(store.browser_path("example.com")).st_mode) == 0o600
    # the next sign-in sends the device token and skips the factor; a logout keeps the trust
    code, out, err = run("logout")
    assert code == 0 and store.load_browser("example.com") == browser
    secrets.append("ann-password-1")
    n = len(api.log)
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    first = next(r for r in api.log[n:] if r[1] == "/api/v1/auth/login")
    assert _nodev(first[3]) == {"browser": browser}
    assert not any(r[1] == "/api/v1/auth/login/second-factor" for r in api.log[n:]), "no second step on a trusted device"
    assert secrets.prompts[-1] == "password for ann@example.com: "
    # 2fa browsers marks this device; forget --all drops the token here too
    code, out, err = run("-j", "2fa", "browsers")
    items = json.loads(out)["items"]
    assert len(items) == 1 and items[0]["current"] is True
    code, out, err = run("2fa", "forget", "--all")
    assert code == 0 and store.load_browser("example.com") is None


def test_login_the_word_mail_at_the_prompt_mails_a_code(api, run, secrets, monkeypatch):
    api.factor["ann@example.com"] = {"enrolled": True, "recovery": [], "mail": True, "recovery_email": "ann.backup@example.net", "confirmed": True}
    secrets.extend(["ann-password-1", "mail"])
    monkeypatch.setattr(cli, "read_code_or_wait", lambda prompt: "1234567890")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert secrets.prompts[1] == "authenticator code, or a recovery code; `mail` to have one mailed: "
    assert api.mailed == [("login", "ann@example.com", "1234567890")]


def test_login_a_spent_attempt_is_said(api, run, secrets):
    api.factor["ann@example.com"] = {"enrolled": True, "recovery": []}
    secrets.extend(["ann-password-1", "123456"])
    assert run("login", "--api", api.url, "ann@example.com")[0] == 0
    attempt = next(r for r in api.log if r[1] == "/api/v1/auth/login/second-factor")[3]["attempt"]
    from hearth_cli.client import ApiError, Session
    s = Session("example.com", api.url)
    try:
        s.finish_sign_in(attempt, "ann@example.com", code="123456")
    except ApiError as e:
        assert e.status == 410 and "sign in again" in e.message
    else:
        raise AssertionError("a spent attempt was accepted")


def test_login_within_the_grace_notes_the_second_factor(api, run, secrets):
    """The account must have a second factor and has none (identity 014): the token comes, and a note on stderr says how long is left."""
    api.grace["ann@example.com"] = {"ends_at": "2027-01-01T10:00:00Z", "days_left": 6}
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert "signed in as ann@example.com on example.com" in out
    assert "note: your account must have a second factor within 6 days (by 2027-01-01T10:00:00Z): hearth-cli 2fa enrol (then 2fa confirm), or the account page's Security block." in err
    assert "After that a sign-in without one may do nothing but set one up." in err
    assert store.load_tokens("example.com")["token"].startswith("session-")


def test_login_within_the_grace_json_carries_the_word(api, run, secrets):
    api.grace["ann@example.com"] = {"ends_at": "2027-01-01T10:00:00Z", "days_left": 1}
    secrets.append("ann-password-1")
    code, out, err = run("-j", "login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert json.loads(out)["second_factor"] == {"required": True, "enrolled": [], "grace_ends_at": "2027-01-01T10:00:00Z", "days_left": 1}
    assert "within 1 day (by 2027-01-01T10:00:00Z)" in err


def test_login_after_the_grace_is_refused_and_says_where_to_enrol(api, run, secrets):
    """Past the grace the server mints nothing: the error says where the factor is set up (a browser), and no token is kept."""
    api.grace["ann@example.com"] = {"ends_at": "2026-12-01T10:00:00Z", "over": True}
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 1
    assert "signed in" not in out
    assert "set up a second factor first: open https://account.example.com/#security in a browser and set one up (the grace to enrol ended 2026-12-01T10:00:00Z); then sign in again" in err
    assert not (store.load_tokens("example.com") or {}).get("token")
