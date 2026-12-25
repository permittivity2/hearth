"""Sign in, the files it writes, whoami, logout, the refresh on a 401 and a dead refresh."""

import base64
import json
import os
import stat

from hearth_cli import store


def test_login_sends_basic_and_keeps_the_tokens_private(api, run, secrets):
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    assert "signed in as ann@example.com on example.com" in out
    # the password went as HTTP Basic, nothing on the command line, nothing on stdout
    method, path, headers, body, _ = next(r for r in api.log if r[1] == "/api/v1/auth/login")
    assert headers["Authorization"] == "Basic " + base64.b64encode(b"ann@example.com:ann-password-1").decode()
    assert body == {}
    assert "ann-password-1" not in out and "xxxx" not in out
    assert secrets.prompts == ["password for ann@example.com: "]
    # the profile, named after the base domain, with the API's address; the tokens apart, 0600
    cfg = store.load_config()
    assert cfg["current"] == "example.com"
    assert cfg["profiles"]["example.com"] == {"api": api.url, "email": "ann@example.com", "ca": None}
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
    """No profile: the help says to sign in; a suite command is not there yet, with the same hint."""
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
