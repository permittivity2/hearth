"""The commands generated from the index: placeholders, positionals, options, secrets, --body, the output."""

import json
import re

import pytest

from hearth_cli import cli, store


def test_blocks_list_is_a_table_with_the_envelope_underneath(signed_in, run):
    code, out, err = run("blocks", "list")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].startswith("ADDRESS") and "BLOCKED" in lines[0]
    assert lines[1].startswith("deals@ann.example.com") and "yes" in lines[1]
    assert lines[-1] == "total 1"


def test_blocks_add_sends_the_positional_as_the_body(signed_in, run):
    code, out, err = run("blocks", "add", "shop@ann.example.com")
    assert code == 0, err
    method, path, headers, body, _ = signed_in.log[-1]
    assert (method, path, body) == ("POST", "/api/v1/blocks", {"address": "shop@ann.example.com"})
    assert headers["Authorization"].startswith("Bearer session-")
    assert "address  shop@ann.example.com" in out and "blocked  yes" in out and "how      added" in out


def test_blocks_remove_fills_the_placeholder(signed_in, run):
    code, out, err = run("blocks", "remove", "deals@ann.example.com")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", "/api/v1/blocks/deals@ann.example.com")
    assert "blocked  no" in out


def test_an_error_is_the_servers_words_exit_1(signed_in, run):
    code, out, err = run("blocks", "add", "x@other.example.com")
    assert code == 1
    assert err.strip() == "hearth-cli: x@other.example.com is not one of your addresses (yours are anything@ann.example.com)"


def test_json_mode_prints_the_answer_as_it_came(signed_in, run):
    code, out, err = run("-j", "account", "show")
    assert code == 0
    data = json.loads(out)
    assert data["email"] == "ann@example.com" and data["limits"]["mail"]["limit_mb"] == 1048576
    code, out, err = run("-j", "blocks", "add", "x@other.example.com")
    assert code == 1 and json.loads(err) == {"error": "x@other.example.com is not one of your addresses (yours are anything@ann.example.com)"}


def test_facts_are_flattened(signed_in, run):
    code, out, err = run("account", "show")
    assert re.search(r"^limits\.mail\.limit_mb +1048576$", out, re.M)
    assert re.search(r"^limits\.mail\.over +no$", out, re.M)
    assert re.search(r"^recovery_email +-$", out, re.M)


def test_query_parameters_become_options(admin_signed_in, run, secrets):
    secrets.append("123456")
    code, out, err = run("admin", "accounts", "list", "--q", "ann", "--limit", "5")
    assert code == 0, err
    query = [r[4] for r in admin_signed_in.log if r[1] == "/api/v1/admin/accounts"][0]
    assert query == {"q": "ann", "limit": "5"}
    assert "ann@example.com" in out and "bob@example.com" not in out


def test_body_options_are_converted(signed_in, run):
    code, out, err = run("tokens", "create", "laptop script", "--scope", "read", "--expires-days", "90")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"name": "laptop script", "scope": "read", "expires_days": 90}
    code, out, err = run("account", "set", "--display-name", "Ann B", "--recovery-email", "null")
    assert signed_in.log[-1][3] == {"display_name": "Ann B", "recovery_email": None}
    code, out, err = run("footer", "set", "off")
    assert signed_in.log[-1][3] == {"enabled": False}
    code, out, err = run("footer", "set", "true")
    assert signed_in.log[-1][3] == {"enabled": True}


def test_a_personal_admin_token_is_refused_by_the_server_in_words(signed_in, run):
    code, out, err = run("tokens", "create", "ops", "--scope", "admin")
    assert code == 1 and "never on a personal token" in err


def test_passwords_are_prompted_never_arguments(signed_in, run, secrets):
    secrets.extend(["ann-password-1", "a-new-password-22"])
    code, out, err = run("password", "change")
    assert code == 0, err
    assert secrets.prompts == ["current password: ", "new password: "]
    assert signed_in.log[-1][3] == {"current": "ann-password-1", "new": "a-new-password-22"}
    assert "other_sessions_ended  1" in out


def test_raw_body_and_options_over_it(admin_signed_in, run, secrets):
    secrets.append("123456")
    code, out, err = run("admin", "requests", "add", "backup.run", "--body", '{"node": "node-a", "force": true}', "--node", "node-b")
    assert code == 0, err
    assert admin_signed_in.log[-1][3] == {"kind": "backup.run", "node": "node-b", "force": True}


def test_raw_body_from_a_file(signed_in, run, tmp_path):
    f = tmp_path / "body.json"
    f.write_text('{"address": "file@ann.example.com"}')
    code, out, err = run("blocks", "add", "cli@ann.example.com", "--body", f"@{f}")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"address": "cli@ann.example.com"}, "the positional wins over the file"


def test_raw_body_that_is_not_json_is_a_usage_error(signed_in, run):
    with pytest.raises(SystemExit) as e:
        run("blocks", "add", "x@ann.example.com", "--body", "{not json")
    assert e.value.code == 2


def test_usage_errors_exit_2(run):
    with pytest.raises(SystemExit) as e:
        run("blocks")
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        run("nothing-like-this")
    assert e.value.code == 2


def test_get_commands_take_no_body_option(signed_in, run):
    with pytest.raises(SystemExit) as e:
        run("blocks", "list", "--body", "{}")
    assert e.value.code == 2


def test_profiles(signed_in, run, api, secrets):
    secrets.append("bob-password-1")
    code, out, err = run("-p", "lab", "login", "--api", api.url, "bob@example.com")
    assert code == 0, err
    code, out, err = run("profile", "list")
    assert code == 0
    rows = {l.split()[0]: l for l in out.splitlines()[1:]}
    assert set(rows) == {"example.com", "lab"}
    assert "yes" in rows["lab"].split("bob@example.com")[1], "lab is current after its login"
    code, out, err = run("profile", "use", "example.com")
    assert code == 0 and store.current_profile() == "example.com"
    code, out, err = run("whoami")
    assert "ann@example.com" in out
    code, out, err = run("-p", "lab", "whoami")
    assert "bob@example.com" in out, "-p picks another profile for one command"
    code, out, err = run("--realm", "lab", "whoami")
    assert "bob@example.com" in out, "--realm is the same option as -p/--profile"
    code, out, err = run("profile", "use", "nowhere")
    assert code == 1 and "no profile nowhere" in err
    code, out, err = run("profile", "remove", "lab")
    assert code == 0 and store.profile("lab") is None and store.load_tokens("lab") is None
    code, out, err = run("-j", "profile", "list")
    assert [r["profile"] for r in json.loads(out)["items"]] == ["example.com"]


def test_profile_from_the_environment(signed_in, run, monkeypatch):
    monkeypatch.setenv("HEARTH_CLI_PROFILE", "nowhere")
    code, out, err = run("whoami")
    assert code == 1 and "no profile is in use" in err


def test_update_fetches_the_index_again(signed_in, run):
    api = signed_in
    calls = api.index_calls
    code, out, err = run("update")
    assert code == 0, err
    assert api.index_calls == calls + 1
    assert "abilities from hearthd 9.9.9-fake" in out


def test_a_stale_index_is_fetched_before_the_tree_is_built(signed_in, run, monkeypatch):
    api = signed_in
    calls = api.index_calls
    run("whoami")
    assert api.index_calls == calls, "a fresh cache is used as it is"
    monkeypatch.setattr(store, "INDEX_MAX_AGE", -1)
    run("whoami")
    assert api.index_calls == calls + 1, "a day-old cache is refreshed, with the token"
    assert [r for r in api.log if r[1] == "/api/v1"][-1][2]["Authorization"].startswith("Bearer session-")
    from hearth_cli import cli
    cli.index_for("example.com", store.profile("example.com"), completing=True)
    assert api.index_calls == calls + 1, "never while completing: a tab press must not wait on the network"
    store.clear_tokens("example.com")
    cli.index_for("example.com", store.profile("example.com"), completing=False)
    assert api.index_calls == calls + 1, "never without a token: the index is the account's own"


def test_a_new_ability_in_the_index_is_a_command_without_a_cli_change(signed_in, run):
    index = store.load_index("example.com")
    index["abilities"].append({"id": "list-things", "title": "List the things", "method": "GET", "path": "/api/v1/things", "who": "signed-in", "scope": "read",
                               "summary": "Every thing.", "params": [{"name": "q", "in": "query", "required": False, "about": "Words."}]})
    store.save_index("example.com", index)
    code, out, err = run("things", "list", "--q", "x")
    # the fake does not serve it, which is the server's answer to relay; the command existed and was sent
    assert code == 1 and err.strip() == "hearth-cli: no such ability"
    assert signed_in.log[-1][:2] == ("GET", "/api/v1/things") and signed_in.log[-1][4] == {"q": "x"}


def test_a_cache_fetched_by_another_hearth_cli_is_fetched_again(signed_in, run, monkeypatch):
    """The cached index records the hearth-cli that fetched it: a newly installed hearth-cli (another version) fetches it
    again at once -- its commands show without waiting a day or `hearth-cli update` -- and records itself."""
    import json as _json
    calls = signed_in.index_calls
    run("whoami")
    assert signed_in.index_calls == calls, "the same hearth-cli within the day: the cache stands"
    path = store.cache_dir() / "example.com.json"
    data = _json.loads(path.read_text())
    assert data["cli_version"] == cli.__version__
    data["cli_version"] = "0.0.0-older"
    path.write_text(_json.dumps(data))
    run("whoami")
    assert signed_in.index_calls == calls + 1, "another hearth-cli fetched it: fetched again"
    assert _json.loads(path.read_text())["cli_version"] == cli.__version__
    del data["cli_version"]
    path.write_text(_json.dumps(data))
    run("whoami")
    assert signed_in.index_calls == calls + 2, "a cache from before the version was recorded: fetched again"
