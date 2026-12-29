"""The framework itself: the shipped index, the naming, the fallback for an unknown ability, the conversions."""

from hearth_cli import abilities


def test_shipped_index_is_the_servers_shape():
    index = abilities.shipped_index()
    assert index["version"] == "v1"
    ids = [a["id"] for a in index["abilities"]]
    assert len(ids) >= 42 and len(set(ids)) == len(ids)
    for a in index["abilities"]:
        assert set(a) == {"id", "title", "method", "path", "who", "scope", "summary", "params"}
        assert a["path"].startswith("/api/v1/")
        for p in a["params"]:
            assert p["in"] in ("path", "query", "body") and isinstance(p["required"], bool)


def test_every_shipped_ability_has_its_own_words():
    cmds = abilities.commands(abilities.shipped_index())
    words = [c.words for c in cmds]
    assert len(set(words)) == len(words)
    by_id = {c.ability["id"]: c.words for c in cmds}
    assert by_id["account"] == ("account", "show")
    assert by_id["block-address"] == ("blocks", "add")
    assert by_id["list-accounts"] == ("admin", "accounts", "list")
    assert by_id["fleet"] == ("admin", "fleet", "show")
    assert by_id["admin-activity"] == ("admin", "activity")
    assert "sign-in" not in by_id and "check-token" not in by_id, "the built-ins cover these"
    assert all(a in abilities.NAMES for a in by_id), "every shipped id is placed by hand (the fallback is for the ones to come)"


def test_fallback_naming_places_an_unknown_ability_by_its_path():
    f = abilities.fallback_words
    assert f({"id": "list-notes", "method": "GET", "path": "/api/v1/notes"}) == ("notes", "list")
    assert f({"id": "create-note", "method": "POST", "path": "/api/v1/notes"}) == ("notes", "create")
    assert f({"id": "note", "method": "GET", "path": "/api/v1/notes/{id}"}) == ("notes", "show")
    assert f({"id": "fleet-dns", "method": "GET", "path": "/api/v1/admin/fleet/dns"}) == ("admin", "fleet", "dns")
    assert f({"id": "set-mail-domains", "method": "PUT", "path": "/api/v1/admin/mail/domains"}) == ("admin", "mail", "set-domains")
    assert f({"id": "drive-upload", "method": "POST", "path": "/api/v1/drive/files"}) == ("drive", "upload")


def test_two_ids_on_the_same_words_both_stay_reachable():
    index = {"abilities": [
        {"id": "list-things", "title": "", "method": "GET", "path": "/api/v1/things", "who": "signed-in", "scope": "read", "summary": "", "params": []},
        {"id": "things-list", "title": "", "method": "GET", "path": "/api/v1/things/all", "who": "signed-in", "scope": "read", "summary": "", "params": []},
    ]}
    assert [c.words for c in abilities.commands(index)] == [("things", "list"), ("things", "things-list")]


def test_hidden_paths_are_not_generated():
    index = {"abilities": [{"id": "admin-token", "title": "", "method": "POST", "path": "/api/v1/auth/admin-token", "who": "signed-in", "scope": "write", "summary": "", "params": []}]}
    assert abilities.commands(index) == []


def test_secrets_and_positionals():
    cmds = {c.ability["id"]: c for c in abilities.commands(abilities.shipped_index())}
    assert [p["name"] for p in cmds["change-password"].secret_required] == ["current", "new"]
    assert [p["name"] for p in cmds["set-password"].secret_optional] == ["password"]
    assert [p["name"] for p in cmds["block-address"].positionals] == ["address"]
    assert cmds["unblock-address"].path_params == ["address"]
    assert cmds["revoke-role"].path_params == ["id", "role"]
    assert [p["name"] for p in cmds["list-accounts"].query] == ["q", "archived", "all", "limit"]
    assert cmds["delete-account"].takes_body and not cmds["unblock-address"].takes_body and not cmds["account"].takes_body


def test_convert():
    c = abilities.convert
    assert c("true", {}) is True and c("False", {}) is False
    assert c("on", {"about": "true or false."}) is True and c("off", {"about": "true or false."}) is False
    assert c("on", {"about": "The name."}) == "on"
    assert c("null", {}) is None
    assert c("90", {}) == 90 and c("-1", {}) == -1
    assert c("500M", {}) == "500M" and c("Ann B", {}) == "Ann B"


def test_usage_words():
    cmds = {c.ability["id"]: c for c in abilities.commands(abilities.shipped_index())}
    assert cmds["invite"].usage_words() == "admin accounts invite <email> [--name <value>] [--admin <value>] [--link <value>] [--mail <value>]"
    assert cmds["set-password"].usage_words() == "admin accounts password <id> [--reset-link <value>] [--mail <value>] [--password]"


def test_an_index_without_params_takes_them_from_the_shipped_copy():
    """A hearthd whose index predates `params`: the tree still has its arguments and options."""
    index = {"version": "v1", "hearthd": "0.92.0", "abilities": [
        {k: v for k, v in a.items() if k != "params"} for a in abilities.shipped_index()["abilities"]
    ] + [{"id": "list-notes", "title": "", "method": "GET", "path": "/api/v1/notes/{id}", "who": "signed-in", "scope": "read", "summary": ""}]}
    cmds = {c.ability["id"]: c for c in abilities.commands(index)}
    assert [p["name"] for p in cmds["block-address"].positionals] == ["address"]
    assert [p["name"] for p in cmds["activity"].query] == ["limit", "before"]
    assert cmds["list-notes"].path_params == ["id"] and cmds["list-notes"].ability["params"] == []


def test_usage_lines_name_every_generated_command():
    """usage_lines: what the API's reference prints as the hearth-cli line of every ability (Hearth::API::CLI keeps the same
    mapping in Perl; t/63-api-reference.t compares the two)."""
    lines = abilities.usage_lines(abilities.shipped_index())
    cmds = abilities.commands(abilities.shipped_index())
    assert set(lines) == {c.ability["id"] for c in cmds}
    assert lines["block-address"] == "hearth-cli blocks add <address>"
    assert lines["drive-move"] == "hearth-cli drive mv [<paths>...] <to> [--ids <value>] [--to-id <value>] [--on-conflict <value>]"   # the paths may be left out: --ids names the items instead
    assert lines["drive-download"] == "hearth-cli drive get [<path>] [--id <value>] [-o <file>]"
    assert "sign-in" not in lines and "admin-token" not in lines, "the built-ins are not generated"
    assert all(v.startswith("hearth-cli ") for v in lines.values())
