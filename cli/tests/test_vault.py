"""The Vault's availability (docs/vault.md): the four abilities become commands from the shipped index, with no
hand-written code beyond the names: `vault status` for the person, `admin vault ls|grant|revoke` for an administrator."""

from hearth_cli import abilities


def _cmds():
    return {c.ability["id"]: c for c in abilities.commands(abilities.shipped_index())}


def test_the_commands_and_their_arguments():
    cmds = _cmds()
    assert cmds["vault-status"].words == ("vault", "status")
    assert cmds["vault-list"].words == ("admin", "vault", "ls")
    assert {p["name"] for p in cmds["vault-list"].options} == {"account", "active", "limit", "offset"}
    grant = cmds["vault-grant"]
    assert grant.words == ("admin", "vault", "grant") and grant.path_params == ["id"]
    assert "for" in [p["name"] for p in grant.positionals + grant.options], "the length is a field of the call"
    assert cmds["vault-revoke"].words == ("admin", "vault", "revoke") and cmds["vault-revoke"].path_params == ["id"]


def test_admin_abilities_need_the_admin_scope():
    idx = {a["id"]: a for a in abilities.shipped_index()["abilities"]}
    assert idx["vault-status"]["who"] == "signed-in" and idx["vault-status"]["scope"] == "read"
    for i in ("vault-list", "vault-grant", "vault-revoke"):
        assert idx[i]["who"] == "admin" and idx[i]["scope"] == "admin"
