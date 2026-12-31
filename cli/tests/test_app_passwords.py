"""App passwords (docs/login.md "App passwords"): `app-passwords ls|create|rename|revoke|require`, generated from the index;
create prints the password the server answers once; a fresh code is asked at the prompt with --code, never taken from the
command line; the words of the records never make a field a secret prompt by accident."""

import json

from hearth_cli import abilities


def _cmds():
    return {c.ability["id"]: c for c in abilities.commands(abilities.shipped_index())}


def test_the_commands_and_their_arguments():
    cmds = _cmds()
    assert cmds["app-passwords"].words == ("app-passwords", "ls")
    create = cmds["app-password-create"]
    assert create.words == ("app-passwords", "create")
    assert [p["name"] for p in create.positionals] == ["name"], "the name is the positional: not asked at a prompt"
    assert {p["name"] for p in create.options} == {"scopes", "device"}
    assert [p["name"] for p in create.secret_optional] == ["code", "current_password"], "--code asks for a fresh code at the prompt, --current-password for the password"
    assert next(p for p in create.options if p["name"] == "scopes")["list"], "--scopes is repeated for several"
    assert cmds["app-password-rename"].words == ("app-passwords", "rename") and cmds["app-password-rename"].path_params == ["id"]
    assert cmds["app-password-revoke"].words == ("app-passwords", "revoke")
    req = cmds["app-passwords-require"]
    assert req.words == ("app-passwords", "require") and [p["name"] for p in req.positionals] == ["required"]
    assert cmds["admin-app-passwords"].words == ("admin", "accounts", "app-passwords")
    assert cmds["admin-app-password-revoke"].words == ("admin", "accounts", "app-password-revoke")


def test_create_prints_the_password_once_and_sends_the_fields(signed_in, run, secrets):
    code, out, err = run("-j", "app-passwords", "create", "Thunderbird on the laptop", "--scopes", "mail", "--scopes", "calendar")
    assert code == 0, err
    assert json.loads(out)["password"] == "k7mp-2xqa-hv9r-tw4e"
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/app-passwords")
    assert signed_in.log[-1][3] == {"name": "Thunderbird on the laptop", "scopes": ["mail", "calendar"]}
    assert not secrets.prompts, "no code asked without --code"
    secrets.append("123456")
    code, out, err = run("app-passwords", "create", "Phone", "--code")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"name": "Phone", "code": "123456"}, "the code from the prompt"
    assert "k7mp-2xqa-hv9r-tw4e" in out


def test_ls_rename_revoke_require(signed_in, run, secrets):
    run("app-passwords", "create", "Thunderbird")
    code, out, err = run("app-passwords", "ls")
    assert code == 0, err
    assert "Thunderbird" in out and "k7mp" not in out, "a list never shows a secret"
    code, out, err = run("app-passwords", "rename", "1", "Thunderbird at work")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("PATCH", "/api/v1/app-passwords/1") and signed_in.log[-1][3] == {"name": "Thunderbird at work"}
    code, out, err = run("app-passwords", "revoke", "1")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", "/api/v1/app-passwords/1")
    code, out, err = run("app-passwords", "require", "true")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("PUT", "/api/v1/app-passwords/required") and signed_in.log[-1][3] == {"required": True}


def test_no_second_factor_the_current_password_is_asked_at_the_prompt(api, signed_in, run, secrets):
    """An account without a second factor (the review of 2026-12-31, S1b): the server answers 400 naming current_password;
    hearth-cli asks for it at the prompt (never an argument) and makes the call once more; --current-password asks first."""
    cmds = _cmds()
    assert "current_password" in [p["name"] for p in cmds["app-password-create"].secret_optional], "a secret: asked at the prompt"
    assert "current_password" in [p["name"] for p in cmds["create-token"].secret_optional]
    assert "current_password" in [p["name"] for p in cmds["set-account"].secret_optional]
    assert "recovery_email" in [p["name"] for p in cmds["set-account"].options], "the recovery address stays a plain option"
    api.need_current_password = True
    secrets.append("open sesame")
    code, out, err = run("-j", "app-passwords", "create", "Thunderbird")
    assert code == 0, err
    assert secrets.prompts and "current password" in secrets.prompts[-1]
    assert signed_in.log[-1][3] == {"name": "Thunderbird", "current_password": "open sesame"}, "the second call carries it"
    secrets.append("open sesame")
    code, out, err = run("-j", "app-passwords", "create", "Phone", "--current-password")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"name": "Phone", "current_password": "open sesame"}, "asked up front: one call"
