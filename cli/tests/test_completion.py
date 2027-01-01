"""Tab completion: argcomplete over the live tree, and the shipped completion file."""

import io
from pathlib import Path

import argcomplete

from hearth_cli import abilities, cli

COMPLETION_FILE = Path(__file__).resolve().parent.parent / "completions" / "hearth-cli"


class _Finder(argcomplete.CompletionFinder):
    def _init_debug_stream(self):
        pass


SHIPPED = object()   # the tests' stand-in for an administrator's cached index: every shipped ability


def completions(monkeypatch, line, index=SHIPPED, profiles=()):
    monkeypatch.setenv("_ARGCOMPLETE", "1")
    monkeypatch.setenv("COMP_LINE", line)
    monkeypatch.setenv("COMP_POINT", str(len(line)))
    stream = io.StringIO()
    if index is SHIPPED:
        index = abilities.shipped_index()
    _Finder()(cli.build_parser(index, list(profiles)), exit_method=lambda code=0: None, output_stream=stream)
    value = stream.getvalue()
    return [c.rstrip(" ") for c in value.split("\x0b")] if value else []


def words(monkeypatch, line, **kw):
    """The commands offered, without the options argcomplete adds at every point."""
    return {c for c in completions(monkeypatch, line, **kw) if not c.startswith("-")}


def test_groups_commands_and_options_complete(monkeypatch):
    assert "blocks" in completions(monkeypatch, "hearth-cli bl")
    top = set(completions(monkeypatch, "hearth-cli "))
    assert top >= {"login", "logout", "whoami", "profile", "2fa", "account", "blocks", "sessions", "tokens", "admin"}
    assert words(monkeypatch, "hearth-cli blocks ") == {"list", "add", "remove"}
    assert words(monkeypatch, "hearth-cli admin fleet ") >= {"show", "node", "problems", "certificates", "backups", "mail", "upgrades"}
    assert words(monkeypatch, "hearth-cli admin ") >= {"accounts", "fleet", "requests", "activity", "status"}
    assert set(completions(monkeypatch, "hearth-cli admin accounts list --")) >= {"--q", "--archived", "--all", "--limit"}
    assert set(completions(monkeypatch, "hearth-cli tokens create x --")) >= {"--scope", "--expires-days", "--body"}


def test_profiles_complete(monkeypatch):
    assert set(completions(monkeypatch, "hearth-cli -p ", profiles=["example.com", "lab"])) == {"example.com", "lab"}
    assert completions(monkeypatch, "hearth-cli profile use ex", profiles=["example.com", "lab"]) == ["example.com"]


def test_a_new_ability_completes_from_the_index(monkeypatch):
    index = {"version": "v1", "abilities": [{"id": "list-notes", "title": "", "method": "GET", "path": "/api/v1/notes", "who": "signed-in", "scope": "read", "summary": "", "params": []}]}
    assert words(monkeypatch, "hearth-cli notes ", index=index) == {"list"}


def test_the_shipped_completion_file_registers_argcomplete():
    text = COMPLETION_FILE.read_text()
    assert 'eval "$(register-python-argcomplete hearth-cli)"' in text
    assert Path(__file__).resolve().parent.parent.joinpath("bin", "hearth-cli").read_text().splitlines()[1] == "# PYTHON_ARGCOMPLETE_OK"


def test_without_an_index_only_the_built_ins_complete(monkeypatch):
    assert words(monkeypatch, "hearth-cli ", index=None) == {"login", "logout", "whoami", "update", "profile", "2fa"}


def test_a_plain_accounts_index_has_no_admin_group(monkeypatch):
    index = {"version": "v1", "abilities": [a for a in abilities.shipped_index()["abilities"] if a["who"] != "admin"]}
    assert "admin" not in words(monkeypatch, "hearth-cli ", index=index)
    assert "blocks" in words(monkeypatch, "hearth-cli ", index=index)


def _registered_by(tmp_path, helper_names):
    """Source the shipped completion file in bash with a PATH that holds only these argcomplete helper names (each a
    stub that prints the `complete` line the real one would) and say whether hearth-cli got a completion."""
    import shutil
    import subprocess
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in helper_names:
        stub = bindir / name
        stub.write_text('#!/bin/sh\necho "complete -o default -F _stub_%s $1"\n' % name.replace("-", "_"))
        stub.chmod(0o755)
    script = (
        "_stub_register_python_argcomplete() { :; }; _stub_register_python_argcomplete3() { :; }\n"
        "source '%s'\ncomplete -p hearth-cli 2>/dev/null\n" % COMPLETION_FILE
    )
    # the stubs' directory ALONE on PATH (bash by absolute path): this machine's own argcomplete must not be found
    env = {"PATH": str(bindir), "HOME": str(tmp_path)}
    r = subprocess.run([shutil.which("bash"), "-c", script], capture_output=True, text=True, env=env)
    return r.stdout


def test_the_completion_file_works_with_either_helper_name(tmp_path):
    for sub in ("new", "old", "none"):
        (tmp_path / sub).mkdir()
    # current Debian/Ubuntu: register-python-argcomplete
    assert "hearth-cli" in _registered_by(tmp_path / "new", ["register-python-argcomplete"])
    # older Ubuntu (20.04's argcomplete 1.8.1): only the 3-suffixed name, which used to register nothing, silently
    assert "hearth-cli" in _registered_by(tmp_path / "old", ["register-python-argcomplete3"])
    # neither helper: nothing registered, and no error either
    assert _registered_by(tmp_path / "none", []) == ""
