"""hearth-cli chat (docs/chat.md "hearth-cli chat"): the account's side of chat generated from the index (settings,
lookup, requests, report, web-version; the administrator's chat group), and the extension point for the chat core's own
commands -- the module hearth_chat_cli of python3-hearth-chat adds them; without it each says which package to install."""

import json
import sys
import types
from pathlib import Path

import pytest

from hearth_cli import abilities, cli

INDEX = json.loads((Path(__file__).resolve().parent.parent / "abilities.json").read_text())


def index_for(admin=False):
    return {"hearthd": "test", "abilities": [a for a in INDEX["abilities"] if admin or a.get("who") != "admin"]}



def test_the_chat_group_is_generated_for_the_account_side():
    p = cli.build_parser(index_for(), [])
    args = p.parse_args(["chat", "lookup", "ann@example.com"])
    assert args.a_address == "ann@example.com"
    args = p.parse_args(["chat", "settings", "set", "--who-may-start", "contacts_or_chatted", "--block", "a@example.com", "--block", "b@example.com"])
    assert args.o_who_may_start == "contacts_or_chatted" and args.o_block == ["a@example.com", "b@example.com"]
    for words in (["chat", "settings", "show"], ["chat", "requests", "ls"], ["chat", "requests", "accept", "m0Gq3Zp8VbL2xYt7Kc9WdA"],
                  ["chat", "requests", "decline", "m0Gq3Zp8VbL2xYt7Kc9WdA"], ["chat", "requests", "block", "m0Gq3Zp8VbL2xYt7Kc9WdA"], ["chat", "web-version"]):
        assert callable(p.parse_args(words).func), words


def test_the_administrators_chat_group_only_for_an_admin_index():
    p = cli.build_parser(index_for(admin=True), [])
    assert callable(p.parse_args(["admin", "chat", "status"]).func)
    assert callable(p.parse_args(["admin", "chat", "reports", "--state", "all"]).func)
    assert callable(p.parse_args(["admin", "chat", "resolve", "12", "resolved"]).func)
    with pytest.raises(SystemExit):
        cli.build_parser(index_for(), []).parse_args(["admin", "chat", "status"])


def test_without_the_core_the_messages_commands_name_the_package(monkeypatch):
    monkeypatch.setitem(sys.modules, "hearth_chat_cli", None)      # an import of it fails
    p = cli.build_parser(index_for(), [])
    for name, _ in cli.CHAT_CORE_COMMANDS:
        args = p.parse_args(["chat", name, "anything", "--else"])
        with pytest.raises(cli.UsageError) as e:
            args.func(args, None)
        assert "python3-hearth-chat" in e.value.message and f"chat {name}" in e.value.message


def test_the_core_module_adds_its_commands_through_register(monkeypatch):
    seen = {}

    def register(sub, ids, prog):
        seen["ids"], seen["prog"] = ids, prog
        q = sub.add_parser("interactive", help="the terminal chat")
        q.set_defaults(func=lambda args, ctx: "from the core")

    monkeypatch.setitem(sys.modules, "hearth_chat_cli", types.SimpleNamespace(register=register))
    p = cli.build_parser(index_for(), [])
    args = p.parse_args(["chat", "interactive"])
    assert args.func(args, None) == "from the core"
    assert "chat-send" in seen["ids"] and seen["prog"] == "hearth-cli"
    assert callable(p.parse_args(["chat", "lookup", "ann@example.com"]).func), "the generated commands stay beside it"


def test_no_chat_abilities_no_chat_group():
    p = cli.build_parser({"hearthd": "old", "abilities": [a for a in INDEX["abilities"] if not a["id"].startswith("chat-")]}, [])
    with pytest.raises(SystemExit):
        p.parse_args(["chat", "ls"])
