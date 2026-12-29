"""The PIM abilities through hearth-cli (docs/api.md): the AI approvals (ai consents, the built-in ai consent <use> with the notice
read first), the webmail's identities (identities ls|show|new|edit|rm), a contact's photo (contacts photo -o, set-photo <uid> <file>
as the multipart part `file`, rm-photo) and the trash for good (contacts destroy --confirm, contacts empty-trash --confirm)."""

import json

import pytest

from hearth_cli import abilities, cli
from hearth_cli.abilities import usage_lines

from conftest import phase2_index

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20


@pytest.fixture
def answers(monkeypatch):
    queue = []

    def fake_read_answer(prompt):
        fake_read_answer.prompts.append(prompt)
        if not queue:
            raise AssertionError(f"hearth-cli asked {prompt!r} and the test had no answer for it")
        return queue.pop(0)

    fake_read_answer.prompts = []
    fake_read_answer.queue = queue
    monkeypatch.setattr(cli, "read_answer", fake_read_answer)
    return fake_read_answer


def test_the_usage_lines():
    lines = usage_lines(phase2_index())
    assert lines["mail-identity-list"] == "hearth-cli identities ls [--q <value>] [--limit <value>] [--offset <value>]"
    assert lines["mail-identity-create"].startswith("hearth-cli identities new <email> [--name <value>]") and "[--default]" in lines["mail-identity-create"]
    assert lines["mail-identity-update"].startswith("hearth-cli identities edit <id> ")
    assert lines["contacts-set-photo"] == "hearth-cli contacts set-photo <uid> <file> [--data <value>]"
    assert lines["contacts-photo"] == "hearth-cli contacts photo <uid> [-o <file>]"
    assert lines["contacts-destroy"] == "hearth-cli contacts destroy <uid> [--confirm]"
    assert lines["contacts-empty-trash"] == "hearth-cli contacts empty-trash [--confirm]"
    assert lines["ai-consents"] == "hearth-cli ai consents"
    assert "ai-consent-agree" not in lines and "ai-consent-withdraw" not in lines, "a built-in: the notice is read first"
    assert lines["search"].endswith("[--ai]")


def test_ai_consent_prints_the_notice_and_asks(signed_in, run, answers):
    answers.queue.append("n")
    code, out, err = run("ai", "consent", "search")
    assert code == 0, err
    assert "The notice of search." in out and "not agreed" in out
    assert not any(e[0] == "POST" for e in signed_in.log if e[1].startswith("/api/v1/ai/"))
    answers.queue.append("y")
    code, out, err = run("ai", "consent", "search")
    assert code == 0, err
    method, path, _, body, _ = signed_in.log[-1]
    assert (method, path, body) == ("POST", "/api/v1/ai/consents/search", {"sha": "b" * 64}), "the sha of the words read"
    code, out, err = run("ai", "consent", "contacts", "--agree")
    assert code == 0 and len(answers.prompts) == 2, "--agree asks nothing"
    code, out, err = run("-j", "ai", "consents")
    assert code == 0, err
    data = json.loads(out)
    assert [i["agreed"] for i in data["items"]] == [True, False, False, True]
    code, out, err = run("ai", "consent", "search", "--withdraw")
    assert code == 0 and signed_in.log[-1][:2] == ("DELETE", "/api/v1/ai/consents/search") and "withdrawn" in out
    code, out, err = run("ai", "consent", "weather", "--agree")
    assert code == 1 and "no such use of the AI: weather" in err


def test_identities_new_and_edit(signed_in, run):
    code, out, err = run("identities", "new", "shop@you.example.com", "--name", "Shop", "--default")
    assert code == 0, err
    method, path, _, body, _ = signed_in.log[-1]
    assert (method, path, body) == ("POST", "/api/v1/mail/identities", {"email": "shop@you.example.com", "name": "Shop", "default": True})
    code, out, err = run("identities", "edit", "41", "--signature", "-- me", "--reply-to", "")
    assert code == 0, err
    method, path, _, body, _ = signed_in.log[-1]
    assert (method, path) == ("PATCH", "/api/v1/mail/identities/41") and body["signature"] == "-- me"
    code, out, err = run("identities", "rm", "41")
    assert code == 0 and signed_in.log[-1][:2] == ("DELETE", "/api/v1/mail/identities/41")


def test_set_photo_sends_the_file_as_the_part_file(signed_in, run, tmp_path):
    f = tmp_path / "ann.png"
    f.write_bytes(PNG)
    code, out, err = run("contacts", "set-photo", "8d2e1f", str(f))
    assert code == 0, err
    method, path, headers, body, _ = signed_in.log[-1]
    assert (method, path) == ("PUT", "/api/v1/contacts/8d2e1f/photo"), "the uid fills the path"
    assert headers["Content-Type"].startswith("multipart/form-data")
    assert [(p["name"], p["filename"]) for p in body["files"]] == [("file", "ann.png")] and body["files"][0]["data"] == PNG
    code, out, err = run("contacts", "rm-photo", "8d2e1f")
    assert code == 0 and signed_in.log[-1][:2] == ("DELETE", "/api/v1/contacts/8d2e1f/photo")


def test_photo_is_saved_to_a_file(signed_in, run, tmp_path):
    target = tmp_path / "ann.png"
    code, out, err = run("contacts", "photo", "8d2e1f", "-o", str(target))
    assert code == 0, err
    assert target.read_bytes().startswith(b"\x89PNG")


def test_the_trash_for_good_sends_confirm(signed_in, run):
    code, out, err = run("contacts", "destroy", "old1", "--confirm")
    assert code == 0, err
    method, path, _, _, query = signed_in.log[-1]
    assert (method, path, query) == ("DELETE", "/api/v1/contacts/trash/old1", {"confirm": "1"}), "a switch in the query is 1, which the app takes as yes"
    code, out, err = run("contacts", "empty-trash", "--confirm")
    assert code == 0, err
    method, path, _, body, _ = signed_in.log[-1]
    assert (method, path, body) == ("POST", "/api/v1/contacts/trash/empty", {"confirm": True})


def test_search_ai_is_a_switch():
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    (ai,) = [p for p in cmds["search"].options if p["name"] == "ai"]
    assert ai["flag"] and ai.get("in") == "query"
