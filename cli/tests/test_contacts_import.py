"""contacts import <file> [--book <slug>] [--wait], contacts imports, contacts import-status <id>, contacts import-cancel <id>,
contacts import-failed <id>: the one local file streamed as the multipart part `file`, a small file done at once (200, the
counts as always), a big one queued (202) and followed with --wait, the table, the cancel, the failed cards as a file."""

import json

from hearth_cli import abilities, cli
from hearth_cli.abilities import usage_lines

from conftest import phase2_index

CARD = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ann Other\r\nEMAIL:ann@example.org\r\nEND:VCARD\r\n"


def test_the_words_and_the_usage_lines():
    lines = usage_lines(phase2_index())
    assert lines["contacts-import"] == "hearth-cli contacts import <file> [--text <value>] [--book <value>] [--name <value>] [--wait]"
    assert lines["contacts-imports"] == "hearth-cli contacts imports [--limit <value>]"
    assert lines["contacts-import-status"] == "hearth-cli contacts import-status <import_id>"
    assert lines["contacts-import-cancel"] == "hearth-cli contacts import-cancel <import_id>"
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    imp = cmds["contacts-import"]
    assert imp.words == ("contacts", "import") and imp.multipart and imp.one_file, "a file command: multipart, one file"
    assert [p["name"] for p in imp.positionals] == ["file"]
    assert imp.extras == [("wait", abilities.EXTRA_OPTIONS["contacts-import"][0][1])]
    assert cmds["contacts-imports"].columns == ("import_id", "state", "file", "cards_found", "added", "skipped", "failed", "asked_at")
    assert cmds["contacts-import-failed"].bytes, "the failed cards are a file"


def test_a_small_file_is_imported_at_once(signed_in, run, tmp_path):
    api = signed_in
    f = tmp_path / "phone.vcf"
    f.write_bytes(CARD * 3)
    code, out, err = run("contacts", "import", str(f))
    assert code == 0, err
    method, path, headers, body, _ = api.log[-1]
    assert (method, path) == ("POST", "/api/v1/contacts/import")
    assert headers["Content-Type"].startswith("multipart/form-data; boundary=hearth-cli-")
    assert [(p["name"], p["filename"]) for p in body["files"]] == [("file", "phone.vcf")] and body["files"][0]["data"] == CARD * 3
    assert out.strip() == "imported phone.vcf into Contacts: 2 added, 1 already there, 0 failed"
    code, out, err = run("contacts", "import", "@" + str(f))
    assert code == 0 and "2 added" in out, "the old way of naming the file (@file) still works"
    code, out, err = run("contacts", "import", str(f), "--book", "nope")
    assert code == 1 and err.strip() == "hearth-cli: No such address book."


def test_a_big_file_is_queued_and_followed_with_wait(signed_in, run, tmp_path, monkeypatch):
    api = signed_in
    f = tmp_path / "google.vcf"
    f.write_bytes(CARD * 3012)
    code, out, err = run("contacts", "import", str(f))
    assert code == 0, err
    assert out.strip() == "3012 contacts found in google.vcf: importing in the background as import 1 (queued); hearth-cli contacts import-status 1 follows it (or --wait next time)"
    naps = []
    monkeypatch.setattr(cli.time, "sleep", lambda s: naps.append(s))
    code, out, err = run("contacts", "import", str(f), "--wait")
    assert code == 1, "two cards failed: the exit says so"
    assert naps == [2, 2], "polled every two seconds: running once, then done"
    assert [l[1] for l in api.log[-3:]] == ["/api/v1/contacts/import", "/api/v1/contacts/imports/2", "/api/v1/contacts/imports/2"]
    assert out.strip().startswith("imported google.vcf into Contacts: 3000 added, 10 already there, 2 failed; card 77 (Jose Muller): cannot write")
    assert out.strip().endswith("the failed cards: hearth-cli contacts import-failed 2")
    assert "queued as import 2; waiting ..." in err and "1200 of 3012 cards done" in err, "the wait is told on stderr"
    code, out, err = run("-j", "contacts", "import", str(f), "--wait")
    data = json.loads(out)
    assert data["state"] == "done" and data["added"] == 3000 and data["status_path"] == "/api/v1/contacts/imports/3"


def test_imports_status_cancel_and_failed(signed_in, run, tmp_path):
    f = tmp_path / "google.vcf"
    f.write_bytes(CARD * 300)
    run("contacts", "import", str(f))
    run("contacts", "import", str(f))
    code, out, err = run("contacts", "imports")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["IMPORT_ID", "STATE", "FILE", "CARDS_FOUND", "ADDED", "SKIPPED", "FAILED", "ASKED_AT"]
    assert lines[1].split()[:4] == ["2", "queued", "google.vcf", "300"] and lines[-1] == "total 2"
    code, out, err = run("-j", "contacts", "import-cancel", "2")
    assert code == 0 and json.loads(out)["state"] == "cancelled"
    code, out, err = run("contacts", "import-cancel", "2")
    assert code == 1 and err.strip() == "hearth-cli: The import is cancelled already: nothing to cancel."
    run("contacts", "import-status", "1")
    run("contacts", "import-status", "1")
    out_file = tmp_path / "failed.vcf"
    code, out, err = run("contacts", "import-failed", "1", "-o", str(out_file))
    assert code == 0, err
    assert out_file.read_bytes().startswith(b"BEGIN:VCARD\r\n")
    code, out, err = run("contacts", "import-status", "9")
    assert code == 1 and err.strip() == "hearth-cli: No such import."
