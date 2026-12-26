"""cal import <file> [--calendar <slug>] [--replace] [--wait], cal imports, cal import-status <id>: the one local file streamed as
the multipart part `file` with the fields, a small file done at once, a zip queued and followed with --wait, the words, the table,
the usage lines the Perl mirror prints too (t/63 compares them)."""

import json

import pytest

from hearth_cli import abilities, cli
import mkman
from hearth_cli.abilities import usage_lines

from conftest import phase2_index

ICS = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Other//EN\r\nBEGIN:VEVENT\r\nUID:a1\r\nDTSTART:20260105T100000Z\r\nSUMMARY:Dentist\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
ZIP = b"PK\x03\x04" + b"\x00" * 60     # the magic is all the fake looks at


def test_the_words_and_the_usage_lines():
    lines = usage_lines(phase2_index())
    assert lines["calendar-import"] == "hearth-cli cal import <file> [--calendar <value>] [--replace] [--wait]"
    assert lines["calendar-imports"] == "hearth-cli cal imports [--limit <value>]"
    assert lines["calendar-import-status"] == "hearth-cli cal import-status <import_id>"
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    imp = cmds["calendar-import"]
    assert imp.words == ("cal", "import") and imp.multipart and imp.one_file and not imp.bytes and not imp.takes_body, "a file command: multipart, no --body"
    assert [p["name"] for p in imp.positionals] == ["file"] and [p["name"] for p in imp.options] == ["calendar", "replace"]
    assert cmds["calendar-import"].options[1]["flag"] and not cmds["calendar-import"].options[0].get("flag"), "--replace is a switch, --calendar takes a value"
    assert imp.extras == [("wait", abilities.EXTRA_OPTIONS["calendar-import"][0][1])]
    assert cmds["calendar-imports"].columns == ("import_id", "state", "file", "added", "skipped", "failed", "asked_at")


def test_an_ics_is_imported_at_once(signed_in, run, tmp_path):
    api = signed_in
    f = tmp_path / "work.ics"
    f.write_bytes(ICS)
    code, out, err = run("cal", "import", str(f))
    assert code == 0, err
    method, path, headers, body, _ = api.log[-1]
    assert (method, path) == ("POST", "/api/v1/calendar/imports")
    assert headers["Content-Type"].startswith("multipart/form-data; boundary=hearth-cli-") and "Content-Length" in headers
    assert body["fields"] == [], "no calendar, no replace: nothing but the file"
    assert [(p["name"], p["filename"], p["content_type"]) for p in body["files"]] == [("file", "work.ics", "text/calendar")]
    assert body["files"][0]["data"] == ICS
    assert out.strip() == 'imported work.ics: 10 added, 0 replaced, 0 skipped, 0 failed (12 events in 1 calendar) into "Work" (new)'


def test_calendar_and_replace_travel_as_form_fields(signed_in, run, tmp_path):
    api = signed_in
    f = tmp_path / "work.ics"
    f.write_bytes(ICS)
    code, out, err = run("-j", "cal", "import", str(f), "--calendar", "family", "--replace")
    assert code == 0, err
    body = api.log[-1][3]
    assert sorted(body["fields"]) == [("calendar", "family"), ("replace", "1")]
    data = json.loads(out)
    assert data["state"] == "done" and data["target"] == "family" and data["replace"] is True and data["import_id"] == 1


def test_a_zip_is_queued_and_followed_with_wait(signed_in, run, tmp_path, monkeypatch, capsys):
    api = signed_in
    z = tmp_path / "export.zip"
    z.write_bytes(ZIP)
    code, out, err = run("cal", "import", str(z))
    assert code == 0, err
    assert out.strip() == "queued export.zip as import 1 (queued): a calendar node imports it within the minute; hearth-cli cal import-status 1 follows it (or --wait next time)"
    assert api.log[-1][:2] == ("POST", "/api/v1/calendar/imports")
    naps = []
    monkeypatch.setattr(cli.time, "sleep", lambda s: naps.append(s))
    code, out, err = run("cal", "import", str(z), "--wait")
    assert code == 0, err
    assert naps == [2, 2], "polled every two seconds: running once, then done"
    assert [l[1] for l in api.log[-3:]] == ["/api/v1/calendar/imports", "/api/v1/calendar/imports/2", "/api/v1/calendar/imports/2"]
    assert out.strip() == 'imported export.zip: 648 added, 0 replaced, 0 skipped, 0 failed (655 events in 1 calendar) into "Sample Family Calendar" (new)'
    assert "queued as import 2; waiting ..." in err and "300 of 648 events written" in err, "the wait is told on stderr"
    code, out, err = run("-j", "cal", "import", str(z), "--wait")
    assert code == 0 and json.loads(out)["state"] == "done" and json.loads(out)["added"] == 648
    assert err == "", "-j: the JSON alone on stdout, nothing on stderr"


def test_imports_table_and_import_status(signed_in, run, tmp_path):
    f = tmp_path / "work.ics"
    f.write_bytes(ICS)
    z = tmp_path / "export.zip"
    z.write_bytes(ZIP)
    run("cal", "import", str(f))
    run("cal", "import", str(z))
    code, out, err = run("cal", "imports")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["IMPORT_ID", "STATE", "FILE", "ADDED", "SKIPPED", "FAILED", "ASKED_AT"]
    assert lines[1].split()[:3] == ["2", "queued", "export.zip"] and lines[2].split()[:4] == ["1", "done", "work.ics", "10"]
    assert lines[-1] == "total 2"
    assert signed_in.log[-1][:2] == ("GET", "/api/v1/calendar/imports")
    code, out, err = run("cal", "import-status", "2")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("GET", "/api/v1/calendar/imports/2")
    assert "state      running" in out.replace("  ", " ").replace("state ", "state      ") or "running" in out
    code, out, err = run("cal", "import-status", "9")
    assert code == 1 and err.strip() == "hearth-cli: No such import."


def test_what_will_not_do(signed_in, run, tmp_path):
    code, out, err = run("cal", "import", str(tmp_path / "missing.ics"))
    assert code == 1 and err.strip().endswith("missing.ics: no such file")
    t = tmp_path / "notes.txt"
    t.write_text("hello\n")
    code, out, err = run("cal", "import", str(t))
    assert code == 1 and err.strip() == "hearth-cli: Nothing to import: the file is not a calendar (no BEGIN:VCALENDAR)."
    f = tmp_path / "work.ics"
    f.write_bytes(ICS)
    code, out, err = run("cal", "import", str(f), "--calendar", "nope")
    assert code == 1 and err.strip() == "hearth-cli: No such calendar."


def test_help_and_man_page():
    index = phase2_index()
    parser = cli.build_parser(index, [])
    sub = [a for a in parser._actions if isinstance(a, cli.argparse._SubParsersAction)][0]
    cal = [a for a in sub.choices["cal"]._actions if isinstance(a, cli.argparse._SubParsersAction)][0]
    assert {"import", "imports", "import-status"} <= set(cal.choices)
    h = cal.choices["import"].format_help()
    assert "<file>" in h and "--calendar <value>" in h and "--replace" in h and "--replace <value>" not in h and "--wait" in h and "--body" not in h
    page = mkman.manpage("1.0", index)
    assert "\\fBhearth\\-cli cal import\\fR \\fI<file>\\fR" in page and "\\fB\\-\\-replace\\fR" in page and "\\fB\\-\\-wait\\fR" in page
    assert "\\fB\\-\\-replace <value>\\fR" not in page
