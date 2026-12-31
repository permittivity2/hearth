"""Bodies in and out: the drive's put and get, zips, attachments and the notes export as files; multipart uploads with
folders and batches; mail send with --to repeated and --text from a file or standard input; the notes' --body and
--body-file; the search's words; the names of the new groups; the tables of messages and files."""

import io
import json
import re

import pytest

from hearth_cli import abilities, cli
import mkman
from conftest import PHASE2_ABILITIES, phase2_index


def test_the_new_groups_are_named_as_the_contract_lists_them():
    by_id = {c.ability["id"]: c.words for c in abilities.commands(phase2_index())}
    assert by_id["drive-list"] == ("drive", "ls") and by_id["drive-download"] == ("drive", "get") and by_id["drive-upload"] == ("drive", "put")
    assert by_id["drive-move"] == ("drive", "mv") and by_id["drive-copy"] == ("drive", "cp") and by_id["drive-delete"] == ("drive", "rm") and by_id["drive-empty-trash"] == ("drive", "empty-trash")
    assert by_id["drive-revoke-grant"] == ("drive", "revoke-grant") and by_id["drive-zip"] == ("drive", "zip") and by_id["drive-item"] == ("drive", "show")
    assert {w[1] for i, w in by_id.items() if i.startswith("drive-")} == {"ls", "tree", "show", "find", "get", "put", "mkdir", "mv", "cp", "rename", "rm", "trash", "restore", "destroy",
                                                                       "empty-trash", "shares", "share", "unshare", "grant", "revoke-grant", "shared", "zip"}
    assert {w[1] for i, w in by_id.items() if i.startswith("notes-") or i == "notebooks"} == {"ls", "new", "show", "edit", "rm", "restore", "versions", "notebooks", "export"}
    assert by_id["search"] == ("search",), "one command at the top of the tree"
    assert {w[1] for i, w in by_id.items() if i.startswith("mail") and not i.startswith("mail-identity-") and i != "mail-identity"} == {"boxes", "ls", "changes", "read", "attachment", "raw", "part", "send", "mv", "flag", "rm", "usage", "drafts", "draft-save", "draft-rm", "identities", "recipients"}
    # the webmail's identities have a group of their own (mail identities is the list of addresses one may send from)
    assert {w for i, w in by_id.items() if i.startswith("mail-identity")} == {("identities", "ls"), ("identities", "show"), ("identities", "new"), ("identities", "edit"), ("identities", "rm")}
    assert by_id["ai-consents"] == ("ai", "consents") and "ai-consent-agree" not in by_id, "the agreement is a built-in: the notice read first"
    assert by_id["contacts-photo"] == ("contacts", "photo") and by_id["contacts-set-photo"] == ("contacts", "set-photo") and by_id["contacts-destroy"] == ("contacts", "destroy")
    assert all(a["id"] in abilities.NAMES for a in PHASE2_ABILITIES), "every record of the contract is placed by hand"


def test_the_arguments_read_as_a_command_line():
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    assert cmds["search"].usage_words() == "search <q>... [--in <value>] [--from <value>] [--to <value>] [--ai]"
    assert cmds["mail-recipients"].usage_words() == "mail recipients [--q <value>] [--limit <value>] [--kinds <value>]", "recipient suggestions: every parameter an option"
    assert cmds["drive-move"].usage_words() == "drive mv [<paths>...] <to> [--ids <value>] [--to-id <value>] [--on-conflict <value>]"
    assert cmds["drive-copy"].usage_words() == "drive cp [<paths>...] <to> [--ids <value>] [--to-id <value>]"
    assert cmds["drive-zip"].usage_words() == "drive zip [<paths>...] [--ids <value>] [--dir <value>] [-o <file>]", "by paths, by ids, or both"
    assert cmds["drive-list"].usage_words() == "drive ls [<path>] [--id <value>] [--viewable <value>] [--all <value>]"   # the folder by id too; the drive app's own filters ride along
    assert cmds["drive-upload"].usage_words() == "drive put <file>... [--dir <value>] [--id <value>] [--tree <value>] [--folder <value>] [--on-conflict <value>] [--chunked] [--resume <upload_id>]"   # the folder by path or by id; --chunked: in parts
    assert "drive-upload-start" not in cmds and "drive-upload-part" not in cmds, "the upload in parts is drive put's own business, no command"
    assert cmds["drive-download"].usage_words() == "drive get [<path>] [--id <value>] [-o <file>]"
    assert cmds["drive-item"].usage_words() == "drive show [<path>] [--id <value>]", "an item by its id (the drive's row model)"
    assert cmds["drive-restore"].usage_words() == "drive restore [<name>] [--id <value>]"
    assert cmds["mail-send"].usage_words() == "mail send [--to <value>] [--cc <value>] [--bcc <value>] [--subject <value>] [--text <value>] [--from <value>] [--in-reply-to <value>] [--drive-id <value>] [--draft <value>] [--from-chosen <value>] [--attach <path>]", "a file parameter is --attach, repeatable; drive_id an option; draft_uid is --draft"
    assert cmds["mail-draft-save"].usage_words() == "mail draft-save [--uid <value>] [--to <value>] [--cc <value>] [--bcc <value>] [--subject <value>] [--text <value>] [--from <value>] [--in-reply-to <value>] [--from-chosen <value>]"
    assert cmds["mail-draft-delete"].usage_words() == "mail draft-rm <uid>" and "drive-upload-status" not in cmds
    assert cmds["mail-send"].file_fields and cmds["mail-send"].file_fields[0]["name"] == "file" and not cmds["drive-upload"].file_fields, "an upload's file parts stay its positionals"
    assert cmds["notes-create"].usage_words() == "notes new <title> [--body <value>] [--format <value>] [--notebook <value>] [--folder <value>] [--pinned <value>]"
    assert cmds["mail-list"].usage_words() == "mail ls [<mailbox>] [--limit <value>] [--before <value>] [--q <value>] [--unseen]"   # --unseen: only the unread
    assert not cmds["notes-create"].raw_body_option and cmds["notes-create"].takes_body, "the note's body is --body; the raw JSON is --body-file alone"
    assert cmds["drive-move"].raw_body_option and not cmds["drive-upload"].takes_body


def test_drive_put_and_get_round_trip(signed_in, run, tmp_path, monkeypatch):
    api = signed_in
    a = tmp_path / "a.txt"
    b = tmp_path / "b.bin"
    a.write_text("hello\n")
    b.write_bytes(b"\x00\x01\r\n--binary\r\n\xff" * 300)
    code, out, err = run("drive", "put", "--dir", "Photos", str(a), str(b))
    assert code == 0, err
    assert out.strip() == f"uploaded 2 files ({(6 + b.stat().st_size) / 1024:.1f} KB) to Photos"
    method, path, headers, body, _ = api.log[-1]
    assert (method, path) == ("POST", "/api/v1/drive/upload")
    assert headers["Content-Type"].startswith("multipart/form-data; boundary=hearth-cli-")
    assert "Content-Length" in headers and "Transfer-Encoding" not in headers, "the length is told up front, nothing is chunked"
    assert ("dir", "Photos") in body["fields"] and ("tree", "1") not in body["fields"]
    assert [(f["name"], f["filename"], f["content_type"]) for f in body["files"]] == [("file", "a.txt", "text/plain"), ("file", "b.bin", "application/octet-stream")]
    assert body["files"][1]["data"] == b.read_bytes(), "the bytes arrive as they were"
    assert api.files["ann@example.com"]["Photos/b.bin"] == b.read_bytes()
    # the list is a table of name, kind, size and modified time (folders would come first, with kind folder)
    code, out, err = run("drive", "ls", "Photos")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["NAME", "KIND", "SIZE", "MODIFIED"]
    assert lines[1].split() == ["a.txt", "text", "6", "B", "2026-12-24T09:00:00Z"] and lines[2].split()[0] == "b.bin" and "KB" in lines[2]
    assert lines[-1] == "total 2  truncated no"
    assert api.log[-1][4] == {"path": "Photos"}
    # back down, to a named file
    back = tmp_path / "back.bin"
    code, out, err = run("drive", "get", "Photos/b.bin", "-o", str(back))
    assert code == 0, err
    assert back.read_bytes() == b.read_bytes()
    assert out.strip() == f"saved {back} ({b.stat().st_size / 1024:.1f} KB)"
    assert api.log[-1][2]["Accept"] == "application/json, */*;q=0.5", "the bytes are asked for, JSON first so a refusal comes in words"
    # and under the server's name in the current directory, never over a file that is there
    monkeypatch.chdir(tmp_path / "down") if (tmp_path / "down").mkdir() is None else None
    code, out, err = run("drive", "get", "Photos/a.txt")
    assert code == 0 and (tmp_path / "down" / "a.txt").read_text() == "hello\n" and out.strip() == "saved a.txt (6 B)"
    code, out, err = run("drive", "get", "Photos/a.txt")
    assert code == 1 and "a.txt is here already" in err
    code, out, err = run("-j", "drive", "get", "Photos/a.txt", "-o", "again.txt")
    assert code == 0 and json.loads(out) == {"saved": "again.txt", "bytes": 6, "content_type": "text/plain"}


def test_get_to_standard_output(signed_in, run, tmp_path):
    signed_in.files["ann@example.com"]["Photos/note.txt"] = b"first line\nsecond\n"
    code, out, err = run("drive", "get", "Photos/note.txt", "-o", "-")
    assert code == 0, err
    assert out == "first line\nsecond\n" and err == "", "the bytes alone, no line about them"


def test_a_file_the_server_does_not_name_takes_the_paths_last_word(signed_in, run, tmp_path, monkeypatch):
    signed_in.files["ann@example.com"]["Documents/noname.csv"] = b"a,b\n"
    monkeypatch.chdir(tmp_path)
    code, out, err = run("drive", "get", "Documents/noname.csv")
    assert code == 0, err
    assert (tmp_path / "noname.csv").read_bytes() == b"a,b\n" and out.strip() == "saved noname.csv (4 B)"


def test_a_folder_goes_up_whole_with_its_paths(signed_in, run, tmp_path):
    trip = tmp_path / "Trip"
    (trip / "Day 1").mkdir(parents=True)
    (trip / "Empty").mkdir()
    (trip / "a.txt").write_text("a")
    (trip / "Day 1" / "b.txt").write_text("bb")
    (trip / "Day 1" / "bad:name.txt").write_text("x")
    code, out, err = run("drive", "put", str(trip), "--dir", "Photos")
    assert code == 1, "a skipped file makes the exit status 1, after the line that names it"
    assert out.strip() == "uploaded 2 files (4 B) to Photos, 3 folders made; skipped: bad:name.txt (not a usable name)"
    up = signed_in.uploads[-1]
    assert up["tree"] and ("folder", "Trip/Empty") in up["fields"]
    assert sorted(f["filename"] for f in up["files"]) == ["Trip/Day 1/b.txt", "Trip/Day 1/bad:name.txt", "Trip/a.txt"]
    assert signed_in.files["ann@example.com"]["Photos/Trip/Day 1/b.txt"] == b"bb"
    assert "Photos/Trip/Empty" in signed_in.folders["ann@example.com"]


def test_a_big_upload_goes_in_several_requests(signed_in, run, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "UPLOAD_BATCH_BYTES", 10)
    for name in ("one", "two", "three", "four"):
        (tmp_path / f"{name}.txt").write_text(name.ljust(6))
    code, out, err = run("-j", "drive", "put", *[str(tmp_path / f"{n}.txt") for n in ("one", "two", "three", "four")])
    assert code == 0, err
    assert json.loads(out) == {"ok": True, "uploaded": 4, "folders": 0, "skipped": [], "bytes": 24, "requests": 4}
    assert len([r for r in signed_in.log if r[1] == "/api/v1/drive/upload"]) == 4
    assert sorted(signed_in.files["ann@example.com"]) == ["four.txt", "one.txt", "three.txt", "two.txt"]


def test_a_big_file_goes_up_in_parts(signed_in, run, tmp_path, monkeypatch):
    """--chunked (or a file over CHUNKED_OVER_BYTES): drive-upload-start with the folder, name, size and sha256; every part a raw
    PUT of part_size bytes with its length; drive-upload-finish; the progress on standard error, nothing of it with -j."""
    import hashlib
    api = signed_in
    api.part_size = 10
    big = tmp_path / "big.bin"
    big.write_bytes(b"0123456789abcdefghijklmno")
    code, out, err = run("drive", "put", "--chunked", "--dir", "Photos", str(big))
    assert code == 0, err
    calls = [(r[0], r[1]) for r in api.log if "/drive/upload" in r[1]]
    uid = [r for r in api.log if r[1] == "/api/v1/drive/uploads"][-1]
    assert uid[3] == {"path": "Photos", "name": "big.bin", "size": 25, "sha256": hashlib.sha256(big.read_bytes()).hexdigest()}, "start: the folder by path, the name, the size, the hash"
    up = "up01" + "u" * 20
    assert calls == [("POST", "/api/v1/drive/uploads"), ("PUT", f"/api/v1/drive/uploads/{up}/1"), ("PUT", f"/api/v1/drive/uploads/{up}/2"), ("PUT", f"/api/v1/drive/uploads/{up}/3"), ("POST", f"/api/v1/drive/uploads/{up}/finish")]
    puts = [r for r in api.log if r[0] == "PUT"]
    assert [r[3] for r in puts] == [b"0123456789", b"abcdefghij", b"klmno"], "the parts: part_size bytes each, the last what is left"
    assert all(r[2]["Content-Type"] == "application/octet-stream" and r[2]["Content-Length"] == str(len(r[3])) and "Transfer-Encoding" not in r[2] for r in puts), "raw bytes with their length"
    assert api.files["ann@example.com"]["Photos/big.bin"] == big.read_bytes()
    assert out.strip() == "uploaded 1 file (25 B) to Photos; 1 in parts"
    assert f"big.bin: 25 B in 3 parts of 10 B (upload {up}; if it stops: hearth-cli drive put --resume {up} {big})" in err and "big.bin: part 3/3 sent (25 B of 25 B)" in err and "finished as id 61 (25 B, sha256" in err, err
    # by itself over the threshold, beside a small file in one request; -j prints the sum and no progress
    small = tmp_path / "small.txt"
    small.write_text("hi")
    monkeypatch.setattr(cli, "CHUNKED_OVER_BYTES", 20)
    code, out, err = run("-j", "drive", "put", str(big), str(small))
    assert code == 0, err
    d = json.loads(out)
    assert d["uploaded"] == 2 and d["requests"] == 1 + 2 + 3 and d["bytes"] == 27 and [c["path"] for c in d["chunked"]] == ["big.bin"] and err == ""
    assert api.files["ann@example.com"]["small.txt"] == b"hi" and api.files["ann@example.com"]["big.bin"] == big.read_bytes()
    assert [r[1] for r in api.log if r[1] == "/api/v1/drive/upload"][-1:] and api.log[-6][1] == "/api/v1/drive/upload", "the small file's request went first, the parts after"
    # a folder with a big file under a sub-folder: the batch makes the folder (folder=), the big one goes by path
    trip = tmp_path / "Trip"
    (trip / "Day 1").mkdir(parents=True)
    (trip / "Day 1" / "clip.bin").write_bytes(b"x" * 25)
    (trip / "note.txt").write_text("n")
    code, out, err = run("drive", "put", str(trip), "--dir", "Photos")
    assert code == 0, err
    first = [r for r in api.log if r[1] == "/api/v1/drive/upload"][-1]
    assert ("tree", "1") in first[3]["fields"] and ("folder", "Trip/Day 1") in first[3]["fields"] and [f["filename"] for f in first[3]["files"]] == ["Trip/note.txt"]
    start = [r for r in api.log if r[1] == "/api/v1/drive/uploads"][-1]
    assert start[3]["path"] == "Photos/Trip/Day 1" and start[3]["name"] == "clip.bin"
    assert api.files["ann@example.com"]["Photos/Trip/Day 1/clip.bin"] == b"x" * 25 and "Photos/Trip/Day 1" in api.folders["ann@example.com"]
    assert out.strip() == "uploaded 2 files (26 B) to Photos, 2 folders made; 1 in parts"
    # a part refused: the error names the part and the upload that stays on the server
    api.part_size = 10
    api.accounts["ann@example.com"]["break_part"] = 2
    monkeypatch.setattr(cli, "CHUNKED_OVER_BYTES", 10)
    # a realm whose API has no upload in parts: --chunked is refused in words, a big file goes whole in one request
    monkeypatch.setattr(cli, "upload_doors", lambda ctx: None)
    code, out, err = run("drive", "put", "--chunked", str(big))
    assert code == 1 and "this realm's API has no upload in parts" in err
    code, out, err = run("drive", "put", str(big))
    assert code == 0 and api.log[-1][1] == "/api/v1/drive/upload" and api.log[-1][3]["files"][0]["filename"] == "big.bin"


def test_zip_streams_to_a_file(signed_in, run, tmp_path):
    signed_in.files["ann@example.com"].update({"Photos/a.jpg": b"jpg", "Documents/plan.md": b"# plan"})
    out_file = tmp_path / "bundle.zip"
    code, out, err = run("drive", "zip", "Photos/a.jpg", "Documents/plan.md", "-o", str(out_file))
    assert code == 0, err
    assert signed_in.log[-1][3] == {"paths": ["Photos/a.jpg", "Documents/plan.md"]}
    assert out_file.read_bytes().startswith(b"PK\x03\x04") and out.startswith(f"saved {out_file} (")
    code, out, err = run("drive", "zip", "nowhere.txt", "-o", str(tmp_path / "x.zip"))
    assert code == 1 and err.strip() == "hearth-cli: no such file or folder: nowhere.txt" and not (tmp_path / "x.zip").exists()


def test_drive_mv_rm_mkdir_and_the_rest(signed_in, run):
    api = signed_in
    api.files["ann@example.com"].update({"Photos/a.jpg": b"a", "Photos/b.jpg": b"b"})
    code, out, err = run("drive", "mv", "Photos/a.jpg", "Photos/b.jpg", "Documents")
    assert code == 0, err
    assert api.log[-1][3] == {"paths": ["Photos/a.jpg", "Photos/b.jpg"], "to": "Documents"}
    assert sorted(api.files["ann@example.com"]) == ["Documents/a.jpg", "Documents/b.jpg"]
    code, out, err = run("drive", "rm", "Documents/a.jpg")
    assert code == 0 and api.log[-1][:2] == ("DELETE", "/api/v1/drive/item") and api.log[-1][4] == {"path": "Documents/a.jpg"}
    code, out, err = run("drive", "trash")
    assert out.splitlines()[0].split() == ["NAME", "SIZE", "KIND", "DELETED_AT"] and "a.jpg" in out
    code, out, err = run("drive", "mkdir", "Trip", "--dir", "Photos")
    assert code == 0 and api.log[-1][3] == {"dir": "Photos", "name": "Trip"}
    code, out, err = run("drive", "tree", "Photos")
    assert code == 0 and api.log[-1][4] == {"dir": "Photos"} and "Trip" in out
    code, out, err = run("drive", "ls")
    assert code == 0 and api.log[-1][4] == {}, "no path: the root"
    code, out, err = run("drive", "find", "b.jpg")
    assert code == 0 and api.log[-1][4] == {"q": "b.jpg"} and "b.jpg" in out
    code, out, err = run("drive", "show", "Documents/b.jpg")
    assert code == 0 and re.search(r"^size +1$", out, re.M)
    code, out, err = run("drive", "share", "Documents/b.jpg", "--expires-days", "7")
    assert code == 0 and api.log[-1][3] == {"path": "Documents/b.jpg", "expires_days": 7}
    code, out, err = run("drive", "grant", "Documents/b.jpg", "bob@example.com")
    assert api.log[-1][3] == {"path": "Documents/b.jpg", "email": "bob@example.com"}
    code, out, err = run("drive", "unshare", "tok123")
    assert api.log[-1][:2] == ("DELETE", "/api/v1/drive/shares/tok123")
    code, out, err = run("drive", "restore", "a.jpg")
    assert api.log[-1][:2] == ("POST", "/api/v1/drive/trash/restore") and api.log[-1][3] == {"name": "a.jpg"}
    code, out, err = run("drive", "empty-trash")
    assert api.log[-1][:2] == ("POST", "/api/v1/drive/trash/empty")


def test_notes_new_ls_show_edit_rm(signed_in, run, tmp_path, monkeypatch):
    api = signed_in
    f = tmp_path / "list.md"
    f.write_text("- milk\n- bread\n")
    code, out, err = run("notes", "new", "Shopping", "--body", f"@{f}", "--notebook", "Home")
    assert code == 0, err
    assert api.log[-1][3] == {"title": "Shopping", "body": "- milk\n- bread\n", "notebook": "Home"}
    assert re.search(r"^title +Shopping$", out, re.M) and out.endswith("\nbody:\n- milk\n- bread\n"), "the text comes last, as a block"
    code, out, err = run("notes", "new", "Plain", "--body", '{"not": "json"}')
    assert code == 0 and api.log[-1][3] == {"title": "Plain", "body": '{"not": "json"}'}, "on the notes --body is the note's text"
    code, out, err = run("notes", "ls")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["NOTE_ID", "TITLE", "NOTEBOOK", "FOLDER", "PINNED", "UPDATED_AT"]
    assert lines[1].split()[:3] == ["1", "Shopping", "Home"]
    code, out, err = run("notes", "ls", "--notebook", "Home", "--trash", "false")
    assert api.log[-1][4] == {"notebook": "Home", "trash": "0"}, "a boolean query goes as 1 or 0"
    code, out, err = run("notes", "show", "1")
    assert code == 0 and re.search(r"^revision +1$", out, re.M) and "body:\n- milk" in out
    monkeypatch.setattr("sys.stdin", io.StringIO("- milk\n- bread\n- eggs\n"))
    code, out, err = run("notes", "edit", "1", "--title", "Shopping", "--body", "-", "--revision", "1")
    assert code == 0, err
    assert api.log[-1][:2] == ("PUT", "/api/v1/notes/1") and api.log[-1][3] == {"title": "Shopping", "body": "- milk\n- bread\n- eggs\n", "revision": 1}
    code, out, err = run("notes", "edit", "1", "--title", "Shopping", "--body", "late", "--revision", "1")
    assert code == 1 and err.strip() == "hearth-cli: stale revision"
    code, out, err = run("notes", "versions", "1")
    assert code == 0 and out.splitlines()[0].split() == ["VERSION_ID", "REVISION", "TITLE", "FORMAT", "SIZE", "SAVED_AT"] and len(out.splitlines()) == 3
    code, out, err = run("notes", "notebooks")
    assert code == 0 and out.splitlines()[0].split() == ["NAME", "NOTES", "FOLDERS"]
    code, out, err = run("notes", "rm", "2")
    assert code == 0 and api.log[-1][:2] == ("DELETE", "/api/v1/notes/2") and "trashed  2" in out
    code, out, err = run("notes", "restore", "2")
    assert code == 0 and api.log[-1][:2] == ("POST", "/api/v1/notes/2/restore")


def test_body_file_sends_a_raw_body_from_a_file(signed_in, run, tmp_path):
    f = tmp_path / "note.json"
    f.write_text(json.dumps({"body": "from the file", "format": "text", "pinned": True}))
    code, out, err = run("notes", "new", "T", "--body-file", str(f))
    assert code == 0, err
    assert signed_in.log[-1][3] == {"title": "T", "body": "from the file", "format": "text", "pinned": True}
    code, out, err = run("notes", "new", "T", "--body-file", str(f), "--body", "over it")
    assert signed_in.log[-1][3]["body"] == "over it", "a field given as an option is set over the file"
    code, out, err = run("blocks", "add", "x@ann.example.com", "--body-file", str(f))
    assert code == 0 and signed_in.log[-1][3] == {"body": "from the file", "format": "text", "pinned": True, "address": "x@ann.example.com"}
    with pytest.raises(SystemExit) as e:
        run("blocks", "add", "x@ann.example.com", "--body-file", str(tmp_path / "missing.json"))
    assert e.value.code == 2


def test_notes_export_is_a_file(signed_in, run, tmp_path, monkeypatch):
    run("notes", "new", "One", "--body", "1")
    monkeypatch.chdir(tmp_path)
    code, out, err = run("notes", "export")
    assert code == 0, err
    assert out.strip().startswith("saved notes-2026-12-24.json (")
    assert json.loads((tmp_path / "notes-2026-12-24.json").read_text())[0]["title"] == "One", "JSON with an attachment disposition is a file"
    code, out, err = run("notes", "export", "-o", "-")
    assert code == 0 and json.loads(out)[0]["body"] == "1"


def test_search_words_are_joined_and_the_answer_is_one_table_per_source(signed_in, run):
    run("notes", "new", "Garden plans", "--body", "roses by the wall")
    signed_in.files["ann@example.com"]["Documents/garden.pdf"] = b"pdf"
    code, out, err = run("search", "garden", "plans", "--in", "notes")
    assert code == 0, err
    assert signed_in.log[-1][4] == {"q": "garden plans", "in": "notes"}
    assert out.startswith("q garden plans  sources notes") and "\nnotes (1)\n" in out and "Garden plans" in out and "files" not in out
    code, out, err = run("search", "garden")
    assert "\nnotes (1)\n" in out and "\nfiles (1)\n" in out and "garden.pdf" in out


def test_mail_ls_is_a_table_of_uid_date_from_subject(signed_in, run):
    code, out, err = run("mail", "ls")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["UID", "DATE", "FROM", "SUBJECT"]
    assert lines[1].startswith("4124  2026-12-24T10:30:00Z  shop@example.com") and lines[1].endswith("Your order")
    assert lines[-1] == "total 2  mailbox INBOX"
    code, out, err = run("mail", "ls", "Archive", "--limit", "5", "--q", "plan")
    assert signed_in.log[-1][4] == {"mailbox": "Archive", "limit": "5", "q": "plan"}
    assert len(out.splitlines()) == 3 and "The plan" in out
    code, out, err = run("mail", "ls", "--unseen")
    assert code == 0, err
    assert signed_in.log[-1][4] == {"unseen": "1"}, "--unseen: only the unread, a switch sent as unseen=1"
    code, out, err = run("-j", "mail", "ls")
    assert json.loads(out)["items"][0]["has_attachments"] is False, "-j has every field"
    code, out, err = run("mail", "boxes")
    assert out.splitlines()[0].split() == ["NAME", "MESSAGES", "UNSEEN"]


def test_mail_changes_is_the_poll(signed_in, run):
    """mail changes: the first call hands out a cursor and reports nothing; --since <cursor> answers what came since, per mailbox."""
    api = signed_in
    code, out, err = run("-j", "mail", "changes")
    assert code == 0, err
    first = json.loads(out)
    assert first["mailboxes"][0]["name"] == "INBOX" and first["mailboxes"][0]["changed"] == [] and first["cursor"], "the cursor established, nothing reported"
    assert api.log[-1][:2] == ("GET", "/api/v1/mail/changes") and api.log[-1][4] == {}
    api.mail[4125] = {"uid": 4125, "date": "2026-12-26T11:00:00Z", "from": "Ann <ann@example.com>", "to": ["ann@example.com"], "subject": "Lunch", "flags": [], "size": 900, "has_attachments": False, "text": "Noon?", "attachments": []}
    code, out, err = run("-j", "mail", "changes", "--since", first["cursor"], "--mailboxes", "INBOX,Archive")
    assert code == 0, err
    d = json.loads(out)
    assert api.log[-1][4] == {"since": first["cursor"], "mailboxes": "INBOX,Archive"}, "the cursor and the folders go as query parameters"
    assert [m["name"] for m in d["mailboxes"]] == ["INBOX", "Archive"] and [c["uid"] for c in d["mailboxes"][0]["changed"]] == [4125] and d["mailboxes"][0]["changed"][0]["subject"] == "Lunch" and d["cursor"] != first["cursor"]
    code, out, err = run("mail", "changes", "--since", first["cursor"])
    assert code == 0 and "Lunch" in out and "cursor" in out, "the table form names the cursor and the arrivals"
    code, out, err = run("mail", "changes", "--since", "nonsense")
    assert code == 1 and "not a cursor this API made" in err
    cmds = {c.ability["id"]: c for c in abilities.commands(phase2_index())}
    assert cmds["mail-changes"].usage_words() == "mail changes [--since <value>] [--mailboxes <value>]"


def test_mail_read_and_attachment(signed_in, run, tmp_path, monkeypatch):
    code, out, err = run("mail", "read", "4123")
    assert code == 0, err
    assert re.search(r"^subject +The plan$", out, re.M) and re.search(r"^has_attachments +yes$", out, re.M)
    assert "\ntext:\nHere is the plan.\n\nSee the attachment.\n" in out
    assert "plan.pdf" in out
    monkeypatch.chdir(tmp_path)
    code, out, err = run("mail", "attachment", "4123", "1")
    assert code == 0, err
    assert (tmp_path / "plan.pdf").read_bytes() == b"%PDF-1.4 fake\r\n\x00\x01 plan" and out.strip() == "saved plan.pdf (22 B)"
    assert signed_in.log[-1][:2] == ("GET", "/api/v1/mail/messages/4123/attachments/1")
    code, out, err = run("mail", "attachment", "4123", "2", "--mailbox", "Archive")
    assert code == 1 and err.strip() == "hearth-cli: no such attachment" and signed_in.log[-1][4] == {"mailbox": "Archive"}


def test_mail_send_takes_to_repeated_and_text_from_a_file_or_stdin(signed_in, run, tmp_path, monkeypatch):
    plan = tmp_path / "plan.txt"
    plan.write_text("Dear all,\n\nthe plan.\n")
    code, out, err = run("mail", "send", "--to", "a@example.com", "--to", "b@example.com", "--cc", "c@example.com", "--subject", "The plan", "--from", "ann@example.com", "--text", f"@{plan}")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/mail/send")
    assert signed_in.log[-1][3] == {"to": ["a@example.com", "b@example.com"], "cc": ["c@example.com"], "subject": "The plan", "from": "ann@example.com", "text": "Dear all,\n\nthe plan.\n"}
    assert re.search(r"^queued +yes$", out, re.M) and re.search(r"^to +a@example.com, b@example.com$", out, re.M)
    monkeypatch.setattr("sys.stdin", io.StringIO("from a pipe\n"))
    code, out, err = run("mail", "send", "--to", "a@example.com", "--subject", "Hi", "--text", "-")
    assert code == 0 and signed_in.log[-1][3] == {"to": ["a@example.com"], "subject": "Hi", "text": "from a pipe\n"}
    code, out, err = run("mail", "send", "--to", "a@example.com", "--subject", "Hi", "--text", "just these words")
    assert code == 0 and signed_in.log[-1][3]["text"] == "just these words"
    code, out, err = run("mail", "send", "--to", "a@example.com", "--subject", "Hi", "--text", "x", "--from", "someone@else.example.com")
    assert code == 1 and err.strip() == "hearth-cli: someone@else.example.com is not one of your addresses"
    code, out, err = run("mail", "send", "--subject", "Hi", "--text", "x")
    assert code == 2 and err.strip() == "hearth-cli: mail send: the following arguments are required: --to (or --draft)", "a required option left out is a usage error"
    code, out, err = run("mail", "send", "--subject", "Hi", "--text", "x", "--body", '{"to": ["z@example.com"]}')
    assert code == 0 and signed_in.log[-1][3]["to"] == ["z@example.com"], "unless the raw body carries it"
    code, out, err = run("mail", "send", "--to", "a@example.com", "--subject", "Hi", "--text", f"@{tmp_path / 'missing.txt'}")
    assert code == 1 and "missing.txt" in err


def test_mail_send_passes_names_and_outlook_lists_through(signed_in, run):
    """--to/--cc/--bcc go as written: the server reads names, quoted names and Outlook's "Last, First <a@x>; b@y"
    (docs/api.md "Names and addresses"); hearth-cli splits nothing, so an unquoted comma in a name stays a name."""
    outlook = "Gardner, Jeff <jeff@example.com>; Other Person <o@example.org>"
    code, out, err = run("mail", "send", "--to", outlook, "--to", '"Doe, Jane" <jane@example.net>', "--cc", "Bob <bob@example.com>", "--bcc", "c@example.com (Cee)", "--subject", "Hi", "--text", "x")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"to": [outlook, '"Doe, Jane" <jane@example.net>'], "cc": ["Bob <bob@example.com>"], "bcc": ["c@example.com (Cee)"], "subject": "Hi", "text": "x"}
    code, out, err = run("mail", "draft-save", "--to", outlook, "--subject", "Hi")
    assert code == 0, err
    assert signed_in.log[-1][3]["to"] == [outlook], "the draft too"


def test_mail_send_with_attachments(signed_in, run, tmp_path, monkeypatch):
    """--attach sends the call as multipart/form-data: the text fields as form fields (a list repeated), every file as a part
    named file; --drive-id repeated is a list in the JSON body (no file: no multipart)."""
    api = signed_in
    menu = tmp_path / "menu.pdf"
    menu.write_bytes(b"%PDF-1.4 fake menu\r\n\x00\xff")
    code, out, err = run("-j", "mail", "send", "--to", "ann@example.com", "--to", "bob@example.com", "--subject", "Lunch", "--text", "See the menu.", "--attach", str(menu), "--drive-id", "57")
    assert code == 0, err
    method, path, headers, body, _ = api.log[-1]
    assert (method, path) == ("POST", "/api/v1/mail/send") and headers["Content-Type"].startswith("multipart/form-data; boundary=hearth-cli-")
    assert sorted(body["fields"]) == [("drive_id", "57"), ("subject", "Lunch"), ("text", "See the menu."), ("to", "ann@example.com"), ("to", "bob@example.com")], "the fields as the form, the list repeated"
    assert [(f["name"], f["filename"], f["content_type"], f["data"]) for f in body["files"]] == [("file", "menu.pdf", "application/pdf", menu.read_bytes())]
    sent = api.sent[-1]
    assert sent["to"] == ["ann@example.com", "bob@example.com"] and sent["attachments"] == ["menu.pdf"] and sent["drive_id"] == ["57"]
    assert json.loads(out)["attachments"] == [{"name": "menu.pdf", "type": "application/pdf", "size": menu.stat().st_size}, {"name": "file-57", "type": "application/octet-stream", "size": 3, "drive_id": 57}]
    # by drive id alone: JSON, the ids a list
    code, out, err = run("mail", "send", "--to", "ann@example.com", "--subject", "The plan", "--text", "Attached.", "--drive-id", "57", "--drive-id", "58")
    assert code == 0, err
    method, path, headers, body, _ = api.log[-1]
    assert headers["Content-Type"] == "application/json" and body == {"to": ["ann@example.com"], "subject": "The plan", "text": "Attached.", "drive_id": [57, 58]}
    assert "drive_id" in out and "58" in out
    code, out, err = run("mail", "send", "--to", "ann@example.com", "--subject", "x", "--text", "y", "--attach", str(tmp_path / "nope.pdf"))
    assert code == 1 and err.strip().endswith("nope.pdf: no such file")
    code, out, err = run("mail", "send", "--subject", "x", "--attach", str(menu))
    assert code == 2 and "the following arguments are required: --to (or --draft)" in err, "the required option is still checked before anything goes up"


def test_mail_mv_flag_rm_usage(signed_in, run):
    api = signed_in
    code, out, err = run("mail", "mv", "4123", "Archive", "--mailbox", "INBOX")
    assert code == 0 and api.log[-1][:2] == ("POST", "/api/v1/mail/messages/4123/move") and api.log[-1][3] == {"to": "Archive", "mailbox": "INBOX"}
    code, out, err = run("mail", "flag", "4124", "--seen", "true", "--flagged", "no")
    assert code == 0 and api.log[-1][3] == {"seen": True, "flagged": False} and re.search(r"^flags +\\Seen$", out, re.M)
    code, out, err = run("mail", "rm", "4124")
    assert code == 0 and api.log[-1][:2] == ("DELETE", "/api/v1/mail/messages/4124") and api.log[-1][4] == {} and "to            Trash" in out
    code, out, err = run("mail", "usage")
    assert code == 0 and re.search(r"^messages +2$", out, re.M)


def test_the_tree_help_and_man_page_show_the_new_groups():
    index = phase2_index()
    parser = cli.build_parser(index, [])
    sub = [a for a in parser._actions if isinstance(a, cli.argparse._SubParsersAction)][0]
    assert {"drive", "notes", "mail", "search"} <= set(sub.choices)
    drive = [a for a in sub.choices["drive"]._actions if isinstance(a, cli.argparse._SubParsersAction)][0]
    assert set(drive.choices) == {"ls", "tree", "show", "find", "get", "put", "mkdir", "mv", "cp", "rename", "rm", "trash", "restore", "destroy", "empty-trash", "shares", "share", "unshare", "grant", "revoke-grant", "shared", "zip"}
    get_help = sub.choices["drive"].format_help()
    assert "put" in get_help and "ls" in get_help
    put = drive.choices["put"].format_help()
    assert "<file>" in put and "--dir" in put and "--body" not in put, "an upload takes files, no raw JSON body"
    get = drive.choices["get"].format_help()
    assert "-o <file>" in get
    new = [a for a in sub.choices["notes"]._actions if isinstance(a, cli.argparse._SubParsersAction)][0].choices["new"].format_help()
    assert "--body <value>" in new and "--body-file <path>" in new and "@file reads a file" in new
    page = mkman.manpage("1.0", index)
    for section in ("DRIVE", "NOTES", "MAIL"):
        assert f".SH {section}\n" in page
    assert "\\fBhearth\\-cli search\\fR \\fI<q>...\\fR" in page and "\\fBhearth\\-cli drive mv\\fR \\fI[<paths>...] <to>\\fR" in page
    assert "\\fB\\-o <file>\\fR" in page and "\\fB\\-\\-body\\-file <path>\\fR" in page
    assert "hearth\\-cli drive put \\-\\-dir Photos ./a.jpg ./b.jpg" in page


def test_drafts_save_list_send_and_remove(signed_in, run, tmp_path):
    """mail draft-save (every field an option, to/cc/bcc repeatable, --text @file), mail draft-save --uid over an earlier one,
    mail drafts as a table, mail send --draft <uid> sends draft_uid alone, mail draft-rm <uid>."""
    api = signed_in
    text = tmp_path / "body.txt"
    text.write_text("Noon at the usual place?\n")
    code, out, err = run("-j", "mail", "draft-save", "--to", "bob@example.com", "--to", "carol@example.com", "--subject", "Lunch", "--text", f"@{text}")
    assert code == 0, err
    assert json.loads(out)["uid"] == 501
    assert api.log[-1][0] == "POST" and api.log[-1][1] == "/api/v1/mail/drafts" and api.log[-1][3] == {"to": ["bob@example.com", "carol@example.com"], "subject": "Lunch", "text": "Noon at the usual place?\n"}
    code, out, err = run("-j", "mail", "draft-save", "--uid", "501", "--to", "bob@example.com", "--subject", "Lunch on Friday")
    assert code == 0, err
    assert api.log[-1][3] == {"uid": 501, "to": ["bob@example.com"], "subject": "Lunch on Friday"}, "--uid goes as a number"
    assert json.loads(out) == {"uid": 502, "mailbox": "Drafts", "replaced": 501, "message_id": "<d502@example.com>", "size": 300}
    code, out, err = run("mail", "drafts")
    assert code == 0, err
    assert "502" in out and "Lunch on Friday" in out and "bob@example.com" in out and "501" not in out.split("\n", 2)[-1]
    code, out, err = run("-j", "mail", "send", "--draft", "502")
    assert code == 0, err
    assert api.log[-1][1] == "/api/v1/mail/send" and api.log[-1][3] == {"draft_uid": 502}, "draft_uid alone"
    assert json.loads(out)["draft_deleted"] is True and api.sent[-1]["subject"] == "Lunch on Friday"
    code, out, err = run("-j", "mail", "draft-save", "--subject", "later")
    later = json.loads(out)["uid"]
    code, out, err = run("-j", "mail", "draft-rm", str(later))
    assert code == 0, err
    assert api.log[-1][0] == "DELETE" and api.log[-1][1] == f"/api/v1/mail/drafts/{later}" and api.drafts == {}
    code, out, err = run("mail", "draft-rm", str(later))
    assert code == 1 and f"no draft with the uid {later}" in err
    code, out, err = run("mail", "send", "--subject", "x")
    assert code == 2 and "--to (or --draft)" in err, "neither --to nor --draft: a usage error"


def test_a_stopped_upload_in_parts_is_resumed(signed_in, run, tmp_path):
    """A part refused midway: the error names the upload and the --resume line; drive put --resume <id> <file> asks
    drive-upload-status, sends only the missing parts and finishes; a different file is refused before anything is sent."""
    import hashlib
    api = signed_in
    api.part_size = 10
    big = tmp_path / "big.bin"
    big.write_bytes(b"0123456789abcdefghijklmnopqrstu")      # 31 bytes: four parts
    api.accounts["ann@example.com"]["break_part"] = 3
    code, out, err = run("drive", "put", "--chunked", "--dir", "Photos", str(big))
    up = "up01" + "u" * 20
    assert code == 1
    assert f"big.bin: 31 B in 4 parts of 10 B (upload {up}; if it stops: hearth-cli drive put --resume {up} {big})" in err, err
    assert f"part 3 of 4 was refused: the drive is busy (the upload {up} keeps its parts for a day: send the rest with  hearth-cli drive put --resume {up} {big})" in err, err
    assert sorted(api.chunked[up]["data"]) == [1, 2]
    del api.accounts["ann@example.com"]["break_part"]
    other = tmp_path / "other.bin"
    other.write_bytes(b"x" * 31)
    code, out, err = run("drive", "put", "--resume", up, str(other))
    assert code == 1 and "is not the file the upload" in err and "SHA-256" in err
    short = tmp_path / "short.bin"
    short.write_bytes(b"x")
    code, out, err = run("drive", "put", "--resume", up, str(short))
    assert code == 1 and "not the same file" in err
    n = len(api.log)
    code, out, err = run("drive", "put", "--resume", up, str(big))
    assert code == 0, err
    calls = [(r[0], r[1]) for r in api.log[n:]]
    assert calls == [("GET", f"/api/v1/drive/uploads/{up}"), ("PUT", f"/api/v1/drive/uploads/{up}/3"), ("PUT", f"/api/v1/drive/uploads/{up}/4"), ("POST", f"/api/v1/drive/uploads/{up}/finish")], calls
    assert api.files["ann@example.com"]["Photos/big.bin"] == big.read_bytes()
    assert f"big.bin: upload {up} has 2 of 4 parts; sending 2" in err and "part 4/4 sent (31 B of 31 B)" in err
    assert out.strip() == "uploaded Photos/big.bin (31 B), resumed: 2 parts sent now"
    assert hashlib.sha256(api.files["ann@example.com"]["Photos/big.bin"]).hexdigest() == hashlib.sha256(big.read_bytes()).hexdigest()
    code, out, err = run("drive", "put", "--resume", up, str(big))
    assert code == 1 and "no such upload" in err, "finished: gone"
    code, out, err = run("drive", "put", "--resume", up, str(big), str(other))
    assert code == 2 and "takes the one local file" in err


def test_drive_put_on_conflict(signed_in, run, tmp_path):
    """--on-conflict replace|rename|fail: a form field of the one-request upload, and for a file in parts the finish's (start's too);
    the renamed files are said; fail is a refusal in words, exit 1."""
    api = signed_in
    a = tmp_path / "a.txt"
    a.write_text("one\n")
    code, out, err = run("drive", "put", "--dir", "Photos", str(a))
    assert code == 0, err
    a.write_text("two\n")
    code, out, err = run("drive", "put", "--dir", "Photos", "--on-conflict", "rename", str(a))
    assert code == 0, err
    assert ("on_conflict", "rename") in api.log[-1][3]["fields"], "a form field of the upload"
    assert out.strip() == "uploaded 1 file (4 B) to Photos; renamed: a.txt -> a (2).txt"
    assert api.files["ann@example.com"]["Photos/a.txt"] == b"one\n" and api.files["ann@example.com"]["Photos/a (2).txt"] == b"two\n"
    code, out, err = run("drive", "put", "--dir", "Photos", "--on-conflict", "fail", str(a))
    assert code == 1 and "on_conflict=fail" in err, err
    code, out, err = run("-j", "drive", "put", "--dir", "Photos", "--on-conflict", "rename", str(a))
    assert code == 0 and json.loads(out)["renamed"] == ["a.txt -> a (3).txt"]
    # in parts: the choice goes to start and to the finish
    api.part_size = 10
    big = tmp_path / "a.txt"
    big.write_bytes(b"0123456789abcdefghijklmno")
    code, out, err = run("drive", "put", "--chunked", "--dir", "Photos", "--on-conflict", "rename", str(big))
    assert code == 0, err
    start = [r for r in api.log if r[1] == "/api/v1/drive/uploads"][-1]
    assert start[3]["on_conflict"] == "rename"
    fin = [r for r in api.log if r[1].endswith("/finish")][-1]
    assert fin[3] == {"on_conflict": "rename"} and api.finished_with == "rename"
    assert "finished (renamed a (4).txt) as id 61" in err and out.strip().endswith("renamed: a.txt -> a (4).txt"), (out, err)
    code, out, err = run("drive", "put", "--chunked", "--dir", "Photos", str(big))
    assert code == 0 and api.finished_with == "replace" and [r for r in api.log if r[1].endswith("/finish")][-1][3] in (None, {}), "no choice: nothing sent, the server replaces"
