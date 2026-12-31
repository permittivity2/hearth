"""A fake Hearth API in-process, as the server answers today and as the night contract describes the second factor
(section 1): the index, the sign-in by Basic, refresh, introspect, the account, blocks, sessions, personal tokens,
the admin guard, the admin step-up and the 2fa abilities -- and the second phase's drive, notes, search and mail
abilities (PHASE2_ABILITIES, the records as the contract spells them; they are added to the index when the shipped
copy does not carry them yet, so the tests run before and after the server grows them): the drive keeps files in
memory, takes a multipart upload apart (parse_multipart), answers a download and a zip as bytes with a
Content-Disposition, the notes answer {notes: [...]} as the app does, the search one table per source, the mail a
list of headers, one message with its text and attachments, and a send that records what was sent. The `api`
fixture is a server whose index lists /auth/admin-token (the step-up exists); `api_today` one without it, like a
hearthd before the second factor.

Every request is kept in api.log as (method, path, headers, body, query) so a test can check what hearth-cli sent;
an upload's body is {"fields": [...], "files": [{"name", "filename", "content_type", "data"}]}. Nothing here
touches the real home: `home` points HEARTH_CLI_CONFIG and XDG_CACHE_HOME into a temporary directory. `run` calls
hearth-cli's main with an argument list and answers (exit code, stdout, stderr); `secrets` is the queue of answers
to every prompt (a password, a code), in order."""

import base64
import collections
import hashlib
import json
import mimetypes
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from hearth_cli import abilities, cli

STEP_UP_ABILITIES = [
    {"id": "admin-token", "title": "Get an admin token", "method": "POST", "path": "/api/v1/auth/admin-token", "who": "signed-in", "scope": "write",
     "summary": "The one-hour admin token, for a code from the authenticator.", "params": [{"name": "code", "in": "body", "required": False, "about": "The six digits."},
                                                                                       {"name": "recovery_code", "in": "body", "required": False, "about": "Or one recovery code."}]},
    {"id": "second-factor", "title": "Show the second factor", "method": "GET", "path": "/api/v1/auth/second-factor", "who": "signed-in", "scope": "write", "summary": "Whether one is enrolled.", "params": []},
    {"id": "enrol-totp", "title": "Enrol an authenticator", "method": "POST", "path": "/api/v1/auth/second-factor/totp", "who": "signed-in", "scope": "write", "summary": "The secret and the recovery codes.", "params": []},
    {"id": "confirm-totp", "title": "Confirm the authenticator", "method": "POST", "path": "/api/v1/auth/second-factor/totp/confirm", "who": "signed-in", "scope": "write", "summary": "One code confirms.", "params": [{"name": "code", "in": "body", "required": True, "about": "The six digits."}]},
    {"id": "disable-totp", "title": "Turn the authenticator off", "method": "DELETE", "path": "/api/v1/auth/second-factor/totp", "who": "signed-in", "scope": "write", "summary": "With a current code.", "params": [{"name": "code", "in": "body", "required": False, "about": "A current code."}]},
]


def _p(name, where, required=False, about=""):
    return {"name": name, "in": where, "required": required, "about": about}


def _a(id, title, method, path, summary, params=(), scope=None):
    return {"id": id, "title": title, "method": method, "path": "/api/v1" + path, "who": "signed-in", "scope": scope or ("read" if method == "GET" else "write"),
            "summary": summary, "params": list(params)}


# the drive, notes, search and mail abilities as the second phase's contract spells them (section 2)
PHASE2_ABILITIES = [
    _a("drive-list", "List a folder", "GET", "/drive/list", "The files of a folder of your drive.", [_p("path", "query", about="The folder, from the root; empty for the root.")]),
    _a("drive-tree", "The folders under one", "GET", "/drive/tree", "The folders inside a folder.", [_p("dir", "query", about="The folder.")]),
    _a("drive-item", "One item", "GET", "/drive/item", "The facts of one file or folder.", [_p("path", "query", True, "The file or folder.")]),
    _a("drive-find", "Find files", "GET", "/drive/find", "Files by name and facts.", [_p("q", "query", True, "The words."), _p("limit", "query", about="At most this many.")]),
    _a("drive-download", "Download a file", "GET", "/drive/file", "The bytes of a file.", [_p("path", "query", True, "The file.")]),
    _a("drive-upload", "Upload files", "POST", "/drive/upload", "Files into a folder, multipart.",
       [_p("dir", "body", about="The folder to put them in."), _p("file", "body", True, "The file, or several."), _p("tree", "body", about="1 when the names carry their paths.")]),
    _a("drive-mkdir", "Make a folder", "POST", "/drive/mkdir", "A new folder.", [_p("dir", "body", True, "The folder to make it in."), _p("name", "body", True, "Its name.")]),
    _a("drive-rename", "Rename", "POST", "/drive/rename", "A new name for a file or folder.", [_p("path", "body", True, "The item."), _p("name", "body", True, "The new name.")]),
    _a("drive-move", "Move", "POST", "/drive/move", "Items into another folder.", [_p("paths", "body", True, "The items, a list of paths."), _p("to", "body", True, "The folder.")]),
    _a("drive-delete", "Trash an item", "DELETE", "/drive/item", "The item goes to the trash.", [_p("path", "query", True, "The item.")]),
    _a("drive-trash", "The trash", "GET", "/drive/trash", "What is in the trash."),
    _a("drive-restore", "Restore from the trash", "POST", "/drive/trash/restore", "An item back where it was.", [_p("name", "body", True, "Its name in the trash.")]),
    _a("drive-destroy", "Destroy", "DELETE", "/drive/trash/{name}", "One item of the trash, for good.", [_p("name", "path", True, "Its name in the trash.")]),
    _a("drive-empty-trash", "Empty the trash", "POST", "/drive/trash/empty", "Everything in the trash, for good."),
    _a("drive-shares", "Your share links", "GET", "/drive/shares", "Every link you made."),
    _a("drive-share", "Share by link", "POST", "/drive/shares", "A link to an item.", [_p("path", "body", True, "The item."), _p("expires_days", "body", about="Days until the link dies.")]),
    _a("drive-unshare", "Revoke a link", "DELETE", "/drive/shares/{token}", "The link stops working.", [_p("token", "path", True, "The link's token.")]),
    _a("drive-grant", "Share with a person", "POST", "/drive/grants", "An item for an account of the realm.", [_p("path", "body", True, "The item."), _p("email", "body", True, "The person.")]),
    _a("drive-revoke-grant", "Revoke a grant", "DELETE", "/drive/grants/{grant_id}", "The person loses it.", [_p("grant_id", "path", True, "The grant.")]),
    _a("drive-shared", "Shared with you", "GET", "/drive/shared", "What others shared with you."),
    _a("drive-zip", "A zip of several items", "POST", "/drive/zip", "The items as one zip, streamed.", [_p("paths", "body", True, "The items, a list of paths.")]),
    _a("notes-list", "List the notes", "GET", "/notes", "Your notes, newest first.",
       [_p("q", "query", about="Words."), _p("notebook", "query"), _p("folder", "query"), _p("pinned", "query", about="1 for the pinned ones."), _p("trash", "query", about="1 for the trash.")]),
    _a("notes-create", "Make a note", "POST", "/notes", "A new note.",
       [_p("title", "body", True, "The title."), _p("body", "body", True, "The text."), _p("format", "body", about="markdown, text, html or wiki."), _p("notebook", "body"), _p("folder", "body"), _p("pinned", "body", about="true or false.")]),
    _a("notes-get", "One note", "GET", "/notes/{id}", "The note with its body.", [_p("id", "path", True, "The note.")]),
    _a("notes-update", "Save a note", "PUT", "/notes/{id}", "The note's title and body, against the revision you read.",
       [_p("id", "path", True, "The note."), _p("title", "body", True), _p("body", "body", True, "The text."), _p("revision", "body", True, "The revision you read."), _p("format", "body"), _p("notebook", "body"), _p("folder", "body"), _p("pinned", "body", about="true or false.")]),
    _a("notes-delete", "Trash a note", "DELETE", "/notes/{id}", "The note goes to the trash.", [_p("id", "path", True, "The note.")]),
    _a("notes-restore", "Restore a note", "POST", "/notes/{id}/restore", "Out of the trash.", [_p("id", "path", True, "The note.")]),
    _a("notes-versions", "A note's versions", "GET", "/notes/{id}/versions", "Every saved version.", [_p("id", "path", True, "The note.")]),
    _a("notebooks", "The notebooks", "GET", "/notebooks", "Your notebooks and their folders."),
    _a("notes-export", "Export the notes", "GET", "/notes/export", "Every note, trash included, as one JSON file."),
    _a("search", "Search", "GET", "/search", "One search over notes, files, calendar, contacts and mail.",
       [_p("q", "query", True, "The words."), _p("in", "query", about="The sources to ask, one or more of notes, files, calendar, contacts, mail."), _p("from", "query", about="A date."), _p("to", "query", about="A date.")]),
    _a("mailboxes", "The mailboxes", "GET", "/mail/mailboxes", "Your mailboxes with their counts."),
    _a("mail-list", "List messages", "GET", "/mail/messages", "The headers of a mailbox, newest first.",
       [_p("mailbox", "query", about="INBOX unless said."), _p("limit", "query"), _p("before", "query", about="Older than this uid."), _p("q", "query", about="Words to search for.")]),
    _a("mail-read", "Read a message", "GET", "/mail/messages/{uid}", "The headers, the text and the attachments' names.", [_p("uid", "path", True, "The message."), _p("mailbox", "query")]),
    _a("mail-attachment", "An attachment", "GET", "/mail/messages/{uid}/attachments/{n}", "The bytes of one attachment.", [_p("uid", "path", True), _p("n", "path", True, "Which one, from 1."), _p("mailbox", "query")]),
    _a("mail-send", "Send a message", "POST", "/mail/send", "A message from you, through the realm.",
       [_p("to", "body", True, "The recipients."), _p("cc", "body"), _p("bcc", "body"), _p("subject", "body", True), _p("text", "body", True, "The text."), _p("from", "body", about="One of your own addresses.")]),
    _a("mail-move", "Move a message", "POST", "/mail/messages/{uid}/move", "Into another mailbox.", [_p("uid", "path", True), _p("mailbox", "body", about="Where it is; INBOX unless said."), _p("to", "body", True, "Where it goes.")]),
    _a("mail-flag", "Flag a message", "POST", "/mail/messages/{uid}/flags", "Seen or flagged, on or off.", [_p("uid", "path", True), _p("seen", "body", about="true or false."), _p("flagged", "body", about="true or false."), _p("mailbox", "body")]),
    _a("mail-delete", "Trash a message", "DELETE", "/mail/messages/{uid}", "Into the Trash.", [_p("uid", "path", True), _p("mailbox", "query")]),
    _a("mail-usage", "Mail usage", "GET", "/mail/usage", "How full the mailbox is."),
    # BEGIN calendar import
    _a("calendar-import", "Import a calendar file", "POST", "/calendar/imports", "An .ics or a .zip of them into your calendars.",
       [_p("file", "body", True, "The .ics, .ical or .zip, as a multipart part."), _p("calendar", "body", about="The slug of one of your calendars; left out, new calendars from the file."), _p("replace", "body", about="true: an event already here is replaced.")]),
    _a("calendar-imports", "List my imports", "GET", "/calendar/imports", "Your calendar imports, newest first.", [_p("limit", "query", about="How many.")]),
    _a("calendar-import-status", "Show an import", "GET", "/calendar/imports/{import_id}", "One import of yours.", [_p("import_id", "path", True, "The import's id.")]),
    # END calendar import
]


# what contacts-export answers in the fake (the file's bytes; the server makes them in Hearth::Contacts::Export)
CONTACTS_VCF = b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a1\r\nFN:Ann Other\r\nEND:VCARD\r\n"
CONTACTS_CSV = b"Name,First Name,E-mail 1 - Label,E-mail 1 - Value,UID\r\nAnn Other,Ann,* Home,ann@example.org,a1\r\n"
CONTACTS_MD = "# Contacts\n\n1 contact, exported 2026-12-31.\n\n| Name | Email |\n| --- | --- |\n| Zoë | z@example.org |\n".encode()


def phase2_index():
    """The shipped index with the second phase's records added where the shipped copy lacks them."""
    shipped = abilities.shipped_index()["abilities"]
    have = {a["id"] for a in shipped}
    return {"version": "v1", "abilities": shipped + [a for a in PHASE2_ABILITIES if a["id"] not in have]}


def parse_multipart(content_type, raw):
    """A multipart/form-data body as (fields, files): fields are (name, text) pairs, files dicts with name, filename,
    content_type and data. Strict about the shape hearth-cli sends (CRLF everywhere, a final --boundary--)."""
    m = re.search(r'boundary=("?)([^";]+)\1', content_type)
    if not m:
        raise ValueError("no boundary")
    delim = b"--" + m.group(2).encode()
    chunks = raw.split(delim)
    if chunks[0] != b"" or chunks[-1] != b"--\r\n":
        raise ValueError("the body does not start with the boundary or end with the closing one")
    fields, files = [], []
    for part in chunks[1:-1]:
        if not (part.startswith(b"\r\n") and part.endswith(b"\r\n")):
            raise ValueError("a part is not framed by CRLF")
        head, sep, data = part[2:-2].partition(b"\r\n\r\n")
        if not sep:
            raise ValueError("a part has no blank line after its headers")
        headers = {}
        for line in head.decode("utf-8").split("\r\n"):
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        cd = headers.get("content-disposition", "")
        name = re.search(r'name="((?:[^"\\]|\\.)*)"', cd).group(1)
        fn = re.search(r'filename="((?:[^"\\]|\\.)*)"', cd)
        if fn:
            files.append({"name": name, "filename": re.sub(r"\\(.)", r"\1", fn.group(1)), "content_type": headers.get("content-type"), "data": data})
        else:
            fields.append((name, data.decode("utf-8")))
    return fields, files


class FakeApi:
    def __init__(self, step_up=True):
        self.step_up = step_up
        self.accounts = {
            "ann@example.com": {"id": 1, "password": "ann-password-1", "roles": ["user"], "display_name": "Ann"},
            "bob@example.com": {"id": 2, "password": "bob-password-1", "roles": ["admin", "user"], "display_name": "Bob"},
        }
        self.tokens = {}      # token -> {email, kind: session|admin|personal, scope}
        self.refresh = {}     # refresh token -> email
        self.spent_refresh = set()
        self.blocks = {"ann@example.com": ["deals@ann.example.com"], "bob@example.com": []}
        self.factor = {}      # email -> {"enrolled": bool, "recovery": [...], "mail": bool, "recovery_email": ..., "confirmed": bool}
        self.grace = {}       # email -> {"ends_at": iso, "days_left": n, "over": bool}: the account must have a factor and has none (identity 014)
        self.code_tries = collections.Counter()
        # the second factor at the sign-in (identity 013): the attempts a sign-in with a factor answered, the mailed codes, a
        # session's challenge, the trusted browsers (token -> {email, id, name}); auto_approve makes the first poll find the
        # mail's Approve button pressed
        self.attempts = {}
        self.challenge = {}
        self.browsers = {}
        self.mailed = []
        self.auto_approve = False
        self.na = 0
        self.log = []
        self.expire_next_bearer = False
        self.n = 0
        self.index_calls = 0
        # the second phase: a drive of files (rel -> bytes) and folders per account, notes, mail
        self.files = collections.defaultdict(dict)
        self.folders = collections.defaultdict(lambda: {"Photos", "Documents"})
        self.trash = collections.defaultdict(list)
        self.uploads = []
        self.chunked = {}     # the uploads in parts under way: upload_id -> {email, dir, name, size, sha256, part_size, parts, data}
        self.part_size = 32 * 1048576
        self.nu = 0
        self.notes = collections.defaultdict(list)
        self.sent = []
        self.drafts = {}      # uid -> {to, cc, bcc, subject, text, ...}: the Drafts folder
        # contacts-merge: who agreed to the contacts' AI notice, what was merged and marked
        self.consent = set()
        self.ai_agreed = set()      # BEGIN/END pim-contacts-identities: (email, use) agreed through ai-consent-agree
        self.merged = []
        self.merge_background = False     # merge-all answers 202 with a run (many pairs); the run's status: queued, then done
        self.merge_polls = 0
        self.not_dups = []
        self.imports = []     # the calendar imports: rows as the server answers them, with _email for whose they are
        self.contact_imports = []     # the contact imports, the same way
        # devices and notifications (docs/notifications.md): uuid -> {email, name, kind, revoked}; the notifications per device uuid
        self.devices = {}
        self.app_passwords = {}      # id -> {email, name, scopes, revoked}
        self.notes_for = collections.defaultdict(list)
        self.mail = {4123: {"uid": 4123, "date": "2026-12-24T09:12:00Z", "from": "Ann Other <other@example.com>", "to": ["ann@example.com"], "subject": "The plan",
                            "flags": ["\\Seen"], "size": 48213, "has_attachments": True, "text": "Here is the plan.\n\nSee the attachment.\n",
                            "attachments": [{"n": 1, "name": "plan.pdf", "size": 44100, "content_type": "application/pdf", "data": b"%PDF-1.4 fake\r\n\x00\x01 plan"}]},
                     4124: {"uid": 4124, "date": "2026-12-24T10:30:00Z", "from": "shop@example.com", "to": ["ann@example.com"], "subject": "Your order",
                            "flags": [], "size": 2210, "has_attachments": False, "text": "Shipped.\n", "attachments": []}}

    # BEGIN calendar import
    def import_row(self, email, filename, size, fields, state):
        """A row of calendar.imports as the server answers it: done with the counts for a small file, queued for a zip."""
        n = len(self.imports) + 1
        done = state == "done"
        row = {"_email": email, "_polls": 0, "import_id": n, "state": state, "file": filename, "size": size, "target": fields.get("calendar") or None, "replace": fields.get("replace") in ("1", "true"),
               "asked_at": "2026-12-25T10:00:00Z", "started_at": "2026-12-25T10:00:00Z" if done else None, "ended_at": "2026-12-25T10:00:02Z" if done else None, "progress": None,
               "added": 10 if done else None, "replaced": 0 if done else None, "skipped": 0 if done else None, "failed": 0 if done else None, "events": 12 if done else None, "todos": 0 if done else None, "journals": 0 if done else None, "resources": 10 if done else None,
               "calendars": [{"slug": fields.get("calendar") or "work", "name": "Work", "made": not fields.get("calendar"), "added": 10, "replaced": 0, "skipped": 0, "failed": 0, "events": 12}] if done else None,
               "errors": [] if done else None, "skipped_members": [] if done else None, "error": None, "summary": "10 added, 0 replaced, 0 skipped, 0 failed (12 events in 1 calendar)" if done else None}
        self.imports.append(row)
        return {k: v for k, v in row.items() if not k.startswith("_")}

    def import_advance(self, row):
        """Every status call moves a queued import on: queued -> running (300 of 648) -> done with the real-shaped counts."""
        if row["state"] not in ("queued", "running"):
            return
        row["_polls"] += 1
        if row["_polls"] == 1:
            row.update(state="running", started_at="2026-12-25T10:00:30Z", progress={"done": 300, "total": 648})
        else:
            row.update(state="done", ended_at="2026-12-25T10:00:52Z", progress=None, added=648, replaced=0, skipped=0, failed=0, events=655, todos=0, journals=0, resources=648,
                       calendars=[{"slug": "sample-family-calendar", "name": "Sample Family Calendar", "made": True, "added": 648, "replaced": 0, "skipped": 0, "failed": 0, "events": 655}],
                       errors=[], skipped_members=[], summary="648 added, 0 replaced, 0 skipped, 0 failed (655 events in 1 calendar)")
    # END calendar import

    # BEGIN contacts import
    def contact_import_row(self, email, filename, size, cards):
        """A row of contacts.imports as the server answers a queued one (202)."""
        n = len(self.contact_imports) + 1
        row = {"_email": email, "_polls": 0, "ok": True, "cards": cards, "import_id": n, "state": "queued", "file": filename, "size": size, "kind": "vcard", "cards_found": cards,
               "with_email": cards - 2, "with_phone": cards - 5, "book": None, "progress": {"done": 0, "total": cards}, "added": 0, "skipped": 0, "updated": 0, "failed": 0,
               "errors": [], "error": None, "asked_at": "2026-12-31T10:00:00Z", "started_at": None, "ended_at": None, "status_path": f"/api/v1/contacts/imports/{n}",
               "failed_cards_path": None, "summary": f"0 of {cards} cards so far"}
        self.contact_imports.append(row)
        return {k: v for k, v in row.items() if not k.startswith("_")}

    def contact_import_advance(self, row):
        """Every status call moves a queued import on: queued -> running (1200 of N) -> done, two cards failed."""
        if row["state"] not in ("queued", "running"):
            return
        row["_polls"] += 1
        n = row["cards_found"]
        if row["_polls"] == 1:
            row.update(state="running", started_at="2026-12-31T10:00:20Z", progress={"done": 1200, "total": n}, added=1190, skipped=10, book={"slug": "contacts", "name": "Contacts"}, summary=f"1200 of {n} cards so far")
        else:
            row.update(state="done", ended_at="2026-12-31T10:00:26Z", progress={"done": n, "total": n}, added=n - 12, skipped=10, failed=2,
                       errors=[{"card": 77, "name": "Jose Muller", "why": "cannot write hearth-3f2a.vcf: No space left on device"}, {"card": 90, "name": "card 90", "why": "the card cannot be read"}],
                       failed_cards_path=f"/api/v1/contacts/imports/{row['import_id']}/failed", summary=f"{n - 12} added, 10 already there, 2 failed")
    # END contacts import

    def index(self, roles):
        """The index as the account sees it: the admin abilities only for an account holding the admin role."""
        # the shipped index carries the step-up abilities since the server grew them; a hearthd from before
        # the second factor (api_today) is the shipped index without them
        step_up_ids = {a["id"] for a in STEP_UP_ABILITIES} | {"remove-totp", "sign-in-second-factor", "enable-mail-factor", "remove-mail-factor", "send-mail-code",
                                                               "new-recovery-codes", "confirm-recovery-address", "list-browsers", "forget-browser", "forget-browsers"}
        shipped = phase2_index()["abilities"]
        base = shipped if self.step_up else [a for a in shipped if a["id"] not in step_up_ids]
        return {"version": "v1", "hearthd": "9.9.9-fake", "abilities": [a for a in base if a["who"] != "admin" or "admin" in roles]}

    def mint(self, email, kind, scope):
        self.n += 1
        tok = f"{kind}-{self.n:04d}-" + "x" * 40
        self.tokens[tok] = {"email": email, "kind": kind, "scope": scope}
        return tok

    def pair(self, email):
        self.n += 1
        rt = f"refresh-{self.n:04d}-" + "r" * 40
        self.refresh[rt] = email
        acct = self.accounts[email]
        return {"token": self.mint(email, "session", "write"), "refresh_token": rt, "expires_in": 86400, "token_type": "Bearer",
                "account_id": acct["id"], "email": email, "roles": acct["roles"], "scope": "write"}


def _note_json(n, preview=False):
    out = {k: n[k] for k in ("note_id", "title", "format", "notebook", "folder", "pinned", "revision", "created_at", "updated_at")}
    if n.get("deleted_at"):
        out["deleted_at"] = n["deleted_at"]
    if preview:
        out["preview"] = n["body"][:80]
        out["size"] = len(n["body"])
    else:
        out["body"] = n["body"]
    return out


class Handler(BaseHTTPRequestHandler):
    api = None

    def log_message(self, *a):
        pass

    def answer(self, status, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def answer_bytes(self, data, filename, content_type, disposition="attachment"):
        """A file answer as the apps send one: the bytes with their type and a Content-Disposition naming them
        (filename=None: no Content-Disposition at all)."""
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if filename:
            self.send_header("Content-Disposition", f"{disposition}; filename=\"{filename}\"; filename*=UTF-8''{filename}")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def raw_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def bearer(self):
        auth = self.headers.get("Authorization") or ""
        return auth[7:] if auth.startswith("Bearer ") else None

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_PATCH(self):
        self.handle_any("PATCH")

    def do_DELETE(self):
        self.handle_any("DELETE")

    def handle_any(self, method):
        api = self.api
        parts = urlsplit(self.path)
        path, query = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        raw = self.raw_body()
        ctype = self.headers.get("Content-Type") or ""
        if ctype.startswith("multipart/form-data"):
            try:
                fields, files = parse_multipart(ctype, raw)
            except ValueError as e:
                api.log.append((method, path, dict(self.headers), {"error": str(e)}, query))
                return self.answer(400, {"error": f"the multipart body will not do: {e}"})
            body = {"fields": fields, "files": files}
        elif ctype.startswith("application/octet-stream"):
            body = raw      # a part of an upload in parts: the bytes themselves
        else:
            body = json.loads(raw) if raw else {}
        api.log.append((method, path, dict(self.headers), body, query))
        if method == "POST" and path == "/api/v1/auth/login":
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Basic "):
                return self.answer(400, {"error": "the Authorization header is not Basic base64(email:password)"})
            email, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            acct = api.accounts.get(email)
            if email == "slow@example.com":
                return self.answer(429, {"error": "too many failed sign-ins for this address or from here; wait 15 minutes"}, {"Retry-After": "900"})
            if not acct or acct["password"] != pw:
                return self.answer(401, {"error": "that email and password do not match an active account"})
            # the second factor before any token (identity 013), unless the body names a trusted device's token
            f = api.factor.get(email) or {}
            methods = (["totp"] if f.get("enrolled") else []) + (["mail"] if f.get("mail") else [])
            if methods and not (api.browsers.get(body.get("browser") or "", {}).get("email") == email):
                api.na += 1
                attempt = f"attempt-{api.na:04d}-" + "a" * 40
                api.attempts[attempt] = {"email": email, "status": "open", "code": None}
                ans = {"error": "needs a second factor", "how": "/auth/login/second-factor", "attempt": attempt, "methods": methods, "expires_in": 600}
                if "mail" in methods:
                    ans["mail_to"] = "a***@example.net"
                return self.answer(403, ans)
            # the account must have a factor and has none (identity 014): past the grace no token at all; within it a word beside the token
            g = api.grace.get(email)
            if g and g.get("over"):
                return self.answer(403, {"error": "set up a second factor first", "how": "https://account.example.com/#security", "grace_ended_at": g["ends_at"]})
            ans = api.pair(email)
            dev = body.get("device")
            if isinstance(dev, dict) and dev.get("uuid"):
                d = api.devices.setdefault(dev["uuid"], {"email": email, "name": dev.get("name") or "a terminal", "kind": dev.get("kind") or "other", "revoked": None})
                api.tokens[ans["token"]]["device"] = dev["uuid"]
                ans["device"] = {"uuid": dev["uuid"], "name": d["name"], "kind": d["kind"], "current": True}
            if g:
                ans["second_factor"] = {"required": True, "enrolled": [], "grace_ends_at": g["ends_at"], "days_left": g.get("days_left")}
            return self.answer(200, ans)
        if method == "POST" and path == "/api/v1/auth/login/second-factor":
            att = api.attempts.get(body.get("attempt") or "")
            if not att or att["status"] == "used":
                return self.answer(410, {"error": "this sign-in attempt is over: sign in again"})
            email = att["email"]
            f = api.factor.get(email) or {}
            if body.get("send") == "mail":
                att["status"], att["code"] = "sent", "1234567890"
                api.mailed.append(("login", email, att["code"]))
                return self.answer(202, {"sent": True, "to": "a***@example.net", "expires_in": 600})
            ok = False
            if body.get("code") or body.get("recovery_code"):
                ok = (body.get("code") == "123456" and f.get("enrolled")) or (att["status"] == "sent" and body.get("code") == att["code"]) or (body.get("recovery_code") in f.get("recovery", []))
                if not ok:
                    return self.answer(401, {"error": "that code is not right"})
            elif att["status"] == "approved" or (att["status"] == "sent" and api.auto_approve):
                ok = True
            elif att["status"] == "sent":
                return self.answer(202, {"waiting": True, "status": "sent", "expires_in": 540})
            else:
                return self.answer(400, {"error": "code (from the authenticator app or the mail), recovery_code, or send: \"mail\" is required"})
            att["status"] = "used"
            ans = api.pair(email)
            if body.get("trust"):
                api.na += 1
                tok = f"browser-{api.na:04d}-" + "b" * 40
                api.browsers[tok] = {"email": email, "id": f"7a1c2e3f4b{api.na:02d}", "name": "hearth-cli on Linux"}
                ans["browser_token"], ans["browser_expires_at"] = tok, "2027-01-24T10:00:00Z"
            return self.answer(200, ans)
        if method == "POST" and path == "/api/v1/auth/refresh":
            rt = body.get("refresh_token")
            if rt in api.refresh:
                email = api.refresh.pop(rt)
                api.spent_refresh.add(rt)
                return self.answer(200, api.pair(email))
            return self.answer(401, {"error": "that refresh token is not valid any more: sign in again"}, {"WWW-Authenticate": "Bearer"})
        # everything else carries a bearer token
        tok = self.bearer()
        if api.expire_next_bearer and tok in api.tokens:
            api.expire_next_bearer = False
            del api.tokens[tok]
        me = api.tokens.get(tok)
        if not me:
            return self.answer(401, {"error": "not signed in"}, {"WWW-Authenticate": "Bearer"})
        email = me["email"]
        acct = api.accounts[email]
        if method == "GET" and path == "/api/v1":
            # the index is the account's own and needs the token like the rest of the reference (nothing of it is public)
            api.index_calls += 1
            return self.answer(200, api.index(acct["roles"]))
        if path.startswith("/api/v1/admin/"):
            if me["kind"] != "admin" and me["scope"] != "admin":
                return self.answer(403, {"error": "needs an admin token"})
            if "admin" not in acct["roles"]:
                return self.answer(403, {"error": "needs the admin role"})
        if path == "/api/v1/devices" or path.startswith("/api/v1/devices/") or path.startswith("/api/v1/notifications"):
            return self.devices(method, path, query, body, email, me)
        if path == "/api/v1/app-passwords" or path.startswith("/api/v1/app-passwords/"):
            return self.app_passwords(method, path, query, body, email)
        if method == "POST" and path == "/api/v1/auth/logout":
            del api.tokens[tok]
            return self.answer(200, {"ok": True})
        if method == "GET" and path == "/api/v1/auth/introspect":
            return self.answer(200, {"active": True, "account_id": acct["id"], "email": email, "display_name": acct["display_name"], "roles": acct["roles"],
                                     "scope": me["scope"], "kind": me["kind"], "expires_at": "2026-12-25T10:00:00Z", "name": None})
        if method == "GET" and path == "/api/v1/account":
            return self.answer(200, {"account_id": acct["id"], "email": email, "display_name": acct["display_name"], "roles": acct["roles"], "status": "active",
                                     "created_at": "2026-12-01T09:00:00Z", "recovery_email": None, "domain": email.split("@")[0] + ".example.com",
                                     "limits": {"mail": {"limit_mb": 1048576, "own_limit": False, "over": False}}, "usage": {},
                                     "token": {"kind": me["kind"], "scope": me["scope"], "name": None, "expires_at": "2026-12-25T09:00:00Z"}})
        if method == "PATCH" and path == "/api/v1/account":
            acct["display_name"] = body.get("display_name", acct["display_name"])
            return self.answer(200, {"account_id": acct["id"], "email": email, "display_name": acct["display_name"], "recovery_email": body.get("recovery_email"), "changed": list(body)})
        if method == "POST" and path == "/api/v1/auth/password":
            if body.get("current") != acct["password"]:
                return self.answer(403, {"error": "the current password is not right"})
            acct["password"] = body["new"]
            return self.answer(200, {"ok": True, "other_sessions_ended": 1})
        if method == "GET" and path == "/api/v1/blocks":
            items = [{"address": a, "kind": "domain", "blocked": True, "blocked_at": "2026-12-10T09:30:00Z", "blocked_via": "api", "last_seen": None, "messages": None} for a in api.blocks[email]]
            return self.answer(200, {"items": items, "total": len(items)})
        if method == "POST" and path == "/api/v1/blocks":
            a = (body.get("address") or "").lower()
            own = email.split("@")[0] + ".example.com"
            if not a.endswith("@" + own):
                return self.answer(404, {"error": f"{a} is not one of your addresses (yours are anything@{own})"})
            if a in api.blocks[email]:
                return self.answer(200, {"address": a, "blocked": True, "how": "already"})
            api.blocks[email].append(a)
            return self.answer(201, {"address": a, "blocked": True, "how": "added"})
        if method == "DELETE" and path.startswith("/api/v1/blocks/"):
            a = path[len("/api/v1/blocks/"):].lower()
            if a not in api.blocks[email]:
                return self.answer(404, {"error": f"{a} is not a blocked address of yours"})
            api.blocks[email].remove(a)
            return self.answer(200, {"address": a, "blocked": False})
        if method == "GET" and path == "/api/v1/auth/sessions":
            return self.answer(200, {"items": [{"id": "3f9a1c2b7d4e", "created_at": "2026-12-24T09:00:00Z", "last_seen_at": "2026-12-24T09:30:00Z", "expires_at": "2027-01-23T09:00:00Z",
                                                "client": "203.0.113.9", "user_agent": self.headers.get("User-Agent"), "via": "api", "current": True}], "total": 1})
        if method == "POST" and path == "/api/v1/auth/tokens":
            if body.get("scope") == "admin":
                return self.answer(400, {"error": "admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token"})
            return self.answer(201, {"token": api.mint(email, "personal", body.get("scope") or "write"), "id": "9c1d2e3f4a5b", "name": body.get("name"),
                                     "scope": body.get("scope") or "write", "expires_at": "2027-03-24T10:00:00Z", "days": body.get("expires_days")})
        if method == "GET" and path == "/api/v1/admin/accounts":
            items = [{"account_id": a["id"], "email": e, "display_name": a["display_name"], "status": "active", "roles": a["roles"]} for e, a in api.accounts.items() if query.get("q", "") in e]
            return self.answer(200, {"items": items, "total": len(items), "counts": {"active": 2}})
        if method == "GET" and path == "/api/v1/admin/managed-domains":
            # the realm's domains: format=csv answers text/csv (the CLI prints it), else JSON
            if query.get("format") == "csv":
                return self.answer_bytes(b"domain,owner\r\nexample.org,ann@example.com\r\n", "domains-example.com.csv", "text/csv; charset=utf-8")
            items = [{"domain": "example.org", "owner": "ann@example.com", "registrar": "main", "badge": None, "state": "active", "level": "ok", "headline": "ok"}]
            return self.answer(200, {"items": items, "total": 7, "counts": {"active": 7}, **({"limit": int(query["limit"])} if "limit" in query else {})})
        if method == "GET" and path == "/api/v1/admin/fleet":
            return self.answer(200, {"nodes": [{"name": "node-a", "ok": True}], "generated_at": "2026-12-24T10:00:00Z", "by": email})
        if method == "POST" and path == "/api/v1/admin/requests":
            return self.answer(201, {"request_id": 8, "kind": body.get("kind"), "args": {k: v for k, v in body.items() if k != "kind"}, "state": "queued"})
        # the registrar accounts: the types as the server answers them; an add is queued and done at the second status call
        if method == "GET" and path == "/api/v1/admin/registrars/types":
            return self.answer(200, {"items": [{"type": "fake", "secret_lines": 0, "secret_what": "", "fields": [{"option": "state-file", "name": "state_file", "setting": "state_file", "about": "x"}], "capabilities": {"purchase": True}},
                                               {"type": "namecheap", "secret_lines": 1, "secret_what": "API key", "fields": [{"option": "user", "name": "user", "setting": "api_user", "about": "x"}, {"option": "client-ip", "name": "client_ip", "setting": "client_ip", "about": "x"}, {"option": "sandbox", "name": "sandbox", "setting": "sandbox", "about": "x"}], "capabilities": {"purchase": False}},
                                               {"type": "porkbun", "secret_lines": 2, "secret_what": "API key and secret API key (two lines)", "fields": [], "capabilities": {"purchase": True}}]})
        if method == "POST" and path == "/api/v1/admin/registrars":
            api.registrar_status = 0
            return self.answer(202, {"name": body.get("name"), "type": body.get("type"), "request_id": 71, "default_pinned": None, "said": "queued (request 71)"})
        if method == "GET" and path == "/api/v1/admin/registrars/requests/71":
            api.registrar_status = getattr(api, "registrar_status", 0) + 1
            done = api.registrar_status >= 2
            return self.answer(200, {"request_id": 71, "kind": "domains.registrar-add", "name": "pb", "state": "done" if done else "queued", "ok": done,
                                     "result": ["pb: registrar account added on dom1 (porkbun)", "pb: ok (3 domains)"] if done else [], "said": "Done." if done else "not yet"})
        if path.startswith("/api/v1/admin/registrars"):
            return self.answer(200, {"ok": True, "method": method, "path": path, "body": body})
        # BEGIN calendar import: a zip is queued (202) and moves on with every status call, an .ics is done at once
        if method == "POST" and path == "/api/v1/calendar/imports":
            if not isinstance(body, dict) or not body.get("files"):
                return self.answer(400, {"error": "Choose a file first: an .ics or .ical, or a .zip of them."})
            f = body["files"][0]
            fields = dict(body.get("fields") or [])
            if f["data"].startswith(b"PK\x03\x04"):
                return self.answer(202, api.import_row(email, f["filename"], len(f["data"]), fields, "queued"))
            if b"BEGIN:VCALENDAR" not in f["data"]:
                return self.answer(400, {"error": "Nothing to import: the file is not a calendar (no BEGIN:VCALENDAR)."})
            if fields.get("calendar") == "nope":
                return self.answer(404, {"error": "No such calendar."})
            return self.answer(200, api.import_row(email, f["filename"], len(f["data"]), fields, "done"))
        if method == "GET" and path == "/api/v1/calendar/imports":
            rows = [r for r in reversed(api.imports) if r["_email"] == email]
            return self.answer(200, {"items": [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows], "total": len(rows)})
        m = re.fullmatch(r"/api/v1/calendar/imports/(\d+)", path)
        if method == "GET" and m:
            for r in api.imports:
                if r["import_id"] == int(m.group(1)) and r["_email"] == email:
                    api.import_advance(r)
                    return self.answer(200, {k: v for k, v in r.items() if not k.startswith("_")})
            return self.answer(404, {"error": "No such import."})
        # END calendar import
        # BEGIN contacts import: a file of more than 200 cards is queued (202) and moves on with every status call, a small one is done at once
        if method == "POST" and path == "/api/v1/contacts/import":
            if not isinstance(body, dict) or not body.get("files"):
                return self.answer(400, {"error": "Choose a .vcf or .csv file first."})
            f = body["files"][0]
            fields = dict(body.get("fields") or [])
            cards = f["data"].count(b"BEGIN:VCARD")
            if not cards:
                return self.answer(400, {"error": "Nothing to import: the file holds no vCard (BEGIN:VCARD ... END:VCARD) and is not a Google Contacts CSV export."})
            if fields.get("book") == "nope":
                return self.answer(404, {"error": "No such address book."})
            if cards > 200:
                return self.answer(202, api.contact_import_row(email, f["filename"], len(f["data"]), cards))
            return self.answer(200, {"ok": True, "cards": cards, "added": cards - 1, "existed": 1, "failed": 0, "book": {"slug": fields.get("book") or "contacts", "name": "Contacts"},
                                     "import_id": 99, "state": "done", "cards_found": cards, "status_path": "/api/v1/contacts/imports/99"})
        if method == "GET" and path == "/api/v1/contacts/export":
            fmt = query.get("format") or "vcf"
            files = {"vcf": (CONTACTS_VCF, "text/vcard; charset=utf-8"), "csv": (CONTACTS_CSV, "text/csv; charset=utf-8; header=present"), "md": (CONTACTS_MD, "text/markdown; charset=utf-8")}
            if fmt not in files:
                return self.answer(400, {"error": "format is vcf, csv or md"})
            data, ctype = files[fmt]
            return self.answer_bytes(data, f"contacts-2026-12-31.{fmt}", ctype)
        if method == "GET" and path == "/api/v1/contacts/imports":
            rows = [r for r in reversed(api.contact_imports) if r["_email"] == email]
            return self.answer(200, {"items": [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows], "total": len(rows)})
        m = re.fullmatch(r"/api/v1/contacts/imports/(\d+)(/cancel|/failed)?", path)
        if m:
            for r in api.contact_imports:
                if r["import_id"] == int(m.group(1)) and r["_email"] == email:
                    if m.group(2) == "/failed":
                        return self.answer_bytes(b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jose Muller\r\nEND:VCARD\r\n", f"import-{r['import_id']}-failed.vcf", "text/vcard; charset=utf-8")
                    if m.group(2) == "/cancel":
                        if r["state"] not in ("queued", "running"):
                            return self.answer(409, {"error": f"The import is {r['state']} already: nothing to cancel.", "state": r["state"]})
                        r.update(state="cancelled", ended_at="2026-12-31T10:00:24Z")
                    else:
                        api.contact_import_advance(r)
                    return self.answer(200, {k: v for k, v in r.items() if not k.startswith("_")})
            return self.answer(404, {"error": "No such import."})
        # END contacts import
        if path.startswith("/api/v1/drive/"):
            return self.drive(method, path, query, body, email)
        if path.startswith("/api/v1/notes") or path == "/api/v1/notebooks":
            return self.notes(method, path, query, body, email)
        if path == "/api/v1/search":
            return self.search(method, query, email)
        # BEGIN pim-contacts-identities: the AI approvals, the identities, the photo and the trash for good (echoed)
        if path.startswith("/api/v1/ai/consents"):
            return self.ai_consents(method, path, body, email)
        if path.startswith("/api/v1/mail/identities/") or (path == "/api/v1/mail/identities" and method == "POST") or re.fullmatch(r"/api/v1/contacts/[^/]+/photo", path) or path.startswith("/api/v1/contacts/trash/"):
            if path.endswith("/photo") and method == "GET":
                return self.answer_bytes(b"\x89PNG\r\n\x1a\nfake", None, "image/png")
            return self.answer(201 if method == "POST" and path == "/api/v1/mail/identities" else 200, {"ok": True, "method": method, "path": path})
        # END pim-contacts-identities
        if path.startswith("/api/v1/mail/"):
            return self.mail(method, path, query, body, email)
        if path.startswith("/api/v1/contacts/"):
            return self.contacts(method, path, query, body, email)
        if api.step_up and path.startswith(("/api/v1/auth/second-factor", "/api/v1/auth/browsers", "/api/v1/auth/recovery-address")) or path == "/api/v1/auth/admin-token":
            return self.second_factor(method, path, body, me, email, query)
        return self.answer(404, {"error": "no such ability"})

    def app_passwords(self, method, path, query, body, email):
        """The app passwords as the server answers them (Hearth::API::AppPasswords), in memory: the password once, at create."""
        api = self.api
        def row(i):
            r = api.app_passwords[i]
            return {"id": i, "name": r["name"], "scopes": r["scopes"], "device": None, "created_at": "2026-12-30T10:00:00Z", "last_used_at": None,
                    "last_used_addr": None, "last_used_service": None, "revoked_at": r["revoked"], "revoked_why": "revoked" if r["revoked"] else None}
        policy = {"state": "grace", "required": True, "why": "second_factor", "since": "2026-12-30T10:00:00Z", "main_password_until": "2027-01-13T10:00:00Z",
                  "opted_in": False, "words": "App passwords are required (the account has a second factor): ..."}
        mine = [i for i, r in api.app_passwords.items() if r["email"] == email]
        if method == "GET" and path == "/api/v1/app-passwords":
            items = [row(i) for i in mine if not api.app_passwords[i]["revoked"]]
            return self.answer(200, {"items": items, "total": len(items), "policy": policy})
        if method == "POST" and path == "/api/v1/app-passwords":
            if not body.get("name"):
                return self.answer(400, {"error": "name is required"})
            if getattr(api, "need_current_password", False) and not body.get("current_password"):
                # an account without a second factor (the review of 2026-12-31, S1b): the password, not the session alone
                return self.answer(400, {"error": "making an app password needs your current password (current_password) when the account has no second factor"})
            i = len(api.app_passwords) + 1
            api.app_passwords[i] = {"email": email, "name": body["name"], "scopes": body.get("scopes") or ["mail", "calendar", "contacts", "files"], "revoked": None}
            return self.answer(201, {"password": "k7mp-2xqa-hv9r-tw4e", **row(i), "said": "It is not shown again."})
        if method == "PUT" and path == "/api/v1/app-passwords/required":
            return self.answer(200, dict(policy, opted_in=bool(body.get("required")), state="on" if body.get("required") else "grace"))
        m = re.fullmatch(r"/api/v1/app-passwords/(\d+)", path)
        if m and int(m.group(1)) in mine:
            i = int(m.group(1))
            if method == "PATCH":
                api.app_passwords[i]["name"] = body.get("name")
            if method == "DELETE":
                api.app_passwords[i]["revoked"] = "2026-12-30T12:00:00Z"
            return self.answer(200, row(i))
        return self.answer(404, {"error": "no such app password of yours"})

    # BEGIN pim-contacts-identities: the AI approvals as the server answers them (docs/ai.md "Your AI approvals")
    def devices(self, method, path, query, body, email, me):
        """The devices and the notifications, as the server answers them (Hearth::API::Devices), in memory."""
        api = self.api
        def row(u):
            d = api.devices[u]
            return {"uuid": u, "name": d["name"], "kind": d["kind"], "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T11:00:00Z",
                    "last_seen_addr": "192.0.2.10", "revoked_at": d["revoked"], "push": False, "current": me.get("device") == u}
        mine = [u for u, d in api.devices.items() if d["email"] == email]
        if method == "GET" and path == "/api/v1/devices":
            items = [row(u) for u in mine if not api.devices[u]["revoked"]]
            return self.answer(200, {"items": items, "total": len(items)})
        if method == "POST" and path == "/api/v1/devices":
            u = body.get("uuid")
            new = u not in api.devices
            api.devices.setdefault(u, {"email": email, "name": body.get("name") or "a terminal", "kind": body.get("kind") or "other", "revoked": None})
            me["device"] = u
            return self.answer(201 if new else 200, {**row(u), "linked": True, "new": new})
        m = re.fullmatch(r"/api/v1/devices/([0-9a-f-]+)", path)
        if m:
            u = m.group(1)
            if u not in mine:
                return self.answer(404, {"error": "no such device of yours"})
            if method == "PATCH":
                api.devices[u]["name"] = body.get("name")
            if method == "DELETE":
                api.devices[u]["revoked"] = "2026-12-30T12:00:00Z"
                return self.answer(200, {**row(u), "revoked": {"sessions": 1, "tokens": 0}})
            return self.answer(200, row(u))
        dev = query.get("device") or body.get("device") or me.get("device")
        if not dev:
            return self.answer(400, {"error": "which device: send device=<its uuid>, or call with a token tied to a device"})
        if dev not in mine:
            return self.answer(404, {"error": "no such device of yours"})
        items = api.notes_for[dev]
        if method == "GET" and path == "/api/v1/notifications":
            after = int(query.get("after") or 0)
            got = [i for i in items if i["seq"] > after]
            return self.answer(200, {"items": got, "cursor": str(got[-1]["seq"] if got else after), "more": False})
        m = re.fullmatch(r"/api/v1/notifications/([0-9a-f-]+)(/ack)?", path)
        if m:
            hit = [i for i in items if i["uuid"] == m.group(1)]
            if not hit:
                return self.answer(404, {"error": "no such notification for this device"})
            if m.group(2):
                hit[0]["acked_at"] = hit[0]["acked_at"] or "2026-12-30T11:01:00Z"
                return self.answer(200, {"uuid": hit[0]["uuid"], "acked_at": hit[0]["acked_at"], "ok": True})
            return self.answer(200, hit[0])
        return self.answer(404, {"error": "no such ability"})

    def ai_consents(self, method, path, body, email):
        api = self.api
        uses = ["search", "calendar", "calendar-auto", "contacts"]

        def item(use):
            return {"use": use, "name": f"The {use} AI", "what": "Sends things.", "where": use, "notice": f"The notice of {use}.\n\nFake words.", "sha": "b" * 64,
                    "agreed": (email, use) in api.ai_agreed, "stale": False, "agreed_at": None, "available": True}
        if path == "/api/v1/ai/consents" and method == "GET":
            return self.answer(200, {"items": [item(u) for u in uses], "total": len(uses), "ai": True})
        use = path.rsplit("/", 1)[-1]
        if use not in uses:
            return self.answer(404, {"error": f"no such use of the AI: {use}"})
        if method == "DELETE":
            api.ai_agreed.discard((email, use))
            return self.answer(200, item(use))
        if body.get("sha") != "b" * 64:
            return self.answer(400, {"error": "The notice has changed since you read it: read it again (ai-consents) and send its sha."})
        api.ai_agreed.add((email, use))
        return self.answer(200, item(use))
    # END pim-contacts-identities

    # ---- contacts-merge: Merge & fix as the server answers it (docs/contacts.md "Merge & fix"); the consent per account, the merges recorded
    def contacts(self, method, path, query, body, email):
        api = self.api
        notice = "The contacts' AI sends parts of your address book to Anthropic, a third party.\n\nFake notice for the tests."
        sha = "a" * 64
        agreed = email in api.consent

        def consent_state():
            return {"available": True, "agreed": agreed, "mode": "on" if agreed else "consent", "notice": notice, "sha": sha}

        def pair(keep, keep_name, drop, drop_name, tier, confidence, why, **more):
            return dict({"keep": keep, "keep_name": keep_name, "drop": drop, "drop_name": drop_name, "tier": tier, "confidence": confidence, "why": why,
                         "a": {"uid": keep, "name": keep_name, "email": "", "tel": "", "org": "", "updated": ""}, "b": {"uid": drop, "name": drop_name, "email": "", "tel": "", "org": "", "updated": ""}}, **more)
        rules = [pair("8d2e1f", "Ann Other", "9a7b3c", "A. Other", "sure", 1, ["the same email address, ann@example.com"]),
                 pair("k1", "William Jones", "k2", "Bill Jones", "likely", 0.7, ["Bill is a short form of William, with the same last name"])]
        if path == "/api/v1/contacts/duplicates" and method == "GET":
            tiers = set((query.get("tier") or "sure,likely").split(","))
            if "all" in tiers:
                tiers = {"sure", "likely", "ai"}
            if tiers - {"sure", "likely", "ai"}:
                return self.answer(400, {"error": "tier is sure, likely, ai or all (several with commas); sure and likely when left out"})
            items = [p for p in rules if p["tier"] in tiers]
            meta = {"asked": "ai" in tiers}
            if "ai" in tiers:
                if not agreed:
                    return self.answer(409, {"error": "consent needed: agree to the notice first (POST /api/ai/consent with its sha)", "consent_required": True, "notice": notice, "sha": sha})
                items.append(pair("lone", "Lone Card", "zoe2", "Zoe Example", "ai", 0.66, ["a maiden name, the same street"]))
                meta.update({"considered": 9, "truncated": False, "batches": 1})
            return self.answer(200, {"items": items, "total": len(items), "tiers": {t: len([p for p in items if p["tier"] == t]) for t in ("sure", "likely", "ai")}, "ai": meta})
        if path == "/api/v1/contacts/merge" and method == "POST":
            if not body.get("keep") or not body.get("drop"):
                return self.answer(400, {"error": "keep and drop must name two of your contacts by uid"})
            api.merged.append((body["keep"], body["drop"]))
            return self.answer(200, {"ok": True, "kept": {"uid": body["keep"], "name": "Ann Other", "emails": [{"value": "ann@example.com", "type": "home", "pref": True}]}, "dropped": body["drop"], "trashed": True, "days": 30})
        if path == "/api/v1/contacts/merge/all" and method == "POST":
            tier = body.get("tier") or "sure"
            if tier not in ("sure", "likely"):
                return self.answer(400, {"error": "tier is sure (the default) or likely; the AI's pairs are never merged in bulk"})
            done = [p for p in rules if p["tier"] == tier]
            if api.merge_background:
                return self.answer(202, {"ok": True, "merge_id": 12, "job_id": 12, "state": "queued", "tier": tier, "pairs_found": len(done), "progress": {"done": 0, "total": len(done)},
                                         "merged": 0, "skipped": 0, "reasons": [], "error": None, "status_path": "/api/v1/contacts/merges/12", "summary": f"0 of {len(done)} pairs so far"})
            api.merged += [(p["keep"], p["drop"]) for p in done]
            return self.answer(200, {"ok": True, "tier": tier, "merged": len(done), "skipped": 0, "reasons": [], "pairs": [{"keep": p["keep"], "drop": p["drop"], "result": "merged", "why": "; ".join(p["why"])} for p in done]})
        if path == "/api/v1/contacts/merges/12" and method == "GET":
            api.merge_polls += 1
            if api.merge_polls < 2:
                return self.answer(200, {"merge_id": 12, "job_id": 12, "state": "running", "tier": "sure", "pairs_found": 1, "progress": {"done": 0, "total": 1}, "merged": 0, "skipped": 0, "reasons": [], "pairs": [], "summary": "0 of 1 pairs so far"})
            api.merged.append(("8d2e1f", "9a7b3c"))
            return self.answer(200, {"merge_id": 12, "job_id": 12, "state": "done", "tier": "sure", "pairs_found": 1, "progress": {"done": 1, "total": 1}, "merged": 1, "skipped": 0, "reasons": [],
                                     "pairs": [{"keep": "8d2e1f", "drop": "9a7b3c", "result": "merged", "why": "the same email address, ann@example.com"}], "summary": "1 merged, 0 skipped"})
        if path == "/api/v1/contacts/not-duplicates" and method == "POST":
            api.not_dups.append((body.get("a"), body.get("b")))
            return self.answer(200, {"ok": True, "a": body.get("a"), "b": body.get("b")})
        if path == "/api/v1/contacts/merge/suggest" and method == "POST":
            if not agreed:
                return self.answer(409, {"error": "consent needed: agree to the notice first", "consent_required": True, "notice": notice, "sha": sha})
            return self.answer(200, {"ok": True, "a": body.get("a"), "b": body.get("b"), "suggestion": {"name": "Ann Other", "nickname": None, "emails": ["ann@example.com", "a.other@example.com"], "tels": ["+1 555 0100"], "org": "Example Ltd", "birthday": "1990-04-12", "why": "Card A has the full name; card B adds the work address."}})
        if path == "/api/v1/contacts/ai-consent":
            if method == "GET":
                return self.answer(200, consent_state())
            if method == "DELETE":
                api.consent.discard(email)
                return self.answer(200, {"ok": True, "agreed": False, "mode": "consent", "notice": notice, "sha": sha})
            if body.get("sha") != sha:
                return self.answer(400, {"error": "the notice has changed: read it again (GET /api/ai/consent) and send its sha", "notice": notice, "sha": sha})
            api.consent.add(email)
            return self.answer(200, {"ok": True, "agreed": True, "mode": "on", "notice": notice, "sha": sha})
        return self.answer(404, {"error": "no such ability"})
    # ---- end contacts-merge

    # ---- the drive: files in memory, folders as a set, the trash as a list
    def drive(self, method, path, query, body, email):
        api = self.api
        files, folders = api.files[email], api.folders[email]

        def item(rel):
            data = files[rel]
            return {"name": rel.rsplit("/", 1)[-1], "rel": rel, "kind": (mimetypes.guess_type(rel)[0] or "file").split("/")[0], "size": len(data),
                    "is_dir": False, "modified": "2026-12-24T09:00:00Z"}

        def ensure(folder):
            made = 0
            so_far = ""
            for part in folder.split("/"):
                if ":" in part:
                    return None, made
                so_far = f"{so_far}/{part}" if so_far else part
                if so_far not in folders:
                    folders.add(so_far)
                    made += 1
            return so_far, made

        def free_name(folder, name):
            # the drive's numbering: "a (2).txt", (3) ...
            base, dot, ext = name.rpartition(".") if "." in name[1:] else (name, "", "")
            for i in range(2, 10000):
                n = f"{base} ({i}).{ext}" if dot else f"{name} ({i})"
                if (f"{folder}/{n}" if folder else n) not in files:
                    return n
            return name

        if method == "GET" and path == "/api/v1/drive/list":
            d = (query.get("path") or "").strip("/")
            if d and d not in folders:
                return self.answer(404, {"error": "no such folder"})
            items = [item(r) for r in sorted(files) if r.rsplit("/", 1)[0] == d or ("/" not in r and d == "")]
            return self.answer(200, {"total": len(items), "truncated": False, "items": items})
        if method == "GET" and path == "/api/v1/drive/tree":
            d = (query.get("dir") or "").strip("/")
            subs = sorted(f for f in folders if (f.rsplit("/", 1)[0] if "/" in f else "") == d)
            return self.answer(200, {"dir": d, "folders": [{"name": f.rsplit("/", 1)[-1], "rel": f, "children": any(x.startswith(f + "/") for x in folders)} for f in subs]})
        if method == "GET" and path == "/api/v1/drive/item":
            rel = (query.get("path") or "").strip("/")
            if rel in files:
                return self.answer(200, dict(item(rel), modified="2026-12-24T12:00:00Z"))
            if rel in folders:
                return self.answer(200, {"name": rel.rsplit("/", 1)[-1], "rel": rel, "kind": "folder", "items": sum(1 for r in files if r.startswith(rel + "/"))})
            return self.answer(404, {"error": "no such file or folder"})
        if method == "GET" and path == "/api/v1/drive/find":
            q = (query.get("q") or "").lower()
            items = [item(r) for r in sorted(files) if q in r.lower()]
            return self.answer(200, {"total": len(items), "items": items})
        if method == "GET" and path == "/api/v1/drive/file":
            rel = (query.get("path") or "").strip("/")
            if rel not in files:
                return self.answer(404, {"error": "no such file"})
            name = rel.rsplit("/", 1)[-1]
            # a file called noname.* is answered with no Content-Disposition: the client names it by the path asked for
            return self.answer_bytes(files[rel], None if name.startswith("noname.") else name, mimetypes.guess_type(name)[0] or "application/octet-stream")
        if method == "POST" and path == "/api/v1/drive/uploads":
            # an upload in parts: start names the folder (parent_id 12 is Photos here, or a path), the name, the size, the sha
            d = "Photos" if body.get("parent_id") == 12 else (body.get("path") or "").strip("/")
            if d and d not in folders:
                return self.answer(404, {"error": "no such folder"})
            api.nu += 1
            uid = f"up{api.nu:02d}" + "u" * 20
            size = int(body["size"])
            api.chunked[uid] = {"email": email, "dir": d, "name": body["name"], "size": size, "sha256": body.get("sha256"), "part_size": api.part_size, "parts": -(-size // api.part_size), "data": {}, "on_conflict": body.get("on_conflict")}
            u = api.chunked[uid]
            return self.answer(201, {"upload_id": uid, "part_size": u["part_size"], "parts": u["parts"], "expires": "2026-12-27T10:00:00Z", "name": u["name"], "size": size, "parent_id": 12, "path": f"{d}/{u['name']}" if d else u["name"]})
        m = re.fullmatch(r"/api/v1/drive/uploads/([A-Za-z0-9]{24})(?:/(\d+)|/(finish))?", path)
        if m:
            uid, u = m.group(1), api.chunked.get(m.group(1))
            if not u or u["email"] != email:
                return self.answer(404, {"error": "no such upload"})

            def status():
                have = sorted(u["data"])
                return {"upload_id": uid, "part_size": u["part_size"], "parts": u["parts"], "size": u["size"], "name": u["name"], "parent_id": 12, "expires": "2026-12-27T10:00:00Z",
                        "received": have, "missing": [n for n in range(1, u["parts"] + 1) if n not in have]}
            if method == "GET" and not m.group(2) and not m.group(3):
                return self.answer(200, {**status(), "sha256": u["sha256"]})
            if method == "PUT" and m.group(2):
                n = int(m.group(2))
                if api.accounts[email].get("break_part") == n:
                    return self.answer(503, {"error": "the drive is busy"})
                if not 1 <= n <= u["parts"]:
                    return self.answer(400, {"error": f"no part {n}: the upload has {u['parts']}"})
                want = u["part_size"] if n < u["parts"] else u["size"] - (u["parts"] - 1) * u["part_size"]
                if not isinstance(body, bytes) or len(body) != want:
                    return self.answer(400, {"error": f"part {n} is {want} bytes, got {len(body) if isinstance(body, bytes) else 0}"})
                u["data"][n] = body
                return self.answer(200, status())
            if method == "POST" and m.group(3):
                missing = status()["missing"]
                if missing:
                    return self.answer(409, {"error": "missing parts: " + ", ".join(map(str, missing)) + f" (of {u['parts']})"})
                data = b"".join(u["data"][n] for n in range(1, u["parts"] + 1))
                if u["sha256"] and hashlib.sha256(data).hexdigest() != u["sha256"]:
                    return self.answer(409, {"error": "the bytes do not match the sha256 given"})
                oc = (body.get("on_conflict") if isinstance(body, dict) else None) or u.get("on_conflict") or "replace"
                api.finished_with = oc
                name = u["name"]
                taken = (f"{u['dir']}/{name}" if u["dir"] else name) in files
                if taken and oc == "fail":
                    return self.answer(409, {"error": f"there is already something called {name} there (on_conflict=fail): the parts are kept, finish again with on_conflict=rename or replace"})
                if taken and oc == "rename":
                    name = free_name(u["dir"], name)
                rel = f"{u['dir']}/{name}" if u["dir"] else name
                files[rel] = data
                del api.chunked[uid]
                return self.answer(200, {"ok": True, "upload_id": uid, "id": 61, "parent_id": 12, "name": name, "path": rel, "rel": rel, "kind": None, "size": len(data), "is_dir": False,
                                         "modified": "2026-12-26T10:12:44Z", "created": "2026-12-26T10:12:44Z", "sha256": hashlib.sha256(data).hexdigest(),
                                         "renamed": name != u["name"], "requested_name": u["name"], "on_conflict": oc})
            if method == "DELETE" and not m.group(2) and not m.group(3):
                del api.chunked[uid]
                return self.answer(200, {"ok": True, "upload_id": uid})
            return self.answer(404, {"error": "no such ability"})
        if method == "POST" and path == "/api/v1/drive/upload":
            fields, ups = body.get("fields") or [], body.get("files") or []
            form = {}
            for k, v in fields:
                form.setdefault(k, []).append(v)
            d = (form.get("dir") or [""])[0].strip("/")
            if d and d not in folders:
                return self.answer(404, {"error": "no such folder"})
            tree = (form.get("tree") or ["0"])[0] == "1"
            oc = (form.get("on_conflict") or ["replace"])[0]
            n, made, skipped, items = 0, 0, [], []
            if oc == "fail":
                taken = [u["filename"] for u in ups if u["name"] == "file" and (f"{d}/{u['filename']}" if d else u["filename"]) in files]
                if taken:
                    return self.answer(409, {"error": "there is already something called " + ", ".join(taken) + " there (on_conflict=fail): nothing was uploaded"})
            api.uploads.append({"dir": d, "tree": tree, "fields": fields, "files": [{k: v for k, v in u.items() if k != "data"} for u in ups]})
            for folder in (form.get("folder") or []) if tree else []:
                placed, m = ensure(f"{d}/{folder}" if d else folder)
                made += m
                if placed is None:
                    skipped.append(f"{folder} (not a usable name)")
            for u in ups:
                if u["name"] != "file":
                    continue
                sub, _, name = u["filename"].rpartition("/") if tree else ("", "", u["filename"].rsplit("/", 1)[-1])
                into = d
                if sub:
                    into, m = ensure(f"{d}/{sub}" if d else sub)
                    made += m
                    if into is None:
                        skipped.append(f"{sub}/{name} (not a usable name)")
                        continue
                if ":" in name:
                    skipped.append(f"{name} (not a usable name)")
                    continue
                asked = name
                if oc == "rename" and (f"{into}/{name}" if into else name) in files:
                    name = free_name(into, name)
                files[f"{into}/{name}" if into else name] = u["data"]
                items.append({"id": 70 + n, "path": f"{into}/{name}" if into else name, "name": name, "size": len(u["data"]), "renamed": name != asked, "requested_name": asked})
                n += 1
            return self.answer(200, {"ok": True, "uploaded": n, "folders": made, "skipped": skipped, "notice": f"{n} files uploaded.", "items": items, "on_conflict": oc})
        if method == "POST" and path == "/api/v1/drive/mkdir":
            d = (body.get("dir") or "").strip("/")
            name = body.get("name") or ""
            if not name or "/" in name:
                return self.answer(400, {"error": "That folder name will not do."})
            folders.add(f"{d}/{name}" if d else name)
            return self.answer(200, {"ok": True, "dir": f"{d}/{name}" if d else name})
        if method == "POST" and path == "/api/v1/drive/move":
            to = (body.get("to") or "").strip("/")
            done = []
            for rel in body.get("paths") or []:
                if rel in files:
                    files[f"{to}/{rel.rsplit('/', 1)[-1]}" if to else rel.rsplit("/", 1)[-1]] = files.pop(rel)
                    done.append(rel)
            return self.answer(200, {"ok": bool(done), "done": done, "count": len(done), "failed": []})
        if method == "DELETE" and path == "/api/v1/drive/item":
            rel = (query.get("path") or "").strip("/")
            if rel not in files:
                return self.answer(404, {"error": "no such file or folder"})
            api.trash[email].append({"name": rel.rsplit("/", 1)[-1], "size": len(files[rel]), "kind": "file", "was": rel, "deleted_at": "2026-12-24T13:00:00Z", "data": files.pop(rel)})
            return self.answer(200, {"ok": True, "done": [rel], "count": 1, "failed": []})
        if method == "GET" and path == "/api/v1/drive/trash":
            items = [{k: v for k, v in t.items() if k != "data"} for t in api.trash[email]]
            return self.answer(200, {"items": items, "total": len(items)})
        if method == "POST" and path == "/api/v1/drive/zip":
            paths = body.get("paths") or []
            missing = [p for p in paths if p.strip("/") not in files and p.strip("/") not in folders]
            if missing or not paths:
                return self.answer(404, {"error": "no such file or folder: " + ", ".join(missing)})
            data = b"PK\x03\x04fake zip of " + ", ".join(paths).encode() + b"\r\n\x00"
            return self.answer_bytes(data, "drive-2026-12-24.zip", "application/zip")
        # restore, destroy, empty, the shares and grants: the call is recorded and acknowledged
        return self.answer(200, {"ok": True, "path": path, "method": method, "body": body})

    # ---- the notes, as the notes app answers: {notes: [...]}, one note, {versions}, {notebooks}, the export as a file
    def notes(self, method, path, query, body, email):
        api = self.api
        notes = api.notes[email]
        if method == "GET" and path == "/api/v1/notes/export":
            return self.answer_bytes(json.dumps([_note_json(n) for n in notes]).encode(), "notes-2026-12-24.json", "application/json")
        if method == "GET" and path == "/api/v1/notebooks":
            names = sorted({n["notebook"] for n in notes if not n.get("deleted_at")})
            return self.answer(200, {"notebooks": [{"name": nb, "notes": sum(1 for n in notes if n["notebook"] == nb), "folders": []} for nb in names]})
        if path == "/api/v1/notes":
            if method == "GET":
                trash = query.get("trash") == "1"
                rows = [n for n in notes if bool(n.get("deleted_at")) == trash and (not query.get("notebook") or n["notebook"] == query["notebook"])
                        and (not query.get("q") or query["q"].lower() in (n["title"] + n["body"]).lower())]
                return self.answer(200, {"notes": [_note_json(n, preview=True) for n in rows]})
            if method == "POST":
                if not body.get("title") or body.get("body") is None:
                    return self.answer(400, {"error": "title and body are required"})
                n = {"note_id": len(notes) + 1, "title": body["title"], "body": body["body"], "format": body.get("format") or "markdown", "notebook": body.get("notebook") or "Notes",
                     "folder": body.get("folder") or "", "pinned": bool(body.get("pinned")), "revision": 1, "created_at": "2026-12-24T14:00:00Z", "updated_at": "2026-12-24T14:00:00Z"}
                notes.append(n)
                return self.answer(201, _note_json(n))
        m = re.fullmatch(r"/api/v1/notes/(\d+)(/restore|/versions)?", path)
        if not m:
            return self.answer(404, {"error": "no such ability"})
        n = next((x for x in notes if x["note_id"] == int(m.group(1))), None)
        if not n:
            return self.answer(404, {"error": "no such note"})
        if m.group(2) == "/versions" and method == "GET":
            return self.answer(200, {"versions": [{"version_id": 10 + i, "revision": i + 1, "title": n["title"], "format": n["format"], "size": len(n["body"]), "saved_at": n["updated_at"]} for i in range(n["revision"])]})
        if m.group(2) == "/restore" and method == "POST":
            n.pop("deleted_at", None)
            return self.answer(200, _note_json(n))
        if m.group(2):
            return self.answer(404, {"error": "no such ability"})
        if method == "GET":
            return self.answer(200, _note_json(n))
        if method == "PUT":
            if body.get("revision") != n["revision"]:
                return self.answer(409, {"error": "stale revision", "current": _note_json(n)})
            n.update({k: body[k] for k in ("title", "body", "format", "notebook", "folder") if body.get(k) is not None})
            n["revision"] += 1
            n["updated_at"] = "2026-12-24T15:00:00Z"
            return self.answer(200, _note_json(n))
        if method == "DELETE":
            n["deleted_at"] = "2026-12-24T16:00:00Z"
            return self.answer(200, {"ok": True, "trashed": n["note_id"]})
        return self.answer(404, {"error": "no such ability"})

    # ---- the search: one table per source
    def search(self, method, query, email):
        q = query.get("q") or ""
        if not q:
            return self.answer(400, {"error": "q is required"})
        kinds = [k for k in (query.get("in") or "notes,files").split(",") if k]
        hits = [{"kind": "note", "title": n["title"], "snippet": n["body"][:60], "note_id": n["note_id"]} for n in self.api.notes[email] if q.lower() in (n["title"] + n["body"]).lower()]
        files = [{"kind": "file", "title": r.rsplit("/", 1)[-1], "rel": r} for r in self.api.files[email] if q.lower() in r.lower()]
        results = {}
        if "notes" in kinds:
            results["notes"] = {"hits": hits, "total": len(hits), "error": None}
        if "files" in kinds:
            results["files"] = {"hits": files, "total": len(files), "error": None}
        return self.answer(200, {"q": q, "sources": kinds, "range": None, "results": results})

    # ---- the mail: two messages in the INBOX, a send that records
    def mail(self, method, path, query, body, email):
        api = self.api
        # the drafts: a list, a save (over an earlier uid), a delete; mail-send with draft_uid sends one and drops it
        if path == "/api/v1/mail/drafts" and method == "GET":
            rows = [{"uid": u, "subject": d.get("subject"), "to": ", ".join(d.get("to") or []) or None, "cc": None, "bcc": None, "date": "2026-12-26T10:00:00Z", "size": 300, "has_attachments": False}
                    for u, d in sorted(api.drafts.items(), reverse=True)]
            return self.answer(200, {"mailbox": "Drafts", "items": rows, "total": len(rows), "next": None})
        if path == "/api/v1/mail/drafts" and method == "POST":
            old = body.get("uid")
            if old is not None and old not in api.drafts:
                return self.answer(404, {"error": f"no draft with the uid {old}"})
            uid = max(list(api.drafts) + [500]) + 1
            api.drafts[uid] = {k: v for k, v in body.items() if k != "uid"}
            api.drafts.pop(old, None)
            return self.answer(200, {"uid": uid, "mailbox": "Drafts", "replaced": old, "message_id": f"<d{uid}@example.com>", "size": 300})
        dm = re.fullmatch(r"/api/v1/mail/drafts/(\d+)", path)
        if dm and method == "DELETE":
            if api.drafts.pop(int(dm.group(1)), None) is None:
                return self.answer(404, {"error": f"no draft with the uid {dm.group(1)}"})
            return self.answer(200, {"uid": int(dm.group(1)), "mailbox": "Drafts", "deleted": True})
        if method == "POST" and path == "/api/v1/mail/send" and isinstance(body, dict) and "draft_uid" in body:
            if len(body) > 1:
                return self.answer(400, {"error": "draft_uid sends the draft as it is saved: give it alone"})
            d = api.drafts.pop(body["draft_uid"], None)
            if d is None:
                return self.answer(404, {"error": f"no draft with the uid {body['draft_uid']}"})
            api.sent.append({**d, "draft_uid": body["draft_uid"]})
            return self.answer(202, {"message_id": "<sent@example.com>", "from": email, "to": d.get("to") or [], "queued": True, "attachments": [], "draft_uid": body["draft_uid"], "draft_deleted": True})
        if method == "GET" and path == "/api/v1/mail/mailboxes":
            return self.answer(200, {"items": [{"name": "INBOX", "messages": len(api.mail), "unseen": 1}, {"name": "Sent", "messages": 0, "unseen": 0}, {"name": "Trash", "messages": 0, "unseen": 0}], "total": 3})
        if method == "GET" and path == "/api/v1/mail/messages":
            rows = [{k: v for k, v in m.items() if k not in ("text", "attachments")} for m in sorted(api.mail.values(), key=lambda m: -m["uid"])]
            if query.get("q"):
                rows = [r for r in rows if query["q"].lower() in r["subject"].lower()]
            return self.answer(200, {"items": rows[:int(query.get("limit") or 50)], "total": len(rows), "mailbox": query.get("mailbox") or "INBOX"})
        if method == "GET" and path == "/api/v1/mail/changes":
            # the poll: the first call establishes the cursor (uidnext of the fake INBOX), a later one answers what came above it
            since = query.get("since")
            uidnext = max(api.mail) + 1
            cursor = base64.urlsafe_b64encode(json.dumps({"INBOX": f"1700000000:{uidnext}"}, separators=(",", ":")).encode()).decode().rstrip("=")
            changed = []
            if since:
                try:
                    had = json.loads(base64.urlsafe_b64decode(since + "=" * (-len(since) % 4)))["INBOX"].split(":")[1]
                except (ValueError, KeyError, IndexError):
                    return self.answer(400, {"error": "since is not a cursor this API made"})
                changed = [{"uid": m["uid"], "seen": "\\Seen" in m["flags"], "flags": {"seen": "\\Seen" in m["flags"], "flagged": False, "answered": False, "draft": False}, "date": m["date"], "from": m["from"], "subject": m["subject"], "size": m["size"], "has_attachments": m["has_attachments"]}
                           for m in sorted(api.mail.values(), key=lambda m: m["uid"]) if m["uid"] >= int(had)]
            boxes = [b for b in (query.get("mailboxes") or "INBOX").split(",")]
            return self.answer(200, {"cursor": cursor, "mailboxes": [{"name": b, "total": len(api.mail) if b == "INBOX" else 0, "unseen": 1 if b == "INBOX" else 0, "uidvalidity": 1700000000, "uidnext": uidnext if b == "INBOX" else 1, "more": False, "changed": changed if b == "INBOX" else []} for b in boxes]})
        if method == "GET" and path == "/api/v1/mail/usage":
            return self.answer(200, {"used_mb": 12, "limit_mb": 1048576, "messages": len(api.mail), "percent": 0})
        if method == "POST" and path == "/api/v1/mail/send":
            files = []
            if "fields" in body:
                # the multipart shape (hearth-cli --attach): the fields repeated are lists, the file parts the attachments
                form = {}
                for k, v in body["fields"]:
                    form.setdefault(k, []).append(v)
                files = [f for f in body.get("files") or [] if f["name"] == "file"]
                body = {k: (v if k in ("to", "cc", "bcc", "drive_id") else v[0]) for k, v in form.items()}
            if not body.get("to") or not isinstance(body["to"], list):
                return self.answer(400, {"error": "to must be a list of addresses"})
            if not body.get("subject") or body.get("text") is None:
                return self.answer(400, {"error": "subject and text are required"})
            own = email.split("@")[0] + ".example.com"
            frm = body.get("from") or email
            if frm != email and not frm.endswith("@" + own):
                return self.answer(400, {"error": f"{frm} is not one of your addresses"})
            ids = body.get("drive_id") or []
            ids = ids if isinstance(ids, list) else [ids]
            att = [{"name": f["filename"], "type": f["content_type"], "size": len(f["data"])} for f in files] + [{"name": f"file-{i}", "type": "application/octet-stream", "size": 3, "drive_id": int(i)} for i in ids]
            api.sent.append({**body, "attachments": [f["filename"] for f in files]})
            return self.answer(202, {"ok": True, "message_id": f"<{len(api.sent)}.fake@example.com>", "from": frm, "to": body["to"], "queued": True, "attachments": att})
        m = re.fullmatch(r"/api/v1/mail/messages/(\d+)(?:/(move|flags)|/attachments/(\d+))?", path)
        if not m:
            return self.answer(404, {"error": "no such ability"})
        msg = api.mail.get(int(m.group(1)))
        if not msg:
            return self.answer(404, {"error": "no such message"})
        if m.group(3):
            att = next((a for a in msg["attachments"] if a["n"] == int(m.group(3))), None)
            if not att:
                return self.answer(404, {"error": "no such attachment"})
            return self.answer_bytes(att["data"], att["name"], att["content_type"])
        if m.group(2) == "move" and method == "POST":
            return self.answer(200, {"ok": True, "uid": msg["uid"], "mailbox": body.get("mailbox") or "INBOX", "to": body.get("to")})
        if m.group(2) == "flags" and method == "POST":
            flags = set(msg["flags"])
            for key, flag in (("seen", "\\Seen"), ("flagged", "\\Flagged")):
                if body.get(key) is True:
                    flags.add(flag)
                elif body.get(key) is False:
                    flags.discard(flag)
            msg["flags"] = sorted(flags)
            return self.answer(200, {"ok": True, "uid": msg["uid"], "flags": msg["flags"]})
        if m.group(2):
            return self.answer(404, {"error": "no such ability"})
        if method == "GET":
            return self.answer(200, {**{k: v for k, v in msg.items() if k != "attachments"}, "mailbox": query.get("mailbox") or "INBOX",
                                     "attachments": [{k: v for k, v in a.items() if k != "data"} for a in msg["attachments"]]})
        if method == "DELETE":
            return self.answer(200, {"ok": True, "uid": msg["uid"], "from_mailbox": query.get("mailbox") or "INBOX", "to": "Trash"})
        return self.answer(404, {"error": "no such ability"})

    def second_factor(self, method, path, body, me, email, query=None):
        api = self.api
        f = api.factor.setdefault(email, {"enrolled": False, "recovery": []})
        ch = api.challenge.get(email)

        def code_ok():
            """A current code of any kind: the app's, a mailed one for the session, a recovery code (spent)."""
            if body.get("code") == "123456" and f["enrolled"]:
                return True
            if ch and ch.get("status") == "sent" and body.get("code") == ch.get("code"):
                api.challenge.pop(email, None)
                api.mailed.append(("used", email, body["code"]))
                return True
            if body.get("recovery_code") in f["recovery"]:
                f["recovery"].remove(body["recovery_code"])
                return True
            return False

        if path == "/api/v1/auth/admin-token":
            if not api.step_up:
                return self.answer(404, {"error": "no such ability"})
            if "admin" not in api.accounts[email]["roles"]:
                return self.answer(403, {"error": "needs the admin role"})
            if not f["enrolled"] and not f.get("mail"):
                return self.answer(403, {"error": "an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how": "/auth/second-factor"})
            if api.code_tries[email] >= 5:
                return self.answer(429, {"error": "too many wrong codes; wait ten minutes"}, {"Retry-After": "600"})
            if body.get("send") == "mail":
                if not f.get("mail"):
                    return self.answer(404, {"error": "the code by mail is not on for this account"})
                api.challenge[email] = {"status": "sent", "code": "1234567890"}
                api.mailed.append(("step-up", email, "1234567890"))
                return self.answer(202, {"sent": True, "to": "a***@example.net", "expires_in": 600, "poll": "/auth/second-factor"})
            admin = {"token": api.mint(email, "admin", "admin"), "expires_in": 3600, "scope": "admin", "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600))}
            if not body.get("code") and not body.get("recovery_code"):
                if ch and ch.get("status") == "approved":
                    api.challenge.pop(email, None)
                    return self.answer(200, admin)
                return self.answer(400, {"error": "code (from the authenticator app or the mail), recovery_code, or send: \"mail\" is required"})
            if not code_ok():
                api.code_tries[email] += 1
                return self.answer(401, {"error": "that code is not right"})
            return self.answer(200, admin)
        if method == "GET" and path == "/api/v1/auth/second-factor":
            if ch and ch.get("status") == "sent" and api.auto_approve:
                ch["status"] = "approved"
            return self.answer(200, {"required": True, "enrolled": (["totp"] if f["enrolled"] else []) + (["mail"] if f.get("mail") else []), "pending": False, "recovery_codes_left": len(f["recovery"]),
                                     **({"mail_to": "a***@example.net"} if f.get("mail") else {}),
                                     "recovery_email": "a***@example.net" if f.get("recovery_email") else None, "recovery_email_confirmed": bool(f.get("confirmed")),
                                     "challenge": {"status": ch["status"], "to": "a***@example.net", "expires_in": 500} if ch else None,
                                     "trusted_browsers": sum(1 for b in api.browsers.values() if b["email"] == email)})
        if method == "POST" and path == "/api/v1/auth/second-factor/mail":
            if not f.get("recovery_email"):
                return self.answer(400, {"error": "set a recovery address first (Recovery address on the account page)"})
            if not f.get("confirmed"):
                return self.answer(400, {"error": "confirm the recovery address first: a confirmation mail with a link goes to it"})
            f["mail"] = True
            return self.answer(200, {"enrolled": True, "to": "a***@example.net"})
        if method == "DELETE" and path == "/api/v1/auth/second-factor/mail":
            if not f.get("mail"):
                return self.answer(404, {"error": "the code by mail is not on"})
            if me["kind"] != "admin" and not code_ok():
                return self.answer(401, {"error": "that code is not right"})
            f["mail"] = False
            return self.answer(200, {"enrolled": False})
        if method == "POST" and path == "/api/v1/auth/second-factor/mail/send":
            if not f.get("mail"):
                return self.answer(404, {"error": "the code by mail is not on for this account"})
            api.challenge[email] = {"status": "sent", "code": "1234567890"}
            api.mailed.append(("send", email, "1234567890"))
            return self.answer(202, {"sent": True, "to": "a***@example.net", "expires_in": 600})
        if method == "POST" and path == "/api/v1/auth/second-factor/recovery-codes":
            if not f["enrolled"]:
                return self.answer(400, {"error": "no authenticator app is enrolled: the recovery codes belong to one"})
            if me["kind"] != "admin" and not code_ok():
                return self.answer(401, {"error": "that code is not right"})
            f["recovery"] = [f"nc{i:02d}-aaaa-bbbb" for i in range(10)]
            return self.answer(200, {"recovery_codes": list(f["recovery"])})
        if method == "POST" and path == "/api/v1/auth/recovery-address/confirm":
            if not f.get("recovery_email"):
                return self.answer(400, {"error": "no recovery address is set: set-account with recovery_email first"})
            if f.get("confirmed"):
                return self.answer(200, {"confirmed": True, "to": "a***@example.net"})
            api.mailed.append(("confirm", email, None))
            return self.answer(202, {"sent": True, "to": "a***@example.net"})
        if method == "GET" and path == "/api/v1/auth/browsers":
            mine = (query or {}).get("browser")
            items = [{"id": b["id"], "name": b["name"], "client": "203.0.113.9", "created_at": "2026-12-25T10:00:00Z", "last_seen_at": "2026-12-25T18:00:00Z", "expires_at": "2027-01-24T10:00:00Z", "current": tok == mine}
                     for tok, b in api.browsers.items() if b["email"] == email]
            return self.answer(200, {"items": items, "total": len(items)})
        if method == "DELETE" and path == "/api/v1/auth/browsers":
            gone = [tok for tok, b in api.browsers.items() if b["email"] == email]
            for tok in gone:
                del api.browsers[tok]
            return self.answer(200, {"ok": True, "forgotten": len(gone)})
        if method == "DELETE" and path.startswith("/api/v1/auth/browsers/"):
            bid = path.rsplit("/", 1)[1]
            gone = [tok for tok, b in api.browsers.items() if b["email"] == email and b["id"] == bid]
            if not gone:
                return self.answer(404, {"error": "no such trusted browser of yours"})
            del api.browsers[gone[0]]
            return self.answer(200, {"ok": True})
        if method == "POST" and path == "/api/v1/auth/second-factor/totp":
            f["pending"] = True
            return self.answer(200, {"secret": "JBSWY3DPEHPK3PXP", "otpauth": f"otpauth://totp/example.com:{email}?secret=JBSWY3DPEHPK3PXP&issuer=example.com",
                                     "recovery_codes": [f"rc{i:02d}-aaaa-bbbb" for i in range(10)]})
        if method == "POST" and path == "/api/v1/auth/second-factor/totp/confirm":
            if body.get("code") != "123456":
                return self.answer(401, {"error": "that code is not right"})
            f["enrolled"] = True
            f["recovery"] = [f"rc{i:02d}-aaaa-bbbb" for i in range(10)]
            return self.answer(200, {"enrolled": True})
        if method == "DELETE" and path == "/api/v1/auth/second-factor/totp":
            if me["kind"] != "admin" and body.get("code") != "123456":
                return self.answer(401, {"error": "that code is not right"})
            f["enrolled"] = False
            return self.answer(200, {"enrolled": False})
        return self.answer(404, {"error": "no such ability"})


def _serve(step_up):
    api = FakeApi(step_up=step_up)
    handler = type("H", (Handler,), {"api": api})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)   # a quick shutdown at teardown
    thread.start()
    api.url = f"http://127.0.0.1:{server.server_address[1]}"
    api.server = server
    return api


@pytest.fixture
def api():
    a = _serve(step_up=True)
    yield a
    a.server.shutdown()


@pytest.fixture
def api_today():
    a = _serve(step_up=False)
    yield a
    a.server.shutdown()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HEARTH_CLI_CONFIG", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.delenv("HEARTH_CLI_PROFILE", raising=False)
    monkeypatch.delenv("_ARGCOMPLETE", raising=False)
    # the repo's copy of the index, never one a hearth-cli installed on this box carries
    monkeypatch.setattr(abilities, "INSTALLED_INDEX", tmp_path / "no-installed-index.json")
    return tmp_path


@pytest.fixture
def secrets(monkeypatch):
    """The answers to the prompts, in order; a prompt with no answer left fails the test in words."""
    class Queue(collections.deque):
        prompts = None
    queue = Queue()
    prompts = []

    def fake_read_secret(prompt):
        prompts.append(prompt)
        if not queue:
            raise AssertionError(f"hearth-cli asked {prompt!r} and the test had no answer for it")
        return queue.popleft()

    monkeypatch.setattr(cli, "read_secret", fake_read_secret)
    queue.prompts = prompts
    return queue


@pytest.fixture
def run(capsys):
    def _run(*argv):
        code = cli.main(list(argv))
        out = capsys.readouterr()
        return code, out.out, out.err
    return _run


@pytest.fixture
def signed_in(api, run, secrets):
    """ann, signed in to the fake suite under the profile example.com."""
    secrets.append("ann-password-1")
    code, out, err = run("login", "--api", api.url, "ann@example.com")
    assert code == 0, err
    secrets.prompts.clear()   # the tests count the prompts after the sign-in
    return api


@pytest.fixture
def admin_signed_in(api, run, secrets):
    """bob, an administrator, signed in; his authenticator enrolled on the fake server."""
    secrets.append("bob-password-1")
    code, out, err = run("login", "--api", api.url, "bob@example.com")
    assert code == 0, err
    secrets.prompts.clear()   # the tests count the prompts after the sign-in
    api.factor["bob@example.com"] = {"enrolled": True, "recovery": ["rc00-aaaa-bbbb", "rc01-aaaa-bbbb"]}
    return api
