# notes -- one person's notes, behind the login

`hearth enable notes` (needs `identity`, `login` and `web` enabled) runs Hearth's notes app,
`hearth-notes.service`, a small Mojolicious daemon listening on `127.0.0.1:8082` (user `hearth-notes`,
group `hearth`) and fronted by the web feature at `notes.<base_domain>` as a site **behind the login**:
nginx asks the login service who the visitor is before anything reaches the app (`docs/web.md`, `auth`),
and the app reads the session cookie itself on top of that. A stranger is sent to
`login.<base_domain>/login` and comes back to the page they asked for. The login's account page links to
Notes when it is enabled.

A note is a **title and a plain-text body**. Notes can be **pinned** (they sort first), **searched**
(Postgres full text over title and body, language-neutral, plus a title containing the words as typed),
and moved to the **trash**, where they stay until the daily `hearth-notes-purge.timer` drops those older
than `features.notes.trash_days` (30), or until "Delete for good" / "Empty the trash". Every note can be
read as plain text, and **Export** hands over every note (trash included) as one JSON file. The first
line of the body stands in for a missing title.

Saving is **conflict-safe**: every note carries a revision, bumped on each save; a save that carries an
older revision (the same note open in two tabs, or on the phone and the laptop) is refused, and the page
shows the unsaved text next to the version that is saved. Nothing is merged, nothing is lost; saving again
keeps yours. `Ctrl+S` saves; leaving a page with unsaved changes asks first.

```
features:
  notes:
    enabled: true
    listen: http://127.0.0.1:8082   # where the daemon listens (loopback; nginx proxies to it)
    trash_days: 30                  # a note in the trash is dropped after this many days
    max_note_kb: 1024               # a note's body may be this big
```

## The pages

```
GET  /                  the list, pinned first, then the last edited (?q=words searches)
GET  /new   POST /new   a new note (title, body) -> /n/<id>
GET  /n/<id>            the editor; POST /n/<id> saves title, body and revision
                        (409 and both texts when the revision is older than the saved one)
POST /n/<id>/pin        on=1|0;   POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
GET  /n/<id>/text       the note as text/plain
GET  /trash             the trash; POST /trash/empty
GET  /export            every note, trash included, as JSON (notes-YYYY-MM-DD.json)
GET  /healthz           {"ok":true,"hearthd":"0.36.0","db":"ok"}
```

Every POST must come from a page of ours (the `Origin` or `Referer` header under `base_domain`), on top of
the cookie's SameSite=Lax. A note is only ever read or changed by the account that owns it: another
account's note is "no such note".

## The JSON API

The same, for scripts and a future app, with the cookie or `Authorization: Bearer <session id>` (the
session id from signing in; `login.<base_domain>/whoami` shows whose it is). A request with a bearer
token needs no `Origin`. Without a session, `/api/...` answers 401 (from nginx too; the pages redirect
to the login instead).

```
GET    /api/notes[?q=words][&trash=1]    {"notes":[{note_id,title,preview,size,pinned,revision,created_at,updated_at}]}
POST   /api/notes                        {"title":"...","body":"...","pinned":false} -> 201 and the note
GET    /api/notes/<id>                   the note with its body
PUT    /api/notes/<id>                   {"title","body","revision"[,"pinned"]}; 409 {"error":"stale revision","current":{...}}
DELETE /api/notes/<id>                   to the trash
POST   /api/notes/<id>/restore
```

## The verbs

```
hearth notes status | url                  is the daemon answering (version, database), where it is served
hearth notes accounts [--json]             who has notes: how many, how many in the trash, the last change -- never the content
hearth notes export <email> --to <dir>     every note of the account as text files (trash/ for the trashed) plus notes.json
hearth notes purge                         drop what has sat in the trash longer than trash_days (what the timer runs)
```

## Where the notes are

Schema `notes` on the suite's database (`schema/notes/*.sql`, applied by `hearth enable notes` before the
daemon starts and on every `hearth apply`): one table, `notes.notes`, owned by the account
(`ON DELETE CASCADE` from `identity.accounts`, so `hearth account deprovision` takes the notes with it, and
`hearth account check-schema` proves it). The nightly backup's database dump has them. A second node
running `notes` against the same database serves the same notes. `hearth forget notes` leaves them in the
database (`hearth forget db --data` is what drops the database).

## Not yet

Notebooks or folders, sharing a note with someone, formatting (Markdown), attachments, and a search
across the other apps (REWRITE-PLAN §H: `search` is rebuilt on the new side, not migrated). The old
`homelab-notes` data is `copy-at-cutover`.
