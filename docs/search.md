# search -- one box for everything of yours

`hearth enable search` (needs `identity`, `login` and `web` enabled) runs Hearth's search page,
`hearth-search.service`, a small Mojolicious daemon (user `hearth-search`, `127.0.0.1:8084`) fronted
by the web feature at `search.<base_domain>`, behind the login. One box; it asks the apps the node runs,
**live and on the signed-in account's own behalf** -- nothing is indexed, nothing copied, no account ever
sees another's things because every question is scoped to the one asking:

| source | what is searched | how |
|---|---|---|
| **Notes** | title and body (full text, the notes app's own) | `notes.notes` on the suite's database, when the table is there |
| **Files** | the names of files and folders in the account's drive folder | a walk of `<root>/<account id>/` (the daemon is in group `www-data`), when `drive` is enabled on this node; a folder with more than 50 000 entries is searched that far and the answer says `truncated` |
| **Calendar** | summary, description, location of events | Radicale `calendar-query` reports with `text-match`, as the person (`X-Remote-User`), when `calendar` is enabled here |
| **Contacts** | name, email, organisation, phone, nickname | Radicale `addressbook-query` reports, likewise |

Mail is not here: webmail and IMAP clients search a mailbox with the person's own sign-in.

Each source answers on its own; one failing costs the page that section ("Could not ask: ...") and
nothing else. Up to 20 hits per source are shown, newest first, with "N, the newest 20 shown" when
there are more. A hit links into the app that has it (the note, the file's download or folder, the
`.ics` or `.vcf`). The checkboxes under the box limit the question to some sources.

```
features:
  search:
    enabled: true
    listen: http://127.0.0.1:8084   # where the daemon listens (loopback; nginx proxies to it)
```

```
GET  /?q=words[&in=notes&in=files...]   the page
GET  /api/search?q=words[&in=...]       the same as JSON, for the cookie or `Authorization: Bearer <session id>`
GET  /healthz                           {"ok":true,"hearthd":"...","db":"ok","sources":["notes","files","calendar","contacts"]}
```

## The verbs

```
hearth search status | url               is the daemon answering; which sources it asks here
hearth search probe <email> <words>      ask every source as that account: how many answers, which source failed -- never the answers
```

## Not yet

Mail (see above), the content of files, a search across the fleet when apps run on other nodes
(today the drive's and the calendar's files are local to a node; the notes are in the shared database
and found from any node).

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/search/` on the node's default server (by address, any Host), no login.
