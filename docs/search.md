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
GET  /?q=words&ask=1                    Ask mode (above)
POST /ai/consent                        granted=1 + notice_sha256 (the one the page showed) agrees, granted=0 withdraws
GET  /healthz                           {"ok":true,"hearthd":"...","db":"ok","sources":["notes","files","calendar","contacts"]}
```

## Ask mode

An optional box next to the search: you ask in words ("when is dinner with Mom?") and an AI answers
from what your own search finds, shown above the results with the notes, files, events and contacts it
relied on linked. It is off until `features.search.ai.enabled` is true and the suite has an AI service
(the `ai` feature, found through `fleet.ai`; see `docs/ai.md`). Without one the box says so plainly and
the search works as always.

```
features:
  search:
    ai:
      enabled: true
      model: claude-opus-5-5          # writes the answer
      gate_model: claude-haiku-5-5    # decides which sources and which words
      per_account_per_day: 100        # questions one account may ask a day
```

**What happens, in order.** (1) *Consent*: the first time, the page shows a notice (what is sent, to whom)
and an Agree button; nothing is sent before. The agreement is stored in `search.ai_consent`
(`account_id`, the consent tag, `agreed_at`); the tag is `search:` plus the sha256 of the notice text, and
every call to the AI service carries it (`X-Hearth-Consent`). A changed notice changes the tag, so everyone
is asked again; a person withdraws with the link at the foot of the page (the row is deleted). (2) *The cap*:
`per_account_per_day` questions a day per account (`search.ai_usage`); past it the page says so and the
normal search still runs. (3) *The gate* (`gate_model`): from the question alone, whether it is about the
person's things at all, which sources to search and up to three short keyword queries. (4) *The search*: the
live sources as above, as the signed-in account, with those queries -- nothing is indexed or copied for Ask.
(5) *The answer* (`model`): the question and the top results (up to 10 per source: source, title, date, a
short excerpt, numbered) go to the model, which returns a few plain sentences and the numbers of the results
it relied on.

**What is sent.** The question, and the titles, dates and excerpts of that account's own results -- never
another account's, never the links, never the account's address (the AI service gets an opaque key). The page
shows which words were searched for. **What is shown.** The model's words appear as plain text only (markup,
links and control characters are removed); its sources are numbers of results the server itself sent, so
anything else it names is dropped. A model cannot put a link on the page. **Budgets.** The per-account cap
here, and the AI service's own per-client daily budget (`docs/ai.md`); a refusal from either is a plain line
on the page. A question the gate finds off-topic costs one small call and sends no data of yours.

Mail is not part of Ask (it is not part of search); notes, files (names), calendar and contacts are.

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
