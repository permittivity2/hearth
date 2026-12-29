# ai -- the suite's one Anthropic client

`hearth enable ai` runs `hearth-ai.service`, a small Mojolicious daemon (user `hearth-ai`, group `hearth`)
that is **the one place in the suite that talks to Anthropic**. A feature that wants a model's answer
(search's Ask mode, the calendar's "propose from text") never holds an API key and never speaks to
Anthropic itself: it sends the Messages API request it would have sent to Anthropic to this daemon, with
the suite's token, and gets Anthropic's answer back, status and bytes untouched. The daemon adds the key,
holds each caller to a daily budget and writes one row per call to `ai.requests`. The key lives in one
file, the spend is visible in one table, and a caller needs no credential or retry logic of its own.

Everything is off by default: with no `fleet.ai` and the feature off, the features that could use a model
say plainly that the AI is not set up, and nothing is ever sent anywhere.

## Consent stays with the app

The service logs an assertion; it does not collect consent. Each app that sends something to a model
shows the person its own notice (the wording of what is sent, and to whom), stores the person's agreement
(search: `search.ai_consent`; the calendar: `calendar.ai_consent` and the arrival notice in its settings; the
contacts' Merge & fix: `contacts.ai_consent`, `docs/contacts.md` "Merge & fix" -- per account, every one) and names
the notice in `X-Hearth-Consent` -- the sha256 of its wording is the usual tag (`contacts:merge:<sha16>`,
`calendar:propose:<sha16>` ...). A request without a consent tag is refused with 400. The service never learns who
the person is: an app may add `X-Hearth-Account: <opaque key>` (a hash is enough) for per-account totals.
**No prompt and no answer is ever stored or logged here**: `ai.requests` is accounting only.

## Your AI approvals

Every use of the AI that sends something of a person's needs that person's agreement to its own notice first, and
each keeps its record where its feature always has. One list shows them all, for the account page and the phone
apps' Settings (`Hearth::AI::Consents`):

| use | what it covers | the record |
|---|---|---|
| `search` | Ask in the search box (`docs/search.md` "Ask mode") | `search.ai_consent` (the tag `search:<sha>`) |
| `calendar` | Propose from text, Find out more, Ask with the events (`docs/calendar.md`) | `calendar.ai_consent` |
| `calendar-auto` | events proposed from incoming mail as it arrives | `calendar.account_settings.auto_consent` |
| `contacts` | Merge & fix's AI tier and the merged card (`docs/contacts.md`) | `contacts.ai_consent` |

Each item says `name` and `what` in plain words, carries the full `notice` and its `sha`, and whether the person
`agreed` (to today's words: a notice changed since reads `stale` and is asked again), when (`agreed_at`) and whether
it is `available` here (an AI service in the suite -- the ai feature, `fleet.ai`, or a node of the fleet overview --
and the feature's table). Agreeing takes the sha of the words read; anything else is refused, so a stale page or app
never agrees to words it did not show. Agreeing to `calendar-auto` turns the calendar's mail links on too, as the
calendar's settings page does; withdrawing it leaves the links as they are. Withdrawing stops all further sending for
that use; what was sent is not recalled.

- **The API**: `GET /api/v1/ai/consents` (ai-consents), `POST /api/v1/ai/consents/<use> {sha}` (ai-consent-agree),
  `DELETE /api/v1/ai/consents/<use>` (ai-consent-withdraw) -- `docs/api.md`, "AI approvals". The contacts' own three
  (contacts-ai-consent | agree | withdraw) keep working on the same record.
- **The account page**: `account.<base_domain>/account/ai`, "AI approvals" in its bar: one panel per use with the
  notice behind "Read the notice", Agree (it posts the sha) or Withdraw (`docs/login.md`).
- **hearth-cli**: `hearth-cli ai consents`; `hearth-cli ai consent <use> [--agree|--withdraw]` prints the notice and
  asks before agreeing.

Every change is audited (`ai.agreed`, `ai.withdrawn`, with `via`).

## The contract

The daemon listens on the node's **fleet address** (`features.ai.address`, else the `fleet.nodes` entry that is
this node's, as the fleet listener's), **port 8475, HTTPS with the node certificate** (the certificates
feature issues it; `hearth enable certificates`; the daemon's private-key access comes through systemd's
`LoadCredential`, so it runs as an ordinary user). The firewall opens 8475 to `features.firewall.trusted_nets`
only (none set: no hole, and a doctor note on the node). It has no nginx site and no public name.

| route | what |
|---|---|
| `POST /v1/messages` | the Messages API request, **body forwarded byte for byte**; the answer comes back with Anthropic's status and body |
| `GET /v1/usage[?days=N]` | `{ days, budget, today: [...per client], totals: [...per client over N days], rows: [...per client per day] }` (default 30 days) |
| `GET /v1/ping` | `{ ok: true, client }` -- proves the token and the route |
| `GET /healthz` | unsigned: `{ ok, hearthd, node, db }` (503 when the database is away) |

Every route but `/healthz` needs `Authorization: Bearer <ai.token>`. Headers of `POST /v1/messages`:

| header | |
|---|---|
| `X-Hearth-Client` | who is calling (`search`, `calendar`, ...): `[A-Za-z0-9._-]{1,40}`, required -- the budget and the usage table are per client |
| `X-Hearth-Consent` | the consent tag, `[A-Za-z0-9._:-]{1,120}`, required (400 without) |
| `X-Hearth-Account` | optional opaque key, `[A-Za-z0-9._@+-]{1,200}`; anything else is dropped |

The daemon adds `x-api-key` (the suite secret), `anthropic-version: 2026-10-21` and
`anthropic-beta: server-side-fallback-2026-07-01` (pinned in `Hearth::AI::App`), and forwards to
`https://api.anthropic.com/v1/messages` (`features.ai.upstream` overrides it, for tests). The request must be
a JSON object with `model` and a `messages` array. A request that streams (`"stream": true`) works but is
answered when Anthropic has finished. Status codes of its own: 400 (a header or the body), 401 (the token),
429 (the budget: `{error}`), 502 (Anthropic could not be reached: `{error, kind: "transport"}`), 503 (no key
yet, or no token yet). Timeouts towards Anthropic: inactivity 180 s, whole request 180 s -- a
non-streaming answer that thinks for a minute sends nothing meanwhile (`features.ai.timeout`).

**Why byte for byte:** Anthropic's prompt caching is a match on the request's byte prefix. Re-encoding the
caller's JSON here would reorder keys per process and silently turn every request into a cache write. The
body is decoded only to read the model and the tools for the accounting row.

## Budgets

Per client per day (since midnight, database time): `features.ai.budget.requests` (default 2000) and
`features.ai.budget.web_searches` (default 200). Every call counts against the first, a refused one too; a
request that carries a `web_search*` tool is also held to the second, which counts the searches Anthropic
reports having run (`usage.server_tool_use.web_search_requests`) -- billed apart from tokens. A refusal is
`429 {error}` **and** an accounting row (`status` 429, `error` "daily budget" or "daily search budget"). The
budget is read from the table on every call; a database blip is logged and the budget not enforced for that
call (an answer the caller can still degrade without is worth more than a strict count).

## The accounting table

`ai.requests` (schema `ai`, migrations `001_requests` and `002_web_searches`): `id`, `created_at`, `client`,
`consent`, `account`, `model` (asked for), `model_used` (what answered), `status` (Anthropic's HTTP status;
0 = never reached; 429 = our own budget or Anthropic's), `error`, `latency_ms`, `input_tokens`,
`output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `max_tokens`, `web_searches`. `hearth ai usage`
and `GET /v1/usage` summarise it. Cache reads against cache writes tell whether the byte-for-byte rule is
doing its job.

## The two secrets

Suite secrets, files under `/etc/hearth/secrets/` (`0640 root:hearth`), carried to the other nodes by
`hearth export | hearth import` like the login secret:

* `ai.anthropic.key` -- the API key. `hearth ai key` reads it **from stdin** (a hidden prompt on a terminal, a
  line from a pipe) -- never an argument, never printed. The daemon reads it again when the file changes: no
  restart. Only a node that runs the feature needs it.
* `ai.token` -- what callers present. Made on the first apply of the feature; `hearth ai token` says it is
  set and prints it only with `--show`, for a client outside Hearth. A node that only calls the service
  (`fleet.ai`) needs this file, readable by group `hearth` (`hearth import` sets that).

## Callers: fleet.ai and Hearth::AI::Client

```
fleet:
  ai: [203.0.113.9, 203.0.113.10]     # the nodes that run the service, in the order they are tried
```

A node that runs the feature uses itself first. `Hearth::AI::Client` is what other features call:

```perl
my $ai = Hearth::AI::Client->new(cfg => $cfg);                 # Hearth::Config->load
return unless $ai->configured;                                 # a token and a node to ask
my $r = $ai->messages(\%request, client => 'search', consent => $tag, account => $opaque);
# { status, json, body, headers }; dies with one line when no node answered; a 4xx/429 is a result
$ai->messages_p(\%request, client => ...)->then(sub ($r) { ... });   # the promise form, for a runner that must not block
```

The request hash is encoded **once**, here, with canonical JSON (keys sorted), so the same request is the same
bytes from every process and the cache matches. A node answering 502/503 is skipped for the next one; any
other answer (a 429 budget, a 400) comes back as it is. TLS: the chain is verified against the Hearth CA
when there is one here and the system store, and the certificate must carry a name under `.<base_domain>`
(a node is addressed by IP).

## The verbs

```
hearth ai status                        listening on <fleet address>:8475, upstream reachable (a TCP connect), key set, today's counts
hearth ai usage [--days N] [--json]     per client per day: requests, ok, refused, tokens, cache reads and writes, searches, latency
hearth ai key                           set the API key from stdin
hearth ai token [--show]                is the token set; --show prints it
hearth ai ping                          ask the service from here through fleet.ai (works on a node that only calls it)
```

## Configuration

```
features:
  ai:
    enabled: true
    address: 203.0.113.9       # where to listen (default: the fleet address)
    port: 8475
    upstream: https://api.anthropic.com/v1/messages
    budget: { requests: 2000, web_searches: 200 }
    timeout: 180               # seconds towards Anthropic (inactivity and whole request)
    max_body_mb: 4
```

## The doctor

A problem: no API key, no token, no node certificate, the daemon not answering or its database away, a
number that is not a number. A note: the budget refused requests today (`hearth ai usage`), no
`trusted_nets` in the firewall feature (nobody can reach the port), and on any node with neither the feature
nor `fleet.ai`: "no AI service" -- the features that use a model stay off there.

Tests: `t/55-ai.t` (an in-process fake upstream).
