# Billing

The paid services' foundation: a realm sells add-ons (100 GB more mail, 100 GB more drive, an offsite copy) through
**Stripe**. Stripe keeps the money -- the card, the charge, the retries, the invoice and its PDF. Hearth keeps the
meaning -- the catalog, which account is which Stripe customer, what each has bought, what that gives (an
*entitlement*). People pay on Stripe's own pages, so Hearth never touches a card number, and **nothing in Hearth can
charge anyone**: a purchase is a link the person opens and confirms in a browser.

This release is stages S1 and S2 of the plan: the catalog and its sync, the mode guard, the secrets, Checkout links,
the webhook, the mirror of subscriptions and invoices, the entitlements, the nightly reconcile, the API's abilities.
**The entitlements are recorded and change nothing yet**: no limit grows, no standing moves. Their effects (a bigger
mailbox, the offsite copy), the account page's *Plan and billing*, the customer portal, the dunning ladder and the
meter are the next stages.

Off by default. `sudo hearth enable billing` on the nodes that run the `api` feature (the webhook and the abilities
answer there); it needs `identity` and the realm's database. When it is off nothing runs: no timer, no call to Stripe,
the abilities answer that billing is not enabled.

## Configuration

```yaml
features:
  billing:
    enabled: true
    mode: test                 # test (the default) or live -- must be the key's own mode
    allow_live: false          # live mode is refused unless this is true
    app: hearth                # metadata[app] on every Stripe object Hearth makes
    max_blocks: 50             # the most 100 GB blocks one Checkout may buy
    reconcile_hours: 24        # how often the reconcile runs (hearth-billing.timer)
    webhook_url: https://...   # default https://api.<realm>/billing/stripe/webhook
    catalog: [...]             # replaces the default catalog (below)
    stripe_version: ...        # pin Stripe's API version (default: the account's own)
```

`app` tags Stripe's objects so a person reading the Stripe dashboard knows whose they are; set it to the product's
name (`app: examplemail` on a realm sold under that name). Every customer, Checkout session and subscription also
carries `metadata[realm]` (the realm's base domain) and `metadata[account_id]`.

## Secrets

Two realm secrets under `/etc/hearth/secrets/`, mode 0640 root:hearth (the API daemon, user `hearth-api` in group
`hearth`, reads them to make a Checkout and to check a webhook). They are written from standard input only, never on a
command line, never printed -- `status` shows a key as its kind (`rk_test_...`) and nothing more -- and `hearth export |
hearth import` carries them to the realm's other billing nodes.

**A pool of billing nodes.** Billing answers in the API daemon, so each member runs `api` and `billing` (`sudo hearth
enable api billing`; the enable restarts a running API daemon so it answers billing at once). The timer's work is one
node at a time by the database lock; any member takes a webhook. An API node of the realm WITHOUT billing hands the
billing calls and the webhook to a member (`docs/api.md`, "Billing"), sticky per client. At the edges,
`features.api.balance: hash` on the API nodes keeps one client on one API node.

| file | what | how |
|---|---|---|
| `stripe.key` | a Stripe **restricted key** (`rk_test_...` / `rk_live_...`) | `sudo hearth billing key < <file>` |
| `stripe-webhook.secret` | the endpoint's signing secret (`whsec_...`) | `sudo hearth billing webhook register` writes it; `sudo hearth billing webhook secret < <file>` for one made in the dashboard |

The restricted key needs (Dashboard > Developers > API keys): **write** on Products, Prices, Customers, Checkout
Sessions, Webhook Endpoints; **read** on Subscriptions, Invoices, Events, Charges. A call the key may not make fails
with the words "the Stripe key may not <METHOD> <path> -- give the restricted key that permission".

## The two guards

**The mode guard.** The realm's `mode` must be the key's: a `rk_test_`/`sk_test_` key for `test`, `rk_live_`/`sk_live_`
for `live`. A mismatch refuses every call before anything leaves the node, and `hearth billing key` will not even
store a key of the other mode. `live` is refused outright unless `allow_live: true`. The database remembers the mode
of the first call (`billing.settings.mode`): a node configured the other way is refused too, so a test realm's records
never mix with live ones. A webhook event of the other mode (`livemode`) is refused (400).

**The money guard.** The Stripe client (`Hearth::Billing::Stripe`) makes only the writes it lists: products and prices
(the catalog), customers, Checkout sessions and the webhook endpoint. A charge, a payment intent, an invoice, a
subscription made without the person, a refund -- any other POST dies in the client, whoever asks: a verb, the API, an
app's token or an AI client through MCP. `billing-checkout` answers a link; the purchase happens only when the person
confirms on Stripe's page. Nothing is granted on the way back from that page: only Stripe's webhook grants.

## The catalog

The products and prices live in Hearth, as code: the default (`Hearth::Billing::Catalog`) or `features.billing.catalog`
in the same shape. Amounts are integer cents; the yearly price comes first.

| product | kind | prices (lookup key) |
|---|---|---|
| `storage-mail` -- Extra mail storage, 100 GB | storage_mail | `storage-mail-100gb-year-v1` $20/year, `storage-mail-100gb-month-v1` $2/month |
| `storage-drive` -- Extra drive storage, 100 GB | storage_drive | `storage-drive-100gb-year-v1` $20/year, `storage-drive-100gb-month-v1` $2/month |
| `offsite-backup` -- Offsite backup, 100 GB | offsite_backup | `offsite-100gb-year-v1` $50/year, `offsite-100gb-month-v1` $5/month |

`sudo hearth billing catalog sync` writes the catalog into `billing.products` and `billing.prices`, then makes or
finds each product in Stripe (by its marks, `metadata[app]` and `metadata[hearth_key]`) and each price **by its lookup
key**, and writes the Stripe ids back. Run again, it writes nothing. `--dry-run` only reads Stripe. Going live is the
same sync with the live key: every product and price appears in live mode under the same lookup keys.

A price never changes in Stripe. A new amount is a **new lookup key** (`-v2`); retire the old one (`retired: true` or
`ends_at: 2027-06-01` on it) and the sync archives it. A Stripe price under a catalog lookup key whose amount, currency
or interval differs from the catalog's is refused with that sentence, never papered over. The sync touches only what
carries the catalog's marks: a product made by hand in the dashboard is left exactly as it is.

The catalog is the Stripe account's, not one realm's: two test realms on one Stripe test account (a sandbox and
a staging realm, say) find and share the same products and prices. Customers and subscriptions are each realm's own.

`hearth billing catalog show` prints every price with its lookup key, whether it is on sale and its Stripe id.

## Buying: Checkout

`billing-checkout` (the API; `hearth-cli billing buy <product> [--blocks N] [--monthly]`) or, for an operator, `sudo
hearth billing checkout <email> <product> [--blocks N] [--monthly]`:

1. the yearly price of the product unless monthly (it must be on sale and in Stripe: else "catalog sync");
2. the account's Stripe customer, made the first time (its address, its name, the realm's tags; one per account and
   mode, `billing.customers`);
3. a row in `billing.checkouts`, whose id is the call's `Idempotency-Key` (a retried call never makes a second session);
4. a Checkout Session in `subscription` mode (`payment` for a one-off price): the price and the quantity (blocks), the
   billing address required (the future tax line), back to `https://account.<realm>/billing`;
5. the answer: the session's `url` and id, the price in words. The person pays there with a card or Cash App Pay (the
   payment methods are the Stripe account's settings).

## The webhook

`POST https://api.<realm>/billing/stripe/webhook`, a route of the API daemon with no bearer token (Stripe cannot carry
one):

- **the signature**: `Stripe-Signature: t=<epoch>,v1=<hex>`, HMAC-SHA256 of `<t>.<the raw body>` with the signing
  secret, checked on the **raw body** exactly as it arrived (never decoded and re-encoded first), compared in constant
  time, refused when `t` is more than 300 s from now. Any one of several `v1` passes (a secret being rolled). A
  refusal answers 400 and counts in `hearth_billing_webhook_refused_total{app="api"}`;
- **stored once**: the event's id is the primary key of `billing.stripe_events`; a repeat finds the row and answers 200
  `{"duplicate": true}` at once;
- **processed by fetching fresh**: the event's own copy of the object is never trusted (events arrive out of order):
  the subscription, invoice or Checkout session it names is fetched from Stripe now and mirrored as Stripe says it is,
  one subscription at a time under a database lock. An older event processed after a newer one therefore changes
  nothing;
- **always 200 once stored**: a failure while processing is recorded on the row (`error`) and retried by the timer
  every 10 minutes, ten times; then the doctor names it (`hearth billing events --errors`, `events replay <id>`);
- **other realms' objects are left alone**: Stripe sends every event of the account to every endpoint, so an object
  whose customer is not one of this realm's (and whose tags do not name this realm) is recorded as "not this realm's"
  and nothing is mirrored.

| event | what Hearth does |
|---|---|
| `checkout.session.completed`, `.expired` | the checkout row's state; the customer's billing address; the subscription and the first invoice mirrored |
| `customer.subscription.created`, `.updated`, `.deleted`, `.paused`, `.resumed` | the subscription, its lines and its entitlements mirrored |
| `invoice.*` (created, finalized, paid, payment_failed, payment_action_required, updated, voided, marked_uncollectible) | the invoice, its lines, the payment attempt; its subscription mirrored again |
| `charge.refunded`, `charge.dispute.created` | recorded (the mirror follows through the invoice; the dispute path is a later stage) |

**Entitlements** follow the subscription's status: `active`/`trialing` -> active, `past_due` -> grace, `unpaid`/`paused`
-> paused, `canceled`/`incomplete_expired` -> ended; an `incomplete` subscription (its first invoice not paid) gives
none. One entitlement per subscription line: kind from the product, quantity = the line's quantity (100 GB blocks). A
line taken off ends its entitlement; nothing is deleted (`billing.entitlements` is the record).

`sudo hearth billing webhook register` makes the endpoint at Stripe for the realm's address with exactly these events
and writes its signing secret straight into `stripe-webhook.secret` (Stripe shows a secret only when the endpoint is
made). In live mode it asks for `--confirm <the url>`. `hearth billing webhook status` checks it.

## The reconcile

`sudo hearth billing reconcile` (and `hearth-billing.timer`, which runs `hearth billing run` every 10 minutes: the
waiting events, and the reconcile once `reconcile_hours` have passed; one node of the realm at a time by a database
lock):

1. Stripe's events since the newest one seen (two days back the first time), of the types above, stored once and
   processed -- a webhook missed or refused heals here;
2. every customer of the realm's mode: its subscriptions (all statuses) and its last 24 invoices mirrored;
3. the webhook endpoint checked (there, enabled, sending every event above), recorded for the doctor.

## Verbs

```
hearth billing status [--offline]            the mode, the key's kind, Stripe's account, the catalog, customers, events, the endpoint, the reconcile
hearth billing key                            the Stripe key from standard input
hearth billing catalog show|sync [--dry-run]
hearth billing checkout <email> <product> [--blocks N] [--monthly]   a link, nothing charged
hearth billing customers [--q <text>]
hearth billing events [--errors] [--pending] [--limit N] | process | replay <event_id>
hearth billing reconcile
hearth billing webhook status|register [--url <url>] [--confirm <url>]|secret
hearth billing run                            the timer's run
```

The read verbs (`status`, `catalog show`, `customers`, `events`, `webhook status`) are MCP read tools of `hearth mcp`.

## The doctor

With billing on: no key (a note; a problem once there are customers), a key of the other mode or live without
`allow_live` (a problem), the database's recorded mode differing from the node's (a problem), no webhook signing
secret or an endpoint missing or disabled at Stripe (notes), the reconcile older than one and a half times
`reconcile_hours` (a note) or three times (a problem), events failing (a note) or given up after ten tries (a
problem), billing on a node without the api feature (a note: webhooks arrive at the API daemon).

## The API (API: in)

`billing` (the account's subscriptions, entitlements and the prices on sale), `invoices`, `billing-checkout` (a link),
and the administrator's `billing-customers`. `docs/api.md` "Billing"; hearth-cli `billing show|invoices|buy`, `admin
billing customers`. Every one is an MCP tool of `api.<realm>/mcp` like any ability; `billing-checkout` answers a link
there too, so an AI client can never spend money.

## The schema

`billing` 001-005: `settings` (one row: the mode recorded, the endpoint's last check, the reconcile's time and the newest
event seen), `products`, `prices` (lookup key, cents, interval, starts/ends), `customers` (kept after the account is
deleted: `account_id` goes NULL), `subscriptions`, `subscription_items`, `checkouts`, `entitlements`, `invoices`,
`invoice_lines`, `payments`, `balance_events`, `tax_rules`, `usage_daily`, `stripe_events`, `dunning`. The last few are
made now and written by later stages.

## Tests

`t/94-billing.t` and `t/95-billing-api.t`, against a Stripe double (`t/lib/FakeStripe.pm`, an in-process Mojolicious
app answering Stripe's shapes; no network): signatures (good, bad, stale, a re-encoded body), the same event twice,
events out of order, another realm's objects, the catalog sync, the mode guard, the money guard, Checkout, the
reconcile healing a missed webhook, the endpoint's registration, the verbs, the doctor and the abilities.

## Going live (later; the owner's word)

Billing stays off on a production realm until the business side is done (terms, tax, the Stripe account's
onboarding). Then: a live restricted key with the permissions above, `mode: live` and `allow_live: true`, `sudo hearth
billing key < <file>`, `sudo hearth billing catalog sync`, `sudo hearth billing webhook register --confirm
https://api.<realm>/billing/stripe/webhook`, one real purchase refunded from the dashboard.
