# invites -- invites, the account's standing, and the score

An account invites people from outside the realm; what the people it invited do -- and the people they invited, and
so on down -- moves its **score**; an administrator can **limit** or **ban** an account, and the score below 0 limits
one by itself. It is all part of the identity and login features: there is nothing to enable. The tables are schema
identity 015 (`schema/identity/015_invites_and_standing.sql`), 016 (`016_invite_quota.sql`, an account's own
number) and 018 (`018_invite_window.sql`, the rolling window: an account's own window and the realm's numbers), the code `Hearth::Identity::Invites` (the rules),
`Hearth::Identity::Credit` (the arithmetic) and `Hearth::Identity::Standing` (the store, the mails, the daily job).

## The invite box

Every page someone is signed in to -- the login's account and admin pages, notes, drive, the calendar's web view,
contacts, search, the API's reference -- carries a box at the top: a text box and an **Invite** button. Its words say
**"You have 5 invites left"** (**"Invites: unlimited"** for an account an administrator made unlimited). While the account may not invite, the box is frozen (the box and the button disabled)
and says why in a few words: **"Invites open in 12 days"** (an account invites from its 14th day), **"Next invite in
3 days"** (it sent all its window allows: the oldest of them leaves the window then), "No invites left", "Invites are
paused" (the account is limited or banned); hovering shows the whole sentence. The box is in the skin's
`header.html.ep` (`docs/theme.md`); an app gets it from `Hearth::Theme::install`'s `invite` callback, which asks the
realm's database once per page (`Hearth::Identity::Standing::invite_bar`). Webmail (Roundcube's own skin) has none.

The box posts to `login.<base_domain>/invites/send` from whatever site it is on: the skin's script sends it in the
background (the login answers that site's origin with CORS, the realm's cookie goes along) and shows the answer as a
toast, the count going down; without a script the form posts the plain way and the login answers a small page with the
words and a link back. On a phone the box takes a row of its own under the bar.

The person invited gets a mail from the realm (`features.login.mail_from`): who invited them, a link
`login.<base_domain>/invite/<token>` that works once, for `features.login.invites.days` (14) days, and that if they do
not know the sender nothing happens. The link's page asks for a name -- the address is `<name>@<base_domain>`, 2 to 32
letters, digits or hyphens -- an optional display name and a password; the account is made (the user role), its
**recovery address is the invited address** (confirmed: the link came there), it is **invited by** the sender (the
invite tree, `identity.accounts.invited_by`), it is signed in and lands on its account page.

## The rules of an invite

- **At most five invites in any 30 days** -- a rolling window, not a total (see "How many" below), plus what the score
  earns (the perks below). An invite counts from the day it was sent; one that runs out unused or is withdrawn gives
  its place back.
- **Not in the first 14 days** of an account (`features.login.invites.wait_days`), **not while it is limited or banned,
  and not for 14 days after** a limit or a ban is lifted (`invite_block_days`, below).
- **One invite per person, realm-wide**: an address similar to one with an invite out or accepted is refused. Similar
  means the same **key**: lowercase, the `+tag` dropped, and for gmail.com and googlemail.com the dots dropped too and
  googlemail read as gmail -- `jeff20170316@gmail.com`, `Jeff.2017.0316+news@googlemail.com` and
  `jeff20170316+anything@gmail.com` are one person (`Hearth::Identity::Invites::canonical`; another provider is a line
  in its table).
- **Never to the realm itself**: not to an address at the base domain or under it (an account's own domain), nor at a
  domain the realm manages -- its mail domains (`features.mail.domains`), the DNS zones of the config
  (`features.dns.zones`), and every zone the realm's DNS serves (read from the database: a realm that serves
  `other.example` for someone refuses invites to it, whichever node the page runs on).
- **Not to the inviter**: neither its own address nor its recovery address, in any similar spelling.
- **Reserved names**, on every realm: no account may be `whathappened`, `postmaster`, `abuse`, `admin`,
  `administrator`, `root`, `hostmaster`, `webmaster`, `security`, `noreply`, `no-reply` or `mailer-daemon` at a domain
  of the realm -- not through an invite, nor `hearth account add|invite`, the admin page or the API (accounts that
  exist are left alone). **`whathappened@<base_domain>`** is every administrator's: the mail feature delivers it to
  each account with the admin role -- and so are the role addresses at the base domain that mail and DNS expect
  (`postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `admin`, `administrator`, `root`): the monitor's and
  Let's Encrypt's default address (hostmaster) and DMARC's reports (postmaster) reach the administrators. An account or
  an alias row that holds one of these addresses already keeps it. `noreply`, `no-reply` and `mailer-daemon` reach
  nobody.

## How many: a rolling window

An account may send at most **N invites within any trailing D days** -- by default **5 in 30 days**. `used` is the
invites it sent in the last D days that are out or accepted (an invite counts from the day it was sent; one that ran
out unused or was withdrawn gives its place back, as it always did), `left` is N minus that. When none is left the
reason says when the next frees up -- "You have no invites left. Next invite in 3 days." (the day the oldest of them
leaves the window) -- and the header box "Next invite in 3 days". N is the realm's number plus what the score earns.

**The realm's numbers** come from the database first (`identity.invite_settings`, identity 018) and then the config
(`features.login.invites.quota` and `window_days`, 5 and 30 by default). An administrator sets them on the admin
page's **Limits** (`login.<base_domain>/admin/limits`, "How many invites people may send": an empty box = the
config's; the Invite page links there), with `sudo hearth account invite-settings --limit N --days D` (`--default`: the config's again; without
options it prints them), or the API's `set-invite-settings` (read with `invite-settings`). N is 1 to 100000 and D 1 to
3650 (to stop invites altogether: `features.login.invites.enabled: false`). Each change is audited
(`invite.settings`). An account's own numbers stay as they are.

## An account's own numbers

An administrator may set, for one account, its own **count per window** and its own **window**, each in place of the
realm's: on the admin page's account view (`login.<base_domain>/admin/accounts/show?email=...`, the **Invites** block
under Standing: two boxes, each empty = the realm's), with `sudo hearth account invites <email> --set N [--days D]`
(`--days D` alone changes the window only; `--default` both back), or the API's `set-invite-allowance`
(`{"left": N}`, `{"days": D}`, either or both, or `{"default": true}`).

- **N** lets the account send N invites in any D days (`identity.accounts.invite_quota`; since identity 018 it is the
  count per window -- before it, the number was a total that the admin page set as "left from now": the migration
  rewrites no row, so an account's old total is read as its count per window, which never gives it fewer invites
  left today than it had).
- **0 is unlimited** (stored as -1): the account never runs out. The header box says "Invites: unlimited"; the
  API's `left` still answers a number (999) with `unlimited: true` beside it, for clients that read only `left`.
- **D** is the account's own window in days, 1 to 3650 (`identity.accounts.invite_window_days`); 0 or empty = the
  realm's.
- **Back to the default** (`--default`, `{"default": true}`, the block's button) clears both (NULL): the realm's
  numbers plus what the score earns, as for every account.
- The other rules still hold: a new account waits its 14 days (an administrator never waits), a limited or banned
  account may not invite, and every address is checked as ever.
- Every change is a row of the audit log (`invite.allowance`: from, to, the window, by whom, by which door); the
  account is not mailed.

The block says, in words: the invites used in the window (out or accepted); what is left (or "unlimited") per how
many days, when the next frees up, and whether by the realm's numbers or numbers an administrator set; what the realm
gives by default (its number, plus the extra invites for the account's score, with a link to change it for everyone);
the 14-day wait (days to go, over, or "none: an administrator never waits"); and whether it may invite now, or why
not. Then the two boxes (invites, 0 = unlimited; days) with **Set**, and **Back to the default** once a number is set.
The account's own page says "You have 3 of 5 left: you may send 5 in any 30 days" with its own numbers when it has
them.

## Standing: good, limited, banned

Standing is apart from the account's status. The status says whether the account may sign in at all: the admin
page's **Suspend** stays the emergency lock (no sign-in, no mail; `docs/identity.md`), and Archive with it. Standing
says how far the account is trusted:

| | good | limited | banned |
|---|---|---|---|
| mail in | yes | yes | refused at RCPT (its address, every address at its own domain, its aliases) |
| mail out | yes, **no limit** | at most N **recipients** a day, counted at RCPT (N: the account's own number, else the realm's, 20 by default; see "Mail out while limited") | nothing (its sign-in to IMAP and SMTP is refused); its words go to whathappened from its page |
| share links (drive, notes) | open | paused: the link answers "This link is paused" (403) | paused |
| invites | yes | no, and not for 14 days after | no, and not for 14 days after |
| sign-in | as ever | as ever; the account page says it is limited and why | to one page, `login.<base_domain>/standing`: why, since when, what it means, a box to write to the administrators (three a day; the answer goes to its recovery address). Every app, `/whoami`, `/auth`, OAuth and the API turn it away; the API says so in a sentence (403, `how` naming the page) |

An administrator sets it on the admin page's account view (**Standing**: Limit, Ban, Reinstate, each with a reason,
and "for abuse" ticked by default), with `hearth account limit|ban|reinstate <email> --reason <words>`, or the API's
`set-standing`. Every change is a row in `identity.standing_events` (when, by whom, from what to what, why, for abuse
or not): the admin page lists them and counts the limits, bans and reinstatements, and `hearth account standing
<email>` prints the same. The account is told by mail (a banned account at its recovery address -- its mailbox refuses
mail).

## Mail out while limited

**An account in good standing has no limit on mail out.** That is a rule of Hearth, not a default to tune: Postfix
asks `identity.send_check` at RCPT and the function answers DUNNO for a good account before anything is counted, and
Hearth's Postfix carries no sending rate limit at all (only AUTH attempts are throttled). `t/82-send-limit.t` fails if a
good account is ever counted or refused. The clamp applies only while an account is **limited**; a banned account
sends nothing (but to whathappened).

A limited account may send to at most **N recipients a day** (identity 020), counted per recipient when the mail is
handed in. N is, in this order:

1. **the account's own number** (`identity.accounts.send_limit`): set on the admin page's account view (the block
   **Mail out per day while limited**: a number box, empty = the realm's; a tick box **No limit even while limited**;
   **Back to the realm's number**), with `sudo hearth account send-limit <email> --set N | --unlimited | --default`, or
   the API's `set-send-limit` (`{"per_day": N}`, `{"unlimited": true}`, `{"default": true}`). With **no limit even
   while limited** (stored as -1) the clamp never applies to that account: it is not counted at all;
2. **the realm's number** (`identity.settings`, name `limited_daily_sends`): the admin page's **Limits**
   (`login.<base_domain>/admin/limits`, "Recipients a day for a limited account": the field, Save, Back to the
   default), `sudo hearth account send-settings --limit N | --default`, or the API's `set-send-limit-settings`
   (`{"per_day": N}` or `{"default": true}`; read with `send-limit-settings`);
3. **the rules' number**, `limited_daily_sends` in `identity.scs_rules` (20) -- the default the page goes back to.

N is 0 to 100000. **0 means a limited account sends nothing out**: the first recipient is refused ("This account is
limited: no mail goes out from it while the limit lasts"); mail to whathappened@<base_domain> still goes, the
submission lets it through before it asks. A change applies to the next recipient. Every change is audited: the
realm's number as `settings.changed` (from, to, by whom), an account's own as `send.limit` on the account; the account
is not mailed. The account's own pages and mails (the limit notice, `/standing`, the score's bands, the API's
`standing`: `rules.limited_daily_sends` and `sends`) say the number that holds for it.

## The score

Every account has a score, derived from an append-only log (`identity.scs_events`) and a table of constants
(`identity.scs_rules`) -- never stored, so changing a constant is a replay. The defaults:

- It **starts at 0**. Each **day in good standing** adds `day_step` (0.25) times the days in a row, up to `streak_cap`
  (20): day 1 adds 0.25, day 2 0.5, day 20 and after 5 a day. Twenty good days make 52.5 points, thirty 102.5.
- It **goes down only when an account in its invite tree is limited or banned for abuse**: someone it invited
  (depth 1) limited costs it `limit_penalty` (100), each level further down half as much (50, 25, 12.5), never under
  `limit_floor` (10); a ban costs `ban_penalty` (500) halved per level, never under `ban_floor` (30). A ban after a limit
  costs the difference. A limit or ban not for abuse costs nobody anything.
- **At most `loss_cap` (300) in `loss_cap_days` (90 days)**: one bad tree cannot ruin an honest account. A penalty past
  the cap is written as 0 points, and says so.
- **Penalties heal**: each fades to nothing over `heal_days` (180 days).
- **A reinstatement gives the points back**, at once, to every account above (with a mail).
- **Below 0 the account is limited** -- by the score, never banned by it. An administrator is asked to review (a mail
  to whathappened, once) an account at `review_score` (-100) or under, or below 0 for `review_days` (30). An account
  limited by its score alone is in good standing again by itself once its score is back at 0 (healed, or given back);
  an administrator's reinstatement holds for `reinstate_grace_days` (30) even below 0.

Every drop sends the account a mail: how much, from what to what, that the points heal and come back on a
reinstatement, and what happens below 0. It never names anyone: "someone you invited" (depth 1) or "someone in your
invite tree". The account page's **Standing** block shows the score, every change (the good days of the last week one
by one, older ones summed into the score), and what each band of score unlocks; **Invites** lists every invite sent
with its state (sent, joined as ..., ran out, withdrawn) and *Withdraw* for one that is out.

**Perks by score** are a ladder in `identity.perks`: `extra_invites` on top of the quota (100 points: 2 more, 250: 5
more), and two perks written down for later and wired to nothing yet (`storage_gb`, `arrears` -- billing at the end
of the month).

## The daily job

`hearth-identity-standing.timer` runs `hearth account credit run` once a day (00:20 and up to half an hour later) on
every identity node; the first to take the database's lock does the day and the others find it done -- a good day is
one row per account per day, so a second run adds nothing. It counts the good days (catching up seven days a node
missed), marks invites past their time expired, limits accounts below 0, reinstates the ones limited by the score
that healed, and asks for the reviews.

## Verbs

```
sudo hearth account invites [<email>]                      the invites (one account's, or everyone's) and whether it may invite
sudo hearth account invites send <email> <address> [--link]   invite as the account, under the same rules; --link prints the link
sudo hearth account invites revoke <email> <invite_id>     withdraw one
sudo hearth account invites <email> --set N [--days D] | --days D | --default
                                                           its own numbers: N in any D days (N 0 = unlimited, D 0 = the realm's), or both the realm's again
sudo hearth account invite-settings [--limit N] [--days D] | --default
                                                           the realm's numbers (5 in 30 by default), or set them for every account (audited)
sudo hearth account send-settings [--limit N | --default]   recipients a day for a LIMITED account (20 by default; 0 = nothing goes out); good standing has no limit
sudo hearth account send-limit <email> [--set N | --unlimited | --default]
                                                           the account's own number while limited, no limit even while limited, or the realm's again (audited)
sudo hearth account standing <email>                       standing, score, history, the tree, the changes (--json)
sudo hearth account limit <email> --reason <words> [--not-abuse]
sudo hearth account ban <email> --reason <words> [--not-abuse]
sudo hearth account reinstate <email> --reason <words>
sudo hearth account credit run [--day YYYY-MM-DD]          the daily job, by hand
sudo hearth account credit rules [<name> <value>]          the constants, or set one (audited)
```

## The API

`invites` (GET /invites), `invite-send` (POST /invites), `invite-revoke` (DELETE /invites/{id}), `invite-accept` (POST
/invites/accept, for anyone: the link's token, a name, a password), `standing` (GET /account/standing), and the
administrator's `set-standing` (POST /admin/accounts/{id}/standing), `standing-history` (GET
/admin/accounts/{id}/standing), `set-invite-allowance` (POST /admin/accounts/{id}/invites: `{"left": N}` invites per
window, 0 = unlimited; `{"days": D}` its own window, 0 = the realm's; or `{"default": true}`; audited),
`invite-settings` (GET /admin/invite-settings: the realm's `limit`, `window_days`, `wait_days`, `link_days`, whether an
administrator set them, the config's) and `set-invite-settings` (PUT /admin/invite-settings: `{"limit": N, "days":
D}`, null = the config's). `invites`, `invite-send` and `standing` always answer `left` as a number (999 for an
unlimited account) with `unlimited` beside it; `invites` and `standing` add `custom` (an administrator set the number)
and `default_quota` (what the realm gives), and since identity 018, added beside them so the phone apps built on them
keep working: `limit` (N, null when unlimited), `window_days`, `custom_window`, `default_window_days`,
`next_free_in_days` and `next_free_at` (null unless none is left). hearth-cli: `invites list|send|revoke`,
`invitation join`, `account standing`, `admin accounts standing|history|invites` (`hearth-cli admin accounts invites
<id> 3 --days 30`, `... 0` for unlimited, `... --default`), `admin invites show|set` (`--limit 5 --days 30`).

Mail out while limited (identity 020): `send-limit-settings` (GET /admin/send-limit: `per_day`, `default`, `min`, `max`,
`custom`, `updated_at`, `updated_by`, `editable`), `set-send-limit-settings` (PUT /admin/send-limit: `{"per_day": N}`
or `{"default": true}`), `send-limit` (GET /admin/accounts/{id}/send-limit: `standing`, `own` -- null, -1 or N --,
`unlimited`, `per_day`, `suite`, `applies`, `sent_today`) and `set-send-limit` (POST /admin/accounts/{id}/send-limit:
`{"per_day": N}`, `{"unlimited": true}` or `{"default": true}`). The person's `standing` carries `sends` (`per_day`,
`unlimited`, `applies`, `sent_today`). hearth-cli: `admin send-limit show|set`, `admin accounts send-limit|set-send-limit`.

## Config

```yaml
features:
  login:
    invites:
      enabled: true      # false: no box, no invites
      quota: 5           # invites per account in any window_days days (the score's perks add to it)
      window_days: 30    # the rolling window (the admin page's Invite overrides both, in the database)
      wait_days: 14      # a new account invites from this day
      days: 14           # an invite's link works this long
```

The score's constants are rows of `identity.scs_rules` (`hearth account credit rules`), not config: every node reads
the same.
