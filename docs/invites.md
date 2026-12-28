# invites -- invites, the account's standing, and the score

An account invites people from outside the suite; what the people it invited do -- and the people they invited, and
so on down -- moves its **score**; an administrator can **limit** or **ban** an account, and the score below 0 limits
one by itself. It is all part of the identity and login features: there is nothing to enable. The tables are schema
identity 015 (`schema/identity/015_invites_and_standing.sql`) and 016 (`016_invite_quota.sql`, an account's own
number), the code `Hearth::Identity::Invites` (the rules),
`Hearth::Identity::Credit` (the arithmetic) and `Hearth::Identity::Standing` (the store, the mails, the daily job).

## The invite box

Every page someone is signed in to -- the login's account and admin pages, notes, drive, the calendar's web view,
contacts, search, the API's reference -- carries a box at the top: a text box and an **Invite** button. Its words say
**"You have 5 invites left"** (**"Invites: unlimited"** for an account an administrator made unlimited). While the account may not invite, the box is frozen (the box and the button disabled)
and says why in a few words: **"Invites open in 12 days"** (an account invites from its 14th day), "No invites left",
"Invites are paused" (the account is limited or banned); hovering shows the whole sentence. The box is in the skin's
`header.html.ep` (`docs/theme.md`); an app gets it from `Hearth::Theme::install`'s `invite` callback, which asks the
suite's database once per page (`Hearth::Identity::Standing::invite_bar`). Webmail (Roundcube's own skin) has none.

The box posts to `login.<base_domain>/invites/send` from whatever site it is on: the skin's script sends it in the
background (the login answers that site's origin with CORS, the suite's cookie goes along) and shows the answer as a
toast, the count going down; without a script the form posts the plain way and the login answers a small page with the
words and a link back. On a phone the box takes a row of its own under the bar.

The person invited gets a mail from the suite (`features.login.mail_from`): who invited them, a link
`login.<base_domain>/invite/<token>` that works once, for `features.login.invites.days` (14) days, and that if they do
not know the sender nothing happens. The link's page asks for a name -- the address is `<name>@<base_domain>`, 2 to 32
letters, digits or hyphens -- an optional display name and a password; the account is made (the user role), its
**recovery address is the invited address** (confirmed: the link came there), it is **invited by** the sender (the
invite tree, `identity.accounts.invited_by`), it is signed in and lands on its account page.

## The rules of an invite

- **Five invites per account** (`features.login.invites.quota`), plus what the score earns (the perks below). An
  invite that runs out unused or is withdrawn gives its place back.
- **Not in the first 14 days** of an account (`features.login.invites.wait_days`), **not while it is limited or banned,
  and not for 14 days after** a limit or a ban is lifted (`invite_block_days`, below).
- **One invite per person, suite-wide**: an address similar to one with an invite out or accepted is refused. Similar
  means the same **key**: lowercase, the `+tag` dropped, and for gmail.com and googlemail.com the dots dropped too and
  googlemail read as gmail -- `jeff20170316@gmail.com`, `Jeff.2017.0316+news@googlemail.com` and
  `jeff20170316+anything@gmail.com` are one person (`Hearth::Identity::Invites::canonical`; another provider is a line
  in its table).
- **Never to the suite itself**: not to an address at the base domain or under it (an account's own domain), nor at a
  domain the suite manages -- its mail domains (`features.mail.domains`), the DNS zones of the config
  (`features.dns.zones`), and every zone the suite's DNS serves (read from the database: a suite that serves
  `other.example` for someone refuses invites to it, whichever node the page runs on).
- **Not to the inviter**: neither its own address nor its recovery address, in any similar spelling.
- **Reserved names**, on every suite: no account may be `whathappened`, `postmaster`, `abuse`, `admin`,
  `administrator`, `root`, `hostmaster`, `webmaster`, `security`, `noreply`, `no-reply` or `mailer-daemon` at a domain
  of the suite -- not through an invite, nor `hearth account add|invite`, the admin page or the API (accounts that
  exist are left alone). **`whathappened@<base_domain>`** is every administrator's: the mail feature delivers it to
  each account with the admin role -- and so are the role addresses at the base domain that mail and DNS expect
  (`postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `admin`, `administrator`, `root`): the monitor's and
  Let's Encrypt's default address (hostmaster) and DMARC's reports (postmaster) reach the administrators. An account or
  an alias row that holds one of these addresses already keeps it. `noreply`, `no-reply` and `mailer-daemon` reach
  nobody.

## An account's own number

An administrator may set, for one account, how many invites it has **left**, in place of the rules above: on the
admin page's account view (`login.<base_domain>/admin/accounts/show?email=...`, the **Invites** block under
Standing), with `sudo hearth account invites <email> --set N` (or `--default`), or the API's `set-invite-allowance`.

- **N** gives the account N invites from now. What is stored is its own total, `identity.accounts.invite_quota` =
  the invites it has out or accepted + N, so one that runs out unused or is withdrawn still gives its place back.
- **0 is unlimited** (stored as -1): the account never runs out. The header box says "Invites: unlimited"; the
  API's `left` still answers a number (999) with `unlimited: true` beside it, for clients that read only `left`.
- **Back to the default** (`--default`, `{"default": true}`) clears it (NULL): the suite's quota plus what the score
  earns, as for every account.
- The other rules still hold: a new account waits its 14 days (an administrator never waits), a limited or banned
  account may not invite, and every address is checked as ever.
- Every change is a row of the audit log (`invite.allowance`: from, to, what was set, by whom, by which door); the
  account is not mailed.

The block says, in words: the invites used (out or accepted); what is left (or "unlimited") and whether by the
suite's rules or a number an administrator set; what the rules give by default (the suite's quota, plus the extra
invites for the account's score); the 14-day wait (days to go, over, or "none: an administrator never waits"); and
whether it may invite now, or why not. Then a number box (0 = unlimited) with **Set**, and **Back to the default**
once a number is set.

## Standing: good, limited, banned

Standing is apart from the account's status. The status says whether the account may sign in at all: the admin
page's **Suspend** stays the emergency lock (no sign-in, no mail; `docs/identity.md`), and Archive with it. Standing
says how far the account is trusted:

| | good | limited | banned |
|---|---|---|---|
| mail in | yes | yes | refused at RCPT (its address, every address at its own domain, its aliases) |
| mail out | yes | at most `limited_daily_sends` (20) **recipients** a day, counted at RCPT | nothing (its sign-in to IMAP and SMTP is refused); its words go to whathappened from its page |
| share links (drive, notes) | open | paused: the link answers "This link is paused" (403) | paused |
| invites | yes | no, and not for 14 days after | no, and not for 14 days after |
| sign-in | as ever | as ever; the account page says it is limited and why | to one page, `login.<base_domain>/standing`: why, since when, what it means, a box to write to the administrators (three a day; the answer goes to its recovery address). Every app, `/whoami`, `/auth`, OAuth and the API turn it away; the API says so in a sentence (403, `how` naming the page) |

An administrator sets it on the admin page's account view (**Standing**: Limit, Ban, Reinstate, each with a reason,
and "for abuse" ticked by default), with `hearth account limit|ban|reinstate <email> --reason <words>`, or the API's
`set-standing`. Every change is a row in `identity.standing_events` (when, by whom, from what to what, why, for abuse
or not): the admin page lists them and counts the limits, bans and reinstatements, and `hearth account standing
<email>` prints the same. The account is told by mail (a banned account at its recovery address -- its mailbox refuses
mail).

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
sudo hearth account invites <email> --set N | --default    its own number: N left from now (0 = unlimited), or the rules again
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
/admin/accounts/{id}/standing) and `set-invite-allowance` (POST /admin/accounts/{id}/invites: `{"left": N}`, 0 =
unlimited, or `{"default": true}`; audited). `invites`, `invite-send` and `standing` always answer `left` as a number
(999 for an unlimited account) with `unlimited` beside it; `invites` and `standing` add `custom` (an administrator
set the number) and `default_quota` (what the rules give). hearth-cli: `invites list|send|revoke`, `invitation join`,
`account standing`, `admin accounts standing|history|invites` (`hearth-cli admin accounts invites <id> 3`, `... 0`
for unlimited, `... --default`).

## Config

```yaml
features:
  login:
    invites:
      enabled: true      # false: no box, no invites
      quota: 5           # invites per account (the score's perks add to it)
      wait_days: 14      # a new account invites from this day
      days: 14           # an invite's link works this long
```

The score's constants are rows of `identity.scs_rules` (`hearth account credit rules`), not config: every node reads
the same.
