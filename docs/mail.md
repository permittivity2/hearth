# mail -- Postfix and Dovecot for base_domain, with your accounts as mailboxes

`hearth enable mail` (needs `identity`) installs Postfix and Dovecot and generates their configuration
from `base_domain` and the identity schema. **Every active account is a mailbox**: Dovecot checks the
account's password in `identity.credentials` (SHA512-CRYPT, the hash `hearth account` stores), Postfix
accepts mail for any active account's address, and mail lands in `/var/mail/vhosts/<domain>/<user>`.

```yaml
features:
  mail:
    enabled: true
    hostname: mail                 # the MX host under base_domain (mail.<base_domain>)
    domains: [other.example]       # more mail domains (accounts with those emails are mailboxes too)
    mailbox_root: /var/mail/vhosts
    submission: true               # port 587: TLS required, then AUTH with the account password
    dkim: true                     # sign outgoing mail (opendkim); a key per domain, selector below
    dkim_selector: hearth1         # the key that signs; `hearth mail dkim rotate` moves it on
    dkim_retire_days: 7            # how long the old key stays published after a rotation
    dmarc_policy: none             # the published DMARC policy: none | quarantine | reject
    block_link: off                # off | header | body | both: a click-to-block link in inbound mail to an alias (below)
    block_link_url: https://login.example.com   # where that link points; only needed when the login runs on another node
```

What runs:

- **Postfix**: port 25 inbound (STARTTLS offered, no AUTH), port 587 submission (TLS required, SASL
  through Dovecot, only for accounts), virtual mailboxes looked up in `identity.accounts` through
  `postfix-pgsql`, delivery to Dovecot over LMTP (a socket), no relay for strangers.
- **Dovecot**: IMAP on 143 (STARTTLS) and 993, LMTP for Postfix, SQL passdb/userdb against the identity
  schema with a read-only `mail` database role (SELECT on a few columns of `identity.accounts` and
  `identity.credentials`), maildir storage owned by `vmail`.
- **TLS from day one**: a self-signed certificate for `mail.<base_domain>` is made on enable
  (`/etc/hearth/tls/mail.crt`). With the **certificates feature** enabled, Postfix and Dovecot serve its node
  certificate instead (`/etc/hearth/tls/node-fullchain.crt`: the Hearth CA's, or Let's Encrypt's) and are
  reloaded whenever it is renewed; `hearth mail status` shows which one is in use. Until then clients must
  accept the self-signed certificate.
- **DKIM**: opendkim signs everything leaving through Postfix (submission and the sendmail path) with a
  2048-bit key per mail domain (`/etc/hearth/dkim/<domain>/<selector>.private`, made on enable). Hearth owns
  `/etc/opendkim.conf` and the Key/Signing/TrustedHosts tables; the milter listens on 127.0.0.1:8891 (Postfix
  runs chrooted, so no socket). `milter_default_action = accept`: a stopped milter never blocks mail.
  **Rotation** (`hearth mail dkim rotate`): a new key under the next selector (`hearth1` -> `hearth2`, or
  `--selector`). With the dns feature on this node the new record is live the moment it is written (no
  verifier ever asked for that name, so nothing is cached) and the new key signs at once; the old one stays
  published for `dkim_retire_days` for mail still in transit, then hearth drops it on the next apply. With
  DNS elsewhere, `rotate` makes the key and prints the records to publish, `hearth mail dkim activate`
  switches once they are visible from this node's resolver (`--force` to skip the look), and `hearth mail
  dkim` keeps showing the retiring record until it is time to remove it there. `hearth mail dkim` shows every
  selector per domain (signing / next / retiring, key age, and whether the record is served by this node's pdns
  or visible from its resolver); `retire` drops the old key early. Several mail nodes for one domain must sign with the same keys: `hearth export | hearth import` carries
  them (and which selector signs) from one node to the next; a rotation done on one node reaches the others the same way.
- **DNS**: with the dns feature enabled, every mail domain gets `MX 10 mail.<base_domain>`, SPF
  (`v=spf1 mx -all`), the DKIM public key at `<selector>._domainkey` and a DMARC record (`p=` from
  `dmarc_policy`, reports to `postmaster@<domain>`); `mail.`, `imap.` and `smtp.<base_domain>` (the names on the
  certificate) get A records at `public_ip`.
  Start with `dmarc_policy: none`, tighten to `quarantine` and `reject` once the reports look right.

Hearth owns `/etc/dovecot/conf.d/90-hearth.conf`, `/etc/postfix/hearth-mailbox.cf`, the main.cf
settings it lists (applied with `postconf -e`, only the ones that differ) and the submission service
in master.cf (`postconf -M/-P`). It comments out Dovecot's system-user login (`auth-system.conf.ext`)
so only accounts can sign in. `doveconf -n` must accept the result before Dovecot is (re)started.

**Opting out:** an account can turn the link off for its own mail on the account page (`login.<base_domain>/account`,
"The block link in your mail"); its aliases and catch-all hits then earn no link and never show on anyone's
block page (`mail.block_link_optout`, a row per opted-out account). The aliases can still be paused on the account page.

## XOAUTH2: tokens from the login service

When the login feature runs on this node (or `features.mail.oauth_url` names where it runs), Dovecot also
takes the XOAUTH2 and OAUTHBEARER mechanisms: a client that holds an access token from the login service
(Roundcube after its sign-in through the login) presents it instead of a password, and Dovecot asks
`<login>/oauth/introspect` whether it is live (`passdb oauth2`; Dovecot 2.3 reads its settings from
`/etc/dovecot/hearth-oauth2.conf.ext`). Passwords keep working for every other client. Submission goes
through Dovecot's SASL, so the same holds for sending. `features.mail.oauth: false` turns it off.

## Bringing a DKIM key along

`hearth mail dkim import <domain> <selector> < key.pem` takes the private key another system signed with
(PEM on stdin), so the day a domain's mail moves here it keeps matching the record DNS already publishes.
Without `--sign` the key waits as the next one (`hearth mail dkim activate` when its record is visible);
with `--sign` it signs at once and the previous key retires as after a rotation. The verb prints the TXT
record DNS must carry. An existing key under that selector is not overwritten unless `--force`, and while
another key is already waiting as the next one the import is refused (activate or retire that one first, or
import with `--sign`).

## Behind an edge

When `fleet.edges` names the edge nodes in front of the fleet (the `edge` feature, `docs/edge.md`), the
mail node also listens on a second port per service with the PROXY protocol: 25 -> 10025, 587 -> 10587
(Postfix `smtpd_upstream_proxy_protocol = haproxy`, otherwise the same settings as the port it mirrors),
143 -> 10143, 993 -> 10993 (Dovecot `haproxy = yes`, `haproxy_trusted_networks` = the edges). The edge
passes the client's address in front of the bytes, so Postfix's and Dovecot's logs, rspamd's reputation
and greylisting and the sign-in checks see the client, not the edge. Only the edges may claim an address
that way, and the firewall feature opens these ports to the edges alone -- Postfix has no trusted-network
setting for the PROXY protocol, so with `fleet.edges` set and the firewall feature off, `hearth status` reports
a problem; 25/587/143/993 stay as they are
for direct connections. `hearth status --json` reports `edge_ports` so the edge knows to use them;
`hearth mail status` lists them. Remove `fleet.edges` and the listeners go on the next apply.

## Verbs

```
sudo hearth mail status          are smtp/submission/imap/imaps answering, mailboxes, queue, tls
sudo hearth mail test <email>    send a message to an account here and watch it land in the mailbox
sudo hearth mail queue           postqueue -p
sudo hearth mail dkim            the keys: which selector signs, what is published and visible, a rotation under way
sudo hearth mail dkim rotate [--selector NAME]   a new key (signs at once with the dns feature here)
sudo hearth mail dkim activate [--force]         sign with the new key once its record is visible
sudo hearth mail dkim retire                     drop the old key now
sudo hearth mail blocklink purge                 drop click-to-block links older than 90 days (the timer's verb)
```

## Aliases, catch-alls, paused aliases
`hearth account alias add sales@example.com ann@example.com` (delivers to the account) or `--forward-to
someone@elsewhere.example`; `hearth account alias add @example.com ann@example.com` is a **catch-all**:
everything else at the domain reaches that account. The account page of the login service manages the same
aliases (`docs/login.md`). Postfix resolves them live from `identity.aliases` (`/etc/postfix/hearth-alias.cf`):
the full address first -- an alias, or an account's own address, which maps to itself so that a catch-all never
takes an account's mail -- then `@domain`. A **paused** alias (`hearth account alias disable`, the page's
*pause*, or the click-to-block link below) is refused at RCPT time with `5.1.1 This address is not accepting
mail`, through a `check_recipient_access` map (`/etc/postfix/hearth-blocked.cf`) that runs before the permits:
the sender sees the refusal, no bounce is generated, and a catch-all at the domain does not take the address
either. Resume it and mail flows again. (Mail handed to `sendmail` on the node itself does not pass the SMTP
checks: with a catch-all it is delivered there, without one it bounces as unknown.)

## The click-to-block link
Mail you receive at an alias usually came from whoever you gave that alias to. When they start sending
what you do not want, you pause the alias -- from the account page, or, with `block_link` on, from the
message itself, in any mail client: the mail feature's milter puts **one link** into every inbound message
addressed to an alias or a catch-all of a suite account, `https://login.<base_domain>/block/<token>`. Opening
it shows the address the message came to with a *Block* box; blocking pauses the alias. An address that
only your catch-all matched gets an exact alias of its own, paused (the exact address beats the catch-all,
so the catch-all keeps working for everything else). Your account's own address is shown as such and
cannot be blocked. A message to primary addresses only gets no link.

```yaml
features:
  mail:
    block_link: both            # off (default) | header | body | both
    block_link_url: https://login.example.com   # only when the login service runs on another node
```

- **header**: a `List-Unsubscribe: <link>` header; mail clients that know it show an *Unsubscribe* button.
- **body**: a short footer with the link in every `text/plain` and `text/html` part (each decoded and
  re-encoded in its own transfer encoding, the boundaries kept). A signed or encrypted message
  (`multipart/signed`, S/MIME, PGP) keeps its body untouched.
- **both**: both.
- **off**: nothing changes; the milter does not even run.

Why **GET never blocks**: mail-security link prescanners fetch every URL in a message before anyone reads
it; if opening the link blocked, every alias would block itself on arrival. Opening the link only shows a
page; the block is a POST from that page, by a signed-in visitor, from a page of ours (`Origin`). Why
**sign-in is required**: the footer is quoted into replies and forwards, so the link ends up with the
sender too -- it is no credential. A visitor who is not signed in is sent to the login *before the token is
looked up* and comes back afterwards; a stranger learns nothing, not even whether the link is valid. One
message has one body for every recipient, so a message to two accounts carries one link: the page shows
each visitor only their own addresses among the recipients, and refuses to block anyone else's. Every block
is an `identity.audit` event (`alias.blocked`, with `via: block_link`).

How it runs: `hearth-mail-blocklink.service` (`Hearth::Mail::BlockLink` on `Sendmail::PMilter`, user
`hearth-mail`, group `hearth`, listening on `127.0.0.1:8893`) is the **last** milter in `smtpd_milters`,
after opendkim's and rspamd's, so their verification of inbound mail sees the untouched body. It resolves
every RCPT TO as Postfix does, records the recipients in `mail.block_links` (token, recipients as JSON,
created_at; the mail schema's migration 002) and adds the header and/or footer at end-of-message. Mail an
authenticated client submits (port 587) gets no link, nor does the `sendmail` path. It **fails open**: on any
error -- the database away, a body it cannot parse -- the message goes through untouched, and Postfix's
`milter_default_action = accept` covers the milter not answering at all. It never logs a token or a body.
`hearth mail status` shows the mode and whether the milter answers; `hearth doctor` flags a milter that runs
but does not answer. Links are good for 90 days; `hearth-mail-blocklink-purge.timer` runs `hearth mail
blocklink purge` daily. The link's page lives in the login service and reads `mail.block_links` through the
shared database, so mail and login may run on different nodes -- set `block_link_url` to where the login
answers when that is not `login.<base_domain>`.

Turn it on: `block_link: both` under `features.mail` in `/etc/hearth/config.d/mail.yml`, then
`sudo hearth apply` (the user, the unit, Postfix's milter list and the schema follow). Turn it off the same
way: the unit and the timer are stopped, the milter leaves Postfix's list.

## Quotas
Every mailbox has a limit: `features.mail.quota` (default `2G`; `0` = unlimited) for everyone, and
`hearth mail quota <email> <size>` for one account (`500M`, `3G`, `0`; `default` goes back to the common
limit). Per-account limits live in `mail.quotas` (the mail schema, migrated by `hearth apply`; owned by the
account, so deprovision takes them along); Dovecot reads them through its userdb query, so a change applies
to the next IMAP login or delivery. Over the limit, LMTP refuses the message and Postfix bounces it.

```
sudo hearth mail quota ann@example.com          ann@example.com: limit 2 GB (the default), used 312 MB
sudo hearth mail quota ann@example.com 5G       raise one account
sudo hearth mail quota ann@example.com default  back to features.mail.quota
```

## Brute force
Postfix limits AUTH attempts to 30 per client per minute (`smtpd_client_auth_rate_limit`, clients in
`mynetworks` exempt) and Dovecot delays failed logins (`auth_failure_delay`, its default 2 s); the account
password is the mail password, so the login service's own throttle (`docs/login.md`) covers the web side.

## Metrics it exposes
Two jobs for the fleet's metrics node (`docs/metrics-exposed.md`), while metrics are wanted here: **`postfix`** on
`:9154` -- `prometheus-postfix-exporter`, the stock package, installed and gated with the feature; it reads
`/var/log/mail.log` where rsyslog writes one (a drop-in: its journal reader finds nothing, seen live) and the showq
socket: the queue, connections, deliveries, rejects, SASL failures -- and **`dovecot`**
on `:9166` -- Dovecot's own stats process, which hearth gives an `http` listener and four metric blocks in
`90-hearth.conf`: sign-ins that worked and failed, IMAP commands by name, LMTP deliveries. The firewall opens both
ports to `fleet.metrics` alone; `hearth doctor` reports either not answering.
