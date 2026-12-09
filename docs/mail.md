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

## Verbs

```
sudo hearth mail status          are smtp/submission/imap/imaps answering, mailboxes, queue, tls
sudo hearth mail test <email>    send a message to an account here and watch it land in the mailbox
sudo hearth mail queue           postqueue -p
sudo hearth mail dkim            the keys: which selector signs, what is published and visible, a rotation under way
sudo hearth mail dkim rotate [--selector NAME]   a new key (signs at once with the dns feature here)
sudo hearth mail dkim activate [--force]         sign with the new key once its record is visible
sudo hearth mail dkim retire                     drop the old key now
```

## Not yet

Aliases: `hearth account alias add sales@example.com ann@example.com`
(delivers to the account) or `--forward-to someone@elsewhere.example`; Postfix looks them up in
`identity.aliases`. The
fleet's current mail stack has all of these; they come to Hearth one at a time.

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
