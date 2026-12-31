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
    relay_from: [10.12.0.0/24]     # addresses or networks that may relay without a sign-in (Postfix mynetworks, beside
                                   # loopback): the realm's own nodes, so the login's invitation, recovery and
                                   # confirmation mails from another node reach an outside address through this pool.
                                   # Empty = loopback alone (a recipient in the realm's domains is always accepted; an
                                   # outside one from another node is "Relay access denied"). The edges' PROXY listener
                                   # judges the real client, so an edge address here opens nothing to the internet.
    domains: [other.example]       # more mail domains (accounts with those emails are mailboxes too)
    mailbox_root: /var/mail/vhosts
    submission: true               # port 587: TLS required, then AUTH with the account password
    dkim: true                     # sign outgoing mail (opendkim); a key per domain, selector below
    dkim_selector: hearth1         # the key that signs; `hearth mail dkim rotate` moves it on
    dkim_retire_days: 7            # how long the old key stays published after a rotation
    dmarc_policy: none             # the published DMARC policy: none | quarantine | reject
    block_link: off                # off | header | body | both: a click-to-block link in inbound mail to an alias (below)
    block_link_url: https://login.example.com   # where that link points; only needed when the login runs on another node
    reply_identity: true           # a reply to mail that came to a masked address goes out from that address (below); on unless false
    calendar_links: true           # "Add this to your calendar" for accounts that switched it on, or {url, ttl_days, excerpt_chars} (docs/calendar.md)
    storage: auto                  # local | shared | auto: is mailbox_root shared storage? (several mail nodes, below)
    vip: 198.51.100.140            # the mail pool's floating address: IMAP, delivery and SASL fail over together (below)
    fts: true                      # full-text search with the Dovecot fts-xapian index (default; "Full-text search" below); fts_index: auto|shared|local, fts_lowmemory, fts_maxthreads
```

What runs:

- **Postfix**: port 25 inbound (STARTTLS offered, no AUTH), port 587 submission (TLS required, SASL
  through Dovecot, only for accounts, and only from addresses the account owns), virtual mailboxes looked up
  in `identity.accounts` through `postfix-pgsql`, every account's own domain (`<local>.<domain>`, below)
  accepted and routed the same way, delivery to Dovecot over LMTP (a socket), no relay for strangers.
- **Dovecot**: IMAP on 143 (STARTTLS) and 993, LMTP for Postfix, SQL passdb/userdb against the identity
  schema with a read-only `mail` database role (SELECT on a few columns of `identity.accounts` and
  `identity.credentials`), maildir storage owned by `vmail` -- on one node's disk, or on storage several mail
  nodes share ("Several mail nodes", below).
  Since identity 031 the passdb is three (`docs/login.md` "App passwords"): an **app password** of scope mail first
  (`identity.app_password_lookup()`, found by the first four characters of what was typed -- `%{password | substr(0,
  4)}` in 2.4, `%4w` in 2.3, each in `hearth-sql-app.conf.ext` on 2.3 -- Dovecot checks the hash), then the account
  password while the account's rule allows it (`AND identity.main_password_allowed(account_id)`; `continue-ok`), then a
  note that runs only after the account password checked (`skip = unauthenticated`, `nopassword`) and queues the
  grace's notice, one a day (`identity.app_password_main_used()`). The mail role may run those three functions; until
  it may (the grants follow the migration at the next apply), the passdb is the single one it was. XOAUTH2 is untouched.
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
  DNS elsewhere -- a dns node of the realm picks the new record up within a minute by itself; a provider outside
  Hearth needs it pasted -- `rotate` makes the key and prints the records to publish, `hearth mail dkim activate`
  switches once they are visible from this node's resolver (`--force` to skip the look), and `hearth mail
  dkim` keeps showing the retiring record until it is time to remove it there. `hearth mail dkim` shows every
  selector per domain (signing / next / retiring, key age, and whether the record is served by this node's pdns
  or visible from its resolver); `retire` drops the old key early. Several mail nodes for one domain must sign with the same keys: `hearth export | hearth import` carries
  them (and which selector signs) from one node to the next; a rotation done on one node reaches the others the same way.
- **DNS**: with the dns feature enabled -- on this node, or on any node of the realm: the records below travel to
  the dns node by themselves, in its `hearth --json status` answer, and are in the zone within a minute
  (`docs/dns.md`, "Records from the whole fleet") -- every mail domain gets `MX 10 mail.<base_domain>`, SPF
  (`v=spf1 mx -all`), the same two under a wildcard `*.<domain>` for the accounts' own domains, the DKIM public
  key at `<selector>._domainkey` and a DMARC record (`p=` from `dmarc_policy`, reports to
  `postmaster@<domain>`); `mail.`, `imap.` and `smtp.<base_domain>` (the names on the certificate) get A
  records at `public_ip`.
  Start with `dmarc_policy: none`, tighten to `quarantine` and `reject` once the reports look right.

Hearth owns `/etc/dovecot/conf.d/90-hearth.conf`, the `/etc/postfix/hearth-*.cf` maps (mailbox, alias,
blocked, domain, sender), the main.cf settings it lists (applied with `postconf -e`, only the ones that differ)
and the submission service in master.cf (`postconf -M/-P`). It comments out Dovecot's system-user login (`auth-system.conf.ext`)
so only accounts can sign in. `doveconf -n` must accept the result before Dovecot is (re)started.

**Opting out:** an account can turn the link off for its own mail on the account page (`account.<base_domain>`,
"The footer link in your mail"); its masked addresses then earn no link and no reply line, never show on anyone's
block page and are not listed on its own page any more (`mail.block_link_optout`, a row per opted-out account). An
address can still be blocked on the account page by typing it.

## XOAUTH2: tokens from the login service

When the login feature runs on this node, or elsewhere in the realm (its OAuth tables are in the identity schema: Dovecot then asks `login.<base_domain>`), or `features.mail.oauth_url` names where it runs, Dovecot also
takes the XOAUTH2 and OAUTHBEARER mechanisms: a client that holds an access token from the login service
(Roundcube after its sign-in through the login) presents it instead of a password, and Dovecot asks
`<login>/oauth/introspect` whether it is live (`passdb oauth2`; Dovecot 2.3 reads its settings from
`/etc/dovecot/hearth-oauth2.conf.ext`). Passwords keep working for every other client. Submission goes
through Dovecot's SASL, so the same holds for sending. `features.mail.oauth: false` turns it off.

## The whole message on a phone (the API)

A phone app or a script reads a person's mail through the API as that person (`docs/api.md`, "Mail"), and since
2026-12-29 every byte of a message is reachable that way, not only the parsed pieces:

- **View the source**: `mail-raw` (`GET api.<bd>/api/v1/mail/messages/<uid>/raw`) gives the message exactly as
  Dovecot stores it -- every Received line, every header, every part -- and mail-read's `headers` the header block as
  received (`mail-headers` gives it alone, without fetching the body).
- **Save it as an .eml, share it, import it elsewhere**: mail-raw's answer is a `message/rfc822` file named after the
  subject, with its SHA-256 beside it; `format=b64` wraps the same bytes in JSON for a client that cannot take bytes.
- **Forward as an attachment**: the app sends mail-raw's bytes as a file part of mail-send (type message/rfc822).
- **Any part**: mail-read's `parts` lists every MIME part by its IMAP section number (`1.2`), and `mail-part` serves one
  -- the other version of a multipart/alternative, a calendar invitation, an attached message. HTML, SVG and anything
  that could run is always served as a download, never as a page.

Nothing is marked read by any of these (IMAP `BODY.PEEK`), and nothing is kept on the API node. The cap is
`features.api.mail_raw_max_mb` (64 MB); an AI client through the MCP server gets the message only as base64 under
`features.api.mail_raw_mcp_max_kb` (512 KB). hearth-cli: `mail raw <uid> -o msg.eml`, `mail part <uid> <id>`,
`mail headers <uid>`.

## DKIM in a pool, and domains from the domains table

The mail domains are `base_domain`, `features.mail.domains` and the domains table's mail rows (docs/domains.md "The
table is the source"): a domain added through the domains API is a mail domain on every mail node within a minute, with no
config edit -- `hearth fleet requests run` (every minute) renders the mail files again when the list changed. A new
domain's DKIM key is made once: the first mail node records it in `mail.dkim_keys` (mail 007) and every other node takes
that key, so a pool signs with one key and the zone publishes one record; a key already on a node's disk is never
replaced from the database. A domain being removed is no mail domain any more (its mail is refused) and its keys move
to `/var/lib/hearth/dkim-archive/`. A domain with no owner refuses mail at RCPT with "Nobody receives mail at <domain>
here: the domain has no owner in this realm" (the mail role's grant on `identity.domains`, made at apply).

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
`hearth mail status` lists them. Remove `fleet.edges` and the listeners go on the next apply. Every listener,
the edge ones included, is bound to every address of the node, so on a mail pool (below) the edge reaches them
at the vip as well as at the node's own address.

## Several mail nodes

One mail node is a pool of one: nothing below is set, and nothing below is rendered. A second mail node makes
a pool, and two things are different about a pool. **The mailboxes must be the same on every node**, and **the
mailbox side is one node at a time**.

**Shared storage.** Dovecot 2.4 has no replicator: the way several Dovecot servers serve one set of mailboxes is
one filesystem mounted on all of them (NFS, or anything else that is the same disk everywhere). Hearth never
mounts anything -- the admin provides the mount (`/etc/fstab`, a systemd mount unit, a container's mount point
from the host) at `mailbox_root` on every mail node -- and Hearth checks it. `features.mail.storage`:

- `auto` (the default): the root is treated as shared when the filesystem under it is a network or cluster type
  (`findmnt -T`: nfs, nfs4, cifs, sshfs, ceph, glusterfs, ocfs2, gfs2 -- `Hearth::Storage`). A local disk is local,
  as today.
- `shared`: treat it as shared whatever the filesystem says (DRBD, a cluster volume that looks local).
- `local`: treat it as local whatever the filesystem says.

What shared changes (and only then; a local root renders byte for byte what it did before):

- Dovecot keeps its **indexes on the node**, under `/var/lib/dovecot/indexes/<domain>/<user>` (2.4
  `mail_index_path`; 2.3 `INDEX=` in `mail_location`), with `mmap_disable = yes`, `mail_fsync = always` and
  `lock_method = fcntl` -- what Dovecot's own NFS page asks for (and not `mail_nfs_index`/`mail_nfs_storage`,
  which that page says to leave off). Indexes are a cache: a node that loses them rebuilds them from the
  maildirs.
- `dovecot.service` and `postfix.service` get `RequiresMountsFor=<mailbox_root>`, so neither starts into an
  empty mount point and writes a node's own copy of a mailbox into the root filesystem.
- `vmail` is created with **uid 5000 on every node** (`Hearth::Storage::pinned_uid`) when that uid is free; a
  file on shared storage has one owner, a number, and it must be the same number everywhere. (The fleet this
  replaces learned it on 2026-09-25: one node mounted the storage as another uid and mail was silently
  unreadable there.) A node whose `vmail` already exists with another uid keeps it, and `hearth doctor` says when
  the owner on disk is not this node's `vmail`.
- `hearth apply` refuses -- and `hearth doctor` reports -- `storage: shared` while the root sits on the root
  filesystem (nothing is mounted there), and, once a root has been shared, a root that turns up on the root
  filesystem again under `auto` (the mount is missing; `storage: local` says you mean it). `hearth mail status`
  shows `storage: shared (nfs4)` or `local`.

**The vip.** Dovecot does not support two servers serving the same user at the same time, so the mailbox side
of a pool is active/passive: one node serves IMAP, takes LMTP deliveries and answers SASL for everyone, and the
others stand by. The one address clients and the other nodes use is `features.mail.vip`, a floating address on
the fleet plane that keepalived moves to another mail node when the holder goes away (`Hearth::VIP`,
`docs/redundancy.md`). With a vip set:

- **Postfix on every mail node** delivers over `lmtp:inet:<vip>:24` and authenticates submissions through
  `inet:<vip>:12345` instead of Dovecot's sockets in its own queue. Postfix itself is multi-active: every mail
  node accepts mail on 25 and 587 and signs it; the edge round-robins over them.
- **Dovecot on every mail node** listens for LMTP on 24 and for SASL on 12345 -- on every address of the node,
  never on the vip by name: the vip is absent on a node that does not hold it, and a listener bound to it would
  not start. Only the holder is reached through the vip, so **IMAP, LMTP delivery and SASL fail over
  together** (the invariant the fleet this replaces ran on): a client's IMAP session, a delivery in flight and a
  submission all land on the same node, the one that has the indexes it is writing.
- **The firewall** opens 24 and 12345 only to the vip's network (the one of this node's networks the vip is
  in: the other mail nodes' Postfix connects from there), and everything else as before.
- `hearth doctor` refuses a vip without shared storage ("a vip needs shared storage: the mailboxes must be the
  same on every node"), a vip in none of the node's networks, and probes LMTP and SASL on the node itself as it
  does IMAP (whether the vip answers is the edge's business). On a node that does not hold the vip it notes so.
- **The backup** of the maildirs (the backup feature's `backup_paths`) runs on the vip holder alone: one
  filesystem, one copy. A pool of one holds everything, so a single node backs up as before. `/etc/hearth`
  (DKIM keys, the role's password) is backed up by every node as always.

What every mail node must share travels by `hearth export | hearth import`: the mail role's password
(`/etc/hearth/secrets/mail.password`), the DKIM keys and which selector signs, `fleet.edges`, the realm
database. A DKIM rotation done on one node reaches the others the same way (export | import, then
`hearth fleet apply`). Antispam (rspamd, redis) stays per node. The `mail` role itself is made on the realm's
database wherever it is (on another node: as the cluster's superuser, with the password the import brings), its
grants with it; a node whose `mail.password` does not open the existing role is told to import it, never to
overwrite it (`docs/db.md`, "Roles of the features on a shared database").

**Adding a mail node:**

1. Mount the shared storage at `mailbox_root` on the node that has mail today and on the new one (same path,
   same export); `hearth doctor` on the first says `storage: shared` once it is a network mount, or set
   `storage: shared`.
2. On the node that has mail: `hearth export | ssh new sudo hearth import` (the secrets, the DKIM keys, the
   database, the CA, the fleet block).
3. On the new node: `sudo hearth enable mail` (and `antispam`). It renders for shared storage, `vmail` gets
   uid 5000, Dovecot's indexes get their local home.
4. Set `features.mail.vip` on every mail node (an unused address on the fleet plane), then `hearth fleet apply`
   from a master: Postfix on both now delivers to the vip, Dovecot listens for it, the firewall opens the two
   ports to the pool, keepalived floats the address, the edge sends IMAP to the vip and round-robins 25/587
   over both.

## Verbs

```
sudo hearth mail status          are smtp/submission/imap/imaps answering, mailboxes, queue, tls
sudo hearth mail test <email>    send a message to an account here and watch it land in the mailbox
sudo hearth mail queue           postqueue -p
sudo hearth mail dkim            the keys: which selector signs, what is published and visible, a rotation under way
sudo hearth mail dkim rotate [--selector NAME]   a new key (signs at once with the dns feature here)
sudo hearth mail dkim activate [--force]         sign with the new key once its record is visible
sudo hearth mail dkim retire                     drop the old key now
sudo hearth mail blocklink purge                 drop click-to-block links older than 90 days and reply-identity records older than 400 (the timer's verb)
sudo hearth mail index --all | --account <email> | --status    the full-text sweep and how far it is (the vip holder only)
sudo hearth mail index optimize                  compact the full-text indexes (the weekly timer's verb)
```

**On the admin page.** `login.<base_domain>/admin/features/mail` (`docs/login.md`) shows what each mail node recorded a
minute ago (`hearth fleet requests run`, `docs/fleet.md` "Admin requests"): the Postfix queue (`postqueue -p`'s count),
how many mailboxes the store holds (as `hearth mail status` counts them -- on a share root cannot read, vmail counts),
when the mailboxes' use was last counted (the newest `mail.usage` row), the DKIM selectors of every mail domain -- which
signs, which is next or retiring, whether its key is on the node; whether the record is *published* is `hearth mail dkim`'s
to say, since only a DNS lookup can tell and the facts never ask the network -- whether the storage is shared, and whether
the node holds the mail vip. Nothing on it costs more than `postqueue -p` and a look at the store.

**Deleting an account** (`hearth account deprovision <email> --purge`, or Delete on the admin page) removes the mailbox:
`<mailbox_root>/<domain>/<local>`, and the mailbox's index directory with it when the indexes live apart from the mail --
beside it under `<mailbox_root>/.indexes/<domain>/<local>` (`fts_index` shared) or on the node under
`/var/lib/dovecot/indexes/<domain>/<local>` (on local storage they sit inside the maildir and go with it; another pool
member's local indexes of the mailbox are left to Dovecot, which rebuilds nothing for an account that no longer exists).
The looks and the removal run as `vmail` through `runuser` -- on a pool the store is a share root cannot read -- and only
ever for a path that is exactly one account's directory: the store, a domain directory or an address with a slash or a
leading dot is refused. From the page the request `mail.purge-account { email, account_id }` is queued for the mail nodes;
the one that takes it does the above and reports what went (the maildir is named by the address, so the account row may be
gone already). Without `--purge` the mailbox stays on the store: the account is locked out, nothing is removed.

### Ending an account's open connections: mail.kick-account
Dovecot asks the database at every sign-in (no auth cache is rendered), but a connection that is already open -- an IMAP
IDLE a mail program holds for hours -- is not asked again. So every path that ends an account's credentials (a new
password, `revoke_access`: a reset, an administrator, "also disconnect", a lock; a suspension, an archive, a delete) queues
the fleet request `mail.kick-account { email, account_id, reason }` once (a row still waiting for the same address is not
doubled; an invitation's first password queues none). The node that holds the mail vip (a pool of one always does) serves
it within the minute: `doveadm kick <user>` (no `-f`: it forces a shared process in 2.3 and names a passdb field in 2.4),
then `doveadm auth cache flush <user>`. Nobody connected is no failure; an address with a wildcard is refused. Submission
connections on the other pool members are short-lived and ask the database at their next AUTH.

The doctor (`hearth doctor` on a mail node) calls it a **problem** when the lock or the app passwords are in the database
but Dovecot's passdb does not enforce them: the mail role lacks the grant (`hearth apply` on a node that reaches the
database as a superuser), or the configuration was rendered before the grant (`hearth apply` here).

## Every account's own domain

**Every account owns a domain: its address with the `@` turned into a dot.** `ann@example.com` owns
`ann.example.com`, and any address at it -- `shop@ann.example.com`, `bank@ann.example.com`, a random string --
lands in Ann's mailbox. Nobody makes an alias for that; the account page offers no way to (`docs/login.md`): she
hands the shop `shop@ann.example.com` and that is the whole setup. When an address starts bringing mail she does
not want she **blocks** it -- on the account page, or with the click-to-block link in the mail (below) -- and
Postfix refuses that one address at RCPT from then on; every other address at her domain keeps working. She can
also **write from** any address at her domain (a Roundcube identity, or the From address in any client), so the
other side only ever sees the masked address. Every account under `base_domain` or one of `features.mail.domains`
has its domain; an account whose address is not under a mail domain has none (Postfix must not take mail for a
domain it does not serve).

This is how the fleet Hearth replaces does it (its per-user masking domains, `<label>.<base>`: a `domains` row
and a `@<label>.<base>` catch-all row per account, written at signup and by a backfill, a wildcard MX and SPF in
the zone, the base domain's DKIM key signing the subdomain's mail, the same recipient blocking as any address).
Hearth keeps the shape but not the rows: the rule *is* the data, so a new account has its domain the moment it
exists and nothing is provisioned, backfilled or de-duplicated. The one difference that follows: the domain is
the address as written (`ann.smith@example.com` owns `ann.smith.example.com`, a fine DNS name), where the old
fleet cleaned the label (`ann-smith`); an imported account whose old label differs keeps that label as a
catch-all alias (`docs/migration.md`). An underscore in a local part makes a domain the wider world cannot
resolve well; such an account should be given an alias elsewhere.

How it runs, map by map (every one live SQL through `postfix-pgsql`; `Hearth::Mail` renders them from the mail
domains, `Hearth::Util::own_domain` is the same rule in Perl):

- **Acceptance** -- `virtual_mailbox_domains` is the list of mail domains plus `/etc/postfix/hearth-domain.cf`:
  "is there an active account whose address, `@` made a dot, is this domain, under one of the mail domains?"
  Unknown domains (`nobody.example.com`, a disabled account's) are refused as before.
- **Routing** -- `/etc/postfix/hearth-alias.cf` (`virtual_alias_maps`): Postfix asks for the full address, then
  for `@domain`. The full address finds an exact alias row (an administrator's, or a blocked address's paused
  row -- which the blocked map refuses first); `@ann.example.com` finds the account whose own domain it is --
  the **implicit catch-all**, unless an administrator made an explicit, enabled catch-all row for that very
  domain (then only that row answers: never two deliveries). Postfix's `reject_unlisted_recipient` is satisfied
  by the same answer.
- **Blocking** -- a blocked masked address is an exact row in `identity.aliases` with `enabled = false`, the
  very row a paused alias is, refused at RCPT by `/etc/postfix/hearth-blocked.cf` (`check_recipient_access`,
  before the permits) with `5.1.1 This address is not accepting mail` -- the sender sees it, nothing bounces.
  `hearth account alias disable shop@ann.example.com` writes the same row from the command line; `enable`
  lets it through again.
- **Sending** -- submission (587, and the edge's listener) runs `reject_authenticated_sender_login_mismatch`
  against `/etc/postfix/hearth-sender.cf` (`smtpd_sender_login_maps`): an account may send from its own
  address, from its aliases (exact or catch-all), and from anything at its own domain -- and from nothing else
  (`554 5.7.1 Sender address rejected: not owned by user`). A blocked address can still be written from: it is
  still hers. New in this version: before it, an authenticated account could send from any address at all.
  The API's `mail-send` checks the same rule before it hands a message to the submission port, and says which addresses
  are the account's when it refuses one (`docs/api.md`, "Mail"); it sends plain text, or `multipart/mixed` with files
  attached (uploaded with the call, or taken from the account's drive by id), up to 36 MB of files in one message -- what
  fits under the `message_size_limit` of 50 MB Hearth sets on Postfix once they are base64.
  The same set, as a list (`mail-identities`; `identity.from_addresses` in SQL), fills the webmail's identities at sign-in
  and is what Roundcube's Settings > Identities accepts (`docs/webmail.md`, "Writing from a masked address: identities").
- **DKIM** -- the SigningTable gets `*@*.<domain>` next to `*@<domain>`, so mail from `shop@ann.example.com`
  is signed with example.com's key, `d=example.com`. DMARC's relaxed alignment (its default, and
  what Hearth publishes) counts that as aligned. No key per account.
- **DNS** (the dns feature, `docs/dns.md`) -- one wildcard per mail domain: `*.<domain> MX 10 mail.<base_domain>`
  and `*.<domain> TXT "v=spf1 mx -all"` (the `mx` mechanism follows the wildcard MX, so replies from the
  domain pass SPF). A name with records of its own (`login`, `mail`, `imap`, a site) is never matched by the
  wildcard: that is how DNS works, and the CI asks both. There is no wildcard DMARC record:
  `_dmarc.ann.example.com` hits the wildcard TXT, which is no DMARC record, so a verifier falls back to
  `_dmarc.<domain>` -- the policy of the domain, which is what we want. No wildcard A: a typo is not a host.
- **The block link and the page** -- the milter resolves `shop@ann.example.com` to Ann (kind `domain`) and
  records it with the link; the page's list of masked addresses comes from those records, so an address shows up
  once mail has come to it (and only while the link is on for the account). Nothing else records the addresses:
  the domain is a rule, not rows.
- **Roundcube** (`docs/webmail.md`) -- an identity may use the account's address or any address at its own
  domain, nothing else; the `hearth_sso` plugin says so when one is saved.

## Standing: banned and limited accounts, whathappened

An account's standing (`docs/invites.md`) reaches the mail through the maps, once the mail role holds the grants
(SELECT on `identity.accounts.standing` and `identity.account_roles`, EXECUTE on `identity.send_check`: the identity
015 migration grants them when the role exists, `hearth apply` on a mail node with the superuser grants them too;
until then the maps stay as they were, so no node ever renders a query its role may not run):

- a **banned** account takes no mail: the blocked map refuses its address and every address at its own domain by name
  (`554 5.1.1 This address is not accepting mail`), and the alias and mailbox maps no longer know it (a catch-all of
  its delivers nowhere); Dovecot refuses its sign-in (the passdb asks for an account that is not banned);
- **`whathappened@<base_domain>`** is every administrator's: the alias map answers it with the address of each active
  account holding the admin role -- and the role addresses at the base domain too (postmaster, abuse, hostmaster,
  webmaster, security, admin, administrator, root), unless an account or an alias row holds the address;
- the submission services (587, and the edges' submission port) check every recipient of an authenticated sender with
  the main.cf parameter `hearth_submission_recipient_restrictions`: `check_recipient_access
  inline:{whathappened@<base_domain>=OK}` first (always allowed), then `check_sasl_access pgsql:hearth-standing.cf` --
  `SELECT identity.send_check('<login>')`: DUNNO for a good account, REJECT for a banned one, and for a **limited** one a
  count per day in `identity.send_counts`, REJECT (`This account is limited to N recipients a day; try again
  tomorrow`) past N recipients -- N the account's own number (`identity.accounts.send_limit`; -1 = no limit even
  while limited, never counted), else the realm's (`identity.settings` `limited_daily_sends`, the admin page's Limits),
  else `limited_daily_sends` in identity.scs_rules (20); N = 0 refuses the first recipient (identity 020,
  `docs/invites.md` "Mail out while limited"). The count is per recipient at RCPT: a transaction abandoned after RCPT
  still counts. Asked without proxymap (it writes the count).

**An account in good standing has no limit on mail out**: send_check answers it DUNNO before counting anything, and
Hearth sets no sending rate limit in Postfix (`smtpd_client_auth_rate_limit` throttles AUTH attempts only;
Postfix's own per-message recipient cap stays its default). `t/82-send-limit.t` holds both.

## Aliases, catch-alls, paused aliases -- the administrator's tools
The accounts' own domains cover the masked-address use. Exact aliases stay for what they are good at, and
only an administrator makes them: `hearth account alias add sales@example.com ann@example.com` (an address at
the mail domain itself delivers to the account), `--forward-to someone@elsewhere.example` (delivered outside
instead), `hearth account alias add @other.example ann@example.com` (a **catch-all**: everything at a whole
domain reaches that account), and `hearth account import` brings an older system's aliases in the same form
(`docs/migration.md`). Postfix resolves them live from `identity.aliases` (`/etc/postfix/hearth-alias.cf`): the
full address first -- an alias, or an account's own address, which maps to itself so that a catch-all never takes
an account's mail -- then `@domain` (an explicit catch-all row, else the account whose own domain it is). A
**paused** alias (`hearth account alias disable`, the page's *block*, or the click-to-block link below) is
refused at RCPT time with `5.1.1 This address is not accepting mail`, through a `check_recipient_access` map
(`/etc/postfix/hearth-blocked.cf`) that runs before the permits: the sender sees the refusal, no bounce is
generated, and neither a catch-all nor the own-domain rule takes the address. Resume it and mail flows again.
(Mail handed to `sendmail` on the node itself does not pass the SMTP checks: with a catch-all it is delivered
there, without one it bounces as unknown.) The account page lists an administrator's aliases among the account's
masked addresses, with a *block* each, and nothing to add or remove.

## The click-to-block link
Mail you receive at a masked address usually came from whoever you gave that address to. When they start
sending what you do not want, you block the address -- from the account page, or, with `block_link` on, from
the message itself, in any mail client: the mail feature's milter puts **one link** into every inbound message
addressed to an address at an account's own domain, an alias or a catch-all of a realm account,
`https://login.<base_domain>/block/<token>`. Opening it shows **Manage blocked addresses** (`docs/login.md`, "The
click-to-block link"): the addresses the message came to that are not blocked yet, ticked, and *Add to block list*;
under it your whole block list with a filter box and *Unblock* per row, and a *Manage account* button -- so a second
click on the same link shows the address sitting in the list, saying it was blocked from this message's link. Blocking
writes the paused row (an alias is paused; an address at your own domain, or one only your catch-all matched, gets an
exact row of its own, paused -- the exact address beats the domain and the catch-all, so they keep working for
everything else); the row remembers when, through what and from which link (`identity.aliases.blocked_at`,
`blocked_via`, `blocked_link`; identity 008). Your account's own address is named as one that cannot be blocked. A
message to primary addresses only gets no link.

```yaml
features:
  mail:
    block_link: both            # off (default) | header | body | both
    block_link_url: https://login.example.com   # only when the login service runs on another node
    reply_identity: true        # a reply to mail that came to a masked address goes out from it (below); on unless false
```

- **header**: a `List-Unsubscribe: <link>` header; mail clients that know it show an *Unsubscribe* button.
- **body**: a short footer with the link in every `text/plain` and `text/html` part (each decoded and
  re-encoded in its own transfer encoding, the boundaries kept). A signed or encrypted message
  (`multipart/signed`, S/MIME, PGP) keeps its body untouched. Above the block line the footer carries
  **"Reply from the alias: a reply to this message goes out from `<alias>`."** when the message came to a masked
  address of the **one** account it is for: among that account's addresses on the message the first on the To line
  wins, else the first on Cc, else the first envelope recipient (Bcc, a list); the account's own address winning
  means no line. A message for two accounts gets no such line -- one body serves every recipient, and one person's
  alias is nobody else's business. The line names the masked address only, never the account's own one (the thing a
  masked address hides; footers get forwarded). It rides with the block footer: the same modes, and the account's
  footer switch on the account page (below) turns both off. What it says is what the **reply identity** (next section)
  does: the reply the reader sends from their own address leaves from the masked one.
- **both**: both.
- **off**: nothing changes; the milter does not even run.

### Reply from the alias: the reply identity
Mail that came to a masked address is answered from that address, so the other side never learns the account's own
one -- old prod did this (its `mail-reply-identity`), and Hearth's footer line says so. The same milter does it, in two
halves, with `features.mail.reply_identity` on (the default whenever the milter runs, that is with `block_link` in any
mode or `calendar_links` on; `reply_identity: false` turns it off, and the footer then carries no reply line either):

- **Inbound** (port 25, the edge listener), for **every** account a message came to through a masked address -- an
  alias, a catch-all hit, an address at the account's own domain -- the milter records `(account, Message-ID) -> the
  address it came to` in `mail.reply_identity` (schema mail 005): the same choice as the footer line (first on To,
  else Cc, else the envelope), nothing when the message came to the account's own address. Unlike the line, the record
  is made whatever the mode (`header` too), for an account that switched the footer off, and for each account of a
  message that reached two -- a row is private where the footer is shared. What is kept: the account, the id and the
  address, never the sender, the subject or the body. Rows live **400 days** (people answer old mail; prod kept its
  records that long) and go with the links' purge (`hearth mail blocklink purge`, the daily timer).
- **Submission** (587 and the edge's 10587: an authenticated client, Postfix's `{auth_authen}` macro set -- never on
  port 25), a reply whose `In-Reply-To` (else the last `References` id) names a message recorded for **the
  authenticated account**, written `From` the account's own address, goes out from the recorded address: the `From`
  header is rewritten with its display name kept (`Ann <ann@example.com>` -> `Ann <deals@ann.example.com>`; a display
  name that spells the own address is dropped), a `Reply-To` or `Sender` naming the own address with it, and the
  envelope sender too (`chgfrom`, milter protocol 6 -- so `Return-Path` is the masked address and a bounce comes back
  to the account through it). A `From` the client already set to a masked address (a webmail identity, another
  client's From) is left alone; so is a reply From any other address, one whose parent is not recorded, not this
  account's, past the 400 days, or whose recorded address is blocked since or no longer the account's. Nothing else
  about the message changes. One journal line per rewrite (`hearth logs mail`), naming the account id and the kind of
  address, never an address.

Postfix's order makes the signature right: on the submission service (`-o smtpd_milters` in master.cf, set by
`hearth apply`) the block-link milter runs **first**, then opendkim, then the other milters, so opendkim signs the
rewritten `From` -- Postfix hands each milter the message as the one before it left it. On inbound mail the order is
the usual one (opendkim, rspamd, the block-link milter last). The signature aligns: an address at an account's own
domain `<local>.example.com` is signed with `example.com`'s key (`SigningTable` has `*@*.example.com`), `d=example.com`
-- relaxed alignment, DMARC's default; an alias at another mail domain is signed with that domain's key. Postfix
checks the client's MAIL FROM against the sender maps before any milter runs and never again after `chgfrom`, so the
milter checks for itself that the account may still send as the address (it resolves to the account and is not
paused). What differs from prod: no per-user switch (prod's `reply_from_alias` was off by default; Hearth's masked
addresses are the product, so this is on for the realm, off by `reply_identity: false`), and the own alias domain
needs no alias row -- the rule names the address. Proven on a sandbox: a reply over 587 From the own address with
`In-Reply-To` set was delivered `From: Ann RI <deals@ann-ri.example.com>`, `Return-Path: <deals@ann-ri.example.com>`,
its `DKIM-Signature` `d=example.com` verifying over the rewritten `From`; the same reply with an unknown `In-Reply-To`
kept its `From`.

#### A From the person chose
The rewrite is a **default**, not an override: a person who picks their own address in a From menu on purpose keeps it.
A submission that carries the header **`X-Hearth-From-Chosen: yes`** is left as written -- the milter reads it on an
authenticated submission only (`{auth_authen}` set) and then changes neither the `From` nor the envelope (one journal
line: "the sender chose its From"). The API sets it (`docs/api.md`, mail-send): a request that names `from` counts as
chosen unless it says `from_chosen: false`, and the header goes on only where it changes something -- a reply, From the
account's own address -- on the copy handed to submission, never on the copy in Sent. A draft saved with a chosen From
carries the header in the Drafts folder and keeps the choice when it is sent (by the API or by a mail client).

Who may set it, and why that is safe: only a client signed in as the account reaches the rewrite at all, so the header
can only keep the account's own choice among its own addresses -- Postfix's sender maps still decide what it may send
from, and the most it can do is reveal the own address the account itself picked. A mail client of the account's that
writes the header is honoured the same way (an authenticated submission is the account). On port 25 it means nothing:
the rewrite never runs there. **The milter deletes every copy of the header from every message it sees** -- submitted
or inbound, honoured or not -- so it never reaches a mailbox or the other side, and one a stranger writes into mail
arriving from outside is gone before delivery. (With the milter off -- `block_link: off`, `calendar_links` off -- nothing
reads or strips it; the API's header then travels on a reply From the own address, saying nothing but "yes".)

Webmail: Roundcube's From menu is not marked. Its identities hold the own address and each alias; a reply to mail that
came to an alias it knows defaults to that alias (left alone), and one that came to an own-domain address defaults to the
own address, which the rewrite fixes -- so a person who picks the own address on purpose in webmail still gets the
masked one. Telling "picked" from "defaulted" needs the compose page's state; not built.

For the apps' default, `mail-read` answers `reply_from`: the address the rewrite would pick for a reply to that message
(the recorded one, while it is still the account's and not blocked), else null -- so a message that reached an alias only
by Bcc defaults right too. It also lists `delivered_to` and `original_to` (the Delivered-To / X-Original-To lines).
Proven on a sandbox with Postfix and the milter: a spoofed marker in mail on port 25 was gone on delivery; replies
From the own address went out as the masked address without the marker (the API with no `from` or `from_chosen: false`,
587 plainly) and as the own address with it (the API with `from`, a draft saved with `from`, 587 with the header), no
delivered copy and no copy in Sent carrying the header. Dovecot's LMTP writes the final recipient into Delivered-To (the
own address, not the masked one) -- so `reply_from`, not `delivered_to`, is the field to default by.

Why **GET never blocks**: mail-security link prescanners fetch every URL in a message before anyone reads
it; if opening the link blocked, every alias would block itself on arrival. Opening the link only shows a
page; the block is a POST from that page, by a signed-in visitor, from a page of ours (`Origin`). Why
**sign-in is required**: the footer is quoted into replies and forwards, so the link ends up with the
sender too -- it is no credential. A visitor who is not signed in is sent to the login *before the token is
looked up* and comes back afterwards; a stranger learns nothing, not even whether the link is valid. One
message has one body for every recipient, so a message to two accounts carries one link: the page shows
each visitor only their own addresses among the recipients, and refuses to block anyone else's; a visitor signed in
as an account the message was not sent to is told so and offered nothing. Every block is an `identity.audit` event
(`alias.blocked`, with `via: block_link` and the link's first characters), every unblock from the page `alias.unblocked`.

How it runs: `hearth-mail-blocklink.service` (`Hearth::Mail::BlockLink` on `Sendmail::PMilter`, user
`hearth-mail`, group `hearth`, listening on `127.0.0.1:8893`) is the **last** milter in `smtpd_milters`,
after opendkim's and rspamd's, so their verification of inbound mail sees the untouched body. It resolves
every RCPT TO as Postfix does, records the recipients in `mail.block_links` (token, recipients as JSON,
created_at; the mail schema's migration 002) and adds the header and/or footer at end-of-message. Mail an
authenticated client submits (port 587) gets no link, nor does the `sendmail` path. It **fails open**: on any
error -- the database away, a body it cannot parse -- the message goes through untouched, and Postfix's
`milter_default_action = accept` covers the milter not answering at all. It never logs a token or a body.
`hearth mail status` shows the mode, the reply identity and whether the milter answers; `hearth doctor` flags a milter
that runs but does not answer. Links are good for 90 days, reply-identity records for 400; `hearth-mail-blocklink-purge.timer`
runs `hearth mail blocklink purge` daily. The link's page lives in the login service and reads `mail.block_links` through the
shared database, so mail and login may run on different nodes -- set `block_link_url` to where the login
answers when that is not `login.<base_domain>`.

The same milter carries the calendar's **mail links** (`features.mail.calendar_links`, off by default; `docs/calendar.md`,
"Mail links"): for a recipient who switched "Add this to your calendar" on, one row in `calendar.mail_links` (token,
the consenting account ids, Message-ID, Subject, From, Date and a text excerpt, 30 days), an `X-Hearth-Calendar` header
and a line in the footer beside the block-link one. It works with `block_link: off` too, reads the calendar's tables only
if they exist, never calls an AI, and leaves signed mail's body alone.

Turn it on: `block_link: both` under `features.mail` in `/etc/hearth/config.d/mail.yml`, then
`sudo hearth apply` (the user, the unit, Postfix's milter list and the schema follow). Turn it off the same
way: the unit and the timer are stopped, the milter leaves Postfix's list.

## Dot entries in a mailbox root

Dovecot's maildir++ layout takes **every dot entry in a mailbox root** (`<mailbox_root>/<domain>/<user>/.Sent`) for a
folder. It reads the entry's type from the directory: a plain file is skipped, a symlink is followed -- and a symlink that
leads nowhere or to a file breaks the mailbox: `stat(.dovecot.sieve/tmp)` fails "Not a directory" on every quota count
and every `doveadm index` of it (deliveries still land). Another system's maildirs carry such entries -- `.dovecot.sieve`,
a symlink to the active sieve script, and `.dovecot.svbin`, its compiled form, a plain file; Hearth runs no sieve -- and an
rsync brings them along. The mail doctor names every symlink it finds as a problem (`not a folder, in a mailbox root:
/var/mail/vhosts/example.com/ann/.dovecot.sieve ...`) with the fix: move it out or remove it, and copy maildirs in with
`rsync --exclude='.dovecot.s*'` (`docs/migration.md`). A plain file there is a note (`stray files in a mailbox root: ...`):
nothing fails, remove it when convenient. A shared store on NFS also grows `.nfs<hex>` files -- the NFS client's
bookkeeping of a file deleted while a process still held it open, gone when it is closed: a live one is normal and is not
named; one older than a day is a leftover and joins the note. The mailbox roots are read as this process can; a share an
unprivileged container's root cannot read (the domain directories are `vmail`'s, `2700`) is walked as `vmail`.

## Full-text search

IMAP `SEARCH BODY`/`TEXT` -- the search page's mail source (`docs/search.md`), Roundcube's search box, any client's -- is
answered from an index instead of by reading every message. The index is Dovecot's own, not a second copy of the mail in a
database: the stock **fts-xapian** plugin (package `dovecot-fts-xapian`, Dovecot 2.4; flatcurve's backend module is not
shipped on Ubuntu 26.04, only its `doveadm` half). `features.mail.fts: true` is the default; `false` renders nothing of it and
leaves the package out (the next `hearth apply` stops the timer; the index files stay where they are).

What Hearth renders (Dovecot 2.4):

```
mail_plugins { quota = yes  fts = yes  fts_xapian = yes }
fts_driver = xapian
fts_autoindex = yes              # a message is indexed when it is delivered
fts_search_add_missing = yes     # a search first indexes what is missing, so it is never wrong, only slow once
fts xapian { partial = 3  verbose = 0  lowmemory = 200  maxthreads = 2 }
language en { default = yes }    # Dovecot 2.4 insists on it; fts-xapian ignores it
namespace inbox { mailbox Trash { fts_autoindex = no }  mailbox Junk { fts_autoindex = no } }
```

`fts_autoindex_max_recent_msgs = 999` (the package's own) keeps a burst of arrivals from queueing an index run each.
Memory: indexing is the only heavy moment. `lowmemory` is the MB Xapian holds before it commits to disk (the plugin's own
default is 300) and `maxthreads` the indexing threads; both are `features.mail.fts_lowmemory` / `fts_maxthreads`, set low
for the 1.5 GB mail nodes. A Xapian index is roughly 10-20 % of the mail's size.

**Where the index lives.** `mail_index_path` is one path for every index of a mailbox, the Xapian one included. On shared
storage the mailbox side is active/passive behind the vip -- one node reads and writes at a time -- so the indexes are kept
**beside the mail**: `<mailbox_root>/.indexes/<domain>/<user>` (a dot directory next to the domain directories; never inside
a maildir, where maildir++ would show it as a folder). The pool shares them: after a failover the new holder finds the index
where the old one left it, and the backup of the mail carries it. The NFS-safe settings are unchanged (`mmap_disable`,
`mail_fsync = always`, fcntl locks). `features.mail.fts_index: local` keeps the old place (`/var/lib/dovecot/indexes` on the
node; a failover then rebuilds lazily, one slow first search per folder); `auto` (default) is `shared` while the mail is on
shared storage and the box's own mail directory otherwise. Changing the place makes Dovecot rebuild its indexes from the
maildirs once (the UIDs and flags live in the maildir). An unprivileged container's root cannot see inside a share it does
not own, so Hearth makes and checks `.indexes` as `vmail`.

**The sweep.** New mail is indexed as it arrives; the mail that was there before the plugin needs one pass:

```
sudo hearth mail index --all                 # doveadm index -u <user> '*', every active account, one at a time
sudo hearth mail index --account ann@example.com
sudo hearth mail index --status              # per account: messages, folders, the index's size on disk
```

Only the node that holds the mail vip runs it (the others name the vip and do nothing). The journal and the terminal get
counts and seconds per account (`index 3/40 <account> in 12 s`), never a subject. A finished `--all` is recorded in
`/var/lib/hearth/mail-fts-sweep`; the doctor says "the sweep has not run here" (a note, on the holder) until then, and
a **problem** when the last one failed or when `fts` is on but the plugin is not installed. Xapian indexes a few MB/s, so a
big mailbox takes minutes to an hour; it only slows the node. Measured on a 1.5 GB estate node: 5000 messages (10 MB) in
16 s, 88 MB of memory, about two thirds of one CPU; a search of the finished index answers in 30 ms. Until the sweep has
been through a big mailbox a search waits for the indexing it triggers (`fts_search_timeout`, 30 s, then Dovecot says
"Timeout while waiting for indexing to finish" and the search page shows that folder's error): run the sweep first.

**Optimize.** `hearth-mail-fts-optimize.timer` (Sunday night, nice and idle I/O) runs `hearth mail index optimize`
(`doveadm fts optimize -u <user>` per account) on the vip holder.

## Quotas
Every mailbox has a limit: `features.mail.quota` (default `100G`, 100 GB; `0` = unlimited) for everyone, and
`hearth mail quota <email> <size>` for one account (`500M`, `3G`, `1T`, `1.5T`, `0`; K M G T P E, a B or iB after is fine; `default` goes back to the common
limit). Per-account limits live in `mail.quotas` (the mail schema, migrated by `hearth apply`; owned by the
account, so deprovision takes them along); Dovecot reads them through its userdb query, so a change applies
to the next IMAP login or delivery. Over the limit, LMTP refuses the message and Postfix bounces it -- and the
account cannot move or copy mail either (a webmail client says "no free disk space"; the cause is the quota).

```
sudo hearth mail quota ann@example.com          ann@example.com: limit 100 GB (the default), used 312 MB
sudo hearth mail quota ann@example.com 5G       raise one account
sudo hearth mail quota ann@example.com default  back to features.mail.quota
sudo hearth mail usage                           every mailbox: used, messages, limit (own or the default), OVER QUOTA
```

**The default was a terabyte; it is 100 GB now, and nothing shrank.** Until this release a mailbox without a limit of
its own had a terabyte. The built-in default is now `100G`. Schema migration mail 006 (run once per realm by the first
mail node's `hearth apply` after the upgrade, under the mail schema's lock) writes the old terabyte as the **own**
limit of every account that exists then and has none -- so those accounts keep exactly what they had, and show "your
own limit" on the account page and `own_limit: true` in the API. It does this only when the realm's recorded default
(`mail.settings` `default_quota_mb`, written by the mail nodes since 0.88.0) is still the old `1048576` MB: a realm
that set `features.mail.quota` itself keeps following its setting, and a new realm has nobody to keep anything for.
Deleted accounts are left out. An account made after the upgrade has no row and gets the 100 GB default. To give the
old accounts the new default as well: `sudo hearth mail quota <email> default` per account; to keep a terabyte for
everyone instead: `features.mail.quota: 1T`.

**From the admin page.** `login.<base_domain>/admin` shows every account's mailbox use and limit (and the drive
folder's) with an edit per row -- a size like `500M`, `2G`, `1T`, `0`, or `default` -- and the realm's default
above the list (`docs/login.md`, "Limits"). The login runs on nodes without mail; it reads and writes `mail.quotas`
straight in the realm's database, which Dovecot's userdb query reads, so a limit set there holds at the next sign-in
or delivery. For the page to know the default, every mail node records its effective `features.mail.quota` in
`mail.settings` (`default_quota_mb`) at each `hearth apply` (migration 004).

**What the mailboxes hold.** Dovecot is the one who knows, so the mail feature asks it: `hearth mail usage` runs
`doveadm -f tab quota get -A` -- every active account, through the userdb's `iterate_query` -- and writes one row per
mailbox into `mail.usage` (bytes, messages, when). `hearth-mail-usage.timer` runs it every ten minutes on every mail
node, and only the node that **holds the mail vip** asks (a pool of one always does; the others list what the holder
recorded); `hearth mail quota <email>` refreshes that one account's row from Dovecot's answer too. The rows are what the
admin page shows, what the doctor reads -- **a mailbox over its limit is a problem it names** ("1 mailbox is over
quota and cannot take or move mail: ann@example.com (2.2 GB of 2 GB)"), and the note "not recorded yet" until the
first run where mailboxes exist -- and what `mail.prom` carries for the metrics node (below). Nothing of this is in
the delivery path: Dovecot enforces the limit itself from the userdb; the record is for the people looking.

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
ports to `fleet.metrics` alone; `hearth doctor` reports either not answering. And **`mail.prom`** through the node
exporter's textfile collector, written by `hearth mail usage` on the node that holds the mail vip: `hearth_mail_quota_bytes`,
`hearth_mail_quota_used_bytes` and `hearth_mail_quota_messages` per account (the address is the label), `hearth_mail_quota_default_bytes`,
`hearth_mail_usage_counted_seconds`; the alerts `HearthMailboxOverQuota` (30 min over) and `HearthMailboxNearlyFull` (nine tenths for an hour)
read them (`docs/metrics.md`).
