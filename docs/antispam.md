# antispam -- rspamd in front of the mail feature

`hearth enable antispam` (needs `mail`) puts **rspamd** between the internet and your mailboxes:

- Postfix hands every message arriving over SMTP to rspamd (a milter on `127.0.0.1:11332`).
- Clear junk (score >= `reject_score`, default 15) is **rejected at SMTP time** -- the sender's server
  gets a 5xx, nothing is stored.
- Likely spam (score >= `spam_score`, default 6) is **marked** (`X-Spam-Status: Yes, score=...`,
  `X-Spamd-Result`, `X-Spam-Level`) and Dovecot **files it into Junk** on delivery (a Sieve rule that runs
  before any rule of the user's; the Junk folder is created and subscribed for everyone).
- Everything else is delivered as usual, with the scan result in its headers -- also when it came in from
  a loopback or private address (another node of the fleet relaying), not when it was an authenticated
  submission of your own.
- **Redis** holds rspamd's statistics, greylisting and Bayes data. Bayes learns on its own from clear spam
  and clear ham (`autolearn`); `hearth antispam learn spam|ham < message` teaches it by hand.
- DKIM signing stays with opendkim (mail feature); rspamd's own signer is off. Locally submitted mail
  (`sendmail`, the submission port) is signed but not scanned.
- rspamd listens on localhost only; its controller trusts localhost, so there is no password to keep.

```yaml
features:
  antispam:
    enabled: true
    spam_score: 6          # mark (headers + Junk) from this score
    reject_score: 15       # reject at SMTP time from this score
    greylist: false        # greylist first-contact senders (their first mail waits a few minutes)
    autolearn: true        # Bayes learns from clear spam and clear ham by itself
```

Footprint: about 190 MB RAM (rspamd + Redis). Packages: `rspamd`, `redis-server`, `dovecot-sieve`.

## How it fits the mail feature
The mail feature asks every enabled feature for its contributions when it renders Postfix and Dovecot:
`postfix_milters()` (here `inet:127.0.0.1:11332`, after opendkim) and `dovecot_conf_extra()` (the Sieve
plugin for LMTP, the `before` script, the Junk folder -- in Dovecot 2.3 or 2.4 syntax, whichever is
installed). Enabling or disabling antispam re-renders mail at once; `hearth apply` does too.

Files hearth writes: `/etc/rspamd/local.d/{worker-proxy,worker-normal,worker-controller}.inc`,
`redis.conf`, `classifier-bayes.conf`, `milter_headers.conf`, `dkim_signing.conf`, `greylist.conf`,
`actions.conf`; `/etc/dovecot/sieve/hearth-before.sieve` (compiled with `sievec`). A change is checked with
`rspamadm configtest` and restarts rspamd.

## Verbs
```
hearth antispam status [--json]   is rspamd answering; scanned / rejected / marked / clean / learned
hearth antispam test              scan the GTUBE test string: it must come back as "reject"
hearth antispam learn spam|ham < message
```
`hearth status` shows `120 scanned, 7 rejected, 11 marked`.

## Removing
`hearth disable antispam` stops rspamd and Redis. Postfix keeps the milter line until the next
`hearth apply` (with `milter_default_action = accept` mail flows meanwhile); Dovecot keeps the Sieve
rule, which only acts on messages already marked.

## Metrics it exposes
The **`rspamd`** job (`docs/metrics-exposed.md`): rspamd's controller answers `/metrics` on 11334. While metrics
are wanted here the controller binds every address (`*:11334`, one bind line -- the loopback and the wildcard on
one port would collide) and trusts `fleet.metrics` as a `secure_ip` beside the loopback; the firewall keeps the
port to that node. Scanned, actions by type, learned, connections.
