# certificates -- TLS for every site and for mail

`hearth enable certificates` gives this node **one certificate for every name it serves**:
`base_domain`, every site of the web feature (landing, login, webmail, your own sites) and the
mail host names. It lands in `/etc/hearth/tls/`:

| file | what |
|---|---|
| `node.key` | the private key (0600, root) |
| `node.crt` | the certificate |
| `node-fullchain.crt` | certificate + issuer chain -- what nginx, Postfix and Dovecot are pointed at |
| `ca.crt` | the Hearth CA certificate (internal manager only; a copy of `/etc/hearth/ca/ca.crt`) |

The web feature then listens on **:443** with it (every site), and the mail feature serves it on
25/587 (STARTTLS), 143 (STARTTLS) and 993 (IMAPS) instead of its self-signed certificate. Nothing to
configure on their side: they look for `node-fullchain.crt` whenever the certificates feature is enabled.

## Two ways to get the certificate: `manager`

```yaml
features:
  certificates:
    enabled: true
    manager: internal            # or letsencrypt
```

### `internal` (default) -- a CA made on this node
`/etc/hearth/ca/ca.key` + `ca.crt` ("Hearth CA <base_domain>", EC P-256, ten years) are made on
enable; the node certificate (EC P-256, one year by default) is signed by it. Nothing leaves the
machine and nothing has to be reachable from the internet -- the right answer for a homelab that is
not (yet) public.

Browsers trust it once the CA certificate is installed on the device:

```sh
sudo hearth cert ca > hearth-ca.crt        # then import it: Keychain / certmgr / the browser's authorities / update-ca-certificates
```

Until that is done, browsers warn (and plain HTTP stays available: the web feature does not redirect
to https with the internal CA unless you set `features.web.https_redirect: true`).

### `letsencrypt` -- certbot with DNS-01 challenges answered by the dns feature
```yaml
features:
  certificates:
    enabled: true
    manager: letsencrypt
    email: hostmaster@example.com   # the Let's Encrypt account (default hostmaster@<base_domain>)
    staging: false                  # true: Let's Encrypt's staging CA (test certificates, no rate limits)
```
A staging certificate is trusted by neither browsers nor the fleet -- the other nodes' masters verify this node's
listener against the public CAs, so they report it `UNREACHABLE` until a production one is in place (`staging:
false`, then `hearth cert renew --force`); the apply line that issues, `hearth cert status` and the doctor say so
while it is. The proof is DNS: the zone must be `base_domain`'s *public* zone, delegated to the suite's PowerDNS (the
**dns feature**). Then no port has to be open for the proof: certbot calls
`/usr/libexec/hearth/hearth-certbot-hook`, which runs `hearth dns challenge set <name> <token>`; the
dns feature publishes the `_acme-challenge.<name>` TXT record (ttl 60, PowerDNS caches purged) and
removes it afterwards (`clear`). Who answers that verb depends on the node:

- **the dns feature on this node** -- the proof is published here; or
- **`fleet.dns: <a dns node's fleet address>`** (or a list of them, tried in order) -- a node without the dns
  feature (the edge, a metrics or backup server) sends the proof to that node's **fleet listener**, signed with
  this node's master key, and the dns node publishes it (`docs/fleet.md`, "DNS-01 through the listener"). On
  the dns node: `hearth fleet allow "<this node's line>" --from <this node's fleet address>`. `hearth cert
  status` shows `dns-01: published through the listener of <node>` (the first that answers); the doctor checks
  the dns nodes before a certificate is due and complains only when none answers.

Every name on the certificate must be under a zone the dns node serves -- `base_domain` or one of its
`features.dns.zones` (a site with a dotted host, `www.other.example`; a mail domain of its own): the proof is a TXT record
in that zone, and the dns node (its listener, or `hearth dns challenge` on the node itself) refuses to plant one anywhere
else. The listener says which zones it serves when asked, and the doctor names a certificate name under none of them
before certbot fails on it (`the dns node 203.0.113.9 serves example.com, other.example; no DNS-01 proof can be published
for www.elsewhere.example -- add its zone to features.dns.zones on the dns node, or take the name off the certificate`).

Without either, `hearth apply` says so: *letsencrypt needs the dns feature on this node, or fleet.dns naming
a node that runs it*. Certificates are ECDSA. certbot's own timer stays masked; renewal goes through
Hearth's (below), which runs `certbot renew` and copies the result into place (`hearth cert deploy`). With
Let's Encrypt the web feature **redirects :80 to https** by default (`features.web.https_redirect`).

*Live-tested: the internal manager on the test nodes; the letsencrypt path with the dns feature on the
internet-facing suite node (2026-12-07), and through the listener from its edge (2026-12-13).*

## When a new certificate is issued
`hearth apply` and the daily **`hearth-certificates.timer`** (`hearth cert renew`, 04:30 + up to 1 h)
issue a new certificate when

- there is none yet,
- a **name was added** (a new site, mail enabled, `names:` changed) -- also when the name comes from a feature
  enabled on its own (`hearth enable contacts` adds contacts.<base_domain>: that apply reissues at once; several
  features on one line, `hearth enable certificates fleet`, issue for the first and reissue once the later ones'
  names are known, within the same command),
- it expires within `renew_days` (default 30) -- for letsencrypt, certbot's own 30-day rule,
- the CA changed (internal).

After every new certificate the enabled features that use it are told (`tls_changed`): nginx is
reloaded, Postfix reloaded, Dovecot reloaded (restarted when its config had to change).

## Options
```yaml
features:
  certificates:
    names: [extra.example.net]   # names besides the derived ones (they must point at this node)
    days: 365                    # internal: validity of the node certificate
    renew_days: 30               # reissue this many days before expiry
fleet:
  dns: 203.0.113.9               # letsencrypt on a node without the dns feature: the dns node that publishes its proofs
```

## Verbs
```
hearth cert status [--json]    the names, the certificate, who signed it, when it expires, what is due
hearth cert issue              a new certificate now
hearth cert renew [--force]    reissue if due (what the timer runs)
hearth cert ca                 print the Hearth CA certificate (internal)
hearth cert deploy             letsencrypt: copy certbot's current certificate into place and reload
```

## Removing
`hearth disable certificates` stops the timer. The web feature drops :443 at the next apply; mail keeps
pointing at the node certificate until its next `hearth apply`, which puts the self-signed one back.
The CA and the certificate files stay (they are in every backup); `apt purge hearthd` removes them.

## One CA for the whole fleet
Each node makes its own CA, so with two nodes your devices would have to trust two. Share one instead:
export it from the node that has the CA you want and import it on every other node, over a pipe (the key
never touches a command line or a file in between):

```sh
ssh node-a 'sudo hearth cert ca export' | ssh node-b 'sudo hearth cert ca import'
```
`import` checks the bundle (a private key and a CA certificate that belong together), keeps the node's
previous CA aside as `/etc/hearth/ca/ca-<stamp>.{crt,key}`, installs the new one, reissues the node
certificate with it and reloads nginx, Postfix and Dovecot. `hearth cert status` shows the CA's sha256
fingerprint, so you can see that every node agrees. New nodes: import before enabling the web and mail
features, or right after -- it is the same command either way.
