# webmail -- Roundcube at webmail.<base_domain>

`hearth enable webmail` (needs `mail` and `web`) installs Roundcube and PHP-FPM and serves Roundcube behind
nginx at `webmail.<base_domain>`. Sign in with an account (the address, or just the part before the @):
Roundcube talks to this machine's Dovecot (IMAP over STARTTLS on 143) and sends through Postfix's
submission port with the same credentials.

```yaml
features:
  webmail:
    enabled: true
    host: webmail          # under base_domain
    title: Mail            # shown in the browser
    password: true         # Settings > Password changes the account's password (through identity)
```

How it is set up:

- Roundcube's packages normally configure a database and a web server through debconf. Hearth answers
  those questions first ("no") and provisions things itself: a `roundcube` role and database on the suite's
  cluster, the schema from the distribution's dbconfig data, `/etc/roundcube/config.inc.php` written in full
  (database DSN, IMAP/SMTP hosts, `des_key` session secret from `/etc/hearth/secrets/webmail.des_key`,
  `username_domain = base_domain`, installer off).
- PHP runs in php-fpm; its unit name carries the PHP version (`php8.5-fpm.service`), which the module
  works out from the distribution before installing, so hearth gates the right unit.
- The nginx site is a PHP site of the web feature: static files from `/var/lib/roundcube/public_html`,
  `.php` through the php-fpm socket, Roundcube's internal directories denied.
- Until the certificates feature, Roundcube accepts the mail feature's self-signed certificate.
- **Settings > Password** changes the account's password where it lives, in the identity schema -- the same
  credential the login service, IMAP and submission check. Roundcube's `password` plugin (package
  `roundcube-plugins`) hashes the new password the way hearth does (SHA-512 crypt, 100000 rounds) and calls
  `identity.set_password(email, hash)`, a function the identity feature ships: it runs as the schema's owner,
  writes the credential and the audit row, and refuses anything but an active account and a real hash. The
  `roundcube` role may execute that function and nothing else in identity (hearth grants it on the node that
  runs the database). The current password is required; at least 10 characters, like the account page.
  `/etc/roundcube/plugins/password/config.inc.php` is hearth's. `password: false` turns it off.

## The mail host name in a browser

People type the mail host out of habit. When the mail feature runs on this node under another name than
webmail's (`mail.<base_domain>` as a rule), that name on 80 and 443 answers with a redirect to webmail, the
path kept; the certificate covers it already (the mail feature serves it). A site of your own on that name
in `features.web.sites` wins.

## Signing in: once, for the suite

Roundcube has no sign-in form of its own here, and signing out of it signs you out of the suite: a plugin of
hearth's (`hearth_sso`, written into Roundcube's plugin directory at every apply) sends the browser from
Roundcube's logout on to the login service's `/logout`. A visitor to `webmail.<base_domain>` is sent to the login
service (`login.<base_domain>/oauth/authorize`); someone already signed in anywhere in the suite comes
straight back into the inbox, a stranger sees the suite's sign-in form once and is then signed in
everywhere. Under the hood Roundcube is an OAuth2 client of the login service (`identity.oauth_clients`,
client `roundcube`, registered by this feature at every apply with the redirect URI Roundcube builds,
secret in `/etc/hearth/secrets/webmail.oauth_secret`), trades the code for tokens at the login's own
address (the loopback when the login runs here), and signs in to IMAP and submission with XOAUTH2; Dovecot
asks the login whether the token is live (`docs/mail.md`, "XOAUTH2"). Tokens hang off the suite session:
signing out at `login.<base_domain>/logout` ends them, and Roundcube's next IMAP step fails and sends the
visitor back to the login. Signing out inside Roundcube ends Roundcube's own session only.

`features.webmail.oauth: false` keeps Roundcube's own form (email and password against Dovecot). While the
identity schema is older than 007 (no OAuth tables yet), the form stays too and `hearth status` says so.

## Verbs

```
sudo hearth webmail status     answering behind nginx? which PHP
hearth webmail url             http://webmail.<base_domain>/
```
